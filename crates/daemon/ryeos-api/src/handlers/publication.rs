//! Publication services: freeze a bundle, publish it, retire it, list.
//!
//! Each service names a capability and is judged by the one gate. The owner
//! signs the publication record with their own key on their own device; the
//! node never holds that key. `publication/freeze` ingests the installed
//! bundle into the content store, writes the export manifest object a record
//! names and records the identity that froze it. `publication/publish` checks
//! the record against the frozen manifest and the owner's signature,
//! countersigns and stores it. `publication/retire` writes a node-signed
//! tombstone naming who retired it. `publication/list` reports what is
//! recorded. Each write refreshes the capability report's `publications`
//! section.
//!
//! The node verified that the owner signed; a puller verifies the node.

use std::sync::Arc;

use ryeos_engine::trust::{
    MAX_PUBLICATION_MANIFEST_BYTES, ManifestEntry, PUBLICATION_MANIFEST_KIND,
    PUBLICATION_MANIFEST_SCHEMA, PublicationLedger, PublicationManifest, PublicationReason,
    PublicationRecord, PublicationRefusal, PublicationStatus, publish_record, record_freeze,
    retire_publication,
};
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::node_policy::sections::publication::PublicationPolicy;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;

/// One writer at a time: each write reads the store and extends it.
static WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn refusal_error(refusal: &PublicationRefusal) -> HandlerError {
    let status = match refusal {
        PublicationRefusal::Malformed(_)
        | PublicationRefusal::Expired
        | PublicationRefusal::NotAfterTooFar { .. } => 400,
        PublicationRefusal::FormatUnsupported { .. } => 422,
        PublicationRefusal::BadSignature
        | PublicationRefusal::SignerNotOwner
        | PublicationRefusal::SignerKeyNotActive
        | PublicationRefusal::RootUnowned => 403,
        PublicationRefusal::NotFound | PublicationRefusal::RootUnknown => 404,
        PublicationRefusal::AlreadyExists | PublicationRefusal::FrozenByAnother => 409,
        PublicationRefusal::Retired { .. } => 410,
        PublicationRefusal::Store(_) => 500,
    };
    HandlerError::Structured {
        code: refusal.code().to_owned(),
        status,
        body: json!({ "code": refusal.code(), "error": refusal.to_string() }),
    }
}

fn policy(state: &AppState) -> HandlerResult<&PublicationPolicy> {
    state
        .node_policy
        .require::<PublicationPolicy>()
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))
}

/// Re-read the publication store into the capability report. A failure is
/// reported in the response and logged; the publication change stands.
fn refresh_report(state: &AppState) -> Value {
    let (daily, retired_days) = match policy(state) {
        Ok(policy) => (policy.daily_bytes, policy.retired_report_days),
        Err(_) => return json!({ "refreshed": false }),
    };
    let Ok(public_routes) = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::public_routes::PublicRoutesPolicy>()
    else {
        return json!({ "refreshed": false });
    };
    match ryeos_node::capability_report::refresh_publications(
        &state.config.app_root,
        state.identity.signing_key(),
        daily,
        retired_days,
        public_routes,
    ) {
        Ok(refreshed) => json!({ "refreshed": refreshed }),
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "capability report refresh failed");
            json!({ "refreshed": false, "error": format!("{error:#}") })
        }
    }
}

// ---------------------------------------------------------------------------
// publication/freeze
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreezeRequest {
    /// Installed bundle to freeze.
    pub bundle_name: String,
    /// The manifest the caller expects the freeze to produce, when it is
    /// freezing again: the freeze is refused if the bundle now freezes to
    /// another manifest.
    #[serde(default)]
    pub manifest_hash: Option<String>,
}

pub async fn freeze(
    req: FreezeRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    let owner = ctx.require_acting_identity(&state.engine.trust_store)?;
    ryeos_node::bundle_install::validate_name(&req.bundle_name)
        .map_err(|e| HandlerError::BadRequest(format!("{e:#}")))?;
    let bundle_path = state
        .node_config
        .bundles
        .iter()
        .find(|b| b.name == req.bundle_name)
        .map(|b| b.path.clone())
        .ok_or(HandlerError::NotFound)?;
    let verified = ryeos_bundle::manifest::load_verified_manifest(
        &bundle_path.join(ryeos_engine::AI_DIR),
        &req.bundle_name,
        &state.engine.trust_store,
    )
    .map_err(|error| {
        HandlerError::BadRequest(format!(
            "bundle `{}` has no verifiable signed manifest: {error:#}",
            req.bundle_name
        ))
    })?;

    let authority = state
        .state_store
        .with_state_db(|db| db.pinned_authority())
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    let _cas_guard = authority
        .acquire_shared_guard()
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    let cas = authority
        .cas_store()
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| {
            HandlerError::Internal(format!("cannot acquire CAS write permit: {error:#}"))
        })?;

    let mut walked: Vec<Value> = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut tree_entries = 0usize;
    super::bundle_export::walk_and_ingest(
        &bundle_path,
        &bundle_path,
        Some(&cas),
        &mut walked,
        &mut total_bytes,
        &mut tree_entries,
        0,
    )
    .map_err(|error| {
        // The walk's errors name host paths; they stay in the daemon log.
        tracing::error!(bundle = %req.bundle_name, error = %format!("{error:#}"), "bundle freeze failed");
        HandlerError::Internal(format!("freeze of installed bundle `{}` failed", req.bundle_name))
    })?;
    let mut entries: Vec<ManifestEntry> = walked
        .iter()
        .map(|entry| {
            Some(ManifestEntry {
                path: entry.get("path")?.as_str()?.to_owned(),
                hash: entry.get("hash")?.as_str()?.to_owned(),
                size: entry.get("size")?.as_u64()?,
                mode: u32::try_from(entry.get("mode")?.as_u64()?).ok()?,
            })
        })
        .collect::<Option<_>>()
        .ok_or_else(|| {
            HandlerError::Internal("the bundle walk returned a malformed entry".into())
        })?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    // A bundle whose item directories its own manifest does not declare would
    // be refused by every lane that checks it; refuse it where it is published.
    let kind_of_directory = |directory: &str| {
        state
            .engine
            .kinds
            .kind_in_directory(directory)
            .map(|(kind, activation)| (kind.to_string(), activation))
    };
    ryeos_bundle::lane::refuse_undeclared_kinds(
        entries.iter().map(|entry| entry.path.as_str()),
        &kind_of_directory,
        &verified.manifest,
    )
    .map_err(|refusal| {
        ryeos_app::handler_error::typed_refusal(refusal.code(), 422, refusal.to_string())
    })?;
    let largest = entries.iter().map(|entry| entry.size).max().unwrap_or(0);
    let manifest = PublicationManifest {
        kind: PUBLICATION_MANIFEST_KIND.to_owned(),
        schema: PUBLICATION_MANIFEST_SCHEMA.to_owned(),
        bundle_name: req.bundle_name.clone(),
        bundle_version: verified.manifest.version.clone(),
        bundle_manifest_digest: verified.body_digest,
        publisher_fingerprint: verified.signer_fingerprint,
        file_count: entries.len() as u64,
        total_bytes,
        entries,
    };
    manifest
        .validate_shape()
        .map_err(|refusal| refusal_error(&refusal))?;
    let value = serde_json::to_value(&manifest)
        .map_err(|error| HandlerError::Internal(error.to_string()))?;
    let outcome = cas
        .put_object(&value)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    let manifest_bytes = lillux::canonical_json(&value)
        .map_err(|_| HandlerError::Internal("manifest is not canonicalizable".into()))?
        .len() as u64;
    if manifest_bytes > MAX_PUBLICATION_MANIFEST_BYTES {
        return Err(HandlerError::BadRequest(
            "the frozen manifest exceeds its size bound".into(),
        ));
    }
    if let Some(expected) = &req.manifest_hash
        && expected != &outcome.hash
    {
        return Err(refusal_error(&PublicationRefusal::Malformed(
            "the bundle no longer freezes to the manifest the request names".into(),
        )));
    }
    record_freeze(
        &state.config.app_root,
        state.identity.signing_key(),
        &outcome.hash,
        &owner,
        lillux::time::unix_secs_now(),
    )
    .map_err(|refusal| refusal_error(&refusal))?;
    let policy = policy(&state)?;
    Ok(json!({
        "bundle_name": req.bundle_name,
        "bundle_version": manifest.bundle_version,
        "manifest_hash": outcome.hash,
        "file_count": manifest.file_count,
        "total_bytes": manifest.total_bytes,
        "largest_file_bytes": largest,
        "manifest_bytes": manifest_bytes,
        "node_fingerprint": state.identity.fingerprint(),
        "max_lifetime_days": policy.max_lifetime_days,
        "now": lillux::time::iso8601_now(),
    }))
}

pub const FREEZE: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:publication/freeze",
    endpoint: "publication.freeze",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: FreezeRequest = crate::handler_error::parse_request(params)?;
            freeze(req, ctx, state).await.map_err(Into::into)
        })
    },
};

// ---------------------------------------------------------------------------
// publication/publish
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishRequest {
    /// The record its owner signed.
    pub record: PublicationRecord,
    /// Base64 signature over the record.
    pub signature: String,
    /// Fingerprint of the key that signed it, `fp:` and 64 lowercase hex
    /// digits. The submitter need not be the signer.
    pub signer: String,
}

pub async fn publish(
    req: PublishRequest,
    _ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    let signer = req
        .signer
        .strip_prefix("fp:")
        .filter(|hex| ryeos_engine::trust::is_publication_hash(hex))
        .ok_or_else(|| {
            refusal_error(&PublicationRefusal::Malformed(
                "signer is not a key fingerprint (`fp:` and 64 lowercase hex digits)".into(),
            ))
        })?
        .to_owned();
    let _write = WRITE_LOCK.lock().await;
    let policy = policy(&state)?;
    let record = req.record;
    record
        .validate_shape()
        .map_err(|refusal| refusal_error(&refusal))?;

    // A bundle export must name a manifest this node froze, for this bundle,
    // whose every blob is present and fits the record's read bound. A run
    // root has no bundle to check: the owner check below is the whole gate.
    if let Some(manifest_hash) = record.root.bundle_export_manifest_hash() {
        let loaded = crate::published::load_manifest(&state, manifest_hash)
            .map_err(|refusal| refusal_error(&refusal))?;
        let malformed = |text: &str| refusal_error(&PublicationRefusal::Malformed(text.to_owned()));
        if loaded.manifest.bundle_name != record.bundle_name {
            return Err(malformed(
                "the record's bundle_name is not the frozen manifest's",
            ));
        }
        if loaded.manifest.bundle_version != record.version {
            return Err(malformed(
                "the record's version is not the frozen manifest's bundle_version",
            ));
        }
        let limit = record.limits.max_bytes_per_read;
        if loaded.closure.largest_blob() > limit || loaded.bytes.len() as u64 > limit {
            return Err(malformed(
                "max_bytes_per_read is smaller than the largest object the publication serves",
            ));
        }
        let missing = crate::published::with_cas(&state, |cas| {
            for entry in &loaded.manifest.entries {
                if !cas.has_blob(&entry.hash)? {
                    return Ok(Some(entry.path.clone()));
                }
            }
            Ok(None)
        })
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
        if missing.is_some() {
            return Err(malformed(
                "a blob of the frozen manifest is missing from the store; freeze the bundle again",
            ));
        }
    }

    let stored = publish_record(
        &state.config.app_root,
        state.identity.signing_key(),
        &state.engine.trust_store,
        &crate::published::NodeRootOwners(&state),
        &signer,
        record,
        req.signature,
        ryeos_engine::trust::PublishLimits {
            max_lifetime_days: policy.max_lifetime_days,
            max_stored: policy.max_stored as usize,
            clock_skew_secs: policy.clock_skew_secs,
        },
        lillux::time::unix_secs_now(),
    )
    .map_err(|refusal| refusal_error(&refusal))?;
    let record_hash = stored
        .record
        .body_hash()
        .map_err(|refusal| refusal_error(&refusal))?;
    Ok(json!({
        "id": stored.record.id,
        "record_hash": record_hash,
        "node_fingerprint": stored.record.node_fingerprint,
        "bundle_name": stored.record.bundle_name,
        "version": stored.record.version,
        "not_after": stored.record.not_after,
        "path": format!("/published/{}", stored.record.id),
        "report": refresh_report(&state),
    }))
}

pub const PUBLISH: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:publication/publish",
    endpoint: "publication.publish",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: PublishRequest = crate::handler_error::parse_request(params)?;
            publish(req, ctx, state).await.map_err(Into::into)
        })
    },
};

// ---------------------------------------------------------------------------
// publication/retire
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetireRequest {
    /// Id of the publication to stop serving.
    pub id: String,
}

pub async fn retire(
    req: RetireRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    let retired_by = ctx.require_acting_identity(&state.engine.trust_store)?;
    let _write = WRITE_LOCK.lock().await;
    let (tombstone, newly_retired) = retire_publication(
        &state.config.app_root,
        state.identity.signing_key(),
        &req.id,
        PublicationReason::Retired,
        &retired_by,
        lillux::time::unix_secs_now(),
    )
    .map_err(|refusal| refusal_error(&refusal))?;
    Ok(json!({
        "id": tombstone.id,
        "retired_at": tombstone.retired_at,
        "reason": tombstone.reason.as_str(),
        "retired_by": tombstone.retired_by,
        "newly_retired": newly_retired,
        "note": ryeos_engine::trust::PUBLICATION_RETIREMENT_NOTE,
        "report": refresh_report(&state),
    }))
}

pub const RETIRE: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:publication/retire",
    endpoint: "publication.retire",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: RetireRequest = crate::handler_error::parse_request(params)?;
            retire(req, ctx, state).await.map_err(Into::into)
        })
    },
};

// ---------------------------------------------------------------------------
// publication/list
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ListRequest {}

pub async fn list(
    _req: ListRequest,
    ctx: HandlerContext,
    proof: &ryeos_runtime::grant_check::Proof,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    // The list reaches the owners the gate's scope reaches: scope own lists
    // the caller's identity's publications, scope any lists every one.
    let reach = crate::owner_filter::OwnerFilter::for_call(
        &ctx,
        &state.engine.trust_store,
        proof,
        "ryeos.execute.service.publication/list",
    );
    let ledger = PublicationLedger::load(
        &state.config.app_root,
        &state.identity.signing_key().public_key(),
    )
    .map_err(|refusal| refusal_error(&refusal))?;
    let now = lillux::time::unix_secs_now();
    let mut publications = Vec::new();
    for stored in &ledger.publications {
        let owner = stored
            .owner
            .parse::<ryeos_state::principal_id::PrincipalId>()
            .ok();
        if !reach.admits(owner.as_ref()) {
            continue;
        }
        let record = &stored.record;
        let record_state = ledger.state_of(&record.id);
        let (status, retired) = match record_state.status(now) {
            PublicationStatus::Live(_) => match stored.check_signed(
                &state.engine.trust_store,
                &crate::published::NodeRootOwners(&state),
            ) {
                Ok(()) => ("live", None),
                Err(_) => ("signer_not_owner", None),
            },
            PublicationStatus::Expired(_) => ("expired", None),
            PublicationStatus::Retired { retired_at, reason } => (
                "retired",
                Some(json!({ "retired_at": retired_at, "reason": reason.as_str() })),
            ),
            PublicationStatus::Unknown => continue,
        };
        publications.push(json!({
            "id": record.id,
            "bundle_name": record.bundle_name,
            "version": record.version,
            "manifest_hash": record.root.bundle_export_manifest_hash(),
            "not_after": record.not_after,
            "record_hash": record.body_hash().map_err(|refusal| refusal_error(&refusal))?,
            "status": status,
            "retired": retired,
        }));
    }
    Ok(json!({ "publications": publications }))
}

pub const LIST: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:publication/list",
    endpoint: "publication.list",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            let req: ListRequest = if params.is_null() {
                ListRequest::default()
            } else {
                crate::handler_error::parse_request(params)?
            };
            list(req, ctx, &proof, state).await.map_err(Into::into)
        })
    },
};
