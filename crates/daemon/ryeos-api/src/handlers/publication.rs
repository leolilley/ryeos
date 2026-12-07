//! Publication services: freeze a bundle, publish it, retire it, list.
//!
//! All four are operator-only. The operator signs the publication record with
//! their own key in the CLI; the node never holds that key. `publication/freeze`
//! ingests the installed bundle into the content store and writes the export
//! manifest object a record names. `publication/publish` checks the record
//! against the signer registry and its root (a frozen manifest, or a catalog
//! channel pointer signed by the catalog publisher this node's policy names,
//! whose catalog publication closure is in the store), countersigns and
//! stores it. `publication/retire` writes a node-signed tombstone.
//! `publication/list` reports what is recorded. Each write refreshes the
//! capability report's `publications` section.
//!
//! The node verified that its active operator signed; a puller verifies the
//! node.

use std::sync::Arc;

use ryeos_engine::trust::{
    ChannelPointerRefusal, MAX_CATALOG_CHANNEL_POINTER_BYTES, MAX_PUBLICATION_MANIFEST_BYTES,
    ManifestEntry, PUBLICATION_MANIFEST_KIND, PUBLICATION_MANIFEST_SCHEMA, PublicationLedger,
    PublicationManifest, PublicationReason, PublicationRecord, PublicationRefusal, PublicationRoot,
    PublicationStatus, SignedCatalogChannelPointer, SignerRole, SignerStatus, publish_record,
    retire_publication,
};
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::node_policy::sections::bundle_publication::BundlePublicationPolicy;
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
        | PublicationRefusal::PublisherKeyMismatch { .. }
        | PublicationRefusal::Expired
        | PublicationRefusal::NotAfterTooFar { .. } => 400,
        PublicationRefusal::FormatUnsupported { .. }
        | PublicationRefusal::RootKindUnsupported { .. } => 422,
        PublicationRefusal::BadSignature | PublicationRefusal::SignerNotOperator => 403,
        PublicationRefusal::NotFound => 404,
        PublicationRefusal::AlreadyExists => 409,
        PublicationRefusal::Retired { .. } => 410,
        PublicationRefusal::Store(_) => 500,
    };
    HandlerError::Structured {
        code: refusal.code().to_owned(),
        status,
        body: json!({ "code": refusal.code(), "error": refusal.to_string() }),
    }
}

/// The calling operator's fingerprint, without the `fp:` prefix. The caller
/// must be an active operator in the signer registry and must be the node's
/// own operator, not a forwarded request.
pub(crate) fn operator_caller(ctx: &HandlerContext, state: &AppState) -> HandlerResult<String> {
    ctx.require_verified()?;
    if ctx.authenticated_origin_site_id.is_some() || ctx.delegated_via.is_some() {
        return Err(HandlerError::Forbidden(
            "a publication is managed only by the node's own operator, not by a forwarded request"
                .into(),
        ));
    }
    let fingerprint = ctx.fingerprint.strip_prefix("fp:").unwrap_or_default();
    lillux::crypto::Fingerprint::parse(fingerprint).map_err(|error| {
        HandlerError::BadRequest(format!(
            "the caller is not a fingerprinted principal: {error}"
        ))
    })?;
    let fingerprint = fingerprint.to_owned();
    let is_operator = state
        .engine
        .trust_store
        .signer(&fingerprint)
        .is_some_and(|record| {
            record.role == SignerRole::Operator && record.status == SignerStatus::Active
        });
    if is_operator {
        Ok(fingerprint)
    } else {
        Err(refusal_error(&PublicationRefusal::SignerNotOperator))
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
    let daily = match policy(state) {
        Ok(policy) => policy.daily_bytes,
        Err(_) => return json!({ "refreshed": false }),
    };
    match ryeos_node::capability_report::refresh_publications(
        &state.config.app_root,
        state.identity.signing_key(),
        daily,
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
}

pub async fn freeze(
    req: FreezeRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    operator_caller(&ctx, &state)?;
    super::bundle_install::validate_name(&req.bundle_name)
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
    // The bundle's publisher key, from this node's own trust store: the record
    // the operator signs carries it so a reader can check it against the
    // manifest's publisher fingerprint.
    let publisher_public = {
        let fingerprint = verified
            .signer_fingerprint
            .strip_prefix("fp:")
            .unwrap_or(&verified.signer_fingerprint);
        let signer = state.engine.trust_store.get(fingerprint).ok_or_else(|| {
            HandlerError::Internal(
                "the bundle's publisher is not in this node's trust store".into(),
            )
        })?;
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            signer.verifying_key.as_bytes(),
        )
    };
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
    let policy = policy(&state)?;
    Ok(json!({
        "bundle_name": req.bundle_name,
        "bundle_version": manifest.bundle_version,
        "manifest_hash": outcome.hash,
        "file_count": manifest.file_count,
        "total_bytes": manifest.total_bytes,
        "largest_file_bytes": largest,
        "manifest_bytes": manifest_bytes,
        "publisher_public": publisher_public,
        "node_fingerprint": state.identity.fingerprint(),
        "max_lifetime_days": policy
            .max_lifetime_days
            .min(ryeos_engine::trust::PUBLICATION_HARD_MAX_LIFETIME_DAYS),
        "now": lillux::time::iso8601_now(),
    }))
}

pub const FREEZE: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:publication/freeze",
    endpoint: "publication.freeze",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.publication/freeze"],
    handler: |params, ctx, state| {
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
    /// The record the operator signed.
    pub record: PublicationRecord,
    /// Base64 operator signature over the record.
    pub signature: String,
    /// For a catalog channel pointer record: the pointer document's canonical
    /// bytes, base64. They must hash to the record's `pointer_hash`; the node
    /// stores them and then judges the pointer as it judges one already in its
    /// store. Refused on a bundle-export record.
    #[serde(default)]
    pub pointer: Option<String>,
}

pub async fn publish(
    req: PublishRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    let operator = operator_caller(&ctx, &state)?;
    let _write = WRITE_LOCK.lock().await;
    let policy = policy(&state)?;
    let record = req.record;
    record
        .validate_shape()
        .map_err(|refusal| refusal_error(&refusal))?;

    match &record.root {
        PublicationRoot::BundleExport { manifest_hash } => {
            if req.pointer.is_some() {
                return Err(refusal_error(&PublicationRefusal::Malformed(
                    "a bundle-export record carries no pointer document".to_owned(),
                )));
            }
            check_bundle_export(&state, &record, manifest_hash)?;
        }
        PublicationRoot::CatalogChannelPointer { pointer_hash } => {
            if let Some(encoded) = &req.pointer {
                store_supplied_pointer(&state, pointer_hash, encoded)?;
            }
            check_channel_pointer(
                &state,
                &record,
                pointer_hash,
                &|namespace: &str| applied_catalog_publisher(&state, namespace),
                lillux::time::unix_secs_now(),
            )?;
        }
        // This node records and lists no qualified-product publication: the
        // product's closure and its testimony are not judged here.
        PublicationRoot::QualifiedProduct { .. } => {
            return Err(refusal_error(&PublicationRefusal::RootKindUnsupported {
                found: record.root_kind(),
                supported: ryeos_engine::trust::PublicationRootKind::BundleExport,
            }));
        }
    }

    let stored = publish_record(
        &state.config.app_root,
        state.identity.signing_key(),
        &state.engine.trust_store,
        &operator,
        record,
        req.signature,
        policy.max_lifetime_days,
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

/// Store the pointer document the publish request carries, once its bytes are
/// within the pointer bound and hash to the record's `pointer_hash`. The
/// signature and the closure are judged afterwards by `check_channel_pointer`;
/// if that refuses, the stored blob is rooted by nothing and the next sweep
/// may collect it.
fn store_supplied_pointer(
    state: &AppState,
    pointer_hash: &str,
    encoded: &str,
) -> HandlerResult<()> {
    use base64::Engine as _;
    if encoded.len() > MAX_CATALOG_CHANNEL_POINTER_BYTES.div_ceil(3) * 4 {
        return Err(ryeos_app::handler_error::typed_refusal(
            PUBLICATION_POINTER_INVALID,
            422,
            format!("the pointer document exceeds {MAX_CATALOG_CHANNEL_POINTER_BYTES} bytes"),
        ));
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| {
            refusal_error(&PublicationRefusal::Malformed(format!(
                "the pointer document is not base64: {error}"
            )))
        })?;
    if bytes.len() > MAX_CATALOG_CHANNEL_POINTER_BYTES {
        return Err(ryeos_app::handler_error::typed_refusal(
            PUBLICATION_POINTER_INVALID,
            422,
            format!("the pointer document exceeds {MAX_CATALOG_CHANNEL_POINTER_BYTES} bytes"),
        ));
    }
    if lillux::sha256_hex(&bytes) != pointer_hash {
        return Err(refusal_error(&PublicationRefusal::Malformed(
            "the pointer document does not hash to the record's pointer_hash".to_owned(),
        )));
    }
    let stored = crate::published::with_cas(state, |cas| cas.store_blob(&bytes))
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    if stored != pointer_hash {
        return Err(HandlerError::Internal(
            "the pointer document was stored under another hash".to_owned(),
        ));
    }
    Ok(())
}

/// A bundle-export record must name a manifest this node froze, for this
/// bundle and version, whose every blob is present and fits the record's read
/// bound.
fn check_bundle_export(
    state: &AppState,
    record: &PublicationRecord,
    manifest_hash: &str,
) -> HandlerResult<()> {
    let loaded = crate::published::load_manifest(state, manifest_hash)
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
    record
        .check_publisher_key(&loaded.manifest.publisher_fingerprint)
        .map_err(|refusal| refusal_error(&refusal))?;
    let limit = record.limits.max_bytes_per_read;
    if loaded.closure.largest_blob() > limit || loaded.bytes.len() as u64 > limit {
        return Err(malformed(
            "max_bytes_per_read is smaller than the largest object the publication serves",
        ));
    }
    let missing = crate::published::with_cas(state, |cas| {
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
    Ok(())
}

/// Refusal code: the channel pointer does not parse or verify, or has expired.
/// The body names the pointer's own refusal code as `pointer_code`.
pub const PUBLICATION_POINTER_INVALID: &str = "publication_pointer_invalid";
/// Refusal code: the pointer is not signed by the catalog publisher this
/// node's applied bundle-publication policy names for its namespace, or that
/// key is not trusted here.
pub const PUBLICATION_POINTER_PUBLISHER_NOT_CATALOG_PUBLISHER: &str =
    "publication_pointer_publisher_not_catalog_publisher";
/// Refusal code: the pointer, or the catalog publication closure its
/// coordinate names, is not wholly in this node's store.
pub const PUBLICATION_POINTER_CLOSURE_INCOMPLETE: &str = "publication_pointer_closure_incomplete";

fn pointer_invalid(refusal: &ChannelPointerRefusal) -> HandlerError {
    let mut error = ryeos_app::handler_error::typed_refusal(
        PUBLICATION_POINTER_INVALID,
        422,
        format!("the channel pointer is refused: {refusal}"),
    );
    if let HandlerError::Structured { body, .. } = &mut error {
        body["pointer_code"] = json!(refusal.code());
    }
    error
}

fn pointer_publisher_refused(message: impl Into<String>) -> HandlerError {
    ryeos_app::handler_error::typed_refusal(
        PUBLICATION_POINTER_PUBLISHER_NOT_CATALOG_PUBLISHER,
        403,
        message,
    )
}

fn pointer_closure_incomplete(message: impl Into<String>) -> HandlerError {
    ryeos_app::handler_error::typed_refusal(PUBLICATION_POINTER_CLOSURE_INCOMPLETE, 422, message)
}

/// The catalog publisher fingerprint this node's applied bundle-publication
/// policy names for `namespace`. A namespace the policy does not authorize
/// has no catalog publisher here.
fn applied_catalog_publisher(state: &AppState, namespace: &str) -> HandlerResult<String> {
    let policy = state
        .node_policy
        .require::<BundlePublicationPolicy>()
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    policy
        .require_catalog(namespace)
        .map(|catalog| catalog.publisher_fingerprint.clone())
        .map_err(|error| pointer_publisher_refused(format!("{error:#}")))
}

/// A catalog channel pointer record is published when, in order: the pointer
/// document `pointer_hash` names is in this node's store; it parses and
/// verifies under the key of the catalog publisher that `catalog_publisher`
/// names for the pointer's namespace, that key being trusted and not revoked
/// here; the record's bundle_name and version are the pointer's set and
/// channel; the pointer has not expired at `now`; and the catalog publication
/// closure the pointer's coordinate names is wholly in the store.
pub(crate) fn check_channel_pointer(
    state: &AppState,
    record: &PublicationRecord,
    pointer_hash: &str,
    catalog_publisher: &dyn Fn(&str) -> HandlerResult<String>,
    now: u64,
) -> HandlerResult<()> {
    let bytes = crate::published::with_cas(state, |cas| {
        cas.get_blob_bounded(pointer_hash, MAX_CATALOG_CHANNEL_POINTER_BYTES as u64)
    })
    .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
    .ok_or_else(|| {
        pointer_closure_incomplete(
            "the channel pointer the record names is not in this node's store; store it first",
        )
    })?;
    let unverified =
        SignedCatalogChannelPointer::parse_unverified(&bytes).map_err(|r| pointer_invalid(&r))?;
    let publisher = catalog_publisher(&unverified.body.catalog_namespace)?;
    if unverified.publisher != publisher {
        return Err(pointer_publisher_refused(format!(
            "the pointer is signed by {}, not by the catalog publisher this node's policy names \
             for namespace `{}`",
            unverified.publisher, unverified.body.catalog_namespace
        )));
    }
    let key = state
        .engine
        .trust_store
        .get(&publisher)
        .ok_or_else(|| {
            pointer_publisher_refused(
                "the catalog publisher key is not trusted on this node, or is revoked",
            )
        })?
        .verifying_key;
    let pointer = SignedCatalogChannelPointer::parse_and_verify(&bytes, &key)
        .map_err(|r| pointer_invalid(&r))?;
    // The record's publisher_public must be the key that signed the pointer.
    record
        .check_publisher_key(&publisher)
        .map_err(|refusal| refusal_error(&refusal))?;
    let malformed = |text: &str| refusal_error(&PublicationRefusal::Malformed(text.to_owned()));
    if pointer.body.set_name != record.bundle_name {
        return Err(malformed(
            "the record's bundle_name is not the pointer's set_name",
        ));
    }
    if pointer.body.channel != record.version {
        return Err(malformed(
            "the record's version is not the pointer's channel",
        ));
    }
    pointer
        .body
        .check_not_expired(now)
        .map_err(|r| pointer_invalid(&r))?;
    let closure = crate::published::pointer_closure(state, pointer_hash)
        .map_err(|refusal| refusal_error(&refusal))?;
    if !closure.complete {
        return Err(pointer_closure_incomplete(
            "the catalog publication closure the pointer's coordinate names is not wholly in \
             this node's store",
        ));
    }
    Ok(())
}

pub const PUBLISH: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:publication/publish",
    endpoint: "publication.publish",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.publication/publish"],
    handler: |params, ctx, state| {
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
    operator_caller(&ctx, &state)?;
    let _write = WRITE_LOCK.lock().await;
    let (tombstone, newly_retired) = retire_publication(
        &state.config.app_root,
        state.identity.signing_key(),
        &req.id,
        PublicationReason::Operator,
        lillux::time::unix_secs_now(),
    )
    .map_err(|refusal| refusal_error(&refusal))?;
    Ok(json!({
        "id": tombstone.id,
        "retired_at": tombstone.retired_at,
        "reason": tombstone.reason.as_str(),
        "newly_retired": newly_retired,
        "note": ryeos_engine::trust::PUBLICATION_RETIREMENT_NOTE,
        "report": refresh_report(&state),
    }))
}

pub const RETIRE: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:publication/retire",
    endpoint: "publication.retire",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.publication/retire"],
    handler: |params, ctx, state| {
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
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    operator_caller(&ctx, &state)?;
    let ledger = PublicationLedger::load(
        &state.config.app_root,
        &state.identity.signing_key().verifying_key(),
    )
    .map_err(|refusal| refusal_error(&refusal))?;
    let now = lillux::time::unix_secs_now();
    let mut publications = Vec::new();
    for stored in &ledger.publications {
        let record = &stored.record;
        let record_state = ledger.state_of(&record.id);
        let (status, retired) = match record_state.status(now) {
            PublicationStatus::Live(_) => match stored.check_operator(&state.engine.trust_store) {
                Ok(()) => ("live", None),
                Err(_) => ("signer_not_operator", None),
            },
            PublicationStatus::Expired(_) => ("expired", None),
            PublicationStatus::Retired { retired_at, reason } => (
                "retired",
                Some(json!({ "retired_at": retired_at, "reason": reason.as_str() })),
            ),
            PublicationStatus::Unknown => continue,
        };
        let mut row = json!({
            "id": record.id,
            "root_kind": record.root_kind().as_str(),
            "bundle_name": record.bundle_name,
            "version": record.version,
            "not_after": record.not_after,
            "record_hash": record.body_hash().map_err(|refusal| refusal_error(&refusal))?,
            "status": status,
            "retired": retired,
        });
        // Each root kind reports its own hashes under their own names.
        for (hash_field, hash) in record.root.hashes() {
            row[hash_field] = json!(hash);
        }
        publications.push(row);
    }
    Ok(json!({ "publications": publications }))
}

pub const LIST: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:publication/list",
    endpoint: "publication.list",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.publication/list"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: ListRequest = if params.is_null() {
                ListRequest::default()
            } else {
                crate::handler_error::parse_request(params)?
            };
            list(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::published::pointer_fixture::*;

    /// The catalog publisher this test node's policy names for the fixture
    /// namespace, standing in for the applied bundle-publication policy.
    fn fixture_catalog_publisher(namespace: &str) -> HandlerResult<String> {
        assert_eq!(namespace, NAMESPACE);
        Ok(fingerprint(&catalog_publisher()))
    }

    fn check(node: &Node, record: &PublicationRecord, pointer_hash: &str) -> HandlerResult<()> {
        check_channel_pointer(
            &node.state,
            record,
            pointer_hash,
            &fixture_catalog_publisher,
            lillux::time::unix_secs_now(),
        )
    }

    fn code_of(error: HandlerError) -> (String, u16, Value) {
        match error {
            HandlerError::Structured { code, status, body } => (code, status, body),
            other => panic!("not a typed refusal: {other}"),
        }
    }

    #[test]
    fn pointer_publication_signed_by_the_catalog_publisher_is_accepted() {
        let node = Node::new();
        let catalog = node.store_catalog_closure();
        let pointer_hash = node.store_pointer(&node.pointer(&catalog, &catalog_publisher(), 1));
        let record = node.pointer_record('a', &pointer_hash);
        record.validate_shape().unwrap();
        check(&node, &record, &pointer_hash).unwrap();

        // A record whose set or channel is not the pointer's is refused.
        let mut other_channel = record.clone();
        other_channel.version = "beta".to_owned();
        let (code, status, _) = code_of(check(&node, &other_channel, &pointer_hash).unwrap_err());
        assert_eq!((code.as_str(), status), ("publication_malformed", 400));
    }

    #[test]
    fn pointer_signed_by_another_key_is_refused_at_publish() {
        let node = Node::new();
        let catalog = node.store_catalog_closure();

        // Signed by a key this node trusts, but not the catalog publisher.
        let other = node.pointer(&catalog, &other_publisher(), 1);
        let pointer_hash = node.store_pointer(&other);
        let record = node.pointer_record('a', &pointer_hash);
        let (code, status, _) = code_of(check(&node, &record, &pointer_hash).unwrap_err());
        assert_eq!(
            (code.as_str(), status),
            (PUBLICATION_POINTER_PUBLISHER_NOT_CATALOG_PUBLISHER, 403)
        );

        // Naming the catalog publisher does not help: the signature is still
        // the other key's.
        let mut forged = other.clone();
        forged.publisher = fingerprint(&catalog_publisher());
        let forged_hash = node.store_blob(&forged.canonical_bytes().unwrap());
        let record = node.pointer_record('b', &forged_hash);
        let (code, status, body) = code_of(check(&node, &record, &forged_hash).unwrap_err());
        assert_eq!((code.as_str(), status), (PUBLICATION_POINTER_INVALID, 422));
        assert_eq!(
            body["pointer_code"],
            json!("catalog_channel_pointer_signature_invalid")
        );
    }

    #[test]
    fn a_pointer_carried_in_the_request_is_stored_only_when_it_hashes_to_the_record() {
        use base64::Engine as _;
        let node = Node::new();
        let catalog = node.store_catalog_closure();
        let pointer = node.pointer(&catalog, &catalog_publisher(), 1);
        let bytes = pointer.canonical_bytes().unwrap();
        let hash = lillux::sha256_hex(&bytes);
        let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);

        // Bytes that do not hash to the record's pointer_hash are refused and
        // nothing is stored.
        let (code, status, _) =
            code_of(store_supplied_pointer(&node.state, &"1".repeat(64), &encoded).unwrap_err());
        assert_eq!((code.as_str(), status), ("publication_malformed", 400));
        assert!(!node.has_blob(&hash));

        // The right bytes are stored, and the record then passes the same
        // checks as a pointer already in the store.
        store_supplied_pointer(&node.state, &hash, &encoded).unwrap();
        assert!(node.has_blob(&hash));
        let record = node.pointer_record('a', &hash);
        check(&node, &record, &hash).unwrap();
    }

    #[test]
    fn pointer_whose_closure_is_absent_is_refused() {
        let node = Node::new();
        let catalog = node.store_catalog_closure();

        // A pointer whose coordinate names a catalog publication attestation
        // this node does not hold.
        let absent = CatalogClosure {
            attestation: "1".repeat(64),
            publication: catalog.publication.clone(),
            snapshot: catalog.snapshot.clone(),
        };
        let pointer_hash = node.store_pointer(&node.pointer(&absent, &catalog_publisher(), 1));
        let record = node.pointer_record('a', &pointer_hash);
        let (code, status, _) = code_of(check(&node, &record, &pointer_hash).unwrap_err());
        assert_eq!(
            (code.as_str(), status),
            (PUBLICATION_POINTER_CLOSURE_INCOMPLETE, 422)
        );

        // A pointer the store does not hold at all.
        let unstored = node.pointer(&catalog, &catalog_publisher(), 2);
        let unstored_hash = unstored.content_hash().unwrap();
        let record = node.pointer_record('b', &unstored_hash);
        let (code, status, _) = code_of(check(&node, &record, &unstored_hash).unwrap_err());
        assert_eq!(
            (code.as_str(), status),
            (PUBLICATION_POINTER_CLOSURE_INCOMPLETE, 422)
        );
    }
}
