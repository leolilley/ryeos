//! `bundle.install-own`: install a staged bundle into the caller's own space.
//!
//! The bundle is one the caller's identity staged (the service item names the
//! stage's owner, so another person's stage is not found). It is copied into
//! the caller's own directory after every check an own install can fail, and
//! recorded as one act: the registration the next launch reads, and its entry
//! in the authority log. A person's lock covers the name check, the limit
//! checks and the act, so two installs of one person cannot pass a limit
//! together. The install moves the node's install generation, so no cached
//! engine outlives it. A run already going keeps the engine it started with.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::own_bundle_engine::{OWN_SPACE_INSTALL_CAPABILITY, node_signer_trust};
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node::bundle_install::own_install::{
    OwnInstall, OwnInstallLimits, StagedOwnBundle, discard_staged, stage_own_bundle,
};
use ryeos_node_runtime::act_applier::{Act, Admission, FileWrite};
use ryeos_node_runtime::node_policy::sections::own_bundles::OwnBundlesPolicy;
use ryeos_node_runtime::own_bundle_limits::{OwnBundleLimits, own_bundle_limits};
use ryeos_node_runtime::own_bundle_registrations::{
    OWN_BUNDLE_REGISTRATIONS_DIR, OWN_BUNDLES_DIR, principal_directory_name,
    read_own_bundle_registrations,
};
use serde_json::{Value, json};

use crate::handler_error::{HandlerError, HandlerResult};
use crate::registry::ServiceDescriptor;

/// The kind of the log entry an own install writes.
pub const OWN_BUNDLE_INSTALL_KIND: &str = "own_bundle_install";

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The name the bundle is installed under.
    pub name: String,
    /// The stage's tree digest: a stage the caller's identity staged.
    pub staged_digest: String,
}

fn refusal(code: &str, status: u16, message: String) -> HandlerError {
    HandlerError::Structured {
        code: code.to_owned(),
        status,
        body: json!({ "error": message, "error_code": code }),
    }
}

/// A failure of the install's staging as the caller sees it. A refusal the
/// check made names what is wrong with the bundle; an I/O failure (a full
/// disk, a permissions fault during the copy) is the node's, never the
/// person's bundle being wrong, so it is an internal error.
fn staging_error(error: anyhow::Error) -> HandlerError {
    if let Some(handler) = ryeos_app::handler_error::extract_handler_error(&error) {
        return handler;
    }
    let io_failure = error
        .chain()
        .any(|cause| cause.downcast_ref::<std::io::Error>().is_some());
    if io_failure {
        HandlerError::Internal(format!("{error:#}"))
    } else {
        HandlerError::BadRequest(format!("{error:#}"))
    }
}

/// One lock per person, held for the whole install.
pub(super) fn person_lock(owner: &str) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Arc::clone(locks.entry(owner.to_owned()).or_default())
}

/// The limits of the roles the caller's grant names that give the install.
fn caller_limits(state: &AppState, key: &str) -> Result<(OwnBundleLimits, String), HandlerError> {
    let bare = key.strip_prefix("fp:").unwrap_or(key);
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        bare,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
    .ok_or_else(|| HandlerError::Forbidden("the caller's grant is not on this node".into()))?;
    let roles = grant
        .content
        .roles
        .iter()
        .map(|name| {
            ryeos_node_runtime::role::Role::read_live(
                &state.engine,
                name,
                state.identity.fingerprint(),
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|refused| refusal(refused.code(), 403, refused.to_string()))?;
    let limits = own_bundle_limits(&roles, OWN_SPACE_INSTALL_CAPABILITY)
        .map_err(|missing| refusal("own_bundle_limits_missing", 403, missing.to_string()))?;
    Ok((limits, grant.source_file_hash))
}

fn install_blocking(
    state: &AppState,
    ctx: &HandlerContext,
    req: &Request,
) -> Result<Value, HandlerError> {
    let identity = ctx.grant_at_gate().identity.ok_or_else(|| {
        refusal(
            "capability_missing",
            403,
            "the caller has no identity to act as".to_owned(),
        )
    })?;
    let owner = identity.as_text();
    let directory = principal_directory_name(&owner)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    let (limits, grant_digest) = caller_limits(state, &ctx.fingerprint)?;
    let node_total = state
        .node_policy
        .require::<OwnBundlesPolicy>()
        .map_err(|error| refusal("own_bundles_policy_unavailable", 503, format!("{error:#}")))?
        .max_node_bytes;

    let lock = person_lock(&owner);
    let _held = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

    let app_root = &state.config.app_root;
    let node_dir = app_root.join(ryeos_engine::AI_DIR).join("node");
    let person_dir = node_dir.join(OWN_BUNDLES_DIR).join(&directory);
    let all_people_dir = node_dir.join(OWN_BUNDLES_DIR);
    let registrations = read_own_bundle_registrations(
        app_root,
        &owner,
        &node_signer_trust(state),
        state.identity.fingerprint(),
    )
    .map_err(|error| {
        refusal(
            ryeos_node_runtime::own_bundle_registrations::OWN_BUNDLE_REGISTRATIONS_UNREADABLE,
            503,
            format!("{error:#}"),
        )
    })?;
    let registered: Vec<String> = registrations
        .iter()
        .map(|entry| entry.name.clone())
        .collect();
    let node_names = state.engine.registered_bundle_names();

    let staging = ryeos_node::bundle_staging::StagingArea::open(app_root)
        .map_err(|error| HandlerError::Internal(error.to_string()))?;
    let stage = staging
        .read_for_apply(
            &req.staged_digest,
            &state.identity.signing_key().public_key(),
        )
        .map_err(|error| refusal(error.code().as_str(), 404, error.detail().to_owned()))?;

    let staged: StagedOwnBundle = stage_own_bundle(&OwnInstall {
        name: &req.name,
        source: &stage.tree(),
        person_dir: &person_dir,
        all_people_dir: &all_people_dir,
        node_bundle_names: &node_names,
        registered_names: &registered,
        limits: OwnInstallLimits {
            max_count: limits.max_count,
            max_bytes: limits.max_bytes,
            node_total_bytes: node_total,
        },
        node_trust: &state.engine.trust_store,
        kinds: &state.engine.kinds,
    })
    .map_err(staging_error)?;

    let canonical = staged
        .path
        .canonicalize()
        .map_err(|error| HandlerError::Internal(error.to_string()))?;
    let body = json!({
        "owner": owner,
        "path": canonical,
        "installed_under_grant_digest": grant_digest,
    });
    let signed = ryeos_node_runtime::node_document::render_signed_item(
        OWN_BUNDLE_REGISTRATIONS_DIR,
        &req.name,
        &body,
        &state.identity,
    )
    .map_err(|error| {
        discard_staged(&staged);
        HandlerError::Internal(format!("{error:#}"))
    })?;
    let target = std::path::PathBuf::from(ryeos_engine::AI_DIR)
        .join("node")
        .join(OWN_BUNDLE_REGISTRATIONS_DIR)
        .join(&directory)
        .join(format!("{}.yaml", req.name));
    let act = Act {
        kind: OWN_BUNDLE_INSTALL_KIND.to_owned(),
        actor: identity.clone(),
        subject: Some(identity),
        act: json!({
            "service": "bundle/install-own",
            "name": req.name,
            "staged_digest": req.staged_digest,
            "bytes": staged.bytes,
            "grant_digest": grant_digest,
        }),
        writes: vec![FileWrite::put(target, signed, None)],
    };
    if let Err(error) = super::grant_acts::run(state, Admission::Gated, vec![act]) {
        // Nothing recorded the install: take the files back out.
        discard_staged(&staged);
        return Err(error);
    }
    // Every cached engine was built before this bundle existed.
    state.engine_cache.bump_system_install_generation();
    Ok(json!({ "name": req.name, "bytes": staged.bytes, "registered": true }))
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    // The install copies a tree and takes the authority-act lock: blocking.
    tokio::task::spawn_blocking(move || install_blocking(&state, &ctx, &req))
        .await
        .map_err(|error| HandlerError::Internal(format!("the own install task failed: {error}")))?
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:bundle/install-own",
    endpoint: "bundle.install-own",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_io_failure_in_staging_is_an_internal_error_and_a_refusal_stays_a_refusal() {
        let io = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::StorageFull))
            .context("copy a file");
        assert!(matches!(staging_error(io), HandlerError::Internal(_)));
        let refused = anyhow::anyhow!("the bundle is not one a run resolves");
        assert!(matches!(
            staging_error(refused),
            HandlerError::BadRequest(_)
        ));
    }
}
