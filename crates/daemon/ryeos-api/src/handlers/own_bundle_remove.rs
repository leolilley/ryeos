//! `bundle.remove-own`: remove a bundle installed into someone's own space.
//!
//! The capability's scope bounds whose: a holder at scope own removes its own
//! identity's bundles, a holder at scope any removes any person's, and a
//! bundle of another person answers as one that does not exist to a scope-own
//! holder. The registration is deleted as one act with its log entry, so the
//! next launch no longer resolves the bundle; the directory is deleted after
//! the act, and one the act's failure or a crash leaves behind is unregistered
//! and swept by the next install. The install generation moves, so no cached
//! engine outlives the removal. A run already going keeps the engine it
//! started with. The person's lock is the one the install holds.

use std::sync::Arc;

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::own_bundle_engine::node_signer_trust;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::act_applier::{Act, Admission, FileWrite};
use ryeos_node_runtime::own_bundle_registrations::{
    OWN_BUNDLE_REGISTRATIONS_DIR, OWN_BUNDLES_DIR, principal_directory_name,
    read_own_bundle_registrations,
};
use ryeos_state::principal_id::PrincipalId;
use serde_json::{Value, json};

use super::own_bundle_install::person_lock;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::owner_filter::OwnerFilter;
use crate::registry::ServiceDescriptor;

/// The capability the removal is judged by.
pub const OWN_BUNDLE_REMOVE_CAPABILITY: &str = "ryeos.execute.service.bundle/remove-own";

/// The kind of the log entry an own removal writes.
pub const OWN_BUNDLE_REMOVE_KIND: &str = "own_bundle_remove";

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The name the bundle was installed under.
    pub name: String,
    /// Whose bundle: the caller's own identity when absent. Another person's
    /// is reached only by a holder at scope any.
    #[serde(default)]
    pub owner: Option<String>,
}

fn not_found(name: &str) -> HandlerError {
    HandlerError::Structured {
        code: "own_bundle_not_found".to_owned(),
        status: 404,
        body: json!({
            "error": format!("no own bundle {name:?} is installed"),
            "error_code": "own_bundle_not_found",
        }),
    }
}

fn remove_blocking(
    state: &AppState,
    ctx: &HandlerContext,
    proof: &ryeos_runtime::grant_check::Proof,
    req: &Request,
) -> Result<Value, HandlerError> {
    let caller = ctx
        .acting_identity(&state.engine.trust_store)
        .ok_or_else(|| HandlerError::Forbidden("the caller has no identity to act as".into()))?;
    let target: PrincipalId = match &req.owner {
        None => caller.clone(),
        Some(text) => text
            .parse()
            .map_err(|error| HandlerError::BadRequest(format!("owner: {error}")))?,
    };
    let reach = OwnerFilter::for_call(
        ctx,
        &state.engine.trust_store,
        proof,
        OWN_BUNDLE_REMOVE_CAPABILITY,
    );
    if !reach.admits(Some(&target)) {
        return Err(not_found(&req.name));
    }
    let owner = target.as_text();
    let directory = principal_directory_name(&owner)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;

    let lock = person_lock(&owner);
    let _held = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

    let app_root = &state.config.app_root;
    let registrations = read_own_bundle_registrations(
        app_root,
        &owner,
        &node_signer_trust(state),
        state.identity.fingerprint(),
    )
    .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    if !registrations.iter().any(|entry| entry.name == req.name) {
        return Err(not_found(&req.name));
    }

    let node_dir = std::path::PathBuf::from(ryeos_engine::AI_DIR).join("node");
    let registration = node_dir
        .join(OWN_BUNDLE_REGISTRATIONS_DIR)
        .join(&directory)
        .join(format!("{}.yaml", req.name));
    let held_digest = ryeos_node_runtime::act_applier::file_digest(&app_root.join(&registration))
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
        .ok_or_else(|| not_found(&req.name))?;
    let act = Act {
        kind: OWN_BUNDLE_REMOVE_KIND.to_owned(),
        actor: caller,
        subject: Some(target),
        act: json!({ "service": "bundle/remove-own", "name": req.name }),
        writes: vec![FileWrite::remove(registration, held_digest)],
    };
    super::grant_acts::run(state, Admission::Gated, vec![act])?;

    // The registration is gone: the directory is no longer anyone's.
    let bundle_dir = app_root
        .join(node_dir)
        .join(OWN_BUNDLES_DIR)
        .join(&directory)
        .join(&req.name);
    if let Err(error) = std::fs::remove_dir_all(&bundle_dir)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(
            name = %req.name,
            error = %error,
            "an unregistered own bundle directory stays until the next install sweeps it"
        );
    }
    state.engine_cache.bump_system_install_generation();
    Ok(json!({ "name": req.name, "removed": true }))
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    proof: ryeos_runtime::grant_check::Proof,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    tokio::task::spawn_blocking(move || remove_blocking(&state, &ctx, &proof, &req))
        .await
        .map_err(|error| HandlerError::Internal(format!("the own removal task failed: {error}")))?
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:bundle/remove-own",
    endpoint: "bundle.remove-own",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, proof, state).await.map_err(Into::into)
        })
    },
};
