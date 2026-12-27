//! Which seat registry a caller's projects, recent list and UI settings live
//! in.
//!
//! Every identity has one seat registry, in its hosted space. The identity
//! the node's configured operator key acts for (the node's first holder)
//! keeps the local registry, the one written before identities had spaces.
//! Which registry a caller reaches follows from the identity its key acts
//! for, never from what kind of caller it is; what it may do there is the
//! service gate's answer.

use anyhow::Result;
use ryeos_app::handler_context::{HandlerContext, acting_identity_of_key};
use ryeos_app::handler_error::HandlerError;
use ryeos_app::principal::{
    HostedPrincipalResolver, LOCAL_PRINCIPAL_ID, LockedPrincipalStore, PrincipalStore,
};
use ryeos_app::state::AppState;

/// The key a seat call acts as: the compiled binding's principal for a
/// browser seat, else the verified signed caller.
pub(crate) fn seat_key(ctx: &HandlerContext) -> Result<String, HandlerError> {
    if let Some(attachment) = crate::seat_auth::compiled_ui_attachment() {
        return Ok(attachment
            .compiled_binding
            .binding
            .named_principal()?
            .to_owned());
    }
    ctx.require_verified()?;
    Ok(ctx.fingerprint.clone())
}

/// Whether `key` acts for the node's first holder, whose seat registry is the
/// local one.
fn acts_for_first_holder(state: &AppState, key: &str) -> Result<bool> {
    let trust = &state.engine.trust_store;
    let identity = acting_identity_of_key(trust, key)?;
    let operator = ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(
        &state.config.app_root,
    )?;
    let first_holder = acting_identity_of_key(trust, &operator.principal_id())?;
    Ok(identity == first_holder)
}

/// The seat registry of the identity `key` acts for.
pub(crate) fn store_for_key(state: &AppState, key: &str) -> Result<PrincipalStore> {
    if acts_for_first_holder(state, key)? {
        return PrincipalStore::resolve_principal(&state.config.app_root, LOCAL_PRINCIPAL_ID);
    }
    let resolver =
        HostedPrincipalResolver::for_app_root(&state.config.app_root, &state.engine.trust_store);
    PrincipalStore::resolve_with(&resolver, key)
}

/// [`store_for_key`] with the principal YAML gate held.
pub(crate) async fn locked_store_for_key(
    state: &AppState,
    key: &str,
) -> Result<LockedPrincipalStore> {
    if acts_for_first_holder(state, key)? {
        return PrincipalStore::locked_principal(&state.config.app_root, LOCAL_PRINCIPAL_ID).await;
    }
    let resolver =
        HostedPrincipalResolver::for_app_root(&state.config.app_root, &state.engine.trust_store);
    PrincipalStore::locked_with(&resolver, key).await
}

/// The seat registry of the caller.
pub(crate) fn caller_store(ctx: &HandlerContext, state: &AppState) -> Result<PrincipalStore> {
    store_for_key(state, &seat_key(ctx)?)
}

/// [`caller_store`] with the principal YAML gate held.
pub(crate) async fn locked_caller_store(
    ctx: &HandlerContext,
    state: &AppState,
) -> Result<LockedPrincipalStore> {
    locked_store_for_key(state, &seat_key(ctx)?).await
}
