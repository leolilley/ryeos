//! Target-local admission-token minting through retained node authority.
//!
//! This is a normal signed Service, available against a live daemon and via
//! the existing stopped-node service runner. It must not be an isolated Tool:
//! minting writes node-private admission state and consumes the exact hosted
//! policy generation already loaded by the daemon.

use std::sync::Arc;

use anyhow::{Context, Result};
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::node_policy::sections::hosted::HostedNodePolicy;

pub type Request = ryeos_core_tools::actions::authorize::MintAdmissionTokenRequest;

pub async fn handle(
    request: Request,
    context: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    ryeos_app::operator_authority::require_local_configured_operator(&state, &context)
        .context("admission-token minting requires the configured local operator")?;
    // A `remote_node` token admits a peer node, so only the local configured
    // operator acting for itself may mint one: never a delegated request.
    if request.class == ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::RemoteNode
        && context.delegated_via.is_some()
    {
        return Err(anyhow::Error::new(ryeos_app::handler_error::typed_refusal(
            "remote_node_token_operator_only",
            403,
            "a remote_node admission token is minted only by the local configured operator, never on a delegated request",
        )));
    }
    let params = request.into_params(state.config.app_root.clone())?;
    // The token names a role installed on this node, read live now, and the
    // grant a claim writes gives that role: the minter must hold every
    // capability of it, with leave to pass it on.
    let node_fingerprint = state.identity.fingerprint().to_owned();
    let role =
        ryeos_node_runtime::role::Role::read_live(&state.engine, &params.role, &node_fingerprint)
            .map_err(|refusal| {
            anyhow::Error::new(ryeos_app::handler_error::typed_refusal(
                "admission_role_unknown",
                400,
                format!(
                    "role `{}` is not a role installed on this node: {refusal}",
                    params.role
                ),
            ))
        })?;
    // The role is within the node's token ceiling, compared whole.
    super::grant_terms::require_token_role_within_ceiling(&state, &role)
        .map_err(anyhow::Error::new)?;
    super::grant_terms::require_caller_holds_role(&state, &context, &role)
        .map_err(anyhow::Error::new)?;
    // The token's direct scopes are passed on by the minter too: one it could
    // not pass on is refused here, typed, rather than claimed dead.
    super::grant_terms::require_caller_holds(&state, &context, &params.scopes)
        .map_err(anyhow::Error::new)?;
    let policy = state
        .node_policy
        .require::<HostedNodePolicy>()
        .context("load retained hosted-node policy")?
        .clone();
    let policy_source = state
        .node_policy
        .source_file::<HostedNodePolicy>()
        .context("load retained hosted-node policy source")?
        .to_path_buf();
    // The minter's identity: the grant a claim of this token writes names it
    // as issuer.
    let minted_by = ryeos_node_runtime::identity::identity_of_key(
        &state.engine.trust_store,
        &context.fingerprint,
    )?;
    // The minting key: the grant a claim of this token writes is passed on
    // through it, so it holds only what this key still holds.
    let minted_key = format!(
        "fp:{}",
        context
            .fingerprint
            .strip_prefix("fp:")
            .unwrap_or(&context.fingerprint)
    );
    let identity = state.identity.clone();
    tokio::task::spawn_blocking(move || {
        let result = ryeos_core_tools::actions::authorize::mint_admission_token_with_policy(
            params,
            &minted_by,
            Some(&minted_key),
            &policy,
            &policy_source,
            &identity,
        )?;
        serde_json::to_value(result).map_err(Into::into)
    })
    .await
    .context("admission-token mint worker stopped")?
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:identity/mint-admission-token",
    endpoint: "identity.mint-admission-token",
    availability: ServiceAvailability::Both,
    handler: |params, context, _proof, state| {
        Box::pin(async move {
            let request = crate::handler_error::parse_request(params)?;
            handle(request, context, state).await
        })
    },
};
