//! Local operator grant reconciliation through retained node authority.
//!
//! Grant publication belongs beside node identity, not inside an isolated
//! Tool that would need private node keys mounted into its workspace. Reuse
//! the canonical reconciliation plan, written by the act applier with its log
//! entry; never add an engine kind branch or let a remote operator select
//! this node's signing identity or app root.

use std::sync::Arc;

use anyhow::{Context, Result};
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

pub type Request = ryeos_core_tools::actions::authorize::AuthorizeClientRequest;

pub async fn handle(
    request: Request,
    context: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let lifetime_secs = request.lifetime_secs;
    let stated_custody = request.custody;
    let mut params = request.into_params(state.config.app_root.clone())?;
    let operator =
        ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(&state.config.app_root)
            .context("load configured operator identity")?;
    if lillux::crypto::fingerprint(&params.public_key) == operator.fingerprint() {
        return Err(anyhow::Error::from(
            super::grant_terms::operator_grant_refusal(),
        ));
    }
    // The grant carries the conditions of the caller's entries it passes on,
    // and the receiving key's custody as stated.
    params.conditions = super::grant_terms::require_caller_holds(
        &state,
        &context,
        &params.scopes,
        params.resources.as_deref(),
    )
        .map_err(anyhow::Error::from)?;
    let receiver = lillux::crypto::fingerprint(&params.public_key);
    let custody =
        super::grant_terms::receiver_custody(&state, &receiver, &params.conditions, stated_custody)
            .map_err(anyhow::Error::from)?;
    let mut issued = super::grant_terms::caller_passed_on(&state, &context)?;
    if let Some(custody) = custody {
        issued = issued.with_receiver_custody(custody);
    }
    let limit = super::grant_terms::caller_issue_limit(
        &state,
        &context.fingerprint,
        "ryeos.execute.service.identity/authorize-client",
        &ryeos_node_runtime::grant_body::GrantScope::Any,
    )?;
    super::grant_terms::require_issue_room(&state, &context, &limit)?;
    let terms = super::grant_terms::issuance_terms(
        &limit,
        lifetime_secs,
        super::grant_terms::caller_authorized_by(&context),
        issued,
    )?;
    // Standalone dispatch owns the stopped node's lock: borrow that authority,
    // not a boolean mode flag or a second flock acquisition. It writes the
    // grant itself, as a stopped-node act.
    if let Some(stopped_node) = state
        .extensions
        .get::<ryeos_node_runtime::state_lock::StateLock>()
    {
        return tokio::task::spawn_blocking(move || {
            let result = ryeos_core_tools::actions::authorize::run_authorize_client_with_authority(
                params,
                &terms,
                &state.identity,
                &state.config.authorized_keys_dir,
                Some(stopped_node.as_ref()),
            )?;
            serde_json::to_value(result).map_err(Into::into)
        })
        .await
        .context("grant reconciliation worker stopped")?;
    }
    // On a running node the grant is worked out here and written with its
    // authority log entry as the caller's act. A semantic conversion needs
    // the stopped node.
    let scopes = params.scopes.clone();
    let resources = params.resources.clone();
    let planned = ryeos_core_tools::actions::authorize::plan_authorize_client(
        params,
        &terms,
        &state.identity,
        &state.config.authorized_keys_dir,
    )?;
    let ryeos_core_tools::actions::authorize::PlannedClientGrant {
        plan,
        result,
        holder,
    } = planned;
    super::grant_acts::apply(
        &state,
        &context,
        ryeos_node_runtime::act_applier::GRANT_ISSUE_KIND,
        Some(holder),
        serde_json::json!({
            "service": "identity/authorize-client",
            "key": format!("fp:{}", result.fingerprint),
            "scopes": scopes,
            "resources": resources,
            "merged": result.merged,
            "dropped_scopes": result.dropped_scopes,
            "expires_at": super::grant_acts::expiry_value(terms.expires_at),
            "grant_digest": lillux::cas::sha256_hex(&plan.signed),
        }),
        super::grant_acts::GrantWrite {
            fingerprint: result.fingerprint.clone(),
            bytes: plan.signed,
            replaces: plan.expected_hash,
        },
    )
    .await
    .map_err(anyhow::Error::from)?;
    serde_json::to_value(result).map_err(Into::into)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:identity/authorize-client",
    endpoint: "identity.authorize-client",
    availability: ServiceAvailability::Both,
    handler: |params, context, _proof, state| {
        Box::pin(async move {
            let request = crate::handler_error::parse_request(params)?;
            handle(request, context, state).await
        })
    },
};
