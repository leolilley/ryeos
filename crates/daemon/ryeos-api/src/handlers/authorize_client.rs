//! Local operator grant reconciliation through retained node authority.
//!
//! Grant publication belongs beside node identity, not inside an isolated
//! Tool that would need private node keys mounted into its workspace. Reuse
//! the canonical reconciliation transaction; never add an engine kind branch
//! or let a remote operator select this node's signing identity or app root.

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
    ryeos_app::operator_authority::require_local_configured_operator(&state, &context)
        .context("grant reconciliation requires the configured local operator")?;
    // The caller was just proved to be the configured local operator, the one
    // identity that may put an offline-operation scope into a grant.
    let lifetime_secs = request.lifetime_secs;
    let params = request.into_params_as_local_operator(state.config.app_root.clone())?;
    let operator =
        ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(&state.config.app_root)
            .context("load configured operator identity")?;
    if lillux::crypto::fingerprint(&params.public_key) == operator.fingerprint() {
        return Err(anyhow::Error::from(
            super::grant_terms::operator_grant_refusal(),
        ));
    }
    // A node that trusts an Active known-public key admits no key but its own
    // and its configured operator's, unless it is a rehearsal node. Judged
    // here so the refusal is typed; the shared writer judges it again.
    let fingerprint = lillux::crypto::fingerprint(&params.public_key);
    ryeos_app::known_public_admission::refuse_unless_admissible(
        &state,
        ryeos_node_runtime::known_public_admission::AdmissionSubject::Key(&fingerprint),
    )
    .map_err(anyhow::Error::from)?;
    // The operation table decides which arguments a grant may bind.
    let policy = super::grant_terms::authorization_policy(&state)?;
    ryeos_node::offline_operation::table::validate_grant_constraints(
        &params.offline_constraints,
        policy.single_use_grant_not_after_ceiling(params.issued_at),
    )?;
    ryeos_node::offline_operation::table::validate_scopes_carry_required_constraints(
        &params.scopes,
        &params.offline_constraints,
    )?;
    let terms = ryeos_core_tools::actions::authorize::authorize_client_terms(
        &params,
        lifetime_secs,
        &policy,
        super::grant_terms::caller_authorized_by(&context),
    )
    .map_err(|error| anyhow::Error::from(super::grant_terms::lifetime_refusal(error)))?;
    tokio::task::spawn_blocking(move || {
        // Standalone dispatch already owns this exact lock. Borrow that
        // authority, not a boolean mode flag or a second flock acquisition.
        // The live daemon deliberately does not expose its lifecycle lock.
        let stopped_node = state
            .extensions
            .get::<ryeos_node_runtime::state_lock::StateLock>();
        let result = ryeos_core_tools::actions::authorize::run_authorize_client_with_authority(
            params,
            &terms,
            &state.identity,
            &state.config.authorized_keys_dir,
            stopped_node.as_deref(),
        )?;
        serde_json::to_value(result).map_err(Into::into)
    })
    .await
    .context("grant reconciliation worker stopped")?
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:identity/authorize-client",
    endpoint: "identity.authorize-client",
    availability: ServiceAvailability::Both,
    required_caps: &["ryeos.execute.service.identity/authorize-client"],
    handler: |params, context, state| {
        Box::pin(async move {
            let request = crate::handler_error::parse_request(params)?;
            handle(request, context, state).await
        })
    },
};
