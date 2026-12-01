//! Durable graph nodes that never replay, for the local operator and
//! `ryeos node doctor`.

use std::sync::Arc;

use serde::Deserialize;

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {}

async fn report(
    _req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<serde_json::Value, HandlerError> {
    // Node-wide: rows name graph runs of every owner, so only this node's own
    // configured operator may read them. Nothing is read before this check.
    ryeos_app::operator_authority::require_local_configured_operator(&state, &ctx)
        .map_err(|_| HandlerError::Forbidden("local configured operator required".into()))?;
    let threshold = load_threshold(&state)?;
    let report = ryeos_app::graph_replay_report::read(&state.state_store, threshold)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    serde_json::to_value(report).map_err(|error| HandlerError::Internal(error.to_string()))
}

/// The signed threshold. An absent, untrusted or out-of-bound item refuses
/// the report; there is no fallback value.
fn load_threshold(state: &AppState) -> Result<u32, HandlerError> {
    let value = state
        .engine
        .load_trusted_bundle_config(ryeos_app::graph_replay_report::CONFIG_PATH)
        .map_err(|error| {
            HandlerError::Internal(format!(
                "the graph replay-report config did not load: {error}"
            ))
        })?
        .ok_or_else(|| {
            HandlerError::Internal(
                "no installed bundle ships the graph replay-report config".into(),
            )
        })?;
    ryeos_app::graph_replay_report::threshold_from_config(value)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:graph/replay-report",
    endpoint: "graph.replay-report",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.graph/replay-report"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            report(req, ctx, state).await.map_err(Into::into)
        })
    },
};
