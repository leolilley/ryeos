//! The node's report of recorded graph nodes that never replay, for
//! `ryeos node doctor`. Advisory: it reads graph runs' node receipts and the
//! signed threshold, and changes nothing. The caller's authority is the
//! capability the service item declares.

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
    _ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<serde_json::Value, HandlerError> {
    let report = ryeos_app::graph_replay_report::read::read(&state)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    serde_json::to_value(report).map_err(|error| HandlerError::Internal(error.to_string()))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:graph/replay-report",
    endpoint: "graph.replay-report",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            report(req, ctx, state).await.map_err(Into::into)
        })
    },
};
