//! `threads.diagnostics` — why a launch failed, for the node's operator only.
//!
//! A launch that ends in `engine_error` stores on the thread only the code and
//! the step that failed, because the thread is readable by its non-operator
//! owner. The redacted, bounded reason is kept beside the thread's runtime row
//! and is served here, to the admitted operator and nobody else.

use std::sync::Arc;

use anyhow::Result;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub thread_id: String,
}

pub async fn handle(req: Request, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    ryeos_app::operator_authority::require_admitted_operator(&state, &ctx)?;
    state
        .state_store
        .get_thread(&req.thread_id)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
        .ok_or(HandlerError::NotFound)?;
    let diagnostics = state
        .state_store
        .read_thread_failure_diagnostics(&req.thread_id)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    Ok(json!({
        "thread_id": req.thread_id,
        "diagnostics": diagnostics,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/diagnostics",
    endpoint: "threads.diagnostics",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.threads/diagnostics"],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};
