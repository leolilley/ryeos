//! `threads.diagnostics` — why a launch failed, for a node-wide reader only.
//!
//! A launch that ends in `engine_error` stores on the thread only the code and
//! the step that failed, because the thread is readable by its owner. The
//! redacted, bounded reason is kept beside the thread's runtime row and is
//! served here, including for a run that failed before its thread row
//! existed. The item declares no owner, so the service gate admits only
//! a caller holding the capability at scope any.

use std::sync::Arc;

use anyhow::Result;
use serde_json::{Value, json};

use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub thread_id: String,
}

pub async fn handle(req: Request, state: Arc<AppState>) -> Result<Value> {
    // A run that failed before its thread row was published keeps its reason
    // under the id alone, so the stored record is read first; an id with
    // neither a thread nor a record is not found.
    let diagnostics = state
        .state_store
        .read_thread_failure_diagnostics(&req.thread_id)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    if diagnostics.is_none() {
        state
            .state_store
            .get_thread(&req.thread_id)
            .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
            .ok_or(HandlerError::NotFound)?;
    }
    Ok(json!({
        "thread_id": req.thread_id,
        "diagnostics": diagnostics,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/diagnostics",
    endpoint: "threads.diagnostics",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, _ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, state).await
        })
    },
};
