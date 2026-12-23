//! `ui.ryeos.thread.inspect`: read-only inspection of one thread for the
//! ryeos-ui. The subject is judged against signed thread authority and the
//! exact caller scope before any evidence is loaded; the inspection itself is
//! `ryeos_api::thread_inspection`, the read `threads/get` answers for
//! `include: [inspect]`.

use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use ryeos_api::registry::ServiceDescriptor;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

pub(crate) use ryeos_api::thread_inspection::{fold_inspection_facet_event, inspection_policy};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectRequest {
    pub thread_id: String,
    #[serde(default = "default_event_limit")]
    pub event_limit: usize,
}

fn default_event_limit() -> usize {
    100
}

pub async fn handle_inspect(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let caller = crate::seat_auth::require_seat_caller(&ctx, &state)?;

    let req: InspectRequest = serde_json::from_value(params)
        .map_err(|e| HandlerError::BadRequest(format!("invalid request: {e}")))?;

    let signed = crate::thread_authorization::authorize_exact_thread_subjects(
        &ctx,
        &state,
        &caller,
        &[&req.thread_id],
    )?
    .pop()
    .expect("one exact thread authorization returns one signed subject");
    ryeos_api::thread_inspection::inspect(&state, &signed, req.event_limit)
}

pub const INSPECT_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/ryeos-ui/thread/inspect",
    endpoint: "ui.ryeos.thread.inspect",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move { handle_inspect(params, ctx, state).await })
    },
};
