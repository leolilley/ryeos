//! `events.replay` — replay events scoped strictly to a single `thread_id`.
//!
//! This is intentionally distinct from `events.chain_replay`. Splitting
//! the two avoids the V5.1 ambiguity bug where a single endpoint could
//! silently switch between thread-scoped and chain-scoped replay based
//! on which optional field was set.
//!
//! The service gate judges the caller's scope at the thread's owner; a
//! thread outside that scope answers as one that does not exist.

use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::event_store_service::{EventReplayParams, MAX_REPLAY_BYTES_LIMIT};
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

use super::default_replay_limit;

/// The limits this handler reads from its signed item.
pub const LIMITS: &[&str] = &[MAX_REPLAY_BYTES_LIMIT];

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub thread_id: String,
    #[serde(default)]
    pub after_chain_seq: Option<i64>,
    #[serde(default = "default_replay_limit")]
    pub limit: usize,
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let thread = state
        .state_store
        .get_thread(&req.thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

    match thread {
        Some(detail) => {
            crate::owner_filter::require_seat_reaches_thread(&ctx, &state, &detail.thread_id)?;
        }
        None => return Err(HandlerError::NotFound),
    }

    let byte_budget =
        usize::try_from(ctx.service_limit(MAX_REPLAY_BYTES_LIMIT)?).map_err(|_| {
            HandlerError::Internal("the max_replay_bytes limit does not fit".to_owned())
        })?;
    let result = state
        .events
        .replay(&EventReplayParams {
            thread_id: Some(req.thread_id),
            chain_root_id: None,
            after_chain_seq: req.after_chain_seq,
            limit: req.limit,
            event_types: None,
            byte_budget,
        })
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

    Ok(serde_json::json!({
        "events": result.events,
        "next_cursor": result.next_cursor,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:events/replay",
    endpoint: "events.replay",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
