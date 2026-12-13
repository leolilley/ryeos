//! `events.chain_replay` — replay events scoped strictly to a `chain_root_id`.
//!
//! Distinct from `events.replay` (thread-scoped). Splitting the two
//! prevents the V5.1 chain-events bug from recurring.
//!
//! Ownership check: callers can only replay chain events
//! rooted at a thread they own. A chain can hold descendant threads requested
//! by other principals; a caller who is not the node's admitted operator
//! receives only the events of threads they own. The operator sees the whole
//! chain.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::event_store_service::EventReplayParams;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

use super::default_replay_limit;
use crate::timeline_host::{ThreadFilter, chain_usage_for};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub chain_root_id: String,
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
    // Ownership check against the chain root thread.
    let root = state
        .state_store
        .get_thread(&req.chain_root_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

    let status = match root {
        Some(detail) => {
            ctx.require_owner(
                &state.engine.trust_store,
                ryeos_app::record_owner::thread_owner(
                    &state,
                    &detail.chain_root_id,
                    &detail.thread_id,
                )?
                .as_ref(),
            )?;
            detail.status
        }
        None => return Err(HandlerError::NotFound),
    };

    // Only the admitted operator reads other principals' threads; everyone
    // else sees the events and the cost of threads they own.
    let operator = ryeos_app::operator_authority::require_admitted_operator(&state, &ctx).is_ok();
    let owns = |thread_id: &str| {
        state
            .state_store
            .get_thread(thread_id)
            .ok()
            .flatten()
            .and_then(|detail| {
                ryeos_app::record_owner::stamped_owner(
                    &state,
                    &detail.chain_root_id,
                    &detail.thread_id,
                )
                .ok()
            })
            .is_some_and(|owner| ctx.is_owner(&state.engine.trust_store, owner.as_ref()))
    };
    let filter = ThreadFilter { admits: &owns };

    // Deep-watch summary: the chain's status plus its usage totals (the
    // reader's own threads only, unless the reader is the operator), returned
    // alongside the events so the timeline lens can render a header (the braid
    // carries what happened; this carries what it cost).
    let totals = chain_usage_for(&state, &req.chain_root_id, (!operator).then_some(&filter))
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

    let result = state
        .events
        .replay(&EventReplayParams {
            thread_id: None,
            chain_root_id: Some(req.chain_root_id),
            after_chain_seq: req.after_chain_seq,
            limit: req.limit,
            event_types: None,
        })
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

    // Each event belongs to the thread that wrote it. Only the admitted
    // operator reads other principals' threads; everyone else keeps the events
    // of threads they own. `next_cursor` comes from the unfiltered page, so the
    // cursor advances over events the caller may not see.
    let events = if operator {
        result.events
    } else {
        let mut visible: HashMap<String, bool> = HashMap::new();
        let mut kept = Vec::with_capacity(result.events.len());
        for event in result.events {
            let owned = match visible.get(&event.thread_id) {
                Some(owned) => *owned,
                None => {
                    let thread = state
                        .state_store
                        .get_thread(&event.thread_id)
                        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
                    let owned = match thread {
                        Some(detail) => ctx.is_owner(
                            &state.engine.trust_store,
                            ryeos_app::record_owner::thread_owner(
                                &state,
                                &detail.chain_root_id,
                                &detail.thread_id,
                            )?
                            .as_ref(),
                        ),
                        None => false,
                    };
                    visible.insert(event.thread_id.clone(), owned);
                    owned
                }
            };
            if owned {
                kept.push(event);
            }
        }
        kept
    };

    Ok(serde_json::json!({
        "events": events,
        "next_cursor": result.next_cursor,
        "summary": {
            "status": status,
            "input_tokens": totals.input_tokens,
            "output_tokens": totals.output_tokens,
            "spend_usd": totals.spend_usd,
            "turns": totals.completed_turns,
        },
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:events/chain_replay",
    endpoint: "events.chain_replay",
    availability: ServiceAvailability::Both,
    required_caps: &[],
    handler: |params, ctx, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
