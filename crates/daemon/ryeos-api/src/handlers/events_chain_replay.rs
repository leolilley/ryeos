//! `events.chain_replay` — replay events scoped strictly to a `chain_root_id`.
//!
//! Distinct from `events.replay` (thread-scoped). Splitting the two
//! prevents the V5.1 chain-events bug from recurring.
//!
//! The service gate judges the caller's scope at the named root thread's
//! owner. A chain can hold descendant threads of other owners; each thread is
//! judged on its own, so the caller receives the events (and the cost) of the
//! threads its scope reaches: a scope-any holder sees the whole chain.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::owner_filter::OwnerFilter;
use crate::registry::ServiceDescriptor;
use ryeos_app::event_store_service::EventReplayParams;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_runtime::grant_check::Proof;

use super::default_replay_limit;
use crate::timeline_host::{ThreadFilter, chain_usage_for};

/// The capability the gate admits this service with.
const CAPABILITY: &str = "ryeos.execute.service.events/chain_replay";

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
    proof: &Proof,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    // The gate judged the caller's scope at the named thread's owner.
    let root = state
        .state_store
        .get_thread(&req.chain_root_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

    let status = match root {
        Some(detail) => {
            crate::owner_filter::require_seat_reaches_thread(&ctx, &state, &detail.thread_id)?;
            detail.status
        }
        None => return Err(HandlerError::NotFound),
    };

    // Each thread of the chain is judged on its own: the caller sees the
    // events and the cost of the threads its scope reaches.
    let scope = OwnerFilter::for_call(&ctx, &state.engine.trust_store, proof, CAPABILITY);
    let every = scope == OwnerFilter::Every;
    let reaches = |thread_id: &str| -> Result<bool, HandlerError> {
        let Some(detail) = state
            .state_store
            .get_thread(thread_id)
            .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        else {
            return Ok(false);
        };
        let owner = ryeos_app::record_owner::thread_owner(
            &state,
            &detail.chain_root_id,
            &detail.thread_id,
        )?;
        Ok(scope.admits(owner.as_ref()))
    };
    let admits = |thread_id: &str| reaches(thread_id).unwrap_or(false);
    let filter = ThreadFilter { admits: &admits };

    // Deep-watch summary: the chain's status plus its usage totals (the
    // threads the reader's scope reaches), returned alongside the events so
    // the timeline lens can render a header (the braid carries what happened;
    // this carries what it cost).
    let totals = chain_usage_for(&state, &req.chain_root_id, (!every).then_some(&filter))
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

    // Each event belongs to the thread that wrote it, and is kept when the
    // caller's scope reaches that thread's owner. `next_cursor` comes from the
    // unfiltered page, so the cursor advances over events the caller may not
    // see.
    let events = if every {
        result.events
    } else {
        let mut visible: HashMap<String, bool> = HashMap::new();
        let mut kept = Vec::with_capacity(result.events.len());
        for event in result.events {
            let reached = match visible.get(&event.thread_id) {
                Some(reached) => *reached,
                None => {
                    let reached = reaches(&event.thread_id)?;
                    visible.insert(event.thread_id.clone(), reached);
                    reached
                }
            };
            if reached {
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
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, &proof, state).await.map_err(Into::into)
        })
    },
};
