//! `events.chain_replay` — replay events scoped strictly to a `chain_root_id`.
//!
//! Distinct from `events.replay` (thread-scoped). Splitting the two
//! prevents the V5.1 chain-events bug from recurring.
//!
//! The service gate judges the caller's scope at the named root thread's
//! owner. A chain can hold descendant threads of other owners; each thread is
//! judged on its own, so the caller receives the events (and the cost) of the
//! threads its scope reaches: a scope-any holder sees the whole chain.

use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::owner_filter::OwnerFilter;
use crate::registry::ServiceDescriptor;
use ryeos_app::event_store_service::{EventReplayParams, MAX_REPLAY_SERIALIZED_BYTES};
use ryeos_app::state::AppState;
use ryeos_app::state_store::PersistedEventRecord;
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
    let admits = |thread_id: &str| scope.reaches_thread(&state, thread_id).unwrap_or(false);
    let filter = ThreadFilter { admits: &admits };

    // Deep-watch summary: the chain's status plus its usage totals (the
    // threads the reader's scope reaches), returned alongside the events so
    // the timeline lens can render a header (the braid carries what happened;
    // this carries what it cost).
    let totals = chain_usage_for(&state, &req.chain_root_id, (!every).then_some(&filter))
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;

    let (events, next_cursor) = kept_page(&state, &scope, &req)?;

    Ok(serde_json::json!({
        "events": events,
        "next_cursor": next_cursor,
        "summary": {
            "status": status,
            "input_tokens": totals.input_tokens,
            "output_tokens": totals.output_tokens,
            "spend_usd": totals.spend_usd,
            "turns": totals.completed_turns,
        },
    }))
}

/// One page of the chain's events the caller's scope reaches, and the cursor
/// after it. Each event belongs to the thread that wrote it, and is kept when
/// the scope reaches that thread's owner. The page and its cursor are built
/// from the kept events alone: the read goes on past events the caller
/// cannot see until the page holds `limit` events, would pass the replay
/// byte budget, or the chain ends, and the cursor is the position of the last
/// event the caller receives.
fn kept_page(
    state: &AppState,
    scope: &OwnerFilter,
    req: &Request,
) -> Result<(Vec<PersistedEventRecord>, Option<i64>), HandlerError> {
    let read = |after: Option<i64>| {
        state
            .events
            .replay(&EventReplayParams {
                thread_id: None,
                chain_root_id: Some(req.chain_root_id.clone()),
                after_chain_seq: after,
                limit: req.limit,
                event_types: None,
            })
            .map_err(|e| HandlerError::Internal(format!("{e:#}")))
    };
    if *scope == OwnerFilter::Every {
        let page = read(req.after_chain_seq)?;
        return Ok((page.events, page.next_cursor));
    }
    let mut events = Vec::new();
    let mut bytes = 0usize;
    let mut after = req.after_chain_seq;
    loop {
        let page = read(after)?;
        for event in scope.retain_events(state, page.events)? {
            let size = serde_json::to_vec(&event).map_or(0, |encoded| encoded.len());
            if events.len() == req.limit || bytes + size > MAX_REPLAY_SERIALIZED_BYTES {
                let cursor = events
                    .last()
                    .map(|kept: &PersistedEventRecord| kept.chain_seq);
                return Ok((events, cursor));
            }
            bytes += size;
            events.push(event);
        }
        match page.next_cursor {
            Some(cursor) => after = Some(cursor),
            None => return Ok((events, None)),
        }
    }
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
