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
use ryeos_app::event_store_service::{EventReplayParams, MAX_REPLAY_BYTES_LIMIT};
use ryeos_app::state::AppState;
use ryeos_app::state_store::PersistedEventRecord;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_runtime::grant_check::Proof;

use super::default_replay_limit;
use crate::timeline_host::{ThreadFilter, chain_usage_for};

/// The capability the gate admits this service with.
const CAPABILITY: &str = "ryeos.execute.service.events/chain_replay";

/// The signed limit on how many of the chain's events one answer reads,
/// kept or not.
const MAX_SCANNED_EVENTS_LIMIT: &str = "max_scanned_events";

/// The limits this handler reads from its signed item.
pub const LIMITS: &[&str] = &[MAX_SCANNED_EVENTS_LIMIT, MAX_REPLAY_BYTES_LIMIT];

/// Why a page ended before the chain did, so a client keeps paging past an
/// empty or short page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Truncated {
    /// The page read the signed number of events.
    ScanBound,
    /// The next kept event would pass the replay byte budget.
    ByteBudget,
}

impl Truncated {
    fn as_str(self) -> &'static str {
        match self {
            Self::ScanBound => "scan_bound",
            Self::ByteBudget => "byte_budget",
        }
    }
}

/// One answer's events, the cursor after them, and why the page stopped
/// short when it did.
struct KeptPage {
    events: Vec<PersistedEventRecord>,
    next_cursor: Option<i64>,
    truncated: Option<Truncated>,
}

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

    let max_scanned =
        usize::try_from(ctx.service_limit(MAX_SCANNED_EVENTS_LIMIT)?).map_err(|_| {
            HandlerError::Internal("the max_scanned_events limit does not fit".to_owned())
        })?;
    let byte_budget =
        usize::try_from(ctx.service_limit(MAX_REPLAY_BYTES_LIMIT)?).map_err(|_| {
            HandlerError::Internal("the max_replay_bytes limit does not fit".to_owned())
        })?;
    let page = kept_page(&state, &scope, &req, max_scanned, byte_budget)?;

    Ok(serde_json::json!({
        "events": page.events,
        "next_cursor": page.next_cursor,
        "truncated": page.truncated.map(Truncated::as_str),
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
/// the scope reaches that thread's owner. The read goes on past events the
/// caller cannot see until the page holds `limit` events, would pass the
/// signed byte budget `byte_budget`, has read `max_scanned` events, or the
/// chain ends.
///
/// The cursor is the position of the last event the caller receives, except
/// when the scan bound stops the page: then it is the position of the last
/// event read, kept or not, so the next call moves on rather than reading the
/// same events again. That tells the caller only that the chain holds events
/// up to that position, never whose they are or what they say.
fn kept_page(
    state: &AppState,
    scope: &OwnerFilter,
    req: &Request,
    max_scanned: usize,
    byte_budget: usize,
) -> Result<KeptPage, HandlerError> {
    let read = |after: Option<i64>, limit: usize| {
        state
            .events
            .replay(&EventReplayParams {
                thread_id: None,
                chain_root_id: Some(req.chain_root_id.clone()),
                after_chain_seq: after,
                limit,
                event_types: None,
                byte_budget,
            })
            .map_err(|e| HandlerError::Internal(format!("{e:#}")))
    };
    // A budget of zero returns no event and leaves the cursor where the
    // caller asked from, on every scope: the store's empty page would
    // otherwise send the scoped read round the same position again.
    if byte_budget == 0 {
        return Ok(KeptPage {
            events: Vec::new(),
            next_cursor: Some(req.after_chain_seq.unwrap_or(0)),
            truncated: Some(Truncated::ByteBudget),
        });
    }
    if *scope == OwnerFilter::Every {
        let asked = req.limit.min(max_scanned);
        let page = read(req.after_chain_seq, asked)?;
        // More remains: the page stopped at the scan bound, or short of what
        // it asked for, which only the byte budget does.
        let truncated = match page.next_cursor {
            None => None,
            Some(_) if page.events.len() < asked => Some(Truncated::ByteBudget),
            Some(_) if req.limit > max_scanned => Some(Truncated::ScanBound),
            Some(_) => None,
        };
        return Ok(KeptPage {
            events: page.events,
            next_cursor: page.next_cursor,
            truncated,
        });
    }
    let mut events = Vec::new();
    let mut bytes = 0usize;
    let mut scanned = 0usize;
    let mut after = req.after_chain_seq;
    loop {
        let page = read(after, req.limit.min(max_scanned - scanned))?;
        scanned += page.events.len();
        let last_read = page.events.last().map(|event| event.chain_seq);
        for event in scope.retain_events(state, page.events)? {
            let size = serde_json::to_vec(&event).map_or(0, |encoded| encoded.len());
            let full = events.len() == req.limit;
            if full || bytes + size > byte_budget {
                let next_cursor = events
                    .last()
                    .map(|kept: &PersistedEventRecord| kept.chain_seq);
                let truncated = (!full).then_some(Truncated::ByteBudget);
                return Ok(KeptPage {
                    events,
                    next_cursor,
                    truncated,
                });
            }
            bytes += size;
            events.push(event);
        }
        match page.next_cursor {
            Some(_) if scanned >= max_scanned => {
                return Ok(KeptPage {
                    events,
                    next_cursor: last_read,
                    truncated: Some(Truncated::ScanBound),
                });
            }
            Some(cursor) => after = Some(cursor),
            None => {
                return Ok(KeptPage {
                    events,
                    next_cursor: None,
                    truncated: None,
                });
            }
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
