//! Chain-tail invoker — the conversation feed.
//!
//! Replays a chain's braid from the `Last-Event-ID` cursor, then follows
//! it live across thread boundaries: a chained-resume turn is a NEW
//! thread in the same chain, so the tail re-subscribes to each new head
//! as the chain advances. Live is just replay arriving now — both paths
//! emit the same persisted records, cursored by `chain_seq`.
//!
//! Unlike the thread tail, a chain tail never terminates on a thread's
//! terminal event: chains continue. Between turns (head settled, next
//! turn not yet launched) the tail waits on a short replay poll — the
//! only place bounded polling is acceptable, because nothing is
//! executing to publish events.
//!
//! Owning the chain root admits the tail, not every thread in the chain: a
//! chain can hold threads another identity owns, and their events are
//! left out of the feed, replayed or live. The cursor still advances over
//! them, so a resume never replays them and never stalls on them.

use std::collections::HashMap;

use crate::route_error::RouteDispatchError;
use crate::routes::invocation::{
    CompiledRouteInvocation, PrincipalPolicy, RouteEventStream, RouteInvocationContext,
    RouteInvocationContract, RouteInvocationOutput, RouteInvocationResult,
};
use ryeos_app::event_store_service::EventReplayParams;
use ryeos_app::state::AppState;
use ryeos_app::stream_envelope::RouteStreamEnvelope;

use super::stream_helpers::*;
use super::subscription_stream_invocation::parse_last_event_id;
use crate::routes::secret_floor_gate::{CallerFloor, caller_floor, mask_envelope};

pub struct CompiledChainTailInvocation {
    pub keep_alive_secs: u64,
}

static CHAIN_TAIL_CONTRACT: RouteInvocationContract = RouteInvocationContract {
    output: RouteInvocationOutput::Stream,
    principal: PrincipalPolicy::Required,
};

const BETWEEN_TURNS_POLL_MS: u64 = 1500;

/// Which threads of the chain the tailing caller's identity owns, read once
/// per thread. A thread that cannot be read, or whose birth names no owner,
/// is not the caller's.
struct ThreadOwners {
    state: AppState,
    caller: Option<ryeos_state::principal_id::PrincipalId>,
    seen: HashMap<String, bool>,
}

impl ThreadOwners {
    fn admits(&mut self, thread_id: &str) -> bool {
        if let Some(owned) = self.seen.get(thread_id) {
            return *owned;
        }
        let owned = match self.state.state_store.get_thread(thread_id) {
            Ok(Some(detail)) => ryeos_app::record_owner::stamped_owner(
                &self.state,
                &detail.chain_root_id,
                &detail.thread_id,
            )
            .is_ok_and(|owner| {
                ryeos_runtime::grant_check::is_own(self.caller.as_ref(), owner.as_ref())
            }),
            _ => false,
        };
        self.seen.insert(thread_id.to_owned(), owned);
        owned
    }
}

#[axum::async_trait]
impl CompiledRouteInvocation for CompiledChainTailInvocation {
    fn contract(&self) -> &'static RouteInvocationContract {
        &CHAIN_TAIL_CONTRACT
    }

    async fn invoke(
        &self,
        ctx: RouteInvocationContext,
    ) -> Result<RouteInvocationResult, RouteDispatchError> {
        require_tail_capability(&ctx)?;
        let floor = caller_floor(&ctx.state, ctx.principal.as_ref())?;
        self.invoke_with_floor(ctx, floor).await
    }
}

impl CompiledChainTailInvocation {
    /// Tail the chain for a caller whose secret floor the caller of this
    /// function already built, so a wrapping stream builds it once.
    pub async fn invoke_with_floor(
        &self,
        ctx: RouteInvocationContext,
        floor: CallerFloor,
    ) -> Result<RouteInvocationResult, RouteDispatchError> {
        let chain_root_id = ctx
            .input
            .get("chain_root_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                RouteDispatchError::BadRequest("missing chain_root_id in request".into())
            })?
            .to_string();

        let last_event_id = parse_last_event_id(&ctx.headers)?;

        // Ownership: only the identity that owns the chain root can tail it.
        let principal = ctx
            .principal
            .as_ref()
            .ok_or(RouteDispatchError::Unauthorized)?;
        // The route admits only a principal its verifier accepted: a signed
        // request (which states the identity) or a browser session the UI
        // adapter restored to its user's key (which then acts for the
        // identity that key acts for). As before, the stream belongs to the
        // chain's owner whichever verifier admitted the caller.
        let caller = principal.handler_context().identity.or_else(|| {
            ctx.state
                .engine
                .trust_store
                .owner_for(&principal.id)
                .ok()
                .map(|owner| owner.principal)
        });
        let root_detail = ctx
            .state
            .state_store
            .get_thread(&chain_root_id)
            .map_err(|e| RouteDispatchError::Internal(format!("{e:#}")))?
            .ok_or(RouteDispatchError::NotFound)?;
        let root_owner = ryeos_app::record_owner::stamped_owner(
            &ctx.state,
            &root_detail.chain_root_id,
            &root_detail.thread_id,
        )
        .map_err(|e| RouteDispatchError::Internal(format!("{e:#}")))?;
        if !ryeos_runtime::grant_check::is_own(caller.as_ref(), root_owner.as_ref()) {
            return Err(RouteDispatchError::NotFound);
        }
        let mut owners = ThreadOwners {
            state: ctx.state.clone(),
            caller,
            seen: HashMap::new(),
        };

        let hub = ctx.state.event_streams.clone();
        let events_svc = ctx.state.events.clone();
        let byte_budget = super::stream_helpers::shared_replay_budget(&ctx.state.events)?;
        let keep_alive_secs = self.keep_alive_secs;

        let stream = async_stream::stream! {
            yield Ok(RouteStreamEnvelope::new(
                "stream_started",
                serde_json::json!({ "chain_root_id": chain_root_id }),
            ));

            let mut cursor: i64 = last_event_id.unwrap_or(0);
            // The thread the live subscription currently follows. Start at the
            // chain's current head so a resume whose `Last-Event-ID` is already
            // past a head switch subscribes to the live thread immediately —
            // otherwise the empty replay below would never discover the switch
            // and we'd miss successor events until the next between-turns poll.
            // A fresh full replay self-corrects this via the discovery below;
            // an empty-events chain falls back to the root.
            let mut head_thread = match events_svc.chain_head_thread(&chain_root_id) {
                Ok(Some(head)) => head,
                Ok(None) | Err(_) => chain_root_id.clone(),
            };
            let mut sub = ryeos_app::event_stream::HubSubscription::new(hub, &head_thread);

            loop {
                // Replay everything past the cursor, chain-scoped. This
                // both backfills and discovers chain advancement (new
                // turn threads appear in the chain's braid).
                let mut drained = false;
                while !drained {
                    let page = events_svc.replay(&EventReplayParams {
                        chain_root_id: Some(chain_root_id.clone()),
                        thread_id: None,
                        after_chain_seq: Some(cursor),
                        limit: REPLAY_BATCH_SIZE,
                        event_types: None,
                        byte_budget,
                    });
                    match page {
                        Ok(page) => {
                            if page.events.is_empty() {
                                drained = true;
                            }
                            for ev in &page.events {
                                cursor = cursor.max(ev.chain_seq);
                                if ev.thread_id != head_thread {
                                    // The chain advanced: follow the new
                                    // head's live events.
                                    head_thread = ev.thread_id.clone();
                                    sub.follow(&head_thread);
                                }
                                if !owners.admits(&ev.thread_id) {
                                    continue;
                                }
                                yield Ok(envelope_for_persisted_floored(ev, floor.as_deref()));
                            }
                            if page.next_cursor.is_none() {
                                drained = true;
                            }
                        }
                        Err(e) => {
                            yield Ok(mask_envelope(
                                floor.as_deref(),
                                error_envelope(
                                    "replay_failed",
                                    &format!("chain replay failed: {e:#}"),
                                ),
                            ));
                            return;
                        }
                    }
                }

                // Live-follow the current head until it goes quiet
                // (terminal/lag/closed), then loop back to replay — which
                // either drains stragglers or discovers the next turn.
                loop {
                    let received = tokio::time::timeout(
                        std::time::Duration::from_millis(BETWEEN_TURNS_POLL_MS),
                        sub.recv(),
                    )
                    .await;
                    match received {
                        Ok(Ok(ev)) => {
                            let admitted = owners.admits(&ev.thread_id);
                            if is_ephemeral(&ev) {
                                if !admitted {
                                    continue;
                                }
                                yield Ok(envelope_for_persisted_floored(&ev, floor.as_deref()));
                                continue;
                            }
                            if ev.chain_seq <= cursor {
                                continue;
                            }
                            cursor = ev.chain_seq;
                            if admitted {
                                yield Ok(envelope_for_persisted_floored(&ev, floor.as_deref()));
                            }
                            if is_terminal(&ev.event_type) {
                                // Thread settled; chain may continue —
                                // fall back to replay-discovery.
                                break;
                            }
                        }
                        Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                            // Lag recovery = the outer replay loop.
                            break;
                        }
                        Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                            break;
                        }
                        Err(_elapsed) => {
                            // Quiet head: re-check the chain for a new
                            // turn (bounded between-turns poll).
                            break;
                        }
                    }
                }
            }
        };

        Ok(RouteInvocationResult::Stream(RouteEventStream {
            events: Box::pin(stream),
            keep_alive_secs,
        }))
    }
}
