//! Subscription stream invoker — path-driven event tail for existing threads.
//!
//! Extracts `thread_id` from `input`, judges the tail capability at the
//! thread's owner, subscribes to thread events, and returns
//! `RouteInvocationResult::Stream` with initial replay and lag recovery.

use crate::route_error::RouteDispatchError;
use crate::routes::invocation::{
    CompiledRouteInvocation, PrincipalPolicy, RouteEventStream, RouteInvocationContext,
    RouteInvocationContract, RouteInvocationOutput, RouteInvocationResult,
};
use ryeos_app::event_store_service::EventReplayParams;
use ryeos_app::stream_envelope::RouteStreamEnvelope;

use super::stream_helpers::*;
use crate::routes::secret_floor_gate::{caller_floor, mask_envelope};

pub struct CompiledSubscriptionStreamInvocation {
    pub keep_alive_secs: u64,
}

static SUBSCRIPTION_CONTRACT: RouteInvocationContract = RouteInvocationContract {
    output: RouteInvocationOutput::Stream,
    principal: PrincipalPolicy::Required,
};

#[axum::async_trait]
impl CompiledRouteInvocation for CompiledSubscriptionStreamInvocation {
    fn contract(&self) -> &'static RouteInvocationContract {
        &SUBSCRIPTION_CONTRACT
    }

    async fn invoke(
        &self,
        ctx: RouteInvocationContext,
    ) -> Result<RouteInvocationResult, RouteDispatchError> {
        require_tail_capability_held(&ctx)?;
        // Thread ID comes from input (mode interpolates from captures).
        let thread_id = ctx
            .input
            .get("thread_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| RouteDispatchError::BadRequest("missing thread_id in request".into()))?
            .to_string();

        // Last-Event-ID for resumption.
        let last_event_id = parse_last_event_id(&ctx.headers)?;

        // The tail capability is judged at the thread's owner: a scope that
        // does not reach it answers as a thread that does not exist.
        let thread_detail = ctx
            .state
            .state_store
            .get_thread(&thread_id)
            .map_err(|e| RouteDispatchError::Internal(format!("{e:#}")))?
            .ok_or(RouteDispatchError::NotFound)?;

        let owner = ryeos_app::record_owner::stamped_owner(
            &ctx.state,
            &thread_detail.chain_root_id,
            &thread_detail.thread_id,
        )
        .map_err(|e| RouteDispatchError::Internal(format!("{e:#}")))?;
        require_tail_at_owner(&ctx, &thread_id, owner)?;

        // Built once for the stream; every record below passes it.
        let floor = caller_floor(&ctx.state, ctx.principal.as_ref())?;

        let hub = ctx.state.event_streams.clone();

        let last_seen = last_event_id;

        let events_svc = ctx.state.events.clone();
        let byte_budget = super::stream_helpers::shared_replay_budget(&ctx.state.events)?;
        let state_store_clone = ctx.state.state_store.clone();
        let keep_alive_secs = self.keep_alive_secs;

        let stream = async_stream::stream! {
            // Subscribe before backfilling so live events arriving during
            // replay are buffered, not missed. The guard reclaims the
            // sender when the stream ends.
            let mut sub = ryeos_app::event_stream::HubSubscription::new(hub, &thread_id);

            yield Ok(
                RouteStreamEnvelope::new(
                    "stream_started",
                    serde_json::json!({"thread_id": thread_id}),
                )
            );

            let replay_batch_size = REPLAY_BATCH_SIZE;

            let replay_result = events_svc
                .replay(&EventReplayParams {
                    chain_root_id: None,
                    thread_id: Some(thread_id.clone()),
                    after_chain_seq: last_seen,
                    limit: replay_batch_size,
                    event_types: None,
                    byte_budget,
                })
                .map_err(|e| RouteDispatchError::Internal(format!("{e:#}")));

            match replay_result {
                Ok(result) => {
                    let mut max_seq = last_seen.unwrap_or(0);
                    let mut saw_terminal = false;
                    let mut yielded_any_replay_event = false;

                    for ev in &result.events {
                        max_seq = max_seq.max(ev.chain_seq);
                        yield Ok(envelope_for_persisted_floored(ev, floor.as_deref()));
                        yielded_any_replay_event = true;
                        if is_terminal(&ev.event_type) {
                            saw_terminal = true;
                        }
                    }

                    if saw_terminal {
                        return;
                    }

                    let mut cursor = result.next_cursor;
                    while let Some(_c) = cursor {
                        let page = events_svc
                            .replay(&EventReplayParams {
                                chain_root_id: None,
                                thread_id: Some(thread_id.clone()),
                                after_chain_seq: Some(max_seq),
                                limit: replay_batch_size,
                                event_types: None,
                                byte_budget,
                            });

                        match page {
                            Ok(page_result) => {
                                if page_result.events.is_empty() {
                                    break;
                                }
                                for ev in &page_result.events {
                                    max_seq = max_seq.max(ev.chain_seq);
                                    yield Ok(envelope_for_persisted_floored(ev, floor.as_deref()));
                                    yielded_any_replay_event = true;
                                    if is_terminal(&ev.event_type) {
                                        return;
                                    }
                                }
                                cursor = page_result.next_cursor;
                            }
                            Err(e) => {
                                yield Ok(mask_envelope(floor.as_deref(), error_envelope("replay_paging_failed", &format!("replay paging failed: {e:#}"))));
                                return;
                            }
                        }
                    }

                    if !yielded_any_replay_event
                        && let Ok(Some(d)) = state_store_clone.get_thread(&thread_id)
                        && is_terminal_status(&d.status)
                    {
                        return;
                    }

                    let mut current_max = max_seq;
                    loop {
                        match sub.recv().await {
                            Ok(ev) => {
                                if is_ephemeral(&ev) {
                                    yield Ok(envelope_for_persisted_floored(&ev, floor.as_deref()));
                                    continue;
                                }
                                if ev.chain_seq <= current_max {
                                    continue;
                                }
                                current_max = ev.chain_seq;
                                yield Ok(envelope_for_persisted_floored(&ev, floor.as_deref()));
                                if is_terminal(&ev.event_type) {
                                    return;
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                                let lag_cursor = current_max;
                                let mut lag_max = current_max;
                                let mut lag_error: Option<String> = None;

                                loop {
                                    let page_result = events_svc
                                        .replay(&EventReplayParams {
                                            chain_root_id: None,
                                            thread_id: Some(thread_id.clone()),
                                            after_chain_seq: if lag_max > lag_cursor {
                                                Some(lag_max)
                                            } else {
                                                Some(lag_cursor)
                                            },
                                            limit: replay_batch_size,
                                            event_types: None,
                                            byte_budget,
                                        });

                                    match page_result {
                                        Ok(page) => {
                                            if page.events.is_empty() {
                                                break;
                                            }
                                            for ev in &page.events {
                                                lag_max = lag_max.max(ev.chain_seq);
                                                if ev.chain_seq > current_max {
                                                    yield Ok(envelope_for_persisted_floored(ev, floor.as_deref()));
                                                    if is_terminal(&ev.event_type) {
                                                        return;
                                                    }
                                                }
                                            }
                                            if page.next_cursor.is_none() {
                                                break;
                                            }
                                        }
                                        Err(e) => {
                                            lag_error = Some(format!("replay failed: {e:#}"));
                                            break;
                                        }
                                    }
                                }

                                if let Some(err_msg) = lag_error {
                                    let thread = state_store_clone.get_thread(&thread_id);
                                    if let Ok(Some(detail)) = thread
                                        && is_terminal_status(&detail.status)
                                    {
                                        return;
                                    }
                                    yield Ok(mask_envelope(floor.as_deref(), error_envelope("replay_failed", &err_msg)));
                                    return;
                                }

                                current_max = lag_max;

                                tracing::info!(
                                    thread_id = %thread_id,
                                    lagged = n,
                                    "envelope subscriber lag recovery complete"
                                );
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                return;
                            }
                        }
                    }
                }
                Err(e) => {
                    yield Ok(mask_envelope(floor.as_deref(), error_envelope("initial_replay_failed", &format!("replay failed: {e}"))));
                    return;
                }
            }
        };

        Ok(RouteInvocationResult::Stream(RouteEventStream {
            events: Box::pin(stream),
            keep_alive_secs,
        }))
    }
}

/// Parse `Last-Event-ID` header for SSE resumption.
pub(crate) fn parse_last_event_id(
    headers: &axum::http::HeaderMap,
) -> Result<Option<i64>, RouteDispatchError> {
    let raw = match headers.get("last-event-id") {
        Some(v) => v,
        None => return Ok(None),
    };

    let s = raw
        .to_str()
        .map_err(|_| RouteDispatchError::BadLastEventId)?;
    let n = s
        .parse::<i64>()
        .map_err(|_| RouteDispatchError::BadLastEventId)?;

    if n < 0 {
        return Err(RouteDispatchError::BadLastEventId);
    }

    Ok(Some(n))
}
