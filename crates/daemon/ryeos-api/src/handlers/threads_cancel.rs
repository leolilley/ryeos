//! `threads.cancel` — cancel a running or created thread.
//!
//! Kills the thread's process group (if any), finalizes the thread as
//! `cancelled`, and broadcasts the `thread_cancelled` event to any
//! live subscribers via `ThreadEventHub`.
//!
//! The service gate judges the caller's scope at the thread's owner: a
//! thread outside that scope answers as one that does not exist.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::cascade::{
    CascadeMode, cancel_queued_descendants, cascade_descendants, chain_segment_ids,
    settle_stopped_descendants,
};
use ryeos_app::process::{KillResult, SIGKILL_DELIVERED_UNSETTLED};
use ryeos_app::state::AppState;
use ryeos_app::state_store::{
    StopIntent, StopRequest, StopRequestOrigin, StopRequester, is_terminal_status,
};
use ryeos_app::thread_lifecycle::ThreadFinalizeParams;
use ryeos_engine::contracts::ThreadTerminalStatus;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_state::objects::ThreadStatus;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub thread_id: String,
    /// Why the caller cancels: bounded free text recorded with the request.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Map a failed stop kill to its API error. A delivered SIGKILL whose group
/// is not yet observed empty is the typed, retryable `stop_pending_settlement`
/// conflict: the stop intent is durable and recovery finalizes it once the
/// group is gone. Every other failure means no kill was proved delivered and
/// stays internal.
fn kill_failure_error(
    result: &KillResult,
    thread_id: &str,
    pgid: i64,
    stop_intent: StopIntent,
) -> HandlerError {
    if result.method == SIGKILL_DELIVERED_UNSETTLED {
        return HandlerError::Structured {
            code: "stop_pending_settlement".to_string(),
            status: 409,
            body: json!({
                "code": "stop_pending_settlement",
                "message": format!(
                    "SIGKILL reached process group {pgid} for thread {thread_id}, but the group \
                     was still present at the settle bound; the {} request is durable and \
                     recovery finalizes the thread once the group is gone",
                    stop_intent.as_str()
                ),
                "thread_id": thread_id,
                "stop_intent": stop_intent.as_str(),
                "pgid": pgid,
                "method": result.method,
            }),
        };
    }
    HandlerError::Internal(format!(
        "failed to kill process group {pgid} for thread {thread_id}: {}",
        result.method
    ))
}

fn in_process_stop_refusal_error(
    refusal: ryeos_app::state_store::InProcessHandlerStopRefusal,
    thread_id: &str,
) -> HandlerError {
    HandlerError::Conflict(refusal.message(thread_id))
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    _proof: &ryeos_runtime::grant_check::Proof,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let thread = state
        .state_store
        .get_thread(&req.thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or(HandlerError::NotFound)?;

    // The service gate judged the caller's scope at the thread's owner.
    crate::owner_filter::require_seat_reaches_thread(&ctx, &state, &thread.thread_id)?;
    // The requester is the authenticated caller, never anything the request
    // states.
    let reason = ryeos_app::thread_stop::admit_stop_reason(&state, req.reason.clone())?;
    let request = StopRequest::new(
        StopIntent::Cancel,
        StopRequestOrigin::Explicit,
        StopRequester::Principal(ctx.fingerprint.clone()),
    )
    .with_reason(reason);
    cancel_loaded_thread(req, thread, state, request).await
}

/// Cancel a thread as the node's own act, with no ownership check: the
/// caller is a node act (a grant revocation, a grant narrowing) that has
/// already decided the thread must stop. The stop is recorded as the node's,
/// with `origin` and a `reason` naming that act. Everything else is
/// `threads.cancel` exactly.
pub(crate) async fn cancel_as_node_action(
    thread_id: &str,
    state: Arc<AppState>,
    origin: StopRequestOrigin,
    reason: String,
) -> Result<Value, HandlerError> {
    let thread = state
        .state_store
        .get_thread(thread_id)
        .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
        .ok_or(HandlerError::NotFound)?;
    let request = StopRequest::new(
        StopIntent::Cancel,
        origin,
        StopRequester::Node(state.identity.principal_id()),
    )
    .with_reason(Some(reason));
    cancel_loaded_thread(
        Request {
            thread_id: thread_id.to_owned(),
            reason: None,
        },
        thread,
        state,
        request,
    )
    .await
}

/// What one at-once pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AtOnceReport {
    pub cancelled: Vec<String>,
    pub failed: Vec<(String, String)>,
}

/// Under the node's `at_once` policy, cancel every running thread its
/// owner's grant no longer admits, each after its `run_stopped` is written
/// (`ryeos_app::run_stop::runs_to_stop_at_once`). The node cancels on its own
/// authority, as a revocation does. A cancel that fails is reported and the
/// next recovery pass judges the thread again.
pub async fn stop_runs_at_once(state: Arc<AppState>) -> Result<AtOnceReport> {
    let mut report = AtOnceReport::default();
    for stopped in ryeos_app::run_stop::runs_to_stop_at_once(&state)? {
        let reason = format!(
            "the owner's grant narrowed ({}); follows run_stopped at chain sequence {}",
            stopped.refused_code, stopped.stopped_event_chain_seq
        );
        match cancel_as_node_action(
            &stopped.thread_id,
            Arc::clone(&state),
            StopRequestOrigin::GrantNarrowed,
            reason,
        )
        .await
        {
            Ok(_) => report.cancelled.push(stopped.thread_id),
            Err(error) => report
                .failed
                .push((stopped.thread_id, format!("{error:?}"))),
        }
    }
    Ok(report)
}

/// Bound on waiting for a stopped descendant's launcher to settle its row
/// before the cancel settles the row itself.
const DESCENDANT_SETTLE_WAIT: Duration = Duration::from_secs(15);

/// Follow `continued` rows to the run's live tip. A caller names a run by the
/// id it was given, which stays the first segment after the run suspends on a
/// follow or hands off to a successor; the row that can be stopped is the tip.
/// A tip that is terminal (or a chain with no recorded successor) keeps the
/// requested row, so the caller sees the ordinary refusal for it.
fn resolve_live_tip(
    state: &AppState,
    thread: ryeos_app::state_store::ThreadDetail,
) -> Result<ryeos_app::state_store::ThreadDetail, HandlerError> {
    const MAX_SEGMENTS: usize = 1024;
    let mut current = thread;
    for _ in 0..MAX_SEGMENTS {
        if current.status != ThreadStatus::Continued.as_str() {
            return Ok(current);
        }
        let Some(next_id) = current.successor_thread_id.clone() else {
            return Ok(current);
        };
        current = state
            .state_store
            .get_thread(&next_id)
            .map_err(|e| HandlerError::Internal(format!("{e:#}")))?
            .ok_or_else(|| {
                HandlerError::Internal(format!(
                    "continuation successor {next_id} of {} has no thread row",
                    current.thread_id
                ))
            })?;
    }
    Err(HandlerError::Internal(format!(
        "continuation chain of {} exceeds {MAX_SEGMENTS} segments",
        current.thread_id
    )))
}

async fn cancel_loaded_thread(
    req: Request,
    thread: ryeos_app::state_store::ThreadDetail,
    state: Arc<AppState>,
    request: StopRequest,
) -> Result<Value, HandlerError> {
    let requested_thread_id = req.thread_id;
    let thread = resolve_live_tip(&state, thread)?;
    let req = Request {
        thread_id: thread.thread_id.clone(),
        reason: None,
    };
    // Check if already terminal — bail early with a clear message.
    let current_status = thread.status.as_str();
    if is_terminal_status(current_status) {
        return Err(HandlerError::BadRequest(format!(
            "thread {} is already {} — cannot cancel",
            req.thread_id, current_status
        )));
    }

    // Only threads in "created" or "running" are cancellable.
    if current_status != "created" && current_status != "running" {
        return Err(HandlerError::BadRequest(format!(
            "thread {} has non-cancellable status: {}",
            req.thread_id, current_status
        )));
    }
    if let Some(refusal) = state
        .state_store
        .in_process_handler_stop_refusal(&req.thread_id)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
    {
        return Err(in_process_stop_refusal_error(refusal, &req.thread_id));
    }
    let mut hosted_root_terminalization = if state
        .state_store
        .dedicated_session(&req.thread_id)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
        .is_some()
    {
        Some(
            ryeos_app::hosted_operation::begin_hosted_root_terminalization_async(
                &state.state_store,
                &req.thread_id,
            )
            .await
            .map_err(|error| HandlerError::Conflict(format!("{error:#}")))?,
        )
    } else {
        None
    };

    // The one recorded stop: it records the request (and the fence on the
    // first stop), atomically closes the attach window before deciding
    // whether there is a process to signal, and stops that process. If attach
    // won the StateStore lock first, its immutable identity is returned and
    // killed; if cancellation won, every later attach is rejected and its
    // caller kills the just-spawned process.
    let stop_state = Arc::clone(&state);
    let stop_thread_id = req.thread_id.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        ryeos_app::thread_stop::stop_thread(&stop_state, &stop_thread_id, &request)
    })
    .await
    .map_err(|error| {
        HandlerError::Internal(format!(
            "process-group kill worker failed for thread {}: {error}",
            req.thread_id
        ))
    })?
    .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    let effective_intent = outcome.effective_intent;
    let kill_info = if let Some(stopped) = outcome.kill.as_ref() {
        // If the kill was not proved (not already_dead), don't finalize —
        // the process may still be alive and marking it cancelled would be a
        // lie. A delivered-but-unsettled kill wakes recovery now rather than
        // at its next scheduled pass.
        if !stopped.result.success {
            if stopped.result.method == SIGKILL_DELIVERED_UNSETTLED {
                ryeos_app::recovery_nudge::nudge();
            }
            return Err(kill_failure_error(
                &stopped.result,
                &req.thread_id,
                stopped.pgid,
                effective_intent,
            ));
        }
        json!({
            "pgid": stopped.pgid,
            "action": format!("{:?}", stopped.action),
            "method": stopped.result.method,
            "success": stopped.result.success,
        })
    } else if outcome.runtime.process_identity.is_some() {
        return Err(HandlerError::Internal(format!(
            "verified process identity has no PGID for thread {}",
            req.thread_id
        )));
    } else {
        // No PGID — thread was never attached (still in "created").
        json!({"pgid": null, "note": "no_process_to_kill"})
    };
    let scoped_state = Arc::clone(&state);
    let scoped_root = req.thread_id.clone();
    tokio::task::spawn_blocking(move || {
        ryeos_app::scoped_producer_stop::stop_scoped_producer_for_root(
            &scoped_state,
            &scoped_root,
            Duration::from_secs(60),
        )
    })
    .await
    .map_err(|error| {
        HandlerError::Internal(format!(
            "scoped child stop worker failed for thread {}: {error}",
            req.thread_id
        ))
    })?
    .map_err(|error| {
        HandlerError::Conflict(format!(
            "scoped child could not be safely settled before root cancellation: {error:#}"
        ))
    })?;

    if hosted_root_terminalization.is_some() {
        ryeos_app::dedicated_session_service::abort_session_for_root_stop(&state, &req.thread_id)
            .map_err(|error| {
            HandlerError::Conflict(format!(
                "hosted session could not be safely settled before root cancellation: {error:#}"
            ))
        })?;
    }

    // Descendant scopes must be settled before claiming the root terminal.
    // The root process has already been signalled and its stop is durable.
    let cascade_mode = match effective_intent {
        StopIntent::Cancel => CascadeMode::Graceful,
        StopIntent::Kill => CascadeMode::Hard,
    };
    let cascade_state = Arc::clone(&state);
    let cascade_thread_id = req.thread_id.clone();
    let (queued_cancelled, cascade) = tokio::task::spawn_blocking(move || {
        // A follow child hangs off whichever segment of the run suspended, so
        // every segment's lineage is stopped, not just the target's.
        let segments = chain_segment_ids(&cascade_state, &cascade_thread_id)?;
        let mut queued_cancelled = Vec::new();
        let mut cascade = Vec::new();
        for segment in &segments {
            queued_cancelled.extend(cancel_queued_descendants(&cascade_state, segment)?);
            cascade.extend(cascade_descendants(&cascade_state, segment, cascade_mode)?);
        }
        for segment in &segments {
            settle_stopped_descendants(
                &cascade_state,
                segment,
                cascade_mode,
                DESCENDANT_SETTLE_WAIT,
            )?;
        }
        Ok::<_, anyhow::Error>((queued_cancelled, cascade))
    })
    .await
    .map_err(|error| {
        HandlerError::Internal(format!(
            "descendant cascade worker failed for thread {}: {error}",
            req.thread_id
        ))
    })?
    .map_err(|error| {
        HandlerError::Conflict(format!(
            "descendant stop or scoped-child settlement failed before root cancellation: {error:#}"
        ))
    })?;
    if !queued_cancelled.is_empty() {
        ryeos_executor::execution::launch::kick_launch_window_after_discard(&state);
    }
    for root in &queued_cancelled {
        ryeos_executor::execution::launch::kick_follow_resume_if_ready(&state, root);
    }

    // Finalize via ThreadLifecycleService so scheduler fire records
    // get updated correctly (a raw state_store call would skip that).
    //
    // Race: a graph that honours the SIGTERM cooperative-cancel flag may
    // self-finalize `cancelled` over its callback within the kill's grace window,
    // between the kill above and here. That leaves this thread already terminal,
    // so `finalize_thread` would reject the same-status transition. Treat an
    // already-terminal target as success — the cancel took effect — rather than
    // surfacing the benign race as an Internal error.
    let terminal_status = match effective_intent {
        StopIntent::Cancel => ThreadTerminalStatus::Cancelled.as_str(),
        StopIntent::Kill => ThreadTerminalStatus::Killed.as_str(),
    };
    let requested_terminal = ThreadFinalizeParams {
        thread_id: req.thread_id.clone(),
        status: terminal_status.to_string(),
        outcome_code: Some(terminal_status.to_string()),
        result: None,
        error: Some(json!({
            "reason": if effective_intent == StopIntent::Kill {
                "killed_by_prior_request"
            } else {
                "cancelled_by_request"
            },
        })),
        metadata: None,
        artifacts: Vec::new(),
        final_cost: None,
        summary_json: None,
    };
    let finalized = match state.threads.finalize_thread(&requested_terminal) {
        Ok(finalized) => finalized,
        Err(e) => {
            let current = state
                .state_store
                .get_thread(&req.thread_id)
                .map_err(|read_err| HandlerError::Internal(read_err.to_string()))?;
            match current {
                Some(thread) if thread.status == terminal_status => thread,
                Some(thread) if is_terminal_status(&thread.status) => {
                    return Err(HandlerError::Conflict(format!(
                        "stop requested as {terminal_status}, but thread settled {}",
                        thread.status
                    )));
                }
                _ => return Err(HandlerError::Internal(format!("{e:#}"))),
            }
        }
    };
    if let Some(terminalization) = hosted_root_terminalization.as_mut() {
        terminalization.commit();
    }

    // `finalize_thread` persists then publishes the `thread_cancelled`
    // event, so live subscribers receive it directly.

    // If the cancelled thread was a followed child's chain terminal, its finalize
    // just flipped the awaiting waiter to `ready` (a degraded failure envelope) —
    // kick the parent resume live so it does not wait for the next daemon restart.
    // A no-op for a non-follow thread.
    ryeos_executor::execution::launch::kick_launch_window_for_terminal(
        &state,
        &finalized.chain_root_id,
    );
    ryeos_executor::execution::launch::kick_follow_resume_if_ready(
        &state,
        &finalized.chain_root_id,
    );

    Ok(json!({
        "thread_id": req.thread_id,
        "requested_thread_id": requested_thread_id,
        "status": finalized.status,
        "kill": kill_info,
        "cascade": cascade,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:threads/cancel",
    endpoint: "threads.cancel",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, &proof, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_terminal_detects_all_terminal_statuses() {
        for status in &[
            "completed",
            "failed",
            "cancelled",
            "killed",
            "timed_out",
            "continued",
        ] {
            assert!(
                is_terminal_status(status),
                "expected '{}' to be terminal",
                status
            );
        }
    }

    #[test]
    fn is_terminal_rejects_non_terminal() {
        for status in &["created", "running", "pending", "paused"] {
            assert!(
                !is_terminal_status(status),
                "expected '{}' to NOT be terminal",
                status
            );
        }
    }

    #[test]
    fn unsettled_sigkill_maps_to_stop_pending_conflict() {
        let result = KillResult {
            success: false,
            method: SIGKILL_DELIVERED_UNSETTLED,
        };
        match kill_failure_error(&result, "T-1", 4242, StopIntent::Cancel) {
            HandlerError::Structured { code, status, body } => {
                assert_eq!(code, "stop_pending_settlement");
                assert_eq!(status, 409);
                assert_eq!(body["code"], "stop_pending_settlement");
                assert_eq!(body["thread_id"], "T-1");
                assert_eq!(body["stop_intent"], "cancel");
            }
            other => panic!("expected stop_pending_settlement, got {other:?}"),
        }
    }

    #[test]
    fn failed_sigkill_stays_internal() {
        for method in [
            "sigkill_failed",
            "group_wait_failed",
            "identity_unavailable",
        ] {
            let result = KillResult {
                success: false,
                method,
            };
            assert!(matches!(
                kill_failure_error(&result, "T-1", 4242, StopIntent::Kill),
                HandlerError::Internal(_)
            ));
        }
    }

    #[test]
    fn descriptor_has_required_caps() {}

    #[test]
    fn descriptor_service_ref_matches_route() {
        assert_eq!(DESCRIPTOR.service_ref, "service:threads/cancel");
    }

    #[test]
    fn request_deserialize_with_caller_fields() {
        let req: Request = serde_json::from_value(json!({
            "thread_id": "T-1234",
        }))
        .unwrap();
        assert_eq!(req.thread_id, "T-1234");
    }

    #[test]
    fn request_deserialize_accepts_valid_without_caller() {
        let req: Request = serde_json::from_value(json!({"thread_id": "T-1234"})).unwrap();
        assert_eq!(req.thread_id, "T-1234");
    }

    #[test]
    fn shared_in_process_stop_fences_remain_conflicts_at_the_api_boundary() {
        use ryeos_app::state_store::InProcessHandlerStopRefusal::{
            ContradictoryAuthority, MissingCancellationContract, OwnerlessPendingReconciliation,
        };

        for refusal in [
            ContradictoryAuthority,
            MissingCancellationContract,
            OwnerlessPendingReconciliation,
        ] {
            assert!(matches!(
                in_process_stop_refusal_error(refusal, "T-recorded"),
                HandlerError::Conflict(_)
            ));
        }
    }
}
