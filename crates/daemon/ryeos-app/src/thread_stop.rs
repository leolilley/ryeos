//! The one stop of a thread, shared by every route that stops one: the
//! caller's cancel or kill, a command submitted to the thread, a cascade to a
//! descendant, the end of a parent session and a node action such as a grant
//! revocation. Each route keeps its own authorization and decides before
//! calling here that the stop may happen; this records the request and stops
//! the thread's process, and decides nothing about who may stop.

use crate::handler_error::{HandlerError, typed_refusal};
use crate::process::{KillResult, ShutdownAction, kill_by_action};
use crate::state::AppState;
use crate::state_store::{RuntimeInfo, STOP_KILL_NO_PROCESS, StopIntent, StopRequest};

/// The stable code of a stop reason the node refuses: too long, empty, holding
/// a control character, or holding a value the node keeps secret.
pub const STOP_REASON_REFUSED: &str = "stop_reason_refused";

/// What one stop did.
pub struct StopOutcome {
    /// The thread's runtime row after the stop was merged: the effective
    /// intent and the identity attached before the stop closed attachment.
    pub runtime: RuntimeInfo,
    /// The intent in force after this request (a kill dominates a cancel).
    pub effective_intent: StopIntent,
    /// The process kill, when an identity with a process group was attached.
    pub kill: Option<ProcessStop>,
}

/// One process kill a stop carried out.
pub struct ProcessStop {
    pub pgid: i64,
    pub action: ShutdownAction,
    pub result: KillResult,
}

/// The reason a caller gave, admitted: bounded, without control characters
/// and holding no value the node keeps in its secret store. The reason is
/// free text in the thread's history and is served under the same floor as
/// every event payload; this refuses one that would carry a node secret into
/// that history at all.
pub fn admit_stop_reason(
    state: &AppState,
    reason: Option<String>,
) -> Result<Option<String>, HandlerError> {
    let Some(reason) = reason else {
        return Ok(None);
    };
    let probe = StopRequest::new(
        StopIntent::Cancel,
        crate::state_store::StopRequestOrigin::Explicit,
        crate::state_store::StopRequester::Node("reason-check".to_owned()),
    )
    .with_reason(Some(reason.clone()));
    if let Err(error) = probe.validate() {
        return Err(typed_refusal(
            STOP_REASON_REFUSED,
            400,
            format!("{error:#}"),
        ));
    }
    let floor = crate::secret_floor::SecretFloor::for_node(state)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    if floor.carries_secret(&serde_json::Value::String(reason.clone())) {
        return Err(typed_refusal(
            STOP_REASON_REFUSED,
            400,
            "the stop reason holds a value the node keeps secret",
        ));
    }
    Ok(Some(reason))
}

/// Record the stop and stop the thread's process: the request (and, on the
/// first stop, the fence) is recorded as the thread's own facts, then the
/// attached process, if any, is stopped per the effective intent. How the
/// process stopped is kept for the thread's termination fact. Blocking: a
/// graceful stop waits out the launch's grace.
pub fn stop_thread(
    state: &AppState,
    thread_id: &str,
    request: &StopRequest,
) -> anyhow::Result<StopOutcome> {
    let (runtime, facts) = state
        .state_store
        .request_thread_stop_recorded(thread_id, request)?;
    state.event_streams.publish_ordered(&facts);
    let effective_intent = runtime.stop_intent.ok_or_else(|| {
        anyhow::anyhow!("durable stop request for {thread_id} returned no effective intent")
    })?;
    let Some(identity) = runtime.process_identity.as_ref() else {
        record_kill_method(state, thread_id, STOP_KILL_NO_PROCESS);
        return Ok(StopOutcome {
            runtime,
            effective_intent,
            kill: None,
        });
    };
    let Some(pgid) = runtime.pgid.filter(|pgid| *pgid > 0) else {
        return Ok(StopOutcome {
            runtime,
            effective_intent,
            kill: None,
        });
    };
    let mode = match effective_intent {
        StopIntent::Kill => crate::cascade::CascadeMode::Hard,
        StopIntent::Cancel => crate::cascade::CascadeMode::Graceful,
    };
    let action = crate::cascade::stop_action(
        mode,
        runtime
            .launch_metadata
            .as_ref()
            .and_then(|metadata| metadata.cancellation_mode),
    );
    state.state_store.mark_stop_kill_in_flight(thread_id)?;
    let identity = identity.clone();
    let result = kill_by_action(&identity, action);
    record_kill_method(state, thread_id, result.method);
    Ok(StopOutcome {
        runtime,
        effective_intent,
        kill: Some(ProcessStop {
            pgid,
            action,
            result,
        }),
    })
}

/// Keep how the stop went for the thread's termination fact, and publish that
/// fact when the thread already ended. The stop itself has happened: a failure
/// to record it is logged and never turns a carried-out stop into an error.
fn record_kill_method(state: &AppState, thread_id: &str, method: &str) {
    match state.state_store.record_stop_kill_method(thread_id, method) {
        Ok(terminated) => state.event_streams.publish_ordered(&terminated),
        Err(error) => tracing::warn!(
            thread_id,
            method,
            error = %format!("{error:#}"),
            "failed to record how a stopped thread's process was stopped"
        ),
    }
}

/// A persistent-session request of `thread_id` ended with `error`. When that
/// error is the worker's answer to a cancellation frame, record that the
/// thread's stop was seen (`thread_stop_acknowledged {source: session_cancel}`).
/// The store writes it only inside the thread's stop window, so a cancel that
/// was not a stop records nothing. A failure to record is logged.
pub fn record_session_cancel_answer(
    store: &crate::state_store::StateStore,
    thread_id: &str,
    error: &anyhow::Error,
) -> Vec<crate::state_store::PersistedEventRecord> {
    if !crate::persistent_session::is_cancel_answer(error) {
        return Vec::new();
    }
    match store.acknowledge_thread_stop(thread_id, crate::state_store::StopAckSource::SessionCancel)
    {
        Ok(facts) => facts,
        Err(record_error) => {
            tracing::warn!(
                thread_id,
                error = %format!("{record_error:#}"),
                "failed to record a session's answer to a stop"
            );
            Vec::new()
        }
    }
}
