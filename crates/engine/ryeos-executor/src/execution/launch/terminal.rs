use serde_json::{Value, json};

use super::RuntimeResult;
use ryeos_app::state_store::ThreadTerminalAuthority;
use ryeos_app::thread_lifecycle::ThreadFinalizeParams;
use ryeos_runtime::envelope::{RuntimeResultStatus, decode_managed_runtime_terminal_envelope};
use ryeos_state::objects::ThreadStatus;

/// How the runtime process ended, as the daemon reaped it. A signal death has
/// `exit_code` -1 and the signal in `signal`, so a crash, a kill and a plain
/// non-zero exit stay distinguishable in the failure record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RuntimeExit {
    pub exit_code: i32,
    pub signal: Option<i32>,
}

pub(super) struct FallbackFinalization {
    pub params: ThreadFinalizeParams,
    pub managed_envelope: Value,
    /// Canonical response payload matching the terminal authority persisted by
    /// this fallback. This may differ from subprocess stdout when daemon intent
    /// (for example an operator kill) determines the authoritative status.
    pub runtime_result: RuntimeResult,
}

pub(super) fn is_thread_terminal_status(status: &str) -> bool {
    ThreadStatus::from_str_lossy(status).is_some_and(|status| status.is_terminal())
}

pub(super) fn runtime_terminal_status(status: RuntimeResultStatus) -> ThreadStatus {
    match status {
        RuntimeResultStatus::Completed => ThreadStatus::Completed,
        RuntimeResultStatus::Failed => ThreadStatus::Failed,
        RuntimeResultStatus::Cancelled => ThreadStatus::Cancelled,
        RuntimeResultStatus::Continued => ThreadStatus::Continued,
        RuntimeResultStatus::Killed => ThreadStatus::Killed,
        RuntimeResultStatus::TimedOut => ThreadStatus::TimedOut,
    }
}

fn runtime_result_status(status: ThreadStatus) -> RuntimeResultStatus {
    match status {
        ThreadStatus::Completed => RuntimeResultStatus::Completed,
        ThreadStatus::Failed => RuntimeResultStatus::Failed,
        ThreadStatus::Cancelled => RuntimeResultStatus::Cancelled,
        ThreadStatus::Continued => RuntimeResultStatus::Continued,
        ThreadStatus::Killed => RuntimeResultStatus::Killed,
        ThreadStatus::TimedOut => RuntimeResultStatus::TimedOut,
        ThreadStatus::Created | ThreadStatus::Running => {
            unreachable!("terminal authority requires a terminal status")
        }
    }
}

/// Verify subprocess stdout against the CAS terminal snapshot written by an
/// earlier runtime callback. The callback is the only terminal authority; a
/// contradictory process result is rejected loudly instead of being returned
/// as a second, incompatible outcome.
pub(super) fn reconcile_callback_finalization(
    authority: &ThreadTerminalAuthority,
    runtime_result: &RuntimeResult,
) -> anyhow::Result<()> {
    let stdout_status = runtime_terminal_status(runtime_result.status);
    if authority.status != stdout_status {
        anyhow::bail!(
            "runtime stdout status `{stdout_status}` contradicts callback-authoritative terminal status `{}`",
            authority.status
        );
    }

    let raw_envelope = authority.managed_envelope.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "callback-authoritative terminal snapshot is missing its managed runtime envelope"
        )
    })?;
    let envelope = decode_managed_runtime_terminal_envelope(raw_envelope).map_err(|error| {
        anyhow::anyhow!("callback-authoritative managed runtime envelope is malformed: {error}")
    })?;
    if envelope.child_thread_id != runtime_result.thread_id {
        anyhow::bail!(
            "callback-authoritative managed runtime envelope child_thread_id `{}` contradicts runtime stdout thread_id `{}`",
            envelope.child_thread_id,
            runtime_result.thread_id
        );
    }
    if runtime_terminal_status(envelope.status) != authority.status {
        anyhow::bail!(
            "callback-authoritative managed runtime envelope contradicts its terminal status"
        );
    }
    if envelope.success != runtime_result.success
        || envelope.status != runtime_result.status
        || envelope.result != runtime_result.result.clone().unwrap_or(Value::Null)
        || envelope.outputs != runtime_result.outputs
        || envelope.warnings != runtime_result.warnings
    {
        anyhow::bail!(
            "runtime stdout payload contradicts callback-authoritative managed runtime envelope"
        );
    }

    // The callback and stdout now carry the same kind-defined result layer. The
    // signed managed envelope is therefore authoritative for every externally
    // visible payload field, while the snapshot's typed cost remains an
    // independent settlement cross-check.
    match (
        authority.final_cost.as_ref(),
        envelope.cost.as_ref(),
        runtime_result.cost.as_ref(),
    ) {
        (None, None, None) => {}
        (Some(authority_cost), Some(envelope_cost), Some(runtime_cost))
            if authority_cost.turns == 0
                && authority_cost.input_tokens == runtime_cost.input_tokens
                && authority_cost.output_tokens == runtime_cost.output_tokens
                && authority_cost.spend == runtime_cost.total_usd
                && authority_cost.provider.is_none()
                && authority_cost.basis == runtime_cost.basis
                && authority_cost.usage_status == runtime_cost.usage_status
                && authority_cost.metadata.is_none()
                && envelope_cost.input_tokens == runtime_cost.input_tokens
                && envelope_cost.output_tokens == runtime_cost.output_tokens
                && envelope_cost.total_usd == runtime_cost.total_usd
                && envelope_cost.basis == runtime_cost.basis
                && envelope_cost.usage_status == runtime_cost.usage_status => {}
        _ => anyhow::bail!("runtime stdout cost contradicts callback-authoritative terminal cost"),
    }

    Ok(())
}

/// Resolve a terminal snapshot that won the settlement race while the
/// subprocess was still running. Runtime callbacks carry a managed envelope
/// and must exactly match stdout. Operator cancellation, daemon reconciliation,
/// and other external settlements intentionally have no runtime envelope; in
/// that case the signed snapshot supersedes stdout and is returned canonically.
pub(super) fn reconcile_terminal_finalization(
    authority: &ThreadTerminalAuthority,
    runtime_result: &RuntimeResult,
) -> anyhow::Result<RuntimeResult> {
    // The daemon failed this run `head_advance_not_applied` over the
    // runtime's own report. The signed terminal and its rebuilt envelope
    // supersede stdout, which still carries the runtime's claim.
    if let (Some(raw_envelope), true) = (
        authority.managed_envelope.as_ref(),
        is_head_advance_not_applied(authority),
    ) {
        let envelope = decode_managed_runtime_terminal_envelope(raw_envelope).map_err(|error| {
            anyhow::anyhow!("head-advance terminal managed envelope is malformed: {error}")
        })?;
        if runtime_terminal_status(envelope.status) != authority.status
            || envelope.child_thread_id != runtime_result.thread_id
        {
            anyhow::bail!("head-advance terminal managed envelope contradicts its terminal");
        }
        return Ok(RuntimeResult {
            success: envelope.success,
            status: envelope.status,
            thread_id: runtime_result.thread_id.clone(),
            result: Some(envelope.result),
            outputs: envelope.outputs,
            cost: envelope.cost,
            warnings: envelope.warnings,
        });
    }
    if authority.managed_envelope.is_some() {
        reconcile_callback_finalization(authority, runtime_result)?;
        return Ok(runtime_result.clone());
    }

    let status = runtime_result_status(authority.status);
    let cost = authority
        .final_cost
        .as_ref()
        .map(ryeos_engine::contracts::FinalCost::to_runtime);
    if let Some(cost) = &cost {
        cost.validate().map_err(|error| {
            anyhow::anyhow!("external terminal authority has invalid cost: {error}")
        })?;
    }

    Ok(RuntimeResult {
        success: status.is_success(),
        status,
        thread_id: runtime_result.thread_id.clone(),
        result: authority.result.clone().or_else(|| authority.error.clone()),
        outputs: Value::Null,
        cost,
        warnings: Vec::new(),
    })
}

fn is_head_advance_not_applied(authority: &ThreadTerminalAuthority) -> bool {
    authority.status == ThreadStatus::Failed
        && authority
            .error
            .as_ref()
            .and_then(|error| error.get("code"))
            .and_then(Value::as_str)
            == Some(crate::execution::HEAD_ADVANCE_NOT_APPLIED)
}

/// Finalization of a managed runtime that exited without a callback and
/// whose fold-back HEAD advance was refused before any write: `failed` with
/// outcome `head_advance_not_applied` and the retained-generation payload,
/// the same terminal the callback lane commits.
pub(super) fn head_advance_not_applied_finalization(
    thread_id: &str,
    runtime_result: &RuntimeResult,
    not_applied: &crate::execution::HeadAdvanceNotApplied,
) -> FallbackFinalization {
    let mut error = not_applied.error_payload();
    error
        .as_object_mut()
        .expect("head-advance payload is an object")
        .insert(
            "reported_status".into(),
            json!(runtime_terminal_status(runtime_result.status).as_str()),
        );
    let final_cost = runtime_result
        .cost
        .as_ref()
        .map(|cost| ryeos_engine::contracts::FinalCost::from_runtime(cost, 0, None, None));
    let raw_cost = runtime_result.cost.as_ref().map(|cost| {
        serde_json::to_value(cost)
            .expect("validated runtime cost must serialize for head-advance settlement")
    });
    let managed_envelope = ryeos_app::thread_lifecycle::managed_runtime_envelope(
        thread_id,
        ThreadStatus::Failed.as_str(),
        None,
        Some(&error),
        raw_cost.as_ref(),
        &Value::Null,
        &runtime_result.warnings,
    );
    let mut canonical = runtime_result.clone();
    canonical.status = RuntimeResultStatus::Failed;
    canonical.success = false;
    canonical.result = Some(error.clone());
    canonical.outputs = Value::Null;
    FallbackFinalization {
        params: ThreadFinalizeParams {
            thread_id: thread_id.to_string(),
            status: ThreadStatus::Failed.as_str().to_string(),
            outcome_code: Some(crate::execution::HEAD_ADVANCE_NOT_APPLIED.to_string()),
            result: None,
            error: Some(error),
            metadata: None,
            artifacts: Vec::new(),
            final_cost,
            summary_json: None,
        },
        managed_envelope,
        runtime_result: canonical,
    }
}

/// Materialize the canonical DB finalization and complete managed terminal
/// envelope when a runtime exits without finalizing itself through its
/// callback.
/// The thread status a stopped runtime settles under once its result is
/// final. A replacement result built from the canonical session projection
/// is the authority over the runtime's stdout in both directions: a declared
/// worker failure value fails the thread even when stdout said completed, and
/// a completed projection completes it even when stdout said failed. An
/// operator stop (`Killed`, `Cancelled`) still settles as that stop.
pub(super) fn settled_terminal_status(
    current: ThreadStatus,
    runtime_result: &RuntimeResult,
) -> ThreadStatus {
    if matches!(current, ThreadStatus::Killed | ThreadStatus::Cancelled) {
        current
    } else {
        runtime_terminal_status(runtime_result.status)
    }
}

pub(super) fn fallback_finalization(
    thread_id: &str,
    runtime_result: &RuntimeResult,
    terminal_status: ThreadStatus,
) -> FallbackFinalization {
    fallback_finalization_with_exit(thread_id, runtime_result, terminal_status, None)
}

/// `fallback_finalization` that also records how the runtime process ended in
/// the failure object (`exit_code`, and `signal` when a signal ended it).
pub(super) fn fallback_finalization_with_exit(
    thread_id: &str,
    runtime_result: &RuntimeResult,
    terminal_status: ThreadStatus,
    exit: Option<RuntimeExit>,
) -> FallbackFinalization {
    let subprocess_status = runtime_result.status;
    let subprocess_result = runtime_result.result.clone();
    let mut runtime_result = runtime_result.clone();
    runtime_result.status = runtime_result_status(terminal_status);
    runtime_result.success = runtime_result.status.is_success();
    let terminal_error = if terminal_status == ThreadStatus::Completed {
        None
    } else {
        let mut error = json!({
            "reason": "runtime_exited_without_callback_finalization",
            "runtime_status": subprocess_status,
            "result": subprocess_result.clone(),
        });
        if let Some(exit) = exit {
            error["exit_code"] = json!(exit.exit_code);
            if let Some(signal) = exit.signal {
                error["signal"] = json!(signal);
            }
        }
        Some(error)
    };
    // The managed envelope uses result-first, then terminal error. Return that
    // same canonical payload to the caller even when stdout supplied no result.
    runtime_result.result = subprocess_result.clone().or_else(|| terminal_error.clone());
    let final_cost = runtime_result
        .cost
        .as_ref()
        .map(|cost| ryeos_engine::contracts::FinalCost::from_runtime(cost, 0, None, None));
    let raw_cost = runtime_result.cost.as_ref().map(|cost| {
        serde_json::to_value(cost)
            .expect("validated runtime cost must serialize for fallback settlement")
    });
    let managed_envelope = ryeos_app::thread_lifecycle::managed_runtime_envelope(
        thread_id,
        terminal_status.as_str(),
        runtime_result.result.as_ref(),
        terminal_error.as_ref(),
        raw_cost.as_ref(),
        &runtime_result.outputs,
        &runtime_result.warnings,
    );
    let outcome_code = if terminal_status == ThreadStatus::Completed {
        "success"
    } else {
        terminal_status.as_str()
    };

    FallbackFinalization {
        params: ThreadFinalizeParams {
            thread_id: thread_id.to_string(),
            status: terminal_status.as_str().to_string(),
            outcome_code: Some(outcome_code.to_string()),
            result: subprocess_result,
            error: terminal_error,
            metadata: None,
            artifacts: Vec::new(),
            final_cost,
            summary_json: None,
        },
        managed_envelope,
        runtime_result,
    }
}

/// The terminal of a runtime the process runner ended at its thread's
/// effective end without a recorded `finalize_thread`: `timed_out` with the
/// typed deadline result, not the generic fallback's failure object.
pub(super) fn deadline_ended_finalization(
    thread_id: &str,
    runtime_result: &RuntimeResult,
    end_at_ms: i64,
    stopped_at_ms: i64,
    exit: Option<RuntimeExit>,
    snapshot_in_progress: bool,
) -> FallbackFinalization {
    let mut result = ryeos_app::run_deadline::ended_at_deadline_result(
        end_at_ms,
        stopped_at_ms,
        exit.map_or(-1, |exit| exit.exit_code),
        exit.and_then(|exit| exit.signal),
    );
    if snapshot_in_progress {
        ryeos_app::run_deadline::mark_snapshot_in_progress(&mut result);
    }
    let mut runtime_result = runtime_result.clone();
    runtime_result.status = RuntimeResultStatus::TimedOut;
    runtime_result.success = false;
    runtime_result.result = Some(result.clone());
    let final_cost = runtime_result
        .cost
        .as_ref()
        .map(|cost| ryeos_engine::contracts::FinalCost::from_runtime(cost, 0, None, None));
    let raw_cost = runtime_result.cost.as_ref().map(|cost| {
        serde_json::to_value(cost)
            .expect("validated runtime cost must serialize for deadline settlement")
    });
    let managed_envelope = ryeos_app::thread_lifecycle::managed_runtime_envelope(
        thread_id,
        ThreadStatus::TimedOut.as_str(),
        Some(&result),
        None,
        raw_cost.as_ref(),
        &runtime_result.outputs,
        &runtime_result.warnings,
    );
    FallbackFinalization {
        params: ThreadFinalizeParams {
            thread_id: thread_id.to_string(),
            status: ThreadStatus::TimedOut.as_str().to_string(),
            outcome_code: Some(ryeos_app::run_deadline::DEADLINE_OUTCOME.to_string()),
            result: Some(result),
            error: None,
            metadata: None,
            artifacts: Vec::new(),
            final_cost,
            summary_json: None,
        },
        managed_envelope,
        runtime_result,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_deadline_result_names_a_snapshot_write_that_outlasts_the_run() {
        let runtime = RuntimeResult {
            success: false,
            status: RuntimeResultStatus::TimedOut,
            thread_id: String::new(),
            result: None,
            outputs: Value::Null,
            cost: None,
            warnings: Vec::new(),
        };
        let settled = deadline_ended_finalization("T-snap", &runtime, 1_000, 1_200, None, true);
        let result = settled.params.result.expect("a structured result");
        assert_eq!(result["outcome"], "deadline");
        assert_eq!(
            result["snapshot_in_progress"]["code"],
            "snapshot_in_progress"
        );
        assert!(
            result["snapshot_in_progress"]["how_to_read"]
                .as_str()
                .is_some_and(|text| text.contains("ryeos snapshot status"))
        );
        let plain = deadline_ended_finalization("T-snap", &runtime, 1_000, 1_200, None, false);
        assert!(
            plain
                .params
                .result
                .unwrap()
                .get("snapshot_in_progress")
                .is_none()
        );
    }

    #[test]
    fn a_runtime_ended_at_its_deadline_settles_with_the_typed_deadline_result() {
        let runtime = RuntimeResult {
            success: false,
            status: RuntimeResultStatus::TimedOut,
            thread_id: String::new(),
            result: Some(json!("noisy runtime log")),
            outputs: Value::Null,
            cost: None,
            warnings: Vec::new(),
        };
        let settled = deadline_ended_finalization(
            "T-ended",
            &runtime,
            1_000,
            1_200,
            Some(RuntimeExit {
                exit_code: -1,
                signal: Some(9),
            }),
            false,
        );
        assert_eq!(settled.params.status, "timed_out");
        assert_eq!(settled.params.outcome_code.as_deref(), Some("deadline"));
        assert!(settled.params.error.is_none());
        let result = settled.params.result.expect("a structured result");
        assert_eq!(result["outcome"], "deadline");
        assert_eq!(result["phase"], "ended_at_deadline");
        assert_eq!(result["deadline_at_ms"], 1_000);
        assert_eq!(result["stopped_at_ms"], 1_200);
        assert_eq!(result["signal"], 9);
        assert_eq!(settled.runtime_result.status, RuntimeResultStatus::TimedOut);
        assert_eq!(settled.runtime_result.result.as_ref(), Some(&result));
        assert!(
            !settled
                .runtime_result
                .result
                .unwrap()
                .to_string()
                .contains("noisy runtime log"),
            "the runtime's log is not the result"
        );
    }

    #[test]
    fn a_silent_runtime_death_records_its_exit_code_and_signal() {
        let runtime = RuntimeResult {
            success: false,
            status: RuntimeResultStatus::Failed,
            thread_id: String::new(),
            result: Some(json!("")),
            outputs: Value::Null,
            cost: None,
            warnings: Vec::new(),
        };
        let signalled = fallback_finalization_with_exit(
            "T-died",
            &runtime,
            ThreadStatus::Failed,
            Some(RuntimeExit {
                exit_code: -1,
                signal: Some(9),
            }),
        );
        let error = signalled.params.error.expect("failure object");
        assert_eq!(
            error["reason"],
            "runtime_exited_without_callback_finalization"
        );
        assert_eq!(error["exit_code"], -1);
        assert_eq!(error["signal"], 9);
        assert_eq!(error["result"], json!(""), "the result shape is unchanged");

        let exited = fallback_finalization_with_exit(
            "T-died",
            &runtime,
            ThreadStatus::Failed,
            Some(RuntimeExit {
                exit_code: 3,
                signal: None,
            }),
        );
        let error = exited.params.error.expect("failure object");
        assert_eq!(error["exit_code"], 3);
        assert!(error.get("signal").is_none(), "{error}");

        let unknown = fallback_finalization("T-died", &runtime, ThreadStatus::Failed);
        let error = unknown.params.error.expect("failure object");
        assert!(error.get("exit_code").is_none(), "{error}");
    }

    use super::super::{BuildAndLaunchError, retained_launch_failure};
    use super::*;

    /// The canonical projection of a session whose worker reported its
    /// profile's `crashed` failure value: the session ended normally, the
    /// result-status declaration named the outcome `worker_failure`.
    fn crashed_worker_projection() -> RuntimeResult {
        ryeos_runtime::envelope::dedicated_session_terminal_result(
            "T-crashed".to_string(),
            json!({
                "state": "terminal",
                "terminal_reason": "completed",
                "outcome_kind": "worker_failure",
                "worker_result": {
                    "status": "crashed",
                    "result": {"text": "stub: claude code crashed"},
                },
            }),
        )
    }

    #[test]
    fn a_worker_failure_projection_settles_the_thread_failed_over_a_completed_stdout() {
        let projection = crashed_worker_projection();
        assert_eq!(projection.status, RuntimeResultStatus::Failed);
        // The runtime's own stdout had said completed.
        let status = settled_terminal_status(ThreadStatus::Completed, &projection);
        assert_eq!(status, ThreadStatus::Failed);
        let fallback = fallback_finalization("T-crashed", &projection, status);
        assert_eq!(fallback.params.status, "failed");
        assert_eq!(fallback.params.outcome_code.as_deref(), Some("failed"));
        assert!(!fallback.runtime_result.success);
        // The partial result stays attached for the graph's on_error reader.
        assert_eq!(
            fallback.params.result.as_ref().unwrap()["session"]["outcome_kind"],
            json!("worker_failure")
        );
    }

    #[test]
    fn an_operator_stop_keeps_precedence_over_the_projection() {
        let projection = crashed_worker_projection();
        for stop in [ThreadStatus::Killed, ThreadStatus::Cancelled] {
            assert_eq!(settled_terminal_status(stop, &projection), stop);
        }
        let completed = runtime_result(RuntimeResultStatus::Completed);
        assert_eq!(
            settled_terminal_status(ThreadStatus::Failed, &completed),
            ThreadStatus::Completed
        );
    }

    fn runtime_result(status: RuntimeResultStatus) -> RuntimeResult {
        RuntimeResult {
            success: status.is_success(),
            status,
            thread_id: "T-runtime-thread".to_string(),
            result: Some(json!("payload")),
            outputs: json!({"answer": 42}),
            cost: None,
            warnings: vec!["warning".to_string()],
        }
    }

    fn not_applied() -> crate::execution::HeadAdvanceNotApplied {
        crate::execution::HeadAdvanceNotApplied {
            refusal: ryeos_state::refs::ProjectHeadAdvanceRefusal::Conflict {
                expected: "b".repeat(64),
                observed: Some("e".repeat(64)),
            },
            expected_head: "b".repeat(64),
            retained: ryeos_state::objects::WorkspaceGenerationPair {
                snapshot_hash: "c".repeat(64),
                output_capture_hash: None,
            },
        }
    }

    #[test]
    fn stopped_lane_head_advance_refusal_fails_with_a_failure_envelope() {
        let reported = runtime_result(RuntimeResultStatus::Completed);
        let finalization =
            head_advance_not_applied_finalization("T-runtime-thread", &reported, &not_applied());
        assert_eq!(finalization.params.status, "failed");
        assert_eq!(
            finalization.params.outcome_code.as_deref(),
            Some(crate::execution::HEAD_ADVANCE_NOT_APPLIED)
        );
        assert!(finalization.params.result.is_none());
        let error = finalization.params.error.clone().unwrap();
        assert_eq!(error["retained_snapshot_hash"], "c".repeat(64));
        assert_eq!(error["reported_status"], "completed");
        let envelope =
            decode_managed_runtime_terminal_envelope(&finalization.managed_envelope).unwrap();
        assert!(!envelope.success, "a following parent sees a failure");
        assert_eq!(envelope.status, RuntimeResultStatus::Failed);
        assert_eq!(envelope.result, error);
        assert!(!finalization.runtime_result.success);
        assert_eq!(
            finalization.runtime_result.status,
            RuntimeResultStatus::Failed
        );
    }

    #[test]
    fn a_head_advance_terminal_supersedes_the_runtime_success_on_stdout() {
        let finalization = head_advance_not_applied_finalization(
            "T-runtime-thread",
            &runtime_result(RuntimeResultStatus::Completed),
            &not_applied(),
        );
        let authority = ThreadTerminalAuthority {
            status: ThreadStatus::Failed,
            result: None,
            error: finalization.params.error.clone(),
            final_cost: None,
            managed_envelope: Some(finalization.managed_envelope.clone()),
        };
        let reconciled = reconcile_terminal_finalization(
            &authority,
            &runtime_result(RuntimeResultStatus::Completed),
        )
        .expect("the daemon's head-advance terminal is authoritative");
        assert_eq!(reconciled.status, RuntimeResultStatus::Failed);
        assert!(!reconciled.success);
    }

    fn authority(status: ThreadStatus) -> ThreadTerminalAuthority {
        let result = runtime_result(RuntimeResultStatus::from(match status {
            ThreadStatus::Completed => ryeos_engine::contracts::ThreadTerminalStatus::Completed,
            ThreadStatus::Failed => ryeos_engine::contracts::ThreadTerminalStatus::Failed,
            ThreadStatus::Cancelled => ryeos_engine::contracts::ThreadTerminalStatus::Cancelled,
            ThreadStatus::Continued => ryeos_engine::contracts::ThreadTerminalStatus::Continued,
            ThreadStatus::Killed => ryeos_engine::contracts::ThreadTerminalStatus::Killed,
            ThreadStatus::TimedOut => {
                return ThreadTerminalAuthority {
                    status,
                    result: Some(json!("payload")),
                    error: None,
                    final_cost: None,
                    managed_envelope: Some(json!({
                        "success": false,
                        "child_thread_id": "T-runtime-thread",
                        "status": "timed_out",
                        "result": "payload",
                        "outputs": {"answer": 42},
                        "cost": null,
                        "warnings": ["warning"]
                    })),
                };
            }
            ThreadStatus::Created | ThreadStatus::Running => {
                panic!("authority helper requires terminal status")
            }
        }));
        ThreadTerminalAuthority {
            status,
            result: Some(json!("payload")),
            error: None,
            final_cost: None,
            managed_envelope: Some(json!({
                "success": result.success,
                "child_thread_id": "T-runtime-thread",
                "status": result.status,
                "result": result.result,
                "outputs": result.outputs,
                "cost": result.cost,
                "warnings": result.warnings,
            })),
        }
    }

    #[test]
    fn runtime_terminal_status_maps_every_closed_variant() {
        let cases = [
            (RuntimeResultStatus::Completed, ThreadStatus::Completed),
            (RuntimeResultStatus::Failed, ThreadStatus::Failed),
            (RuntimeResultStatus::Cancelled, ThreadStatus::Cancelled),
            (RuntimeResultStatus::Continued, ThreadStatus::Continued),
            (RuntimeResultStatus::Killed, ThreadStatus::Killed),
            (RuntimeResultStatus::TimedOut, ThreadStatus::TimedOut),
        ];

        for (runtime_status, thread_status) in cases {
            assert_eq!(runtime_terminal_status(runtime_status), thread_status);
        }
    }

    #[test]
    fn runtime_terminal_status_detection_rejects_running_states() {
        assert!(is_thread_terminal_status("completed"));
        assert!(is_thread_terminal_status("failed"));
        assert!(is_thread_terminal_status("timed_out"));
        assert!(!is_thread_terminal_status("created"));
        assert!(!is_thread_terminal_status("running"));
    }

    #[test]
    fn external_terminal_authority_supersedes_subprocess_stdout() {
        let authority = ThreadTerminalAuthority {
            status: ThreadStatus::Cancelled,
            result: None,
            error: Some(json!({"reason": "operator_cancelled"})),
            final_cost: None,
            managed_envelope: None,
        };
        let stdout = runtime_result(RuntimeResultStatus::Completed);

        let reconciled = reconcile_terminal_finalization(&authority, &stdout).unwrap();

        assert_eq!(reconciled.status, RuntimeResultStatus::Cancelled);
        assert!(!reconciled.success);
        assert_eq!(
            reconciled.result,
            Some(json!({"reason": "operator_cancelled"}))
        );
        assert_eq!(reconciled.outputs, Value::Null);
        assert!(reconciled.warnings.is_empty());
    }

    #[test]
    fn completed_fallback_has_success_outcome_and_no_error() {
        let fallback = fallback_finalization(
            "thread-1",
            &runtime_result(RuntimeResultStatus::Completed),
            ThreadStatus::Completed,
        );

        assert_eq!(fallback.params.status, "completed");
        assert_eq!(fallback.params.outcome_code.as_deref(), Some("success"));
        assert_eq!(fallback.params.error, None);
        assert_eq!(fallback.managed_envelope["success"], true);
        assert_eq!(fallback.managed_envelope["outputs"]["answer"], 42);
    }

    #[test]
    fn failed_fallback_records_abnormal_exit_context() {
        let fallback = fallback_finalization(
            "thread-2",
            &runtime_result(RuntimeResultStatus::Failed),
            ThreadStatus::Failed,
        );

        assert_eq!(fallback.params.status, "failed");
        assert_eq!(fallback.params.outcome_code.as_deref(), Some("failed"));
        assert_eq!(
            fallback.params.error.as_ref().unwrap()["reason"],
            "runtime_exited_without_callback_finalization"
        );
        assert_eq!(
            fallback.params.error.as_ref().unwrap()["runtime_status"],
            "failed"
        );
        assert_eq!(fallback.managed_envelope["success"], false);
        assert_eq!(fallback.managed_envelope["result"], "payload");
    }

    #[test]
    fn cleanup_unresolved_retains_exact_fallback_error_not_runtime_io() {
        for status in [
            RuntimeResultStatus::Failed,
            RuntimeResultStatus::TimedOut,
            RuntimeResultStatus::Killed,
            RuntimeResultStatus::Completed,
        ] {
            let mut runtime = runtime_result(status);
            runtime.result = Some(json!({
                "code": "fixture_runtime_failure",
                "details": {"exact": [null, 7, {"reason": "retained result"}]}
            }));
            runtime.outputs = json!({"private": "OUTPUT_SENTINEL_NOT_RETAINED"});
            runtime.warnings = vec!["WARNING_SENTINEL_NOT_RETAINED".into()];
            let fallback = fallback_finalization(
                &runtime.thread_id,
                &runtime,
                runtime_terminal_status(status),
            );
            let exact_error = fallback.params.error.clone();
            let error = BuildAndLaunchError::RuntimeCleanupUnresolved {
                runtime_status: status,
                runtime_error: fallback.params.error,
            };
            let retained = retained_launch_failure(&error);
            assert_eq!(
                retained,
                json!({
                    "code": "runtime_cleanup_unresolved",
                    "retryable": false,
                    "runtime_status": status,
                    "runtime_error": exact_error,
                    "cleanup": {"code": "cleanup_unproved"},
                })
            );
            ryeos_state::objects::validate_thread_result_content(None, Some(&retained)).unwrap();
            assert!(!error.retryable_launch_interruption());
            assert!(std::error::Error::source(&error).is_none());
            let mut representations = vec![
                retained.to_string(),
                error.to_string(),
                format!("{error:#}"),
                format!("{error:?}"),
                error.diagnostic_message(),
            ];
            let chained = anyhow::Error::new(error).context("fixture launch context");
            representations.push(format!("{chained:#}"));
            representations.push(format!("{chained:?}"));
            assert_eq!(chained.chain().count(), 2);
            for rendered in representations {
                assert!(!rendered.contains("OUTPUT_SENTINEL_NOT_RETAINED"));
                assert!(!rendered.contains("WARNING_SENTINEL_NOT_RETAINED"));
            }
        }
    }

    #[test]
    fn cleanup_unresolved_is_nonretryable_and_dispatch_remains_opaque() {
        let private_cleanup = std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "CLEANUP_SENTINEL_NOT_RETAINED",
        );
        // The original interruption classifier recognizes this OS error.
        // Unresolved cleanup must not carry it into that retryable chain.
        let internal = BuildAndLaunchError::Internal(anyhow::Error::new(private_cleanup));
        assert!(internal.retryable_launch_interruption());
        let error = BuildAndLaunchError::RuntimeCleanupUnresolved {
            runtime_status: RuntimeResultStatus::TimedOut,
            runtime_error: Some(json!({"reason": "exact runtime failure"})),
        };
        assert!(!error.retryable_launch_interruption());
        assert_eq!(
            super::super::admission_stage_for(&error),
            (
                ryeos_app::admission_events::AdmissionStage::Internal,
                "runtime_cleanup_unresolved".to_owned(),
            )
        );
        assert!(
            !retained_launch_failure(&error)
                .to_string()
                .contains("CLEANUP_SENTINEL")
        );
        assert!(!error.diagnostic_message().contains("CLEANUP_SENTINEL"));
        let dispatch = error.into_dispatch_error("worker_execution:test/fixture");
        assert_eq!(dispatch.code(), "internal");
        assert!(!dispatch.retryable());
        for rendered in [
            dispatch.to_string(),
            format!("{dispatch:#}"),
            format!("{dispatch:?}"),
            format!("{:#}", anyhow::Error::new(dispatch)),
        ] {
            assert!(!rendered.contains("CLEANUP_SENTINEL_NOT_RETAINED"));
        }
    }

    #[test]
    fn cleanup_unresolved_retention_uses_existing_thread_content_bound() {
        let mut runtime = runtime_result(RuntimeResultStatus::Failed);
        runtime.result = Some(json!(""));
        let empty_fallback =
            fallback_finalization(&runtime.thread_id, &runtime, ThreadStatus::Failed);
        let overhead = serde_json::to_vec(empty_fallback.params.error.as_ref().unwrap())
            .unwrap()
            .len();
        let maximum = ryeos_state::objects::MAX_THREAD_RESULT_CONTENT_BYTES;
        let empty_result_size = serde_json::to_vec(empty_fallback.params.result.as_ref().unwrap())
            .unwrap()
            .len();
        // Ordinary failed fallback retains the payload twice: directly in
        // params.result and inside params.error. Exercise that actual shared
        // budget near its ceiling before projecting only the existing error.
        runtime.result = Some(json!(
            "x".repeat((maximum - overhead - empty_result_size) / 2)
        ));
        let full_fallback =
            fallback_finalization(&runtime.thread_id, &runtime, ThreadStatus::Failed);
        let (result_size, error_size) = ryeos_state::objects::validate_thread_result_content(
            full_fallback.params.result.as_ref(),
            full_fallback.params.error.as_ref(),
        )
        .unwrap();
        assert!(maximum - (result_size + error_size) <= 1);
        let error = BuildAndLaunchError::RuntimeCleanupUnresolved {
            runtime_status: RuntimeResultStatus::Failed,
            runtime_error: full_fallback.params.error.clone(),
        };
        let retained = retained_launch_failure(&error);
        assert_eq!(
            retained["runtime_error"],
            full_fallback.params.error.unwrap()
        );
        let (_, retained_size) =
            ryeos_state::objects::validate_thread_result_content(None, Some(&retained)).unwrap();
        assert!(retained_size < result_size + error_size);

        // Separately, an error occupying the entire standalone error budget
        // leaves no room for a wrapper. This is NOT a valid prior full fallback:
        // including its duplicate params.result already exceeds the shared cap.
        runtime.result = Some(json!("x".repeat(maximum - overhead)));
        let fallback = fallback_finalization(&runtime.thread_id, &runtime, ThreadStatus::Failed);
        assert!(
            ryeos_state::objects::validate_thread_result_content(
                fallback.params.result.as_ref(),
                fallback.params.error.as_ref(),
            )
            .is_err()
        );
        let (_, standalone_error_size) = ryeos_state::objects::validate_thread_result_content(
            None,
            fallback.params.error.as_ref(),
        )
        .unwrap();
        assert_eq!(standalone_error_size, maximum);
        let error = BuildAndLaunchError::RuntimeCleanupUnresolved {
            runtime_status: RuntimeResultStatus::Failed,
            runtime_error: fallback.params.error.clone(),
        };
        let retained = retained_launch_failure(&error);
        assert_eq!(retained["runtime_error"], fallback.params.error.unwrap());
        // Projection has no store or settlement authority and does not replace
        // the normal state writer's bound with truncation or a larger allowance.
        assert!(
            ryeos_state::objects::validate_thread_result_content(None, Some(&retained)).is_err()
        );
    }

    #[test]
    fn kill_intent_fallback_canonicalizes_persistence_and_response() {
        let mut subprocess_result = runtime_result(RuntimeResultStatus::Failed);
        subprocess_result.result = None;
        let fallback =
            fallback_finalization("thread-killed", &subprocess_result, ThreadStatus::Killed);

        assert_eq!(fallback.params.status, "killed");
        assert_eq!(fallback.params.outcome_code.as_deref(), Some("killed"));
        assert_eq!(fallback.runtime_result.status, RuntimeResultStatus::Killed);
        assert!(!fallback.runtime_result.success);
        assert_eq!(fallback.managed_envelope["status"], "killed");
        assert_eq!(fallback.managed_envelope["success"], false);
        assert_eq!(
            fallback.runtime_result.result.as_ref().unwrap(),
            &fallback.managed_envelope["result"]
        );
        assert_eq!(
            fallback.params.error.as_ref().unwrap()["runtime_status"],
            "failed"
        );
        assert_eq!(fallback.params.result, None);
    }

    #[test]
    fn runtime_cost_rejects_values_the_settlement_store_cannot_represent() {
        for (input_tokens, output_tokens) in [(i64::MAX as u64 + 1, 0), (0, i64::MAX as u64 + 1)] {
            let cost = ryeos_runtime::envelope::RuntimeCost {
                input_tokens,
                output_tokens,
                total_usd: ryeos_runtime::envelope::UsdNanos::parse_canonical("1").unwrap(),
                basis: None,
                usage_status: Default::default(),
            };
            assert!(cost.validate().is_err());
        }
    }

    #[test]
    fn callback_authority_accepts_an_identical_runtime_result() {
        reconcile_callback_finalization(
            &authority(ThreadStatus::Completed),
            &runtime_result(RuntimeResultStatus::Completed),
        )
        .unwrap();

        let mut with_cost = runtime_result(RuntimeResultStatus::Completed);
        with_cost.cost = Some(ryeos_runtime::envelope::RuntimeCost {
            input_tokens: 3,
            output_tokens: 5,
            total_usd: ryeos_runtime::envelope::UsdNanos::parse_canonical("0.02").unwrap(),
            basis: None,
            usage_status: Default::default(),
        });
        let mut cost_authority = authority(ThreadStatus::Completed);
        cost_authority.final_cost = Some(ryeos_engine::contracts::FinalCost {
            turns: 0,
            input_tokens: 3,
            output_tokens: 5,
            spend: ryeos_runtime::envelope::UsdNanos::parse_canonical("0.02").unwrap(),
            provider: None,
            basis: None,
            usage_status: Default::default(),
            metadata: None,
        });
        cost_authority.managed_envelope.as_mut().unwrap()["cost"] =
            serde_json::to_value(with_cost.cost.as_ref().unwrap()).unwrap();
        reconcile_callback_finalization(&cost_authority, &with_cost).unwrap();
    }

    #[test]
    fn callback_authority_rejects_a_usage_status_mismatch() {
        let spend = ryeos_runtime::envelope::UsdNanos::parse_canonical("0.02").unwrap();
        let mut result = runtime_result(RuntimeResultStatus::Completed);
        result.cost = Some(ryeos_runtime::envelope::RuntimeCost {
            input_tokens: 3,
            output_tokens: 5,
            total_usd: spend,
            basis: None,
            usage_status: ryeos_runtime::envelope::UsageStatus::Partial,
        });
        let mut partial = authority(ThreadStatus::Completed);
        partial.final_cost = Some(ryeos_engine::contracts::FinalCost::from_runtime(
            result.cost.as_ref().unwrap(),
            0,
            None,
            None,
        ));
        partial.managed_envelope.as_mut().unwrap()["cost"] =
            serde_json::to_value(result.cost.as_ref().unwrap()).unwrap();
        reconcile_callback_finalization(&partial, &result).unwrap();

        // The settlement and envelope say partial; stdout claims complete.
        let mut claims_complete = result.clone();
        claims_complete.cost.as_mut().unwrap().usage_status =
            ryeos_runtime::envelope::UsageStatus::Complete;
        assert!(reconcile_callback_finalization(&partial, &claims_complete).is_err());

        // The settlement says complete; stdout and envelope say partial.
        let mut complete = partial.clone();
        complete.final_cost.as_mut().unwrap().usage_status =
            ryeos_runtime::envelope::UsageStatus::Complete;
        assert!(reconcile_callback_finalization(&complete, &result).is_err());
    }

    #[test]
    fn callback_authority_rejects_status_and_cost_contradictions() {
        let completed = authority(ThreadStatus::Completed);
        let failed = runtime_result(RuntimeResultStatus::Failed);
        assert!(reconcile_callback_finalization(&completed, &failed).is_err());

        let mut cost_result = runtime_result(RuntimeResultStatus::Completed);
        cost_result.cost = Some(ryeos_runtime::envelope::RuntimeCost {
            input_tokens: 1,
            output_tokens: 2,
            total_usd: ryeos_runtime::envelope::UsdNanos::parse_canonical("0.01").unwrap(),
            basis: None,
            usage_status: Default::default(),
        });
        assert!(reconcile_callback_finalization(&completed, &cost_result).is_err());
    }

    #[test]
    fn callback_authority_rejects_child_thread_identity_contradiction() {
        let mut contradictory = authority(ThreadStatus::Completed);
        contradictory.managed_envelope.as_mut().unwrap()["child_thread_id"] =
            json!("T-other-runtime");

        let error = reconcile_callback_finalization(
            &contradictory,
            &runtime_result(RuntimeResultStatus::Completed),
        )
        .unwrap_err();

        assert!(error.to_string().contains(
            "child_thread_id `T-other-runtime` contradicts runtime stdout thread_id `T-runtime-thread`"
        ));
    }

    #[test]
    fn callback_authority_rejects_result_output_and_warning_contradictions() {
        let completed = authority(ThreadStatus::Completed);
        let mut contradictory = runtime_result(RuntimeResultStatus::Completed);
        contradictory.result = Some(json!("different"));
        assert!(reconcile_callback_finalization(&completed, &contradictory).is_err());

        let mut contradictory = runtime_result(RuntimeResultStatus::Completed);
        contradictory.outputs = json!({"answer": 99});
        assert!(reconcile_callback_finalization(&completed, &contradictory).is_err());

        let mut contradictory = runtime_result(RuntimeResultStatus::Completed);
        contradictory.warnings.push("different".to_string());
        assert!(reconcile_callback_finalization(&completed, &contradictory).is_err());
    }
}
