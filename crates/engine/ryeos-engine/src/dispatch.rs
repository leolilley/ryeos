//! Plan execution — dispatches plan nodes via Lillux.
//!
//! The engine interprets plan nodes and delegates subprocess management
//! to Lillux. All OS-level process mechanics (setsid, process groups,
//! cross-platform handling, timeout enforcement) are Lillux's responsibility.
//!
//! The dispatch layer consumes `PlanSubprocessSpec` from the plan builder —
//! a fully resolved, template-expanded spawn description. No interpreter
//! branching or script_path construction happens here.

use serde_json::Value;

use crate::contracts::{
    EngineContext, ExecutionCompletion, ExecutionPlan, PlanArgument, PlanNode, PlanSubprocessSpec,
    ThreadTerminalStatus,
};
use crate::error::EngineError;

/// Execute a plan by dispatching its nodes via Lillux.
pub fn execute_plan(
    plan: &ExecutionPlan,
    ctx: &EngineContext,
) -> Result<ExecutionCompletion, EngineError> {
    validate_plan_target_without_selection(plan)?;
    let effective_ctx = context_with_plan_limits(plan, ctx)?;
    let ctx = &effective_ctx;
    let mut result: Option<ExecutionCompletion> = None;

    for node in &plan.nodes {
        match node {
            PlanNode::DispatchSubprocess { spec, .. } => {
                tracing::info!(cmd = %spec.cmd, "launching subprocess");
                let start = std::time::Instant::now();
                let completion = dispatch_subprocess(
                    spec,
                    plan.debug_raw,
                    &plan.root_ref,
                    plan.filesystem_authority_ceiling,
                    plan.network_authority_ceiling,
                    ctx,
                )?;
                let elapsed = start.elapsed();
                tracing::debug!(
                    cmd = %spec.cmd,
                    status = ?completion.status,
                    duration_ms = elapsed.as_millis() as u64,
                    "subprocess completed"
                );
                result = Some(completion);
            }
            PlanNode::Complete { .. } => {
                return Ok(result.unwrap_or(ExecutionCompletion {
                    launch_failure_diagnostic: None,
                    status: ThreadTerminalStatus::Completed,
                    outcome_code: None,
                    result: None,
                    error: None,
                    artifacts: Vec::new(),
                    final_cost: None,
                    continuation_request: None,
                    metadata: None,
                }));
            }
        }
    }

    Ok(result.unwrap_or(ExecutionCompletion {
        launch_failure_diagnostic: None,
        status: ThreadTerminalStatus::Completed,
        outcome_code: None,
        result: None,
        error: None,
        artifacts: Vec::new(),
        final_cost: None,
        continuation_request: None,
        metadata: None,
    }))
}

/// Apply retained subject restrictions even for callers outside the app launcher.
fn context_with_plan_limits(
    plan: &ExecutionPlan,
    ctx: &EngineContext,
) -> Result<EngineContext, EngineError> {
    let mut effective = ctx.clone();
    if let Some(limits) = plan.subprocess_limits {
        let authored = limits
            .to_native()
            .map_err(|error| EngineError::ExecutionFailed {
                reason: error.to_string(),
            })?;
        let existing = ctx.subprocess_limits.unwrap_or_default();
        fn tighter(left: Option<u64>, right: Option<u64>) -> Option<u64> {
            match (left, right) {
                (Some(left), Some(right)) => Some(left.min(right)),
                (left, right) => left.or(right),
            }
        }
        effective.subprocess_limits = Some(lillux::SubprocessLimits {
            max_open_files: tighter(authored.max_open_files, existing.max_open_files),
            max_address_space_bytes: tighter(
                authored.max_address_space_bytes,
                existing.max_address_space_bytes,
            ),
            max_cpu_seconds: tighter(authored.max_cpu_seconds, existing.max_cpu_seconds),
            max_processes: tighter(authored.max_processes, existing.max_processes),
            deny_process_creation: authored.deny_process_creation || existing.deny_process_creation,
            max_stdout_bytes: tighter(authored.max_stdout_bytes, existing.max_stdout_bytes),
            max_stderr_bytes: tighter(authored.max_stderr_bytes, existing.max_stderr_bytes),
        });
    }
    Ok(effective)
}

fn validate_plan_target_without_selection(plan: &ExecutionPlan) -> Result<(), EngineError> {
    plan.require_local_endpoint_for_dispatch()
        .map_err(|error| EngineError::ExecutionFailed {
            reason: error.to_string(),
        })?;
    plan.resource_authority_ceiling
        .admits(plan.target_requirement.as_ref())
        .map_err(|error| EngineError::ExecutionFailed {
            reason: error.to_string(),
        })?;
    if let Some(target) = &plan.target_requirement {
        target
            .validate_current_platform()
            .map_err(|error| EngineError::ExecutionFailed {
                reason: error.to_string(),
            })?;
        if target.requests_resources() {
            return Err(EngineError::ExecutionFailed {
                reason: "execution target requests resources but no selected target is attached"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_plan_target_with_selection(
    plan: &ExecutionPlan,
    selections: &[crate::contracts::ExecutionResourceSelection],
    devices: Option<&lillux::CharacterDeviceSet>,
) -> Result<(), EngineError> {
    plan.require_local_endpoint_for_dispatch()
        .map_err(|error| EngineError::ExecutionFailed {
            reason: error.to_string(),
        })?;
    plan.resource_authority_ceiling
        .admits(plan.target_requirement.as_ref())
        .map_err(|error| EngineError::ExecutionFailed {
            reason: error.to_string(),
        })?;
    let Some(target) = &plan.target_requirement else {
        if !selections.is_empty() || devices.is_some() {
            return Err(EngineError::ExecutionFailed {
                reason: "resource authority was supplied to a plan with no target requirement"
                    .to_owned(),
            });
        }
        return Ok(());
    };
    target
        .validate_selections(selections)
        .map_err(|error| EngineError::ExecutionFailed {
            reason: error.to_string(),
        })?;
    let mut expected_devices = selections
        .iter()
        .flat_map(|selection| selection.character_devices.iter().cloned())
        .collect::<Vec<_>>();
    expected_devices.sort_by(|left, right| left.role.cmp(&right.role));
    match (expected_devices.is_empty(), devices) {
        (true, None) => Ok(()),
        (false, Some(devices)) if devices.identities() == expected_devices => Ok(()),
        _ => Err(EngineError::ExecutionFailed {
            reason: "selected character-device authority contradicts retained resource evidence"
                .to_owned(),
        }),
    }
}

/// Dispatch a subprocess plan node via Lillux.
///
/// Converts a finalized `PlanSubprocessSpec` into a `lillux::SubprocessRequest`.
fn dispatch_subprocess(
    spec: &PlanSubprocessSpec,
    debug_raw: bool,
    item_ref: &str,
    filesystem_authority_ceiling: crate::isolation::IsolationFilesystemAuthorityCeiling,
    network_authority_ceiling: crate::isolation::IsolationNetworkAuthorityCeiling,
    ctx: &EngineContext,
) -> Result<ExecutionCompletion, EngineError> {
    let request = isolation_plan_request(
        spec,
        item_ref,
        filesystem_authority_ceiling,
        network_authority_ceiling,
        ctx,
    )?;
    let capture = debug_raw.then(|| DebugCapture::from_spec(spec));
    let result = lillux::run(request);
    let debug = capture.map(|c| c.into_block(&result));
    let mut completion = translate_result(result);
    if let Some(debug) = debug {
        inject_debug(&mut completion, debug);
    }
    Ok(completion)
}

/// Size cap on each raw stream captured for `--debug-raw`.
const DEBUG_STDIO_CAP: usize = 16 * 1024;

/// Resolved subprocess facts captured for `--debug-raw`, paired with the
/// process result to form the debug block. Holds env *keys* only — never
/// values — and the stdio is size-capped when rendered.
struct DebugCapture {
    cmd: String,
    args: Vec<String>,
    cwd: Option<String>,
    env_keys: Vec<String>,
}

impl DebugCapture {
    fn from_spec(spec: &PlanSubprocessSpec) -> Self {
        let mut env_keys: Vec<String> = spec.env.keys().cloned().collect();
        env_keys.sort_unstable();
        Self {
            cmd: spec.cmd.clone(),
            args: spec
                .args
                .iter()
                .map(|argument| match argument {
                    PlanArgument::Literal { value } => value.clone(),
                    PlanArgument::AdmittedSourceEntry => {
                        "<unbound-admitted-source-entry>".to_owned()
                    }
                    PlanArgument::AdmittedExecutionProjectFile { .. } => {
                        "<unbound-execution-project-file>".to_owned()
                    }
                    PlanArgument::AdmittedSourceMember { .. } => {
                        "<unbound-admitted-source-member>".to_owned()
                    }
                })
                .collect(),
            cwd: spec.cwd.as_ref().map(|p| p.to_string_lossy().into_owned()),
            env_keys,
        }
    }

    fn into_block(self, result: &lillux::SubprocessResult) -> Value {
        serde_json::json!({
            "cmd": self.cmd,
            // For runtime tools the resolved interpreter IS the command.
            "interpreter": self.cmd,
            "args": self.args,
            "cwd": self.cwd,
            "env_keys": self.env_keys,
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
            "output_limit_exceeded": result.output_limit_exceeded.map(|limit| limit.as_str()),
            "stdout_truncated": result.stdout_truncated,
            "stderr_truncated": result.stderr_truncated,
            "duration_ms": result.duration_ms,
            "stdout": truncate_for_error(&result.stdout, DEBUG_STDIO_CAP),
            "stderr": truncate_for_error(&result.stderr, DEBUG_STDIO_CAP),
        })
    }
}

/// Attach a `debug` block under the completion's `metadata`.
fn inject_debug(completion: &mut ExecutionCompletion, debug: Value) {
    match completion.metadata.as_mut().and_then(|m| m.as_object_mut()) {
        Some(obj) => {
            obj.insert("debug".to_string(), debug);
        }
        None => {
            completion.metadata = Some(serde_json::json!({ "debug": debug }));
        }
    }
}

/// Convert a `PlanSubprocessSpec` + daemon context into a `lillux::SubprocessRequest`.
fn spec_to_request(spec: &PlanSubprocessSpec) -> Result<lillux::SubprocessRequest, EngineError> {
    let envs: Vec<(String, String)> = spec
        .env
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let stdin_data = spec
        .stdin
        .as_ref()
        .map(|stdin| {
            stdin
                .materialize()
                .map_err(|reason| EngineError::InvalidPlanStdin { reason })
        })
        .transpose()?;

    let args = spec
        .args
        .iter()
        .map(|argument| match argument {
            PlanArgument::Literal { value } => Ok(value.clone()),
            PlanArgument::AdmittedSourceEntry
            | PlanArgument::AdmittedSourceMember { .. }
            | PlanArgument::AdmittedExecutionProjectFile { .. } => {
                Err(EngineError::InvalidRuntimeConfig {
                    path: "config.args".to_owned(),
                    reason: "admitted source entry was not bound before subprocess dispatch"
                        .to_owned(),
                })
            }
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(lillux::SubprocessRequest {
        cmd: spec.cmd.clone(),
        argv0: None,
        args,
        cwd: spec.cwd.as_ref().map(|p| p.to_string_lossy().to_string()),
        envs,
        stdin_data,
        timeout: spec.timeout_secs as f64,
        limits: None,
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    })
}

/// The completion a finished subprocess translates to, for downstream tests
/// that feed it into the executor's finalize step. Only under `test-support`.
#[cfg(feature = "test-support")]
pub fn translate_result_for_tests(result: lillux::SubprocessResult) -> ExecutionCompletion {
    translate_result(result)
}

/// Translate a Lillux SubprocessResult into an ExecutionCompletion.
fn translate_result(result: lillux::SubprocessResult) -> ExecutionCompletion {
    // The trusted launcher stated, on its status channel after the receipt,
    // that Lillux never executed the target (or that statement broke the
    // status grammar). That is a spawn failure: the thread and its answers
    // carry the code and step only, and the reason goes to the operator-side
    // diagnostics. Exit status and stderr text are never read for this.
    if let Some(not_executed) = result.target_not_executed {
        let reason = match not_executed {
            Ok(statement) => format!(
                "the target was not executed: stage={} errno={} {}",
                statement.stage.as_str(),
                statement.errno,
                statement.diagnostic
            ),
            Err(refusal) => format!("invalid not-executed status document: {refusal}"),
        };
        return ExecutionCompletion {
            launch_failure_diagnostic: Some(reason),
            status: ThreadTerminalStatus::Failed,
            outcome_code: Some("engine_error".to_owned()),
            result: None,
            error: Some(serde_json::json!({ "code": "engine_error", "step": "spawn" })),
            artifacts: Vec::new(),
            final_cost: None,
            continuation_request: None,
            metadata: Some(serde_json::json!({
                "duration_ms": result.duration_ms,
                "pid": result.pid,
            })),
        };
    }
    // The trusted launcher refused the launch after it reported the target
    // pid (or its status line broke the exact grammar). Same outcome as a
    // refusal before the pid: spawn failure, code and step only, the
    // launcher's own diagnostic only in the operator-side record. Only the
    // status channel's document decides this, never the exit status or stderr.
    if let Some(refusal) = result.launcher_refusal {
        return ExecutionCompletion {
            launch_failure_diagnostic: Some(format!(
                "isolation adapter refused launch after the target pid: {refusal}"
            )),
            status: ThreadTerminalStatus::Failed,
            outcome_code: Some("engine_error".to_owned()),
            result: None,
            error: Some(serde_json::json!({ "code": "engine_error", "step": "spawn" })),
            artifacts: Vec::new(),
            final_cost: None,
            continuation_request: None,
            metadata: Some(serde_json::json!({
                "duration_ms": result.duration_ms,
                "pid": result.pid,
            })),
        };
    }
    if let Some(exceeded) = result.output_limit_exceeded {
        return ExecutionCompletion {
            launch_failure_diagnostic: None,
            status: ThreadTerminalStatus::Failed,
            outcome_code: Some(format!("output_limit:{}", exceeded.as_str())),
            result: None,
            error: Some(serde_json::json!({
                "message": "subprocess exceeded a node-owned output retention limit",
                "stream": exceeded.as_str(),
                "stdout": truncate_for_error(&result.stdout, 2000),
                "stderr": truncate_for_error(&result.stderr, 2000),
                "stdout_truncated": result.stdout_truncated,
                "stderr_truncated": result.stderr_truncated,
            })),
            artifacts: Vec::new(),
            final_cost: None,
            continuation_request: None,
            metadata: Some(serde_json::json!({
                "duration_ms": result.duration_ms,
                "pid": result.pid,
            })),
        };
    }
    if result.timed_out {
        return ExecutionCompletion {
            launch_failure_diagnostic: None,
            status: ThreadTerminalStatus::Killed,
            outcome_code: Some("timeout".to_owned()),
            result: None,
            error: Some(serde_json::json!({
                "message": "subprocess timed out",
                "stdout": truncate_for_error(&result.stdout, 2000),
                "stderr": truncate_for_error(&result.stderr, 2000),
            })),
            artifacts: Vec::new(),
            final_cost: None,
            continuation_request: None,
            metadata: Some(serde_json::json!({
                "duration_ms": result.duration_ms,
                "pid": result.pid,
            })),
        };
    }

    let mut completion = interpret_terminal_output_with_success(
        result.success,
        result.exit_code,
        &result.stdout,
        &result.stderr,
    );
    // Native lifecycle and accounting facts belong to the native owner, not
    // to the transport-independent interpretation of the Tool's output.
    completion.metadata = Some(base_metadata(&result));
    completion
}

/// Interpret complete terminal output from an authoritatively observed target
/// exit code. This is the same Tool-result decoder used by local dispatch.
///
/// The caller owns release/application authority, output completeness and
/// bounds, actual target termination, cleanup, and replay eligibility. This
/// function proves none of those facts and must not be used to turn a timeout,
/// signal, transport EOF, or uncertain termination into an observed exit code.
/// It supplies no process identity, duration, cost, or endpoint metadata.
pub fn interpret_terminal_output(
    exit_code: i32,
    stdout: &str,
    stderr: &str,
) -> ExecutionCompletion {
    interpret_terminal_output_with_success(exit_code == 0, exit_code, stdout, stderr)
}

/// Interpret reconstructed external target output with the ordinary Tool
/// contract. This pure projection is not a completion permit: the owner must
/// authenticate the transcript, settle cleanup, and check current authority at
/// finalization. Shared here so the runner and authoritative finalizer cannot
/// disagree about result meaning. Signals and deadlines are not exit codes.
pub fn interpret_external_terminal(
    observation: &ryeos_state::external_execution::ExternalCommandTermination,
    stdout: &[u8],
    stderr: &[u8],
) -> ExecutionCompletion {
    use ryeos_state::external_execution::{
        ExternalCommandTerminationReason as Reason, ExternalTargetExit,
    };
    let truncated = observation.stdout.truncated || observation.stderr.truncated;
    if observation.reason == Reason::TargetExited
        && !truncated
        && let ExternalTargetExit::Code(code) = observation.target_exit
    {
        return interpret_terminal_output(
            code,
            &String::from_utf8_lossy(stdout),
            &String::from_utf8_lossy(stderr),
        );
    }
    let (status, outcome) = match observation.reason {
        Reason::Cancelled => (ThreadTerminalStatus::Cancelled, "cancelled"),
        Reason::Deadline => (ThreadTerminalStatus::Killed, "timeout"),
        Reason::OutputLimit => (ThreadTerminalStatus::Failed, "external_output_limit"),
        Reason::Fault => (ThreadTerminalStatus::Failed, "external_command_fault"),
        Reason::TargetExited if truncated => {
            (ThreadTerminalStatus::Failed, "external_output_incomplete")
        }
        Reason::TargetExited => (ThreadTerminalStatus::Failed, "external_target_signal"),
    };
    ExecutionCompletion {
        launch_failure_diagnostic: None,
        status,
        outcome_code: Some(outcome.into()),
        // Interrupted output cannot carry a parseable success envelope, even
        // when the observed target exit happened to be zero.
        result: None,
        error: Some(serde_json::json!({
            "reason": observation.reason,
            "target_exit": observation.target_exit,
            "stdout_truncated": observation.stdout.truncated,
            "stderr_truncated": observation.stderr.truncated,
        })),
        artifacts: Vec::new(),
        final_cost: None,
        continuation_request: None,
        // No fabricated local PID, duration, provider cost or death evidence.
        metadata: None,
    }
}

fn interpret_terminal_output_with_success(
    success: bool,
    exit_code: i32,
    stdout: &str,
    stderr: &str,
) -> ExecutionCompletion {
    // Process-level failure (non-zero exit). The actionable exception is
    // normally at the end of stderr, so retain its bounded tail instead of a
    // prefix that can stop midway through a traceback.
    if !success {
        return ExecutionCompletion {
            launch_failure_diagnostic: None,
            status: ThreadTerminalStatus::Failed,
            outcome_code: Some(format!("exit:{exit_code}")),
            result: None,
            error: Some(serde_json::json!({
                "exit_code": exit_code,
                "stdout": truncate_for_error(stdout, 2000),
                "stderr": truncate_tail_for_error(stderr, STDERR_TAIL_CAP),
            })),
            artifacts: Vec::new(),
            final_cost: None,
            continuation_request: None,
            metadata: None,
        };
    }

    // Process exited 0. Parse stdout as the tool result JSON — but a
    // catch-and-report tool may still signal failure *inside* that JSON
    // while the process exits clean.
    let parsed = match serde_json::from_str::<Value>(stdout) {
        Ok(v) => Some(v),
        Err(e) => {
            tracing::trace!(
                stdout_len = stdout.len(),
                "subprocess stdout is not valid JSON, wrapping as string: {e}"
            );
            None
        }
    };
    let result_value = parsed
        .clone()
        .unwrap_or_else(|| Value::String(stdout.to_owned()));

    // Soft failure: exit 0, but the result shape reports the tool failed.
    // The tool's real error (Python traceback, `logger.error(...)`) was
    // written to stderr — retained by the execution owner, but omitted on the
    // success path. Retain a bounded TAIL of stderr (where the error lands) in
    // `error`, which IS persisted into the run record; `metadata` is not.
    // Flipping to Failed also lines up with the graph runtime, which keys
    // subprocess-leaf failure off `error` being non-null.
    if parsed.as_ref().is_some_and(result_reports_failure) {
        return ExecutionCompletion {
            launch_failure_diagnostic: None,
            status: ThreadTerminalStatus::Failed,
            outcome_code: Some(format!("exit:{exit_code}")),
            result: Some(result_value),
            error: Some(serde_json::json!({
                "exit_code": exit_code,
                "soft_failure": true,
                "stdout": truncate_for_error(stdout, 2000),
                "stderr": truncate_tail_for_error(stderr, STDERR_TAIL_CAP),
            })),
            artifacts: Vec::new(),
            final_cost: None,
            continuation_request: None,
            metadata: None,
        };
    }

    // Genuine success. Keep stderr OUT of the durable record so healthy
    // runs don't spam logs. The execution owner can retain its byte count.
    ExecutionCompletion {
        launch_failure_diagnostic: None,
        status: ThreadTerminalStatus::Completed,
        outcome_code: Some(format!("exit:{exit_code}")),
        result: Some(result_value),
        error: None,
        artifacts: Vec::new(),
        final_cost: None,
        continuation_request: None,
        metadata: None,
    }
}

/// Max bytes of the stderr tail retained on a soft-failure completion.
/// A tool's real error lands at the *end* of stderr, so we keep the tail.
const STDERR_TAIL_CAP: usize = 8 * 1024;

/// Standard completion metadata for a process that ran to exit (not timed
/// out). Notes `stderr_bytes` when stderr is non-empty so a healthy run's
/// stray diagnostics are visible interactively without persisting the body.
fn base_metadata(result: &lillux::SubprocessResult) -> Value {
    let mut meta = serde_json::Map::new();
    meta.insert(
        "duration_ms".to_owned(),
        serde_json::json!(result.duration_ms),
    );
    meta.insert("exit_code".to_owned(), serde_json::json!(result.exit_code));
    meta.insert("pid".to_owned(), serde_json::json!(result.pid));
    if !result.stderr.is_empty() {
        meta.insert(
            "stderr_bytes".to_owned(),
            serde_json::json!(result.stderr.len()),
        );
    }
    Value::Object(meta)
}

/// Does this parsed tool result *itself* report failure, despite the
/// process exiting 0? The catch-and-report convention: a JSON object that
/// sets `success: false`, carries a non-null `error`, or a non-empty
/// `errors` array. Mirrors the graph runtime's subprocess-leaf failure
/// signal (a non-null `error`).
fn result_reports_failure(parsed: &Value) -> bool {
    let Some(obj) = parsed.as_object() else {
        return false;
    };
    if obj.get("success").and_then(Value::as_bool) == Some(false) {
        return true;
    }
    if obj.get("error").is_some_and(|e| !e.is_null()) {
        return true;
    }
    obj.get("errors")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
}

/// Independently compiled selected launch expectations retained with the same
/// pending/running execution owner. Private metadata custody only: this is not
/// an authenticated generation, applied receipt, or native settlement issuer.
/// No public DTO can construct or replace this context.
struct SelectedOriginalLaunchContext {
    expected_applied_launch: lillux::LinuxSandboxAppliedLaunchCommitments,
    expected_mount_preparation: lillux::LinuxSandboxMountPreparationCommitments,
    original_deadline: lillux::time::MonotonicDeadline,
    backend_capture: std::sync::Arc<crate::isolation::VerifiedIsolationBackendCapture>,
}

/// A spawned execution whose exact target exists but cannot execute user code
/// until the daemon durably attaches it.
pub struct SpawnedExecutionAwaitingAttachment {
    pending: lillux::ProcessAwaitingAttachment,
    selected_launch_context: Option<SelectedOriginalLaunchContext>,
    /// Present only under `--debug-raw`; transferred to the running state and
    /// consumed when the attached process is waited.
    debug: Option<DebugCapture>,
}

impl SpawnedExecutionAwaitingAttachment {
    /// Forward unconditional structural custody from the real held owner.
    /// Validation follows retention; this never mints native admission.
    pub fn capture_existing_held_occurrence(&self) -> lillux::exec::ProcessLocalHeldOccurrence {
        self.pending.capture_existing_held_occurrence()
    }

    pub fn pid(&self) -> u32 {
        self.pending.pid()
    }

    pub fn pgid(&self) -> i64 {
        self.pending.pgid()
    }

    pub fn scope_recovery(&self) -> Option<&lillux::ProcessScopeRecovery> {
        self.pending.scope_recovery()
    }

    pub fn exact_process_identity(&self) -> Result<lillux::ExactProcessIdentity, EngineError> {
        self.pending
            .exact_process_identity()
            .map_err(|reason| EngineError::ExecutionFailed { reason })
    }

    #[cfg(target_os = "linux")]
    pub fn pidfd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.pending.pidfd()
    }

    pub fn abort_and_reap(self) -> Result<lillux::AbortedProcess, EngineError> {
        self.pending
            .abort_and_reap()
            .map_err(|error| EngineError::ExecutionFailed {
                reason: error.to_string(),
            })
    }

    pub fn release_after_attachment(self) -> Result<RunningExecution, EngineError> {
        let running = self
            .pending
            .release_after_attachment()
            .map_err(|source| EngineError::AttachmentReleaseFailed { source })?;
        Ok(RunningExecution {
            running,
            debug: self.debug,
            selected_launch_context: self.selected_launch_context,
        })
    }

    pub fn release_after_attachment_with_occupancy(
        self,
        limit: lillux::time::OccupancyLimit,
        cleanup_allowance: std::time::Duration,
    ) -> Result<RunningExecution, EngineError> {
        let running = self
            .pending
            .release_after_attachment_with_occupancy(limit, cleanup_allowance)
            .map_err(|source| EngineError::AttachmentReleaseFailed { source })?;
        Ok(RunningExecution {
            running,
            debug: self.debug,
            selected_launch_context: self.selected_launch_context,
        })
    }
}

/// A durably attached execution that has crossed its one-shot release
/// boundary and can now be waited on.
pub struct RunningExecution {
    running: lillux::RunningProcess,
    debug: Option<DebugCapture>,
    selected_launch_context: Option<SelectedOriginalLaunchContext>,
}

/// Raw selected collection outcomes retaining the exact execution owner.
/// These variants grant no native, device or financial qualification.
pub enum SelectedNativeExecutionWaitOutcome {
    Collected(RunningExecution),
    Incomplete(RunningExecution),
    Failed(RunningExecution),
}

impl RunningExecution {
    /// Check original live launch correspondence without consuming this owner
    /// or collecting terminal facts. Success is not session/device admission.
    pub fn require_original_live_launch_correspondence(
        &mut self,
        held: &lillux::exec::ProcessLocalHeldOccurrence,
        expected_capture: &std::sync::Arc<crate::isolation::VerifiedIsolationBackendCapture>,
    ) -> Result<(), EngineError> {
        if let Err(error) = self.require_original_backend_capture(expected_capture) {
            return self
                .running
                .require_original_live_launch_correspondence(held, Err(error.to_string()))
                .map_err(EngineError::Internal);
        }
        let context = self
            .selected_launch_context
            .as_ref()
            .expect("protected capture check requires selected context");
        self.running
            .require_original_live_launch_correspondence(
                held,
                Ok((
                    &context.expected_applied_launch,
                    &context.expected_mount_preparation,
                    context.original_deadline,
                )),
            )
            .map_err(EngineError::Internal)?;
        if let Err(error) = self.require_original_backend_capture(expected_capture) {
            return self
                .running
                .require_original_live_launch_correspondence(held, Err(error.to_string()))
                .map_err(EngineError::Internal);
        }
        Ok(())
    }

    /// Borrowed association with the same actual held pin and cached identity.
    /// Neither this comparison nor backend equality proves a funded retirement.
    pub fn require_original_held_occurrence(
        &self,
        held: &lillux::exec::ProcessLocalHeldOccurrence,
    ) -> Result<(), EngineError> {
        let context = self.selected_launch_context.as_ref().ok_or_else(|| {
            EngineError::Internal("held association lacks actual selected compiler context".into())
        })?;
        if context.original_deadline.has_elapsed() {
            return Err(EngineError::Internal(
                "original held association context expired before comparison".into(),
            ));
        }
        self.running
            .require_same_held_occurrence(held)
            .map_err(EngineError::Internal)?;
        if context.original_deadline.has_elapsed() {
            return Err(EngineError::Internal(
                "original held association context expired during comparison".into(),
            ));
        }
        Ok(())
    }

    /// Observe the existing bounded raw-byte capture. This grants no process
    /// lifecycle authority: the caller must keep the normal wait/abort owner
    /// advancing concurrently. Protocol decoders must not reconstruct binary
    /// frames from the ordinary human-readable completion string.
    pub fn take_stdout_reader(&mut self) -> Option<lillux::ProcessStdoutReader> {
        self.running.take_stdout_reader()
    }

    /// Borrowed correspondence with an independently selected protected App
    /// expectation. This consumes no owner and issues no native/device proof.
    pub fn require_original_backend_capture(
        &self,
        expected: &std::sync::Arc<crate::isolation::VerifiedIsolationBackendCapture>,
    ) -> Result<(), EngineError> {
        let context = self.selected_launch_context.as_ref().ok_or_else(|| {
            EngineError::Internal(
                "running execution has no selected original launch context".into(),
            )
        })?;
        if context.original_deadline.has_elapsed() {
            return Err(EngineError::Internal(
                "original launch context expired before capture check".into(),
            ));
        }
        if !std::sync::Arc::ptr_eq(&context.backend_capture, expected) {
            return Err(EngineError::Internal(
                "running original capture differs from protected expectation".into(),
            ));
        }
        context
            .backend_capture
            .require_same_backend(expected.backend())?;
        if context.original_deadline.has_elapsed() {
            return Err(EngineError::Internal(
                "original launch context expired during capture check".into(),
            ));
        }
        Ok(())
    }

    /// Compare retained raw facts with this execution's private compiler context.
    /// The actual protected App caller is a separate required join; success here
    /// grants no native admission, readiness, driver or financial authority.
    pub fn require_cached_original_native_correspondence(
        &mut self,
        expected_capture: &std::sync::Arc<crate::isolation::VerifiedIsolationBackendCapture>,
    ) -> Result<(), EngineError> {
        if let Err(error) = self.require_original_backend_capture(expected_capture) {
            let failure = self
                .running
                .require_cached_native_terminal_correspondence(Err(error.to_string()));
            return Err(EngineError::Internal(
                failure.expect_err("upstream refusal stays refused"),
            ));
        }
        let context = self
            .selected_launch_context
            .as_ref()
            .expect("protected capture check requires selected context");
        self.running
            .require_cached_native_terminal_correspondence(Ok((
                &context.expected_applied_launch,
                &context.expected_mount_preparation,
                context.original_deadline,
            )))
            .map_err(EngineError::Internal)?;
        if let Err(error) = self.require_original_backend_capture(expected_capture) {
            let failure = self
                .running
                .require_cached_native_terminal_correspondence(Err(error.to_string()));
            return Err(EngineError::Internal(
                failure.expect_err("late refusal stays refused"),
            ));
        }
        Ok(())
    }

    /// Route selected diagnostics without granting qualification authority.
    pub fn has_selected_original_launch_context(&self) -> bool {
        self.selected_launch_context.is_some()
    }

    /// Borrow retained raw diagnostics without consuming the actual result.
    pub fn native_terminal_raw_view(&self) -> Option<lillux::exec::NativeTerminalRawView<'_>> {
        self.running.native_terminal_raw_view()
    }

    /// Keep running, debug and the private original context on every outcome.
    pub fn wait_for_natural_exit_retaining_native(
        self,
        timeout: std::time::Duration,
    ) -> Result<SelectedNativeExecutionWaitOutcome, Self> {
        if self.selected_launch_context.is_none() {
            return Err(self);
        }
        let Self {
            running,
            debug,
            selected_launch_context,
        } = self;
        let rebuild = |running| Self {
            running,
            debug,
            selected_launch_context,
        };
        match running.wait_for_natural_exit_retaining_native(timeout) {
            Ok(lillux::exec::SelectedNativeTerminalWaitOutcome::Collected(running)) => Ok(
                SelectedNativeExecutionWaitOutcome::Collected(rebuild(running)),
            ),
            Ok(lillux::exec::SelectedNativeTerminalWaitOutcome::Incomplete(running)) => Ok(
                SelectedNativeExecutionWaitOutcome::Incomplete(rebuild(running)),
            ),
            Ok(lillux::exec::SelectedNativeTerminalWaitOutcome::Failed(running)) => {
                Ok(SelectedNativeExecutionWaitOutcome::Failed(rebuild(running)))
            }
            Err(running) => Err(rebuild(running)),
        }
    }

    /// Read the fixed-size diagnostic tail already captured by Lillux without
    /// changing process ownership or settlement.
    pub fn stderr_diagnostic_tail(&self) -> Option<String> {
        self.running.stderr_diagnostic_tail()
    }

    /// Settle a process that exits naturally within `timeout`, or return the
    /// execution with ownership intact if it is live or cleanup is unproved.
    /// Target exit alone must not grant the caller completed-cleanup authority.
    pub fn wait_for_natural_exit(
        self,
        timeout: std::time::Duration,
    ) -> Result<ExecutionCompletion, Self> {
        let Self {
            running,
            debug,
            selected_launch_context,
        } = self;
        match running.wait_for_natural_exit(timeout) {
            Ok(result) => {
                let rendered_debug = debug.map(|capture| capture.into_block(&result));
                let mut completion = translate_result(result);
                if let Some(rendered_debug) = rendered_debug {
                    inject_debug(&mut completion, rendered_debug);
                }
                Ok(completion)
            }
            Err(running) => Err(Self {
                running,
                debug,
                selected_launch_context,
            }),
        }
    }

    /// Best-effort kill of the retained process group before the owning
    /// process exits without destructors. Not cleanup proof; returns the PID
    /// that owns the signalled group.
    pub fn kill_retained_group_before_exit(&self) -> u32 {
        self.running.kill_retained_group_before_exit()
    }

    pub fn abort(self) {
        self.running.abort();
    }

    /// Terminate the complete supervised ownership unit and prove the wrapper
    /// was reaped. Persistent pools use this form because cleanup is part of
    /// their resource-accounting boundary, not a best-effort drop fallback.
    pub fn abort_and_reap_checked(self) -> Result<(), EngineError> {
        self.running
            .abort_and_reap_checked()
            .map_err(|reason| EngineError::ExecutionFailed { reason })
    }

    /// Block until the subprocess completes and return the completion.
    pub fn wait(self) -> ExecutionCompletion {
        self.wait_interruptible(|| false)
    }

    /// Protocol failure is settled by the existing exact process wait owner,
    /// never by an observer retaining a second signal authority.
    pub fn wait_interruptible(self, interrupted: impl FnMut() -> bool) -> ExecutionCompletion {
        let result = self.running.wait_interruptible(interrupted);
        let debug = self.debug.map(|c| c.into_block(&result));
        let mut completion = translate_result(result);
        if let Some(debug) = debug {
            inject_debug(&mut completion, debug);
        }
        completion
    }

    /// Lillux coordinates observation and settlement under one wait owner;
    /// do not split them into competing jobs on a bounded blocking pool.
    pub fn wait_with_stdout<T: Send, E: Send>(
        self,
        observe: impl FnOnce(lillux::ProcessStdoutReader) -> Result<T, E> + Send,
    ) -> (
        ExecutionCompletion,
        Result<T, lillux::ProcessObservationError<E>>,
    ) {
        let (result, observation) = self.running.wait_with_stdout(observe);
        let debug = self.debug.map(|c| c.into_block(&result));
        let mut completion = translate_result(result);
        if let Some(debug) = debug {
            inject_debug(&mut completion, debug);
        }
        (completion, observation)
    }

    pub fn wait_with_stdout_interruptible<T: Send, E: Send>(
        self,
        observe: impl FnOnce(lillux::ProcessStdoutReader) -> Result<T, E> + Send,
        interrupted: impl FnMut() -> bool,
    ) -> (
        ExecutionCompletion,
        Result<T, lillux::ProcessObservationError<E>>,
    ) {
        let (result, observation) = self
            .running
            .wait_with_stdout_interruptible(observe, interrupted);
        let debug = self.debug.map(|c| c.into_block(&result));
        let mut completion = translate_result(result);
        if let Some(debug) = debug {
            inject_debug(&mut completion, debug);
        }
        (completion, observation)
    }
}

/// Spawn a plan's subprocess at its attachment boundary without permitting
/// target execution. The exact identity is accessible for durable attachment.
pub fn spawn_plan(
    plan: &ExecutionPlan,
    ctx: &EngineContext,
) -> Result<SpawnedExecutionAwaitingAttachment, EngineError> {
    spawn_plan_with_scope(plan, ctx, None)
}

/// Spawn with exact node-selected resource evidence and descriptor authority.
/// Selection is performed by the daemon; this boundary independently checks
/// it against the signed target before Lillux receives any device handle.
pub fn spawn_plan_with_resources(
    plan: &ExecutionPlan,
    ctx: &EngineContext,
    selections: &[crate::contracts::ExecutionResourceSelection],
    devices: Option<&lillux::CharacterDeviceSet>,
) -> Result<SpawnedExecutionAwaitingAttachment, EngineError> {
    spawn_plan_with_scope_and_resources(plan, ctx, None, selections, devices)
}

/// The scope is allocated and durably retained by the existing launch owner,
/// not inferred from a kind name or provider-specific executable.
pub(crate) fn spawn_plan_with_scope(
    plan: &ExecutionPlan,
    ctx: &EngineContext,
    scope: Option<lillux::ProcessScope>,
) -> Result<SpawnedExecutionAwaitingAttachment, EngineError> {
    validate_plan_target_without_selection(plan)?;
    spawn_first_plan_node(plan, ctx, scope, None, None, None)
}

pub(crate) fn spawn_plan_with_scope_and_resources(
    plan: &ExecutionPlan,
    ctx: &EngineContext,
    scope: Option<lillux::ProcessScope>,
    selections: &[crate::contracts::ExecutionResourceSelection],
    devices: Option<&lillux::CharacterDeviceSet>,
) -> Result<SpawnedExecutionAwaitingAttachment, EngineError> {
    spawn_plan_with_scope_and_resources_until(plan, ctx, scope, selections, devices, None, None)
}

/// Original expiry is carried through plan/isolation preparation and native birth.
/// The higher launch owner retains admission, funding and uncertainty.
pub fn spawn_plan_with_resources_until(
    plan: &ExecutionPlan,
    ctx: &EngineContext,
    selections: &[crate::contracts::ExecutionResourceSelection],
    devices: Option<&lillux::CharacterDeviceSet>,
    deadline: lillux::time::MonotonicDeadline,
) -> Result<SpawnedExecutionAwaitingAttachment, EngineError> {
    spawn_plan_with_scope_and_resources_until(
        plan,
        ctx,
        None,
        selections,
        devices,
        Some(deadline),
        None,
    )
}

/// Forward an owned original window through the existing admitted plan path.
/// The caller retains its original funding, Runtime intent and settlement owner.
pub fn spawn_plan_with_original_namespace_occupancy(
    plan: &ExecutionPlan,
    ctx: &EngineContext,
    selections: &[crate::contracts::ExecutionResourceSelection],
    devices: &lillux::CharacterDeviceSet,
    original_window: lillux::time::OriginalNamespaceOccupancyHandoff,
) -> Result<SpawnedExecutionAwaitingAttachment, EngineError> {
    let deadline = original_window.original_deadline();
    spawn_plan_with_scope_and_resources_until(
        plan,
        ctx,
        None,
        selections,
        Some(devices),
        Some(deadline),
        Some(original_window),
    )
}

fn spawn_plan_with_scope_and_resources_until(
    plan: &ExecutionPlan,
    ctx: &EngineContext,
    scope: Option<lillux::ProcessScope>,
    selections: &[crate::contracts::ExecutionResourceSelection],
    devices: Option<&lillux::CharacterDeviceSet>,
    deadline: Option<lillux::time::MonotonicDeadline>,
    original_window: Option<lillux::time::OriginalNamespaceOccupancyHandoff>,
) -> Result<SpawnedExecutionAwaitingAttachment, EngineError> {
    if original_window.is_some() && (scope.is_some() || devices.is_none() || deadline.is_none()) {
        return Err(EngineError::Internal("original namespace occupancy requires its exact device authority, original deadline and no local process scope".into()));
    }
    if deadline.is_some_and(|expiry| expiry.has_elapsed()) {
        return Err(EngineError::Internal(
            "original held-spawn deadline expired".into(),
        ));
    }
    if selections.iter().any(|selection| {
        selection.enforcement
            == crate::contracts::ExecutionResourceEnforcement::CharacterDeviceGrant
    }) && !ctx.isolation.is_enforced()
    {
        return Err(EngineError::Internal(
            "execution-restricted resource requires enforced exact device isolation".to_owned(),
        ));
    }
    validate_plan_target_with_selection(plan, selections, devices)?;
    spawn_first_plan_node(plan, ctx, scope, devices, deadline, original_window)
}

fn spawn_first_plan_node(
    plan: &ExecutionPlan,
    ctx: &EngineContext,
    scope: Option<lillux::ProcessScope>,
    devices: Option<&lillux::CharacterDeviceSet>,
    deadline: Option<lillux::time::MonotonicDeadline>,
    original_window: Option<lillux::time::OriginalNamespaceOccupancyHandoff>,
) -> Result<SpawnedExecutionAwaitingAttachment, EngineError> {
    let effective_ctx = context_with_plan_limits(plan, ctx)?;
    let ctx = &effective_ctx;
    if let Some(node) = plan.nodes.first() {
        match node {
            PlanNode::DispatchSubprocess { spec, .. } => {
                return spawn_subprocess(
                    spec,
                    plan.debug_raw,
                    &plan.root_ref,
                    plan.filesystem_authority_ceiling,
                    plan.network_authority_ceiling,
                    ctx,
                    scope,
                    devices,
                    deadline,
                    original_window,
                );
            }
            PlanNode::Complete { .. } => {
                return Err(EngineError::Internal(
                    "plan has no subprocess node to spawn".to_string(),
                ));
            }
        }
    }
    Err(EngineError::Internal("empty plan".to_string()))
}

fn spawn_subprocess(
    spec: &PlanSubprocessSpec,
    debug_raw: bool,
    item_ref: &str,
    filesystem_authority_ceiling: crate::isolation::IsolationFilesystemAuthorityCeiling,
    network_authority_ceiling: crate::isolation::IsolationNetworkAuthorityCeiling,
    ctx: &EngineContext,
    scope: Option<lillux::ProcessScope>,
    devices: Option<&lillux::CharacterDeviceSet>,
    deadline: Option<lillux::time::MonotonicDeadline>,
    original_window: Option<lillux::time::OriginalNamespaceOccupancyHandoff>,
) -> Result<SpawnedExecutionAwaitingAttachment, EngineError> {
    let (request, selected_launch_context) = isolation_plan_request_awaiting_attachment(
        spec,
        item_ref,
        filesystem_authority_ceiling,
        network_authority_ceiling,
        ctx,
        scope,
        devices,
        original_window,
    )?;
    let debug = debug_raw.then(|| DebugCapture::from_spec(spec));

    // Refuse selected expiry immediately before actual process contact. The
    // clock is the original handoff clock, never a relative replacement.
    if selected_launch_context
        .as_ref()
        .is_some_and(|context| context.original_deadline.has_elapsed())
    {
        return Err(EngineError::Internal(
            "selected compiled launch context expired before spawn".into(),
        ));
    }
    let pending = if let Some(context) = selected_launch_context.as_ref() {
        request.spawn_until(context.original_deadline)?
    } else {
        match deadline {
            Some(expiry) => request.spawn_until(expiry)?,
            None => request.spawn().map_err(subprocess_spawn_error)?,
        }
    };
    Ok(SpawnedExecutionAwaitingAttachment {
        pending,
        debug,
        selected_launch_context,
    })
}

pub(crate) fn subprocess_spawn_error(result: lillux::SubprocessResult) -> EngineError {
    // Lillux retains the bounded, structured launcher refusal separately from
    // workload stderr. Preserve it just as handler/preparer launch does; the
    // generic stderr placeholder is not an actionable isolation diagnosis.
    let placeholder_refusal = result
        .launcher_refusal
        .as_deref()
        .and_then(launch_placeholder_refusal);
    EngineError::SubprocessSpawnFailed {
        reason: match result.launcher_refusal {
            Some(refusal) => format!("isolation adapter refused launch: {refusal}"),
            None => format!("subprocess spawn failed: {}", result.stderr),
        },
        aborted_before_attachment: result.aborted_before_attachment,
        placeholder_refusal,
    }
}

/// The typed overlay placeholder refusal a launch refusal carries, decoded
/// strictly: a `launch_refused` diagnostic whose details are exactly the
/// closed reason and a canonical project-relative path. Any other refusal,
/// or a malformed one, carries none (it stays the launch refusal's text).
pub(crate) fn launch_placeholder_refusal(
    diagnostic: &str,
) -> Option<lillux::LinuxOverlayPlaceholderRefusal> {
    let diagnostic: ryeos_isolation_protocol::IsolationDiagnostic =
        ryeos_isolation_protocol::from_json_str_strict(diagnostic).ok()?;
    if diagnostic.code != ryeos_isolation_protocol::IsolationDiagnosticCode::LaunchRefused
        || diagnostic.details.len() != 2
    {
        return None;
    }
    let reason = lillux::LinuxOverlayPlaceholderReason::from_name(
        diagnostic
            .details
            .get(ryeos_isolation_protocol::PLACEHOLDER_REFUSAL_DETAIL)?,
    )?;
    let path = diagnostic
        .details
        .get(ryeos_isolation_protocol::PLACEHOLDER_PATH_DETAIL)?;
    ryeos_state::objects::validate_canonical_project_relative_path(path).ok()?;
    Some(lillux::LinuxOverlayPlaceholderRefusal {
        reason,
        path: path.clone(),
    })
}

fn isolation_plan_request(
    spec: &PlanSubprocessSpec,
    item_ref: &str,
    filesystem_authority_ceiling: crate::isolation::IsolationFilesystemAuthorityCeiling,
    network_authority_ceiling: crate::isolation::IsolationNetworkAuthorityCeiling,
    ctx: &EngineContext,
) -> Result<lillux::SubprocessRequest, EngineError> {
    let (request, project_path, verified_code, verbatim_env_names) =
        isolation_plan_request_parts(spec, ctx)?;
    let filesystem_authority_ceiling = ctx
        .isolation_filesystem_authority_ceiling
        .intersect(filesystem_authority_ceiling);
    let node_filesystem = filesystem_authority_ceiling
        == crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy;
    ctx.isolation.apply(
        request,
        crate::isolation::IsolationLaunchContext {
            project_path,
            project_authority: ctx.isolation_project_authority,
            immutable_project: ctx.isolation_immutable_project.as_ref(),
            workspace_view: ctx.isolation_workspace_view.as_ref(),
            filesystem_authority_ceiling,
            network_authority_ceiling: ctx
                .isolation_network_authority_ceiling
                .intersect(network_authority_ceiling),
            live_access: ctx.isolation_live_access_authority.as_ref(),
            // This is one explicit daemon-admitted state root, not a node
            // policy mount. Isolation pins and bounds it independently even
            // under captured_execution (e.g. a session-private home).
            state_root: ctx.isolation_state_root.as_deref(),
            bundle_state_home: ctx.isolation_bundle_state_home.as_ref(),
            checkpoint_dir: ctx.isolation_checkpoint_dir.as_deref(),
            checkpoint_authority: ctx.isolation_checkpoint_authority.as_deref(),
            daemon_socket_path: ctx.isolation_daemon_socket_path.as_deref(),
            captured_callback_socket: ctx.isolation_captured_callback_socket,
            bundle_roots: if node_filesystem {
                &ctx.isolation_bundle_roots
            } else {
                &[]
            },
            verified_code: &verified_code,
            verified_command: ctx
                .isolation_verified_command
                .as_ref()
                .map(|command| command as &dyn crate::isolation::IsolationCommandAuthority)
                .or_else(|| {
                    spec.verified_command.as_ref().map(|command| {
                        command.code() as &dyn crate::isolation::IsolationCommandAuthority
                    })
                }),
            external_read_only_mounts: &ctx.isolation_external_read_only_mounts,
            writable_runtime_view_mounts: &ctx.isolation_writable_runtime_view_mounts,
            producer_prepared_mounts: &[],
            target_channels: &ctx.isolation_target_channels,
            target_sealed_payloads: &ctx.isolation_target_sealed_payloads,
            item_ref,
            thread_id: &ctx.thread_id,
            verbatim_env_names: &verbatim_env_names,
        },
    )
}

fn isolation_plan_request_awaiting_attachment(
    spec: &PlanSubprocessSpec,
    item_ref: &str,
    filesystem_authority_ceiling: crate::isolation::IsolationFilesystemAuthorityCeiling,
    network_authority_ceiling: crate::isolation::IsolationNetworkAuthorityCeiling,
    ctx: &EngineContext,
    scope: Option<lillux::ProcessScope>,
    devices: Option<&lillux::CharacterDeviceSet>,
    original_window: Option<lillux::time::OriginalNamespaceOccupancyHandoff>,
) -> Result<
    (
        crate::isolation::IsolationRequestAwaitingAttachment,
        Option<SelectedOriginalLaunchContext>,
    ),
    EngineError,
> {
    let (request, project_path, verified_code, verbatim_env_names) =
        isolation_plan_request_parts(spec, ctx)?;
    let filesystem_authority_ceiling = ctx
        .isolation_filesystem_authority_ceiling
        .intersect(filesystem_authority_ceiling);
    let node_filesystem = filesystem_authority_ceiling
        == crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy;
    let context = (
        request,
        crate::isolation::IsolationLaunchContext {
            project_path,
            project_authority: ctx.isolation_project_authority,
            immutable_project: ctx.isolation_immutable_project.as_ref(),
            workspace_view: ctx.isolation_workspace_view.as_ref(),
            filesystem_authority_ceiling,
            network_authority_ceiling: ctx
                .isolation_network_authority_ceiling
                .intersect(network_authority_ceiling),
            live_access: ctx.isolation_live_access_authority.as_ref(),
            // Keep the exact launch-owned state authority on the held path
            // too; only ambient node-policy mounts are removed by this ceiling.
            state_root: ctx.isolation_state_root.as_deref(),
            bundle_state_home: ctx.isolation_bundle_state_home.as_ref(),
            checkpoint_dir: ctx.isolation_checkpoint_dir.as_deref(),
            checkpoint_authority: ctx.isolation_checkpoint_authority.as_deref(),
            daemon_socket_path: ctx.isolation_daemon_socket_path.as_deref(),
            captured_callback_socket: ctx.isolation_captured_callback_socket,
            bundle_roots: if node_filesystem {
                &ctx.isolation_bundle_roots
            } else {
                &[]
            },
            verified_code: &verified_code,
            verified_command: ctx
                .isolation_verified_command
                .as_ref()
                .map(|command| command as &dyn crate::isolation::IsolationCommandAuthority)
                .or_else(|| {
                    spec.verified_command.as_ref().map(|command| {
                        command.code() as &dyn crate::isolation::IsolationCommandAuthority
                    })
                }),
            external_read_only_mounts: &ctx.isolation_external_read_only_mounts,
            writable_runtime_view_mounts: &ctx.isolation_writable_runtime_view_mounts,
            producer_prepared_mounts: &[],
            target_channels: &ctx.isolation_target_channels,
            target_sealed_payloads: &ctx.isolation_target_sealed_payloads,
            item_ref,
            thread_id: &ctx.thread_id,
            verbatim_env_names: &verbatim_env_names,
        },
    );
    if let Some(original_window) = original_window {
        if scope.is_some() {
            return Err(EngineError::Internal(
                "original namespace occupancy cannot use a local process scope".into(),
            ));
        }
        let devices = devices.ok_or_else(|| {
            EngineError::Internal(
                "original namespace occupancy lacks selected device authority".into(),
            )
        })?;
        // Borrow the original expiry before moving its one-use handoff.
        let original_deadline = original_window.original_deadline();
        if original_deadline.has_elapsed() {
            return Err(EngineError::Internal(
                "selected original launch context expired before compilation".into(),
            ));
        }
        let mut applied = ctx
            .isolation
            .apply_awaiting_attachment_with_original_namespace_occupancy(
                context.0,
                context.1,
                devices,
                original_window,
            )?;
        // Construct only here, from this actual selected compiler return.
        // Public provenance/receipt DTOs are not authority constructors.
        let backend_capture = applied
            .request
            .take_original_backend_capture()
            .ok_or_else(|| {
                EngineError::Internal(
                    "selected compiler omitted actual backend capture custody".into(),
                )
            })?;
        let expected_applied_launch = applied.expected_applied_launch.ok_or_else(|| {
            EngineError::Internal("selected compiler omitted target commitments".into())
        })?;
        let expected_mount_preparation = applied.expected_mount_preparation.ok_or_else(|| {
            EngineError::Internal("selected compiler omitted mount commitments".into())
        })?;
        let command_binding = applied.original_command_binding.take().ok_or_else(|| {
            EngineError::Internal("selected compiler omitted actual command custody".into())
        })?;
        command_binding.require_same_compilation(
            &expected_applied_launch,
            &expected_mount_preparation,
            &backend_capture,
        )?;
        if original_deadline.has_elapsed() {
            return Err(EngineError::Internal(
                "selected original launch context expired during compilation".into(),
            ));
        }
        let selected_launch_context = SelectedOriginalLaunchContext {
            expected_applied_launch,
            expected_mount_preparation,
            original_deadline,
            backend_capture,
        };
        return Ok((applied.request, Some(selected_launch_context)));
    }
    match devices {
        Some(devices) => ctx
            .isolation
            .apply_awaiting_attachment_in_scope_with_devices(context.0, context.1, scope, devices),
        None => ctx
            .isolation
            .apply_awaiting_attachment_in_scope_with_provenance(context.0, context.1, scope),
    }
    .map(|applied| (applied.request, None))
}

fn isolation_plan_request_parts<'a>(
    spec: &'a PlanSubprocessSpec,
    ctx: &'a EngineContext,
) -> Result<
    (
        lillux::SubprocessRequest,
        &'a std::path::Path,
        Vec<crate::isolation::IsolationVerifiedCode>,
        Vec<String>,
    ),
    EngineError,
> {
    let mut request = spec_to_request(spec)?;
    // Secret values join only this final request, after the serializable spec
    // was converted. A name the plan already binds is refused, never replaced.
    let mut verbatim_env_names = Vec::new();
    if let Some(secret_env) = ctx.secret_env.as_deref() {
        secret_env
            .append_to(&mut request.envs)
            .map_err(|name| EngineError::ExecutionFailed {
                reason: format!(
                    "delivered secret `{name}` collides with an environment name already bound by the plan"
                ),
            })?;
        verbatim_env_names.extend(secret_env.names().map(str::to_owned));
    }
    request.limits = ctx.subprocess_limits;
    request
        .inherited_fds
        .extend(ctx.inherited_fds.iter().cloned());
    let mut verified_code = ctx.isolation_verified_code.clone();
    if let Some(command) = &spec.verified_command {
        let command = command.code();
        if !verified_code.contains(command) {
            verified_code.push(command.clone());
        }
    }
    let project_path = if let Some(workspace) = ctx.isolation_workspace.as_deref() {
        workspace
    } else {
        match &ctx.project_context {
            crate::contracts::ProjectContext::LocalPath { path } => path.as_path(),
            crate::contracts::ProjectContext::None
            | crate::contracts::ProjectContext::SnapshotHash { .. }
            | crate::contracts::ProjectContext::ProjectRef { .. }
                if !ctx.isolation.is_enforced() =>
            {
                // Disabled mode is an exact no-op. The value is never resolved or
                // promoted into mount authority, but apply still accepts one
                // uniform launch-context shape.
                ctx.app_root.as_path()
            }
            crate::contracts::ProjectContext::None
            | crate::contracts::ProjectContext::SnapshotHash { .. }
            | crate::contracts::ProjectContext::ProjectRef { .. } => {
                return Err(EngineError::IsolationPolicyRefused {
                    reason: "enforced executable plan requires an authoritative project context"
                        .to_string(),
                });
            }
        }
    };
    Ok((request, project_path, verified_code, verbatim_env_names))
}

/// Truncate a string for inclusion in error payloads.
/// Returns the original if already short enough; otherwise returns
/// the first `max_len` chars + "… (truncated, N bytes total)".
fn truncate_for_error(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_owned()
    } else {
        // Walk back to a char boundary so we never slice mid-codepoint.
        let mut end = max_len;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}… (truncated, {} bytes total)", &s[..end], s.len())
    }
}

/// Retain the LAST `max_len` bytes of `s` (the tail), where a tool's real
/// error — a Python traceback, a final `logger.error(...)` — usually
/// lands. Char-boundary safe; prefixes a marker when bytes were dropped.
fn truncate_tail_for_error(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        return s.to_owned();
    }
    // Walk forward to a char boundary so we never slice mid-codepoint.
    let mut start = s.len() - max_len;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    format!("… (truncated, {} bytes total)\n{}", s.len(), &s[start..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::*;
    use std::collections::HashMap;
    use std::fs;
    use std::path::PathBuf;

    fn tempdir() -> PathBuf {
        use std::time::SystemTime;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos() as u64;
        let dir = std::env::temp_dir().join(format!(
            "rye_dispatch_test_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn host_executable(name: &str) -> String {
        let search_path = std::env::var_os("PATH").expect("test PATH is set");
        std::env::split_paths(&search_path)
            .map(|directory| directory.join(name))
            .find(|candidate| candidate.is_file())
            .and_then(|candidate| std::fs::canonicalize(candidate).ok())
            .unwrap_or_else(|| panic!("test executable `{name}` is not available on PATH"))
            .to_string_lossy()
            .into_owned()
    }

    fn test_engine_context() -> EngineContext {
        let app_root = tempdir();
        let policy_dir = app_root.join(".ryeos/test-fixtures");
        fs::create_dir_all(&policy_dir).unwrap();
        let mut isolation_policy = crate::isolation::IsolationPolicy::disabled_for_authoring();
        isolation_policy.filesystem.readable.clear();
        isolation_policy.filesystem.writable = vec!["{project}".into()];
        isolation_policy.network.mode = crate::isolation::IsolationNetworkMode::Isolated;
        isolation_policy.limits.open_files = Some(128);
        fs::write(
            policy_dir.join("isolation-policy.yaml"),
            serde_yaml::to_string(&isolation_policy).unwrap(),
        )
        .unwrap();
        let isolation =
            std::sync::Arc::new(crate::isolation::IsolationRuntime::load(&app_root).unwrap());
        EngineContext {
            app_root,
            isolation,
            isolation_project_authority: crate::isolation::IsolationProjectAuthority::External,
            isolation_immutable_project: None,
            isolation_workspace_view: None,
            isolation_filesystem_authority_ceiling:
                crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            isolation_network_authority_ceiling:
                crate::isolation::IsolationNetworkAuthorityCeiling::NodePolicy,
            isolation_live_access_authority: Some(
                crate::isolation::IsolationLiveAccessAuthority::UnconfinedHost {
                    authorized_write_namespaces: vec!["project".into()],
                },
            ),
            isolation_state_root: None,
            isolation_bundle_state_home: None,
            isolation_checkpoint_dir: None,
            isolation_checkpoint_authority: None,
            isolation_daemon_socket_path: None,
            isolation_captured_callback_socket: false,
            isolation_bundle_roots: Vec::new(),
            isolation_verified_code: Vec::new(),
            isolation_verified_command: None,
            isolation_external_read_only_mounts: Vec::new(),
            isolation_writable_runtime_view_mounts: Vec::new(),
            isolation_target_channels: Vec::new(),
            isolation_target_sealed_payloads: Vec::new(),
            isolation_workspace: None,
            subprocess_limits: None,
            inherited_fds: Vec::new(),
            thread_id: "thread:test".into(),
            chain_root_id: "chain:test".into(),
            current_site_id: "site:test".into(),
            origin_site_id: "site:test".into(),
            upstream_site_id: None,
            upstream_thread_id: None,
            continuation_from_id: None,
            requested_by: EffectivePrincipal::Local(Principal {
                fingerprint: "fp:test".into(),
                scopes: vec!["execute".into()],
            }),
            project_context: ProjectContext::None,
            launch_mode: LaunchMode::Wait,
            secret_env: None,
        }
    }

    fn make_plan(nodes: Vec<PlanNode>) -> ExecutionPlan {
        ExecutionPlan {
            plan_id: "plan:test".into(),
            root_executor_id: "@test".into(),
            root_ref: "tool:test".into(),
            item_kind: "tool".into(),
            thread_kind: Some("tool".into()),
            nodes,
            entrypoint: PlanNodeId("entry:test".into()),
            capabilities: PlanCapabilities::default(),
            materialization_requirements: Vec::new(),
            network_authority_ceiling:
                crate::isolation::IsolationNetworkAuthorityCeiling::NodePolicy,
            filesystem_authority_ceiling:
                crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            execution_posture: crate::contracts::ExecutionPosture::Confined,
            target_requirement: None,
            current_target_request: None,
            endpoint_requirement: crate::contracts::ExecutionEndpointRequirement::Local {},
            external_endpoint_binding: None,
            subprocess_limits: None,
            resource_authority_ceiling:
                crate::contracts::ExecutionResourceAuthorityCeiling::NodePolicy,
            cache_key: "test".into(),
            executor_chain: vec!["@test".into()],
            executor_authorities: Vec::new(),
            runtime_identity: None,
            debug_raw: false,
        }
    }

    #[test]
    fn retained_limits_can_only_narrow_existing_context_limits() {
        let mut plan = make_plan(Vec::new());
        plan.subprocess_limits = Some(crate::contracts::ExecutionSubprocessLimits {
            max_open_files: None,
            max_address_space_bytes: Some(134217728),
            max_cpu_seconds: Some(3),
            max_processes: None,
            deny_process_creation: true,
            max_stdout_bytes: Some(32768),
            max_stderr_bytes: Some(8192),
        });
        let mut ctx = test_engine_context();
        ctx.subprocess_limits = Some(lillux::SubprocessLimits {
            max_cpu_seconds: Some(2),
            max_stdout_bytes: Some(4096),
            ..Default::default()
        });
        let effective = context_with_plan_limits(&plan, &ctx).unwrap();
        let limits = effective.subprocess_limits.unwrap();
        assert_eq!(limits.max_cpu_seconds, Some(2));
        assert_eq!(limits.max_stdout_bytes, Some(4096));
        assert_eq!(limits.max_stderr_bytes, Some(8192));
        assert!(limits.deny_process_creation);
        assert!(!ctx.subprocess_limits.unwrap().deny_process_creation);
        plan.subprocess_limits.as_mut().unwrap().max_cpu_seconds = Some(0);
        assert!(context_with_plan_limits(&plan, &ctx).is_err());
    }

    #[test]
    fn endpoint_planning_sealing_and_local_dispatch_have_distinct_guards() {
        use crate::contracts::{ExecutionEndpointRequirement, ExternalEndpointBindingIdentity};
        let mut plan = make_plan(Vec::new());
        plan.validate_endpoint_for_planning().unwrap();
        plan.validate_endpoint_for_sealing().unwrap();
        validate_plan_target_without_selection(&plan).unwrap();
        validate_plan_target_with_selection(&plan, &[], None).unwrap();
        let binding = ExternalEndpointBindingIdentity {
            binding_id: "farm-direct".into(),
            binding_digest: "a".repeat(64),
        };
        plan.external_endpoint_binding = Some(binding.clone());
        assert!(plan.validate_endpoint_for_planning().is_err());
        assert!(plan.validate_endpoint_for_sealing().is_err());
        assert!(validate_plan_target_without_selection(&plan).is_err());
        plan.external_endpoint_binding = None;
        plan.endpoint_requirement = ExecutionEndpointRequirement::External {
            binding_id: "farm-direct".into(),
            stdout_max_bytes: 1024,
            stderr_max_bytes: 1024,
        };
        plan.validate_endpoint_for_planning().unwrap();
        assert!(plan.validate_endpoint_for_sealing().is_err());
        assert!(validate_plan_target_without_selection(&plan).is_err());
        assert!(validate_plan_target_with_selection(&plan, &[], None).is_err());
        plan.external_endpoint_binding = Some(binding);
        plan.validate_endpoint_for_sealing().unwrap();
        assert!(validate_plan_target_without_selection(&plan).is_err());
        assert!(validate_plan_target_with_selection(&plan, &[], None).is_err());
        // These public entry points must refuse before reaching any spawn,
        // even with an empty plan and no platform/resource selector.
        let context = test_engine_context();
        assert!(execute_plan(&plan, &context).is_err());
        assert!(spawn_plan(&plan, &context).is_err());
        assert!(spawn_plan_with_resources(&plan, &context, &[], None).is_err());
        plan.external_endpoint_binding.as_mut().unwrap().binding_id = "other".into();
        assert!(plan.validate_endpoint_for_planning().is_err());
        plan.external_endpoint_binding.as_mut().unwrap().binding_id = "farm-direct".into();
        plan.external_endpoint_binding
            .as_mut()
            .unwrap()
            .binding_digest = "A".repeat(64);
        assert!(plan.validate_endpoint_for_sealing().is_err());
    }

    #[test]
    fn endpoint_plan_wire_requires_explicit_intent_and_binding_presence() {
        use crate::contracts::{ExecutionEndpointRequirement, ExternalEndpointBindingIdentity};
        let mut plan = make_plan(Vec::new());
        let local = serde_json::to_value(&plan).unwrap();
        assert_eq!(
            local["endpoint_requirement"],
            serde_json::json!({"kind":"local"})
        );
        assert!(local["external_endpoint_binding"].is_null());
        for field in [
            "endpoint_requirement",
            "external_endpoint_binding",
            "subprocess_limits",
        ] {
            let mut predecessor = local.clone();
            predecessor.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<ExecutionPlan>(predecessor).is_err());
        }
        plan.endpoint_requirement = ExecutionEndpointRequirement::External {
            binding_id: "farm-direct".into(),
            stdout_max_bytes: 1024,
            stderr_max_bytes: 1024,
        };
        plan.external_endpoint_binding = Some(ExternalEndpointBindingIdentity {
            binding_id: "farm-direct".into(),
            binding_digest: "a".repeat(64),
        });
        let exact = serde_json::to_value(&plan).unwrap();
        let restored: ExecutionPlan = serde_json::from_value(exact.clone()).unwrap();
        restored.validate_endpoint_for_sealing().unwrap();
        assert_ne!(
            lillux::canonical_json(&local).unwrap(),
            lillux::canonical_json(&exact).unwrap()
        );
        plan.external_endpoint_binding
            .as_mut()
            .unwrap()
            .binding_digest = "b".repeat(64);
        assert_ne!(
            lillux::canonical_json(&exact).unwrap(),
            lillux::canonical_json(&serde_json::to_value(&plan).unwrap()).unwrap()
        );
        let mut unknown = exact;
        unknown["external_endpoint_binding"]["provider_url"] = "https://provider".into();
        assert!(serde_json::from_value::<ExecutionPlan>(unknown).is_err());
    }

    #[test]
    fn dispatch_echo() {
        let plan = make_plan(vec![
            PlanNode::DispatchSubprocess {
                id: PlanNodeId("entry:test".into()),
                spec: Box::new(PlanSubprocessSpec {
                    cmd: "/bin/echo".into(),
                    verified_command: None,
                    args: vec!["hello world".into()],
                    cwd: Some(tempdir()),
                    env: HashMap::new(),
                    env_sources: HashMap::new(),
                    stdin: None,
                    timeout_secs: 300,
                    execution: Default::default(),
                }),
                tool_path: None,
                executor_chain: Vec::new(),
            },
            PlanNode::Complete {
                id: PlanNodeId("complete:test".into()),
            },
        ]);

        let ctx = test_engine_context();
        let completion = execute_plan(&plan, &ctx).unwrap();
        assert_eq!(completion.status, ThreadTerminalStatus::Completed);
        assert!(
            completion.metadata.as_ref().unwrap()["pid"]
                .as_u64()
                .is_some()
        );
        // No flag ⇒ no debug block (the normal path is untouched).
        assert!(
            completion.metadata.as_ref().unwrap().get("debug").is_none(),
            "debug block must be absent without --debug-raw"
        );
    }

    #[test]
    fn debug_raw_attaches_debug_block_with_keys_not_values() {
        let mut env = HashMap::new();
        env.insert(
            "EXAMPLE_SECRET".to_string(),
            "super-secret-value".to_string(),
        );
        let mut plan = make_plan(vec![
            PlanNode::DispatchSubprocess {
                id: PlanNodeId("entry:test".into()),
                spec: Box::new(PlanSubprocessSpec {
                    cmd: "/bin/echo".into(),
                    verified_command: None,
                    args: vec!["hello debug".into()],
                    cwd: Some(tempdir()),
                    env,
                    env_sources: HashMap::new(),
                    stdin: None,
                    timeout_secs: 300,
                    execution: Default::default(),
                }),
                tool_path: None,
                executor_chain: Vec::new(),
            },
            PlanNode::Complete {
                id: PlanNodeId("complete:test".into()),
            },
        ]);
        plan.debug_raw = true;

        let ctx = test_engine_context();
        let completion = execute_plan(&plan, &ctx).unwrap();
        let debug = completion.metadata.as_ref().unwrap()["debug"].clone();
        assert_eq!(debug["cmd"], "/bin/echo");
        assert_eq!(debug["interpreter"], "/bin/echo");
        assert_eq!(debug["args"][0], "hello debug");
        assert_eq!(debug["exit_code"], 0);
        assert_eq!(debug["timed_out"], false);
        assert!(debug["stdout"].as_str().unwrap().contains("hello debug"));
        assert_eq!(debug["env_keys"][0], "EXAMPLE_SECRET");
        // The block carries env KEYS only — never values.
        assert!(
            !debug.to_string().contains("super-secret-value"),
            "debug block must not leak env values: {debug}"
        );
    }

    #[test]
    fn dispatch_with_cmd_python() {
        let dir = tempdir();
        let script = dir.join("test.py");
        fs::write(
            &script,
            "import json; print(json.dumps({'status': 'ok'}))\n",
        )
        .unwrap();

        let plan = make_plan(vec![
            PlanNode::DispatchSubprocess {
                id: PlanNodeId("entry:test".into()),
                spec: Box::new(PlanSubprocessSpec {
                    cmd: host_executable("python3"),
                    verified_command: None,
                    args: vec![script.to_string_lossy().to_string().into()],
                    cwd: Some(dir),
                    env: HashMap::new(),
                    env_sources: HashMap::new(),
                    stdin: None,
                    timeout_secs: 300,
                    execution: Default::default(),
                }),
                tool_path: None,
                executor_chain: Vec::new(),
            },
            PlanNode::Complete {
                id: PlanNodeId("complete:test".into()),
            },
        ]);

        let ctx = test_engine_context();
        let completion = execute_plan(&plan, &ctx).unwrap();
        assert_eq!(completion.status, ThreadTerminalStatus::Completed);
        let result = completion.result.unwrap();
        assert_eq!(result["status"], "ok");
    }

    #[test]
    fn dispatch_failure() {
        let plan = make_plan(vec![
            PlanNode::DispatchSubprocess {
                id: PlanNodeId("entry:test".into()),
                spec: Box::new(PlanSubprocessSpec {
                    cmd: "/bin/false".into(),
                    verified_command: None,
                    args: Vec::new(),
                    cwd: Some(tempdir()),
                    env: HashMap::new(),
                    env_sources: HashMap::new(),
                    stdin: None,
                    timeout_secs: 300,
                    execution: Default::default(),
                }),
                tool_path: None,
                executor_chain: Vec::new(),
            },
            PlanNode::Complete {
                id: PlanNodeId("complete:test".into()),
            },
        ]);

        let ctx = test_engine_context();
        let completion = execute_plan(&plan, &ctx).unwrap();
        assert_eq!(completion.status, ThreadTerminalStatus::Failed);
        assert!(completion.error.is_some());
    }

    #[test]
    fn terminal_output_interprets_json_and_plain_text_without_process_metadata() {
        for (stdout, expected) in [
            (r#"{"score":42}"#, serde_json::json!({"score": 42})),
            ("plain output\n", Value::String("plain output\n".into())),
            ("", Value::String(String::new())),
        ] {
            let completion = interpret_terminal_output(0, stdout, "healthy diagnostic");
            assert_eq!(completion.status, ThreadTerminalStatus::Completed);
            assert_eq!(completion.outcome_code.as_deref(), Some("exit:0"));
            assert_eq!(completion.result, Some(expected));
            assert!(completion.error.is_none());
            assert!(completion.metadata.is_none());
            assert!(completion.artifacts.is_empty());
            assert!(completion.final_cost.is_none());
            assert!(completion.continuation_request.is_none());
        }
    }

    #[test]
    fn terminal_output_zero_exit_preserves_all_json_soft_failure_signals() {
        let stderr = format!("{}FINAL_EXCEPTION", "traceback frame\n".repeat(1024));
        for stdout in [
            r#"{"success":false}"#,
            r#"{"error":"failed"}"#,
            r#"{"errors":["failed"]}"#,
        ] {
            let completion = interpret_terminal_output(0, stdout, &stderr);
            assert_eq!(completion.status, ThreadTerminalStatus::Failed);
            assert_eq!(completion.outcome_code.as_deref(), Some("exit:0"));
            assert_eq!(
                completion.result,
                Some(serde_json::from_str(stdout).unwrap())
            );
            let error = completion.error.unwrap();
            assert_eq!(error["soft_failure"], true);
            let tail = error["stderr"].as_str().unwrap();
            assert!(tail.starts_with("… (truncated,"));
            assert!(tail.ends_with("FINAL_EXCEPTION"));
            assert!(completion.metadata.is_none());
        }
        let success =
            interpret_terminal_output(0, r#"{"success":true,"error":null,"errors":[]}"#, "");
        assert_eq!(success.status, ThreadTerminalStatus::Completed);
    }

    #[test]
    fn terminal_output_nonzero_exit_overrides_success_json_and_retains_stderr_tail() {
        let stderr = format!("{}FINAL_EXCEPTION", "traceback frame\n".repeat(1024));
        let completion = interpret_terminal_output(7, r#"{"success":true}"#, &stderr);
        assert_eq!(completion.status, ThreadTerminalStatus::Failed);
        assert_eq!(completion.outcome_code.as_deref(), Some("exit:7"));
        assert!(completion.result.is_none());
        let error = completion.error.unwrap();
        assert_eq!(error["exit_code"], 7);
        assert_eq!(error["stdout"], r#"{"success":true}"#);
        assert!(
            error["stderr"]
                .as_str()
                .unwrap()
                .ends_with("FINAL_EXCEPTION")
        );
        assert!(completion.metadata.is_none());
    }

    fn exited_125(
        stderr: &str,
        target_not_executed: Option<Result<lillux::TargetNotExecuted, String>>,
    ) -> lillux::SubprocessResult {
        lillux::SubprocessResult {
            success: false,
            stdout: String::new(),
            stderr: stderr.into(),
            exit_code: 125,
            signal: None,
            duration_ms: 3.0,
            pid: 42,
            timed_out: false,
            launcher_refusal: None,
            aborted_before_attachment: None,
            target_not_executed,
            output_limit_exceeded: None,
            stdout_truncated: false,
            stderr_truncated: false,
            process_creation_busy: None,
        }
    }

    /// Only the adapter's not-executed statement makes engine_error/spawn;
    /// the completion carries the code and step and no node text, and the
    /// reason is kept apart for the operator-side record. An exit 125 whose
    /// stderr forges that statement's exact words stays a run failure.
    #[test]
    fn a_target_never_executed_is_engine_error_spawn_and_exit_125_alone_is_not() {
        let stderr = "sandbox target was not executed: stage=exec errno=2 target=/run/ryeos/verified-code/abc/tool.py: No such file or directory";
        let statement = lillux::TargetNotExecuted {
            stage: lillux::LinuxSandboxLaunchStage::Exec,
            errno: 2,
            diagnostic: "target=/run/ryeos/verified-code/abc/tool.py: No such file or directory"
                .into(),
        };
        let completion = translate_result(exited_125(stderr, Some(Ok(statement))));
        assert_eq!(completion.status, ThreadTerminalStatus::Failed);
        assert_eq!(completion.outcome_code.as_deref(), Some("engine_error"));
        assert_eq!(
            completion.error,
            Some(serde_json::json!({"code": "engine_error", "step": "spawn"}))
        );
        assert!(completion.result.is_none());
        let reason = completion.launch_failure_diagnostic.clone().unwrap();
        assert!(reason.contains("stage=exec errno=2"), "{reason}");
        let wire = serde_json::to_string(&completion).unwrap();
        assert!(!wire.contains("verified-code"), "{wire}");
        assert!(!wire.contains("launch_failure_diagnostic"), "{wire}");

        let refused = translate_result(exited_125("", Some(Err("duplicate".into()))));
        assert_eq!(refused.outcome_code.as_deref(), Some("engine_error"));
        assert!(
            refused
                .launch_failure_diagnostic
                .unwrap()
                .contains("invalid not-executed status document")
        );

        let forged = translate_result(exited_125(stderr, None));
        assert_eq!(forged.outcome_code.as_deref(), Some("exit:125"));
        assert!(forged.launch_failure_diagnostic.is_none());
    }

    /// A refusal the launcher wrote after the target pid is the same spawn
    /// failure as one before it; the completion carries the code and step
    /// only. Exit status and stderr never decide it either way.
    #[test]
    fn a_refusal_after_the_pid_is_engine_error_spawn_whatever_the_exit_and_stderr_say() {
        let diagnostic = r#"{"code":"launch_refused","message":"sandbox setup failed","details":{"stage":"after_target_pid"}}"#;
        for (exit_code, stderr) in [(126, "launch_refused"), (0, "all well"), (1, "")] {
            let mut result = exited_125(stderr, None);
            result.exit_code = exit_code;
            result.launcher_refusal = Some(diagnostic.into());
            let completion = translate_result(result);
            assert_eq!(completion.status, ThreadTerminalStatus::Failed);
            assert_eq!(completion.outcome_code.as_deref(), Some("engine_error"));
            assert_eq!(
                completion.error,
                Some(serde_json::json!({"code": "engine_error", "step": "spawn"}))
            );
            let reason = completion.launch_failure_diagnostic.clone().unwrap();
            assert!(reason.contains("launch_refused"), "{reason}");
            assert!(reason.contains("after_target_pid"), "{reason}");
            let wire = serde_json::to_string(&completion).unwrap();
            assert!(!wire.contains("sandbox setup failed"), "{wire}");
        }
        // Nothing on the status channel: exit 126 and a refusal-looking stderr
        // stay a run failure.
        let mut misleading = exited_125("launch_refused: sandbox setup failed", None);
        misleading.exit_code = 126;
        let completion = translate_result(misleading);
        assert_eq!(completion.outcome_code.as_deref(), Some("exit:126"));
        assert!(completion.launch_failure_diagnostic.is_none());
    }

    #[test]
    fn local_terminal_translation_retains_native_metadata_and_shared_result_semantics() {
        for (success, exit_code, stdout) in [
            (true, 0, r#"{"score":42}"#),
            (true, 0, r#"{"success":false}"#),
            (false, 7, r#"{"success":true}"#),
            // Native failure is authoritative even with an anomalous zero code.
            (false, 0, r#"{"success":true}"#),
        ] {
            let completion = translate_result(lillux::SubprocessResult {
                success,
                stdout: stdout.into(),
                stderr: "diagnostic".into(),
                exit_code,
                signal: None,
                duration_ms: 12.0,
                pid: 42,
                timed_out: false,
                launcher_refusal: None,
                aborted_before_attachment: None,
                target_not_executed: None,
                output_limit_exceeded: None,
                stdout_truncated: false,
                stderr_truncated: false,
                process_creation_busy: None,
            });
            let expected =
                interpret_terminal_output_with_success(success, exit_code, stdout, "diagnostic");
            assert_eq!(completion.status, expected.status);
            assert_eq!(completion.outcome_code, expected.outcome_code);
            assert_eq!(completion.result, expected.result);
            assert_eq!(completion.error, expected.error);
            assert_eq!(
                completion.metadata,
                Some(serde_json::json!({
                    "duration_ms": 12.0,
                    "exit_code": exit_code,
                    "pid": 42,
                    "stderr_bytes": 10,
                }))
            );
        }
    }

    #[test]
    fn nonzero_exit_retains_the_actionable_stderr_tail() {
        let stderr = format!("{}FINAL_EXCEPTION", "traceback frame\n".repeat(1024));
        let completion = translate_result(lillux::SubprocessResult {
            success: false,
            stdout: String::new(),
            stderr,
            exit_code: 1,
            signal: None,
            duration_ms: 1.0,
            pid: 42,
            timed_out: false,
            launcher_refusal: None,
            aborted_before_attachment: None,
            target_not_executed: None,
            output_limit_exceeded: None,
            stdout_truncated: false,
            stderr_truncated: false,
            process_creation_busy: None,
        });

        let retained = completion.error.unwrap()["stderr"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(retained.starts_with("… (truncated,"));
        assert!(retained.ends_with("FINAL_EXCEPTION"));
    }

    /// A launch refusal carrying a placeholder refusal decodes to the typed
    /// refusal; any other or malformed refusal carries none.
    #[test]
    fn a_launch_placeholder_refusal_decodes_strictly() {
        let diagnostic = |code: &str, details: serde_json::Value| {
            serde_json::json!({"code": code, "message": "m", "details": details}).to_string()
        };
        assert_eq!(
            launch_placeholder_refusal(&diagnostic(
                "launch_refused",
                serde_json::json!({"placeholder_refusal": "component_not_directory", "path": ".ryeos/tools"})
            )),
            Some(lillux::LinuxOverlayPlaceholderRefusal {
                reason: lillux::LinuxOverlayPlaceholderReason::ComponentNotDirectory,
                path: ".ryeos/tools".into(),
            })
        );
        for (code, details) in [
            (
                "launch_refused",
                serde_json::json!({"placeholder_refusal": "nope", "path": ".ryeos/x"}),
            ),
            (
                "launch_refused",
                serde_json::json!({"placeholder_refusal": "lower_present", "path": "/abs"}),
            ),
            (
                "launch_refused",
                serde_json::json!({"placeholder_refusal": "lower_present"}),
            ),
            (
                "workspace_refused",
                serde_json::json!({"placeholder_refusal": "lower_present", "path": ".ryeos/x"}),
            ),
            ("launch_refused", serde_json::json!({})),
        ] {
            assert_eq!(launch_placeholder_refusal(&diagnostic(code, details)), None);
        }
    }

    #[test]
    fn spawn_failure_preserves_separate_launcher_refusal() {
        for refusal in [Some("exact mount source changed".to_owned()), None] {
            let error = subprocess_spawn_error(lillux::SubprocessResult {
                success: false,
                stdout: String::new(),
                stderr: "generic spawn failure".to_owned(),
                exit_code: -1,
                signal: None,
                duration_ms: 1.0,
                pid: 0,
                timed_out: false,
                launcher_refusal: refusal.clone(),
                aborted_before_attachment: None,
                target_not_executed: None,
                output_limit_exceeded: None,
                stdout_truncated: false,
                stderr_truncated: false,
                process_creation_busy: None,
            });
            let text = error.to_string();
            match refusal {
                Some(detail) => {
                    assert!(text.contains(&detail));
                    assert!(!text.contains("generic spawn failure"));
                }
                None => assert!(text.contains("generic spawn failure")),
            }
        }
    }

    #[test]
    fn spawn_failure_preserves_only_typed_held_cleanup_proof() {
        for proof in [None, Some(lillux::AbortedProcess { pid: 42, pgid: 42 })] {
            let error = subprocess_spawn_error(lillux::SubprocessResult {
                success: false,
                stdout: String::new(),
                stderr: "cleanup proved (untrusted diagnostic text)".into(),
                exit_code: -1,
                signal: None,
                duration_ms: 1.0,
                pid: 0,
                timed_out: false,
                launcher_refusal: Some("fixture refusal".into()),
                aborted_before_attachment: proof,
                target_not_executed: None,
                output_limit_exceeded: None,
                stdout_truncated: false,
                stderr_truncated: false,
                process_creation_busy: None,
            });
            let EngineError::SubprocessSpawnFailed {
                aborted_before_attachment,
                ..
            } = error
            else {
                panic!("held spawn must preserve its typed failure");
            };
            assert_eq!(aborted_before_attachment, proof);
        }
    }

    #[test]
    fn output_limit_maps_to_a_distinct_failed_outcome() {
        let completion = translate_result(lillux::SubprocessResult {
            success: false,
            stdout: "retained".to_string(),
            stderr: "node limit exceeded".to_string(),
            exit_code: -1,
            signal: None,
            duration_ms: 12.0,
            pid: 42,
            timed_out: false,
            launcher_refusal: None,
            aborted_before_attachment: None,
            target_not_executed: None,
            output_limit_exceeded: Some(lillux::OutputLimitExceeded::Stdout),
            stdout_truncated: true,
            stderr_truncated: false,
            process_creation_busy: None,
        });

        assert_eq!(completion.status, ThreadTerminalStatus::Failed);
        assert_eq!(
            completion.outcome_code.as_deref(),
            Some("output_limit:stdout")
        );
        assert_eq!(completion.error.as_ref().unwrap()["stream"], "stdout");
        assert_eq!(completion.error.as_ref().unwrap()["stdout_truncated"], true);
    }

    /// A tool that logs its real error to stderr and returns
    /// `{"success": false}` while EXITING 0 (the catch-and-report pattern)
    /// must produce a Failed completion whose `error` carries the stderr
    /// tail — otherwise the error is undebuggable on the scheduled path.
    #[test]
    fn dispatch_soft_failure_surfaces_stderr_tail() {
        let dir = tempdir();
        let script = dir.join("soft_fail.py");
        fs::write(
            &script,
            "import sys, json\n\
             sys.stderr.write('UPSERT_MARKER: Upsert failed (500): boom body\\n')\n\
             print(json.dumps({'success': False, \
             'error_summary': {'store_or_schedule_failed: RuntimeError': 3}}))\n",
        )
        .unwrap();

        let plan = make_plan(vec![
            PlanNode::DispatchSubprocess {
                id: PlanNodeId("entry:test".into()),
                spec: Box::new(PlanSubprocessSpec {
                    cmd: host_executable("python3"),
                    verified_command: None,
                    args: vec![script.to_string_lossy().to_string().into()],
                    cwd: Some(dir),
                    env: HashMap::new(),
                    env_sources: HashMap::new(),
                    stdin: None,
                    timeout_secs: 300,
                    execution: Default::default(),
                }),
                tool_path: None,
                executor_chain: Vec::new(),
            },
            PlanNode::Complete {
                id: PlanNodeId("complete:test".into()),
            },
        ]);

        let ctx = test_engine_context();
        let completion = execute_plan(&plan, &ctx).unwrap();

        // Exit 0 but the result says it failed → marked Failed.
        assert_eq!(completion.status, ThreadTerminalStatus::Failed);
        let error = completion
            .error
            .as_ref()
            .expect("soft failure carries error");
        assert_eq!(error["soft_failure"], true);
        assert_eq!(error["exit_code"], 0);
        // The tool's real error — only ever written to stderr — is retained.
        assert!(
            error["stderr"].as_str().unwrap().contains("UPSERT_MARKER"),
            "stderr tail must carry the tool's logged error: {error}"
        );
        // The tool's structured result is still preserved for diagnosis.
        let result = completion.result.as_ref().expect("result preserved");
        assert_eq!(result["success"], false);
    }

    /// A clean tool (exit 0, no failure signal in its result) stays
    /// Completed and keeps stderr OUT of the durable `error` — only its
    /// byte count is noted in metadata.
    #[test]
    fn dispatch_clean_success_does_not_persist_stderr() {
        let dir = tempdir();
        let script = dir.join("noisy_ok.py");
        fs::write(
            &script,
            "import sys, json\n\
             sys.stderr.write('NOISE: progress 1/3\\n')\n\
             print(json.dumps({'success': True, 'rows': 10}))\n",
        )
        .unwrap();

        let plan = make_plan(vec![
            PlanNode::DispatchSubprocess {
                id: PlanNodeId("entry:test".into()),
                spec: Box::new(PlanSubprocessSpec {
                    cmd: host_executable("python3"),
                    verified_command: None,
                    args: vec![script.to_string_lossy().to_string().into()],
                    cwd: Some(dir),
                    env: HashMap::new(),
                    env_sources: HashMap::new(),
                    stdin: None,
                    timeout_secs: 300,
                    execution: Default::default(),
                }),
                tool_path: None,
                executor_chain: Vec::new(),
            },
            PlanNode::Complete {
                id: PlanNodeId("complete:test".into()),
            },
        ]);

        let ctx = test_engine_context();
        let completion = execute_plan(&plan, &ctx).unwrap();
        assert_eq!(completion.status, ThreadTerminalStatus::Completed);
        assert!(completion.error.is_none(), "clean run must not set error");
        // stderr body is not persisted, but its size is noted.
        let meta = completion.metadata.as_ref().unwrap();
        assert!(meta["stderr_bytes"].as_u64().unwrap() > 0);
        assert!(
            !meta.to_string().contains("NOISE"),
            "clean-run stderr body must not be retained: {meta}"
        );
    }

    #[test]
    fn result_reports_failure_predicate() {
        assert!(result_reports_failure(
            &serde_json::json!({"success": false})
        ));
        assert!(result_reports_failure(
            &serde_json::json!({"error": "boom"})
        ));
        assert!(result_reports_failure(
            &serde_json::json!({"errors": ["a"]})
        ));
        // Healthy / absent / null-error shapes are NOT failures.
        assert!(!result_reports_failure(
            &serde_json::json!({"success": true})
        ));
        assert!(!result_reports_failure(
            &serde_json::json!({"error": null, "errors": []})
        ));
        assert!(!result_reports_failure(&serde_json::json!({"rows": 10})));
        // Non-object results never trip the predicate.
        assert!(!result_reports_failure(&serde_json::json!("ok")));
        assert!(!result_reports_failure(&serde_json::json!([1, 2, 3])));
    }

    #[test]
    fn truncate_tail_keeps_the_end() {
        let s = "abcdefghij"; // 10 bytes
        // Short input is returned whole.
        assert_eq!(truncate_tail_for_error(s, 100), s);
        // Long input keeps the LAST max_len bytes plus a marker.
        let out = truncate_tail_for_error(s, 4);
        assert!(out.ends_with("ghij"), "tail must be the end: {out}");
        assert!(out.contains("truncated, 10 bytes total"));
        // Multi-byte boundary: cutting through a 'é' (2 bytes) must not panic
        // and must yield valid UTF-8.
        let multi = "ααααα"; // 10 bytes, 5 chars
        let out = truncate_tail_for_error(multi, 5);
        assert!(out.is_char_boundary(out.len()));
    }

    #[test]
    fn dispatch_env_bindings() {
        let dir = tempdir();
        let script = dir.join("env_test.py");
        fs::write(
            &script,
            "import os, json; print(json.dumps({'tid': os.environ.get('RYEOS_THREAD_ID', ''), 'ref': os.environ.get('RYEOS_ITEM_REF', '')}))\n",
        )
        .unwrap();

        let mut env = HashMap::new();
        env.insert("RYEOS_ITEM_REF".into(), "tool:my_tool".into());
        env.insert("RYEOS_THREAD_ID".into(), "thread:test".into());

        let plan = make_plan(vec![
            PlanNode::DispatchSubprocess {
                id: PlanNodeId("entry:test".into()),
                spec: Box::new(PlanSubprocessSpec {
                    cmd: host_executable("python3"),
                    verified_command: None,
                    args: vec![script.to_string_lossy().to_string().into()],
                    cwd: Some(dir),
                    env,
                    env_sources: HashMap::new(),
                    stdin: None,
                    timeout_secs: 300,
                    execution: Default::default(),
                }),
                tool_path: None,
                executor_chain: Vec::new(),
            },
            PlanNode::Complete {
                id: PlanNodeId("complete:test".into()),
            },
        ]);

        let ctx = test_engine_context();
        let completion = execute_plan(&plan, &ctx).unwrap();
        assert_eq!(completion.status, ThreadTerminalStatus::Completed);
        let result = completion.result.unwrap();
        assert_eq!(result["ref"], "tool:my_tool");
        assert_eq!(result["tid"], "thread:test");
    }

    #[test]
    fn dispatch_nonexistent_binary() {
        let plan = make_plan(vec![
            PlanNode::DispatchSubprocess {
                id: PlanNodeId("entry:test".into()),
                spec: Box::new(PlanSubprocessSpec {
                    cmd: "/nonexistent/binary".into(),
                    verified_command: None,
                    args: Vec::new(),
                    cwd: Some(tempdir()),
                    env: HashMap::new(),
                    env_sources: HashMap::new(),
                    stdin: None,
                    timeout_secs: 300,
                    execution: Default::default(),
                }),
                tool_path: None,
                executor_chain: Vec::new(),
            },
            PlanNode::Complete {
                id: PlanNodeId("complete:test".into()),
            },
        ]);

        let ctx = test_engine_context();
        let completion = execute_plan(&plan, &ctx).unwrap();
        assert_eq!(completion.status, ThreadTerminalStatus::Failed);
        // A binary that was never executed is a spawn failure: the answer
        // carries the code and step, the reason goes to the operator.
        assert_eq!(completion.outcome_code.as_deref(), Some("engine_error"));
        assert_eq!(
            completion.error,
            Some(serde_json::json!({ "code": "engine_error", "step": "spawn" }))
        );
        let reason = completion
            .launch_failure_diagnostic
            .expect("spawn failure records the operator's reason");
        assert!(
            reason.contains("stage=exec errno=2"),
            "the reason states the failed step: {reason}"
        );

        let ctx = test_engine_context();
        fs::write(
            ctx.app_root.join(".ryeos/test-fixtures/isolation-policy.yaml"),
            "version: 1\nmode: enforce\nbackend:\n  bundle: example-isolation-backend\n  implementation: example\nfilesystem:\n  readable: []\n  writable: [\"{project}\"]\nnetwork:\n  mode: isolated\nenvironment:\n  allow: [\"*\"]\nlimits:\n  open_files: 128\n  stdout_bytes: 8388608\n  stderr_bytes: 8388608\n  verified_artifact_file_bytes: 67108864\n  verified_artifact_total_bytes: 268435456\n  verified_artifact_files: 4096\n",
        )
        .unwrap();
        let error = crate::isolation::IsolationRuntime::load(&ctx.app_root).unwrap_err();
        assert!(matches!(error, EngineError::IsolationPolicyRefused { .. }));
    }

    #[test]
    fn complete_only_plan() {
        let plan = make_plan(vec![PlanNode::Complete {
            id: PlanNodeId("complete:test".into()),
        }]);

        let ctx = test_engine_context();
        let completion = execute_plan(&plan, &ctx).unwrap();
        assert_eq!(completion.status, ThreadTerminalStatus::Completed);
        assert!(completion.result.is_none());
    }

    #[test]
    fn source_member_must_be_bound_before_dispatch() {
        let spec = PlanSubprocessSpec {
            cmd: "/bin/echo".into(),
            verified_command: None,
            args: vec![PlanArgument::AdmittedSourceMember {
                relative_path: "lib/run.py".into(),
            }],
            cwd: None,
            env: HashMap::new(),
            env_sources: HashMap::new(),
            stdin: None,
            timeout_secs: 60,
            execution: Default::default(),
        };
        assert!(spec_to_request(&spec).is_err());
    }

    #[test]
    fn spec_to_request_preserves_finalized_env() {
        let mut env = HashMap::new();
        env.insert("RYEOS_THREAD_ID".into(), "thread:test".into());
        env.insert("RYEOS_CHAIN_ROOT_ID".into(), "chain:test".into());
        let spec = PlanSubprocessSpec {
            cmd: "/bin/echo".into(),
            verified_command: None,
            args: vec!["hello".into()],
            cwd: None,
            env,
            env_sources: HashMap::new(),
            stdin: None,
            timeout_secs: 60,
            execution: Default::default(),
        };
        let request = spec_to_request(&spec).unwrap();
        assert_eq!(request.cmd, "/bin/echo");
        assert_eq!(request.timeout, 60.0);
        let env_map: HashMap<String, String> = request.envs.into_iter().collect();
        assert_eq!(env_map.get("RYEOS_THREAD_ID").unwrap(), "thread:test");
        assert_eq!(env_map.get("RYEOS_CHAIN_ROOT_ID").unwrap(), "chain:test");
    }
}
