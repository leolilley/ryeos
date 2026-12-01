use std::io::Read as _;

use anyhow::{Context, Result, anyhow, bail};
use ryeos_handler_protocol::EvidenceAttachmentRequestWire;
use ryeos_runtime::callback::{
    CallbackError, DEDICATED_SESSION_AGGREGATE_TERMINALIZATION_RESERVE_MS,
    DedicatedSessionBoundedBudgetDimension, DedicatedSessionBoundedOutcome,
    DedicatedSessionBoundedOutcomeKind, DedicatedSessionCommandObservationRequest,
    DedicatedSessionCommandRequest, DedicatedSessionCompletedTerminateRequest,
    DedicatedSessionStartRequest, DedicatedSessionTerminateRequest, HostedApprovalFence,
    HostedCommandCompletionFence, RuntimeCallbackAPI, WorkerProjectMode,
};
use ryeos_runtime::callback_uds::UdsRuntimeClient;
#[cfg(test)]
use ryeos_runtime::envelope::RuntimeResultStatus;
use ryeos_runtime::envelope::{LaunchEnvelope, RuntimeResult};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionInputs {
    credential_profile_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundedTurnInputs {
    credential_profile_id: String,
    /// The completed predecessor whose upstream conversation this turn
    /// continues. Present exactly when the admitted mode is a continuation.
    continue_from: Option<String>,
    goal: BoundedTurnGoal,
    #[serde(default)]
    evidence_attachments: Vec<EvidenceAttachmentRequestWire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundedTurnGoal {
    /// Absent exactly in continuation mode, where no session is started.
    session_start_payload: Option<Value>,
    turn_start_payload: Value,
}

/// The one admitted `continuation` value of a bounded-turn mode.
const CONTINUATION_COMPLETED_PREDECESSOR: &str = "completed_predecessor";

/// How a bounded turn opens its upstream session.
enum BoundedOpening<'a> {
    /// Start a fresh session with the sealed payload, then the turn.
    StartSession { route: &'a str, payload: Value },
    /// The daemon admitted the placement with the completed predecessor's
    /// upstream session; the runtime reattaches and goes straight to the turn.
    Continue,
}

/// The reason a continuation's reattach could not prove the predecessor's
/// conversation is still resumable.
const CONTINUATION_CONVERSATION_LOST: &str = "continuation_conversation_lost";

/// Whether a continuation's first worker boot ended without the upstream
/// conversation proved idle: recovery was uncertain or the upstream reported
/// it lost. Only the first boot epoch resumes the predecessor's conversation;
/// a later epoch is an ordinary restart of this placement and keeps the
/// ordinary outcome-unknown meaning.
fn continuation_conversation_lost(session: &Value) -> bool {
    session.get("worker_boot_epoch").and_then(Value::as_u64) == Some(1)
        && matches!(
            session.get("state").and_then(Value::as_str),
            Some("outcome_unknown" | "recovering")
        )
}

#[derive(Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum WorkerExecutionMode {
    Session,
    BoundedTurn {
        /// Absent exactly in a continuation, which never starts a session.
        session_start_route: Option<String>,
        turn_start_route: String,
        max_uncontacted_attempts: u32,
        #[serde(default)]
        require_post_completion_recovery: bool,
        /// Present only in a continuation: the kind of predecessor resumed.
        continuation: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerExecutionConfig {
    worker_ref: String,
    required_credential_state: String,
    route_set: String,
    allowed_effect_classes: Vec<String>,
    credential_home_env: String,
    workspace_env: String,
    project_mode: WorkerProjectMode,
    required_terminal_publication: String,
    max_lifetime_seconds: u64,
    recover_upstream_session: bool,
    mode: WorkerExecutionMode,
    candidate_disposition: String,
    workload_client_delegation_caps: Vec<String>,
    /// Signed per-route request pins. The daemon reads them from the admitted
    /// launch data when it starts the worker; the runtime only accepts their
    /// presence.
    #[serde(default)]
    #[allow(dead_code)]
    route_fixed_params: Option<Value>,
    /// The environment's subject-projection contract, judged by the daemon at
    /// admission; the runtime only accepts its presence.
    #[allow(dead_code)]
    credential_subject_contract: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandSettlement {
    command_sequence: u64,
    state: String,
    result: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BoundedStepSettlement {
    attempt: u32,
    command_sequence: u64,
}

struct BoundedStepIssueError {
    outcome: DedicatedSessionBoundedOutcome,
    detail: String,
}

impl std::fmt::Display for BoundedStepIssueError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.detail)
    }
}

fn bounded_outcome(kind: DedicatedSessionBoundedOutcomeKind) -> DedicatedSessionBoundedOutcome {
    DedicatedSessionBoundedOutcome {
        kind,
        dimension: None,
        approval: None,
    }
}

fn pending_approval(session: &Value, thread_id: &str) -> Result<Option<HostedApprovalFence>> {
    let Some(value) = session.get("pending_approval") else {
        return Ok(None);
    };
    let approval: HostedApprovalFence = serde_json::from_value(value.clone())
        .context("decode exact pending approval coordinate")?;
    if approval.placement_thread_id != thread_id
        || session.get("placement_thread_id").and_then(Value::as_str)
            != Some(approval.placement_thread_id.as_str())
        || session.get("chain_root_id").and_then(Value::as_str)
            != Some(approval.chain_root_id.as_str())
        || session.get("admitted_capsule_hash").and_then(Value::as_str)
            != Some(approval.admitted_capsule_hash.as_str())
        || session.get("worker_boot_epoch").and_then(Value::as_u64)
            != Some(approval.worker_boot_epoch)
        || session.get("current_turn_id").and_then(Value::as_str) != Some(approval.turn_id.as_str())
        || approval.worker_boot_epoch == 0
        || approval.turn_id.is_empty()
        || approval.turn_id.len() > 256
        || !lillux::valid_hash(&approval.admitted_capsule_hash)
        || !lillux::valid_hash(&approval.approval_id)
        || !lillux::valid_hash(&approval.request_digest)
        || !lillux::valid_hash(&approval.approval_operation_id)
    {
        bail!("pending approval coordinate contradicts the dedicated session");
    }
    let expected_operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_approval_request.v1",
        "chain_root_id":approval.chain_root_id.as_str(),
        "placement_thread_id":approval.placement_thread_id.as_str(),
        "admitted_capsule_hash":approval.admitted_capsule_hash.as_str(),
        "worker_boot_epoch":approval.worker_boot_epoch,
        "turn_id":approval.turn_id.as_str(),
        "approval_id":approval.approval_id.as_str(),
        "request_digest":approval.request_digest.as_str(),
    }))?;
    if approval.approval_operation_id != expected_operation_id {
        bail!("pending approval operation identity is not canonical");
    }
    Ok(Some(approval))
}

fn approval_required_outcome(approval: HostedApprovalFence) -> DedicatedSessionBoundedOutcome {
    DedicatedSessionBoundedOutcome {
        kind: DedicatedSessionBoundedOutcomeKind::ApprovalRequired,
        dimension: None,
        approval: Some(approval),
    }
}

fn bounded_step_error(
    kind: DedicatedSessionBoundedOutcomeKind,
    detail: impl Into<String>,
) -> BoundedStepIssueError {
    BoundedStepIssueError {
        outcome: bounded_outcome(kind),
        detail: detail.into(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandObservation {
    chain_root_id: String,
    placement_thread_id: String,
    admitted_capsule_hash: String,
    worker_boot_epoch: u64,
    command_sequence: u64,
    command_kind: String,
    idempotency_key: String,
    route_id: Value,
    request_digest: String,
    command_state: String,
    response_digest: String,
    operation: TurnOperation,
    #[serde(default)]
    completion_fence: Option<HostedCommandCompletionFence>,
    #[serde(default)]
    child_executions: Option<Vec<Value>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TurnOperation {
    kind: String,
    id: String,
    state: String,
    start_operation_id: String,
    completion_operation_id: Option<String>,
    completion_source: Value,
}

fn main() {
    let result = run();
    match result {
        Ok(result) => println!("{}", serde_json::to_string(&result).unwrap()),
        Err(error) => {
            eprintln!("ryeos-worker-execution-runtime: {error:#}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<RuntimeResult> {
    let mut bytes = Vec::new();
    std::io::stdin().read_to_end(&mut bytes)?;
    let envelope: LaunchEnvelope =
        serde_json::from_slice(&bytes).context("decode launch envelope")?;
    envelope
        .validate_wire()
        .map_err(|reason| anyhow!("{reason}"))?;
    let config: WorkerExecutionConfig = serde_json::from_value(
        envelope
            .runtime_data
            .get("worker_execution")
            .cloned()
            .ok_or_else(|| anyhow!("worker execution runtime data is absent"))?,
    )
    .context("decode admitted worker execution config")?;
    let callback_token = std::env::var("RYEOSD_CALLBACK_TOKEN")
        .context("RYEOSD_CALLBACK_TOKEN must be set by daemon")?;
    let thread_auth_token = std::env::var("RYEOSD_THREAD_AUTH_TOKEN")
        .context("RYEOSD_THREAD_AUTH_TOKEN must be set by daemon")?;
    let client = UdsRuntimeClient::new(
        envelope.callback.socket_path.clone(),
        callback_token,
        thread_auth_token,
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run_session(
        client,
        envelope.thread_id,
        envelope.request.inputs,
        config,
    ))
}

async fn run_session(
    client: UdsRuntimeClient,
    thread_id: String,
    inputs: Value,
    config: WorkerExecutionConfig,
) -> Result<RuntimeResult> {
    if config.worker_ref.len() > 256
        || !config.worker_ref.starts_with("worker:")
        // The upper bound is the worker kind's signed ceiling, enforced by
        // the daemon when it admits the session this config launches.
        || config.max_lifetime_seconds == 0
    {
        bail!("admitted worker execution config is outside runtime bounds");
    }
    validate_runtime_mode_policy(&config)?;
    validate_runtime_delegation_ceiling(&config.workload_client_delegation_caps)?;
    let (credential_profile_id, bounded_goal, continue_from) = match &config.mode {
        WorkerExecutionMode::Session => {
            let inputs: SessionInputs =
                serde_json::from_value(inputs).context("decode session worker inputs")?;
            (inputs.credential_profile_id, None, None)
        }
        WorkerExecutionMode::BoundedTurn {
            session_start_route,
            continuation,
            ..
        } => {
            let inputs: BoundedTurnInputs =
                serde_json::from_value(inputs).context("decode bounded-turn worker inputs")?;
            validate_bounded_inputs_match_mode(
                session_start_route.as_deref(),
                continuation.as_deref(),
                &inputs,
            )?;
            if let Some(payload) = &inputs.goal.session_start_payload {
                validate_goal_payload("session-start", payload)?;
            }
            validate_goal_payload("turn-start", &inputs.goal.turn_start_payload)?;
            // Admission owns authorization and materialization of these exact
            // requests. The runtime accepts the closed input shape but never
            // interprets request coordinates as filesystem authority.
            let _ = inputs.evidence_attachments;
            (
                inputs.credential_profile_id,
                Some(inputs.goal),
                inputs.continue_from,
            )
        }
    };
    let interactive_deadline = lillux::time::MonotonicDeadline::after(
        lillux::time::Duration::from_secs(config.max_lifetime_seconds),
    );
    client
        .mark_running(&thread_id)
        .await
        .map_err(|error| anyhow!(error.to_string()))?;
    let mut started = client
        .start_dedicated_session(DedicatedSessionStartRequest {
            thread_id: thread_id.clone(),
            dependency_ref: config.worker_ref.clone(),
            credential_profile_id,
            required_credential_state: config.required_credential_state.clone(),
            route_set: config.route_set.clone(),
            allowed_effect_classes: config.allowed_effect_classes.clone(),
            credential_home_env: config.credential_home_env.clone(),
            workspace_env: config.workspace_env.clone(),
            project_mode: config.project_mode,
            required_terminal_publication: config.required_terminal_publication.clone(),
            recover_upstream_session: config.recover_upstream_session,
            candidate_disposition: config.candidate_disposition.clone(),
            continue_from,
        })
        .await
        .map_err(|error| anyhow!(error.to_string()))?;
    if started.get("state").and_then(Value::as_str) == Some("budget_exhausted") {
        let outcome: DedicatedSessionBoundedOutcome = serde_json::from_value(
            started
                .get("bounded_outcome")
                .cloned()
                .ok_or_else(|| anyhow!("aggregate budget refusal has no typed outcome"))?,
        )
        .context("decode aggregate budget refusal")?;
        if outcome.kind != DedicatedSessionBoundedOutcomeKind::BudgetExhausted {
            bail!("aggregate budget refusal carried a contradictory outcome");
        }
        return Ok(terminal_result(thread_id, started));
    }
    if matches!(&config.mode, WorkerExecutionMode::BoundedTurn { .. })
        && let Some(outcome) = started
            .get("bounded_outcome")
            .filter(|value| !value.is_null())
            .cloned()
            .map(serde_json::from_value::<DedicatedSessionBoundedOutcome>)
            .transpose()
            .context("decode durable bounded outcome")?
    {
        let terminal = if outcome.kind == DedicatedSessionBoundedOutcomeKind::Completed {
            let completion = serde_json::from_value::<HostedCommandCompletionFence>(
                started
                    .get("completion_fence")
                    .filter(|value| !value.is_null())
                    .cloned()
                    .ok_or_else(|| {
                        anyhow!("durable completed bounded outcome has no completion fence")
                    })?,
            )
            .context("decode durable bounded completion fence")?;
            client
                .terminate_completed_dedicated_session(DedicatedSessionCompletedTerminateRequest {
                    thread_id: thread_id.clone(),
                    completion,
                })
                .await
                .map_err(|error| anyhow!(error.to_string()))?
        } else {
            client
                .terminate_dedicated_session(DedicatedSessionTerminateRequest {
                    thread_id: thread_id.clone(),
                    reason: "cancelled".to_owned(),
                    bounded_outcome: Some(outcome),
                })
                .await
                .map_err(|error| anyhow!(error.to_string()))?
        };
        return Ok(terminal_result(thread_id, terminal));
    }
    let mut deadline = if matches!(&config.mode, WorkerExecutionMode::BoundedTurn { .. }) {
        let created_at_ms = started
            .get("created_at_ms")
            .and_then(Value::as_i64)
            .ok_or_else(|| anyhow!("bounded session projection has no durable creation time"))?;
        let lifetime_ms = i64::try_from(config.max_lifetime_seconds)?
            .checked_mul(1_000)
            .ok_or_else(|| anyhow!("bounded worker lifetime overflow"))?;
        let elapsed_ms = lillux::time::timestamp_millis()
            .saturating_sub(created_at_ms)
            .max(0);
        if elapsed_ms >= lifetime_ms {
            return cancel_bounded_session(
                &client,
                &thread_id,
                DedicatedSessionBoundedOutcome {
                    kind: DedicatedSessionBoundedOutcomeKind::BudgetExhausted,
                    dimension: Some(DedicatedSessionBoundedBudgetDimension::Duration),
                    approval: None,
                },
                "bounded worker lifetime expired before recovery resumed",
            )
            .await;
        }
        let remaining_ms = u64::try_from(lifetime_ms - elapsed_ms)?;
        lillux::time::MonotonicDeadline::after(lillux::time::Duration::from_millis(remaining_ms))
    } else {
        interactive_deadline
    };
    if let Some(aggregate_deadline_ms) = started
        .get("execution_budget")
        .and_then(|budget| budget.get("deadline_at_ms"))
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_i64()
                .ok_or_else(|| anyhow!("aggregate execution deadline is not an integer"))
        })
        .transpose()?
    {
        // Stop admission/control slightly before the executor's hard process
        // deadline so the bounded controller has a deterministic window to
        // persist budget_exhausted and retire the worker. The executor's
        // absolute deadline remains the final fail-closed ceiling.
        let remaining_ms = aggregate_deadline_ms
            .checked_sub(lillux::time::timestamp_millis())
            .and_then(|remaining| {
                remaining.checked_sub(DEDICATED_SESSION_AGGREGATE_TERMINALIZATION_RESERVE_MS)
            })
            .unwrap_or(i64::MIN);
        if remaining_ms <= 0 {
            if matches!(&config.mode, WorkerExecutionMode::BoundedTurn { .. }) {
                return cancel_bounded_session(
                    &client,
                    &thread_id,
                    DedicatedSessionBoundedOutcome {
                        kind: DedicatedSessionBoundedOutcomeKind::BudgetExhausted,
                        dimension: Some(DedicatedSessionBoundedBudgetDimension::Duration),
                        approval: None,
                    },
                    "aggregate execution duration expired before worker control resumed",
                )
                .await;
            }
            let terminal = client
                .terminate_dedicated_session(DedicatedSessionTerminateRequest {
                    thread_id: thread_id.clone(),
                    reason: "cancelled".to_owned(),
                    bounded_outcome: None,
                })
                .await
                .map_err(|error| anyhow!(error.to_string()))?;
            return Ok(terminal_result(thread_id, terminal));
        }
        let aggregate_deadline = lillux::time::MonotonicDeadline::after(
            lillux::time::Duration::from_millis(u64::try_from(remaining_ms)?),
        );
        deadline = deadline.min(aggregate_deadline);
    }
    if started.get("state").and_then(Value::as_str) == Some("recovering") {
        if !config.recover_upstream_session {
            let terminal = client
                .terminate_dedicated_session(DedicatedSessionTerminateRequest {
                    thread_id: thread_id.clone(),
                    reason: "cancelled".to_string(),
                    bounded_outcome: None,
                })
                .await
                .map_err(|error| anyhow!(error.to_string()))?;
            return Ok(terminal_result(thread_id, terminal));
        }
        let upstream_session_id = started
            .get("remote_thread_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                anyhow!("recovering dedicated session has no retained upstream session")
            })?;
        let worker_boot_epoch = started
            .get("worker_boot_epoch")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("recovering dedicated session has no worker boot epoch"))?;
        client
            .dedicated_session_command(DedicatedSessionCommandRequest {
                thread_id: thread_id.clone(),
                idempotency_key: format!("recovery:{worker_boot_epoch}:{upstream_session_id}"),
                command_kind: "reattach".to_string(),
                payload: json!({
                    "upstream_session_id":upstream_session_id,
                }),
            })
            .await
            .map_err(|error| anyhow!(error.to_string()))?;
        started = client
            .dedicated_session_status(&thread_id)
            .await
            .map_err(|error| anyhow!(error.to_string()))?;
    }
    if let (
        WorkerExecutionMode::BoundedTurn {
            session_start_route,
            turn_start_route,
            max_uncontacted_attempts,
            require_post_completion_recovery,
            ..
        },
        Some(goal),
    ) = (&config.mode, bounded_goal)
    {
        let turn_start_payload = goal.turn_start_payload;
        let opening = match (session_start_route, goal.session_start_payload) {
            (Some(route), Some(payload)) => BoundedOpening::StartSession { route, payload },
            (None, None) => BoundedOpening::Continue,
            _ => bail!("bounded-turn inputs disagree with the admitted mode"),
        };
        return run_bounded_turn(
            &client,
            &thread_id,
            &mut started,
            opening,
            turn_start_route,
            *max_uncontacted_attempts,
            *require_post_completion_recovery,
            turn_start_payload,
            deadline,
        )
        .await;
    }
    if started.get("state").and_then(Value::as_str) != Some("idle") {
        bail!(
            "upstream session was reattached but its admitted inspection did not prove an idle operation boundary"
        );
    }
    loop {
        let status = started
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if matches!(status, "terminal" | "freezing") {
            return Ok(terminal_result(thread_id, started));
        }
        if deadline.has_elapsed() {
            let terminal = client
                .terminate_dedicated_session(DedicatedSessionTerminateRequest {
                    thread_id: thread_id.clone(),
                    reason: "cancelled".to_string(),
                    bounded_outcome: None,
                })
                .await
                .map_err(|error| anyhow!(error.to_string()))?;
            return Ok(terminal_result(thread_id, terminal));
        }
        let observed_updated_at_ms = started
            .get("updated_at_ms")
            .and_then(Value::as_i64)
            .ok_or_else(|| anyhow!("dedicated session projection has no update sequence"))?;
        let remaining = deadline.remaining();
        let wait = remaining.min(lillux::time::Duration::from_secs(300));
        let current = client
            .wait_dedicated_session(ryeos_runtime::callback::DedicatedSessionWaitRequest {
                thread_id: thread_id.clone(),
                observed_updated_at_ms,
                timeout_ms: u64::try_from(wait.as_millis()).unwrap_or(300_000).max(1),
            })
            .await
            .map_err(|error| anyhow!(error.to_string()))?;
        if matches!(
            current.get("state").and_then(Value::as_str),
            Some("terminal" | "freezing")
        ) {
            return Ok(terminal_result(thread_id, current));
        }
        started = current;
    }
}

fn validate_runtime_mode_policy(config: &WorkerExecutionConfig) -> Result<()> {
    // The signed project mode admits exactly one publication pairing; the
    // preparer judged it at load and the daemon judges it again at start.
    if !config
        .project_mode
        .admits_terminal_publication(&config.required_terminal_publication)
    {
        bail!(
            "admitted project_mode {} requires terminal publication {}",
            config.project_mode.as_str(),
            config.project_mode.required_terminal_publication()
        );
    }
    match (&config.mode, config.candidate_disposition.as_str()) {
        (WorkerExecutionMode::Session, "owner_decision") => Ok(()),
        (
            WorkerExecutionMode::BoundedTurn {
                max_uncontacted_attempts,
                session_start_route,
                continuation,
                ..
            },
            "retained_for_review",
        ) if config.project_mode == WorkerProjectMode::PinnedCow
            && config.required_terminal_publication == "retain_result"
            && config.required_credential_state == "active"
            && config.recover_upstream_session
            && (1..=8).contains(max_uncontacted_attempts)
            && matches!(
                (session_start_route, continuation.as_deref()),
                (Some(_), None) | (None, Some(CONTINUATION_COMPLETED_PREDECESSOR))
            ) =>
        {
            Ok(())
        }
        _ => bail!("admitted worker execution mode and candidate policy disagree"),
    }
}

fn validate_runtime_delegation_ceiling(capabilities: &[String]) -> Result<()> {
    if capabilities.len() > 256 {
        bail!("admitted workload-client delegation ceiling exceeds its bound");
    }
    let mut previous_capability: Option<&str> = None;
    for capability in capabilities {
        if previous_capability.is_some_and(|previous| previous >= capability.as_str())
            || !capability.starts_with("ryeos.execute.")
            || ryeos_runtime::authorizer::validate_scope_pattern(capability).is_err()
        {
            bail!("admitted workload-client delegation ceiling is not canonical");
        }
        previous_capability = Some(capability);
    }
    Ok(())
}

/// The admitted bounded mode and the invocation's inputs must agree on
/// whether a session is started or a completed predecessor is continued: a
/// fresh turn carries a session-start payload and no `continue_from`, and a
/// continuation carries `continue_from` and no session-start payload.
fn validate_bounded_inputs_match_mode(
    session_start_route: Option<&str>,
    continuation: Option<&str>,
    inputs: &BoundedTurnInputs,
) -> Result<()> {
    match (
        session_start_route,
        continuation,
        &inputs.continue_from,
        &inputs.goal.session_start_payload,
    ) {
        (Some(_), None, None, Some(_)) => Ok(()),
        (None, Some(CONTINUATION_COMPLETED_PREDECESSOR), Some(predecessor), None) => {
            if predecessor.is_empty() || predecessor.len() > 256 {
                bail!("continue_from is not a bounded thread id");
            }
            Ok(())
        }
        _ => bail!(
            "bounded-turn inputs disagree with the admitted mode: a continuation takes `continue_from` and no session-start payload, a fresh turn the reverse"
        ),
    }
}

fn validate_goal_payload(label: &str, payload: &Value) -> Result<()> {
    if !payload.is_object() {
        bail!("bounded {label} payload must be an object");
    }
    let canonical = lillux::canonical_json(payload)
        .with_context(|| format!("canonicalize bounded {label} payload"))?;
    if canonical.len() > 256 * 1024 {
        bail!("bounded {label} payload exceeds 262144 bytes");
    }
    Ok(())
}

async fn run_bounded_turn(
    client: &UdsRuntimeClient,
    thread_id: &str,
    session: &mut Value,
    opening: BoundedOpening<'_>,
    turn_start_route: &str,
    max_uncontacted_attempts: u32,
    require_post_completion_recovery: bool,
    turn_start_payload: Value,
    deadline: lillux::time::MonotonicDeadline,
) -> Result<RuntimeResult> {
    if let Some(approval) = pending_approval(session, thread_id)? {
        return cancel_bounded_session(
            client,
            thread_id,
            approval_required_outcome(approval),
            "unattended bounded workers never approve a requested authority expansion",
        )
        .await;
    }
    match session.get("state").and_then(Value::as_str) {
        // A recovered worker may truthfully reattach while the exact prior
        // turn is still running. Replaying the deterministic command keys
        // below reads their settled ledger rows; it does not contact the new
        // worker or create another turn.
        Some("idle" | "turn_running") => {}
        Some("outcome_unknown" | "recovering" | "awaiting_approval") => {
            if matches!(opening, BoundedOpening::Continue)
                && continuation_conversation_lost(session)
            {
                // Never fall through to a fresh session: the predecessor's
                // conversation is the whole point of a continuation.
                return cancel_bounded_session(
                    client,
                    thread_id,
                    bounded_outcome(DedicatedSessionBoundedOutcomeKind::WorkerFailure),
                    &format!(
                        "{CONTINUATION_CONVERSATION_LOST}: the predecessor's upstream conversation could not be resumed"
                    ),
                )
                .await;
            }
            return cancel_bounded_session(
                client,
                thread_id,
                bounded_outcome(DedicatedSessionBoundedOutcomeKind::OutcomeUnknown),
                "recovery did not prove an idle operation boundary",
            )
            .await;
        }
        Some(state) => bail!("bounded worker began from invalid session state `{state}`"),
        None => bail!("bounded worker session projection has no state"),
    }

    if let BoundedOpening::StartSession {
        route: session_start_route,
        payload: session_start_payload,
    } = opening
    {
        let _session_settlement = match issue_bounded_step(
            client,
            thread_id,
            "session-start",
            session_start_route,
            session_start_payload,
            max_uncontacted_attempts,
            deadline,
        )
        .await
        {
            Ok(settlement) => settlement,
            Err(error) => {
                let detail = format!("session-start command did not settle safely: {error}");
                return cancel_bounded_session(client, thread_id, error.outcome, &detail).await;
            }
        };
        // Session start may itself surface an approval request, and pushed
        // observations can arrive immediately after its response. Refresh the
        // daemon's exact projection before admitting the turn contact. The daemon
        // repeats this gate under the hosted-root operation lease, so a request
        // racing this read still cannot slip through.
        *session = client
            .dedicated_session_status(thread_id)
            .await
            .map_err(|error| anyhow!(error.to_string()))?;
        if let Some(approval) = pending_approval(session, thread_id)? {
            return cancel_bounded_session(
                client,
                thread_id,
                approval_required_outcome(approval),
                "unattended bounded workers never continue past a requested authority expansion",
            )
            .await;
        }
        match session.get("state").and_then(Value::as_str) {
            Some("idle" | "turn_running") => {}
            Some("awaiting_approval" | "outcome_unknown" | "recovering") => {
                return cancel_bounded_session(
                    client,
                    thread_id,
                    bounded_outcome(DedicatedSessionBoundedOutcomeKind::OutcomeUnknown),
                    "session-start did not leave an exact approval-free operation boundary",
                )
                .await;
            }
            Some(state) => bail!("session-start left invalid bounded worker state `{state}`"),
            None => bail!("session-start projection has no bounded worker state"),
        }
        if let Err(error) = require_bounded_upstream_session(session) {
            return cancel_bounded_session(
                client,
                thread_id,
                bounded_outcome(DedicatedSessionBoundedOutcomeKind::WorkerFailure),
                &format!("session-start did not establish an upstream session: {error}"),
            )
            .await;
        }
    } else if let Err(error) = require_bounded_upstream_session(session) {
        return cancel_bounded_session(
            client,
            thread_id,
            bounded_outcome(DedicatedSessionBoundedOutcomeKind::WorkerFailure),
            &format!("{CONTINUATION_CONVERSATION_LOST}: {error}"),
        )
        .await;
    }
    let turn_settlement = match issue_bounded_step(
        client,
        thread_id,
        "turn-start",
        turn_start_route,
        turn_start_payload,
        max_uncontacted_attempts,
        deadline,
    )
    .await
    {
        Ok(settlement) => settlement,
        Err(error) => {
            let detail = format!("turn-start command did not settle safely: {error}");
            return cancel_bounded_session(client, thread_id, error.outcome, &detail).await;
        }
    };
    let mut idle_requires_terminal_recheck = false;
    loop {
        let observation = match load_bounded_turn_observation(
            client,
            thread_id,
            turn_start_route,
            turn_settlement.attempt,
            turn_settlement.command_sequence,
        )
        .await
        {
            Ok(observation) => observation,
            Err(error) => {
                return cancel_bounded_session(
                    client,
                    thread_id,
                    bounded_outcome(DedicatedSessionBoundedOutcomeKind::OutcomeUnknown),
                    &format!("exact turn observation was unavailable or invalid: {error}"),
                )
                .await;
            }
        };
        if observation.operation.state == "completed" {
            let Some(completion) = observation.completion_fence else {
                return cancel_bounded_session(
                    client,
                    thread_id,
                    bounded_outcome(DedicatedSessionBoundedOutcomeKind::OutcomeUnknown),
                    "completed bounded turn had no exact completion fence",
                )
                .await;
            };
            if require_post_completion_recovery {
                await_post_completion_recovery(client, thread_id, &completion, deadline).await?;
            }
            let mut terminal = client
                .terminate_completed_dedicated_session(DedicatedSessionCompletedTerminateRequest {
                    thread_id: thread_id.to_owned(),
                    completion,
                })
                .await
                .map_err(|error| anyhow!(error.to_string()))?;
            annotate_bounded_outcome(
                &mut terminal,
                bounded_outcome(DedicatedSessionBoundedOutcomeKind::Completed),
                None,
            )?;
            return Ok(terminal_result(thread_id.to_owned(), terminal));
        }
        if observation.operation.state != "running" || observation.completion_fence.is_some() {
            return cancel_bounded_session(
                client,
                thread_id,
                bounded_outcome(DedicatedSessionBoundedOutcomeKind::OutcomeUnknown),
                "exact turn observation had a contradictory nonterminal shape",
            )
            .await;
        }
        if idle_requires_terminal_recheck {
            return cancel_bounded_session(
                client,
                thread_id,
                bounded_outcome(DedicatedSessionBoundedOutcomeKind::OutcomeUnknown),
                "session was idle but its exact command coordinate had no completion testimony",
            )
            .await;
        }
        if deadline.has_elapsed() {
            return cancel_bounded_session(
                client,
                thread_id,
                DedicatedSessionBoundedOutcome {
                    kind: DedicatedSessionBoundedOutcomeKind::BudgetExhausted,
                    dimension: Some(DedicatedSessionBoundedBudgetDimension::Duration),
                    approval: None,
                },
                "bounded worker lifetime expired",
            )
            .await;
        }

        *session = client
            .dedicated_session_status(thread_id)
            .await
            .map_err(|error| anyhow!(error.to_string()))?;
        if let Some(approval) = pending_approval(session, thread_id)? {
            return cancel_bounded_session(
                client,
                thread_id,
                approval_required_outcome(approval),
                "unattended bounded workers never approve a requested authority expansion",
            )
            .await;
        }
        match session.get("state").and_then(Value::as_str) {
            Some("turn_running") => {}
            Some("awaiting_approval") => {
                return cancel_bounded_session(
                    client,
                    thread_id,
                    bounded_outcome(DedicatedSessionBoundedOutcomeKind::OutcomeUnknown),
                    "approval-waiting state had no exact durable pending request",
                )
                .await;
            }
            // Completion can land between the exact observation read and the
            // session projection read. Re-read the same durable command
            // coordinate once before treating an idle projection as
            // contradictory; never infer success from idle itself.
            Some("idle") => {
                idle_requires_terminal_recheck = true;
                continue;
            }
            Some("outcome_unknown" | "recovering") => {
                return cancel_bounded_session(
                    client,
                    thread_id,
                    bounded_outcome(DedicatedSessionBoundedOutcomeKind::OutcomeUnknown),
                    "worker recovery could not prove the contacted turn outcome",
                )
                .await;
            }
            Some(state) => bail!("bounded worker entered invalid session state `{state}`"),
            None => bail!("bounded worker session projection has no state"),
        }
        let observed_updated_at_ms = session
            .get("updated_at_ms")
            .and_then(Value::as_i64)
            .ok_or_else(|| anyhow!("dedicated session projection has no update sequence"))?;
        let remaining = deadline.remaining();
        let wait = remaining.min(lillux::time::Duration::from_secs(300));
        *session = client
            .wait_dedicated_session(ryeos_runtime::callback::DedicatedSessionWaitRequest {
                thread_id: thread_id.to_owned(),
                observed_updated_at_ms,
                timeout_ms: u64::try_from(wait.as_millis()).unwrap_or(300_000).max(1),
            })
            .await
            .map_err(|error| anyhow!(error.to_string()))?;
    }
}

fn require_bounded_upstream_session(session: &Value) -> Result<()> {
    let remote_thread_id = session
        .get("remote_thread_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("dedicated session has no retained upstream session identity"))?;
    if remote_thread_id.is_empty() || remote_thread_id.len() > 4_096 {
        bail!("retained upstream session identity is outside its bound");
    }
    Ok(())
}

async fn await_post_completion_recovery(
    client: &UdsRuntimeClient,
    thread_id: &str,
    completion: &HostedCommandCompletionFence,
    deadline: lillux::time::MonotonicDeadline,
) -> Result<()> {
    loop {
        let session = client
            .dedicated_session_status(thread_id)
            .await
            .map_err(|error| anyhow!(error.to_string()))?;
        if post_completion_recovery_satisfied(&session, thread_id, completion)? {
            return Ok(());
        }
        if deadline.has_elapsed() {
            bail!("bounded worker expired while awaiting required post-completion recovery");
        }
        if !matches!(
            session.get("state").and_then(Value::as_str),
            Some("idle" | "turn_running")
        ) {
            bail!("completed bounded turn entered an invalid pre-recovery session state");
        }
        let observed_updated_at_ms = session
            .get("updated_at_ms")
            .and_then(Value::as_i64)
            .ok_or_else(|| anyhow!("post-completion session has no update sequence"))?;
        let remaining = deadline.remaining();
        let wait = remaining.min(lillux::time::Duration::from_secs(300));
        client
            .wait_dedicated_session(ryeos_runtime::callback::DedicatedSessionWaitRequest {
                thread_id: thread_id.to_owned(),
                observed_updated_at_ms,
                timeout_ms: u64::try_from(wait.as_millis()).unwrap_or(300_000).max(1),
            })
            .await
            .map_err(|error| anyhow!(error.to_string()))?;
    }
}

fn post_completion_recovery_satisfied(
    session: &Value,
    thread_id: &str,
    completion: &HostedCommandCompletionFence,
) -> Result<bool> {
    if session.get("placement_thread_id").and_then(Value::as_str) != Some(thread_id)
        || session.get("admitted_capsule_hash").and_then(Value::as_str)
            != Some(completion.admitted_capsule_hash.as_str())
    {
        bail!("post-completion recovery changed bounded placement authority");
    }
    let worker_boot_epoch = session
        .get("worker_boot_epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("post-completion recovery has no attached worker epoch"))?;
    if worker_boot_epoch < completion.worker_boot_epoch {
        bail!("post-completion recovery regressed the bounded worker epoch");
    }
    Ok(worker_boot_epoch > completion.worker_boot_epoch)
}

async fn load_bounded_turn_observation(
    client: &UdsRuntimeClient,
    thread_id: &str,
    turn_start_route: &str,
    attempt: u32,
    command_sequence: u64,
) -> Result<CommandObservation> {
    let observation = client
        .dedicated_session_command_observation(DedicatedSessionCommandObservationRequest {
            thread_id: thread_id.to_owned(),
            command_sequence,
        })
        .await
        .map_err(|error| anyhow!(error.to_string()))?;
    let observation: CommandObservation = serde_json::from_value(observation)
        .map_err(|error| anyhow!("decode exact bounded-turn command observation: {error}"))?;
    validate_bounded_turn_observation(
        &observation,
        thread_id,
        turn_start_route,
        attempt,
        command_sequence,
    )?;
    Ok(observation)
}

async fn issue_bounded_step(
    client: &UdsRuntimeClient,
    thread_id: &str,
    step: &str,
    route_id: &str,
    payload: Value,
    max_uncontacted_attempts: u32,
    deadline: lillux::time::MonotonicDeadline,
) -> std::result::Result<BoundedStepSettlement, BoundedStepIssueError> {
    if !matches!(step, "session-start" | "turn-start") {
        return Err(bounded_step_error(
            DedicatedSessionBoundedOutcomeKind::OutcomeUnknown,
            "bounded worker step is not admitted",
        ));
    }
    if !(1..=8).contains(&max_uncontacted_attempts) {
        return Err(bounded_step_error(
            DedicatedSessionBoundedOutcomeKind::OutcomeUnknown,
            "bounded worker uncontacted attempt ceiling is invalid",
        ));
    }
    for attempt in 1..=max_uncontacted_attempts {
        if deadline.has_elapsed() {
            return Err(bounded_duration_error(
                "bounded worker deadline reached before command admission",
            ));
        }
        let idempotency_key = bounded_step_idempotency_key(thread_id, step, attempt);
        let value = client
            .dedicated_session_command(DedicatedSessionCommandRequest {
                thread_id: thread_id.to_owned(),
                idempotency_key,
                command_kind: "route".to_owned(),
                payload: json!({"route_id":route_id,"payload":payload.clone()}),
            })
            .await
            .map_err(|error| {
                if deadline.has_elapsed()
                    || matches!(
                        &error,
                        CallbackError::ActionFailed { code, .. } if code == "budget_exhausted"
                    )
                {
                    bounded_duration_error(error.to_string())
                } else {
                    bounded_step_error(
                        DedicatedSessionBoundedOutcomeKind::OutcomeUnknown,
                        error.to_string(),
                    )
                }
            })?;
        let settlement: CommandSettlement = serde_json::from_value(value).map_err(|error| {
            bounded_step_error(
                DedicatedSessionBoundedOutcomeKind::OutcomeUnknown,
                format!("decode bounded worker command settlement: {error}"),
            )
        })?;
        match settlement.state.as_str() {
            "completed" => {
                if settlement.command_sequence == 0 {
                    return Err(bounded_step_error(
                        DedicatedSessionBoundedOutcomeKind::OutcomeUnknown,
                        "bounded worker command settled at sequence zero",
                    ));
                }
                return Ok(BoundedStepSettlement {
                    attempt,
                    command_sequence: settlement.command_sequence,
                });
            }
            "failed" if is_verified_uncontacted_settlement(&settlement.result) => continue,
            "failed" => {
                if let Some(dimension) = budget_exhausted_dimension(&settlement.result) {
                    return Err(BoundedStepIssueError {
                        outcome: DedicatedSessionBoundedOutcome {
                            kind: DedicatedSessionBoundedOutcomeKind::BudgetExhausted,
                            dimension: Some(dimension),
                            approval: None,
                        },
                        detail: "aggregate execution budget was exhausted before contact"
                            .to_owned(),
                    });
                }
                return Err(bounded_step_error(
                    DedicatedSessionBoundedOutcomeKind::WorkerFailure,
                    "bounded worker command failed after possible contact",
                ));
            }
            "committed" | "dispatched" | "outcome_unknown" => {
                return Err(bounded_step_error(
                    DedicatedSessionBoundedOutcomeKind::OutcomeUnknown,
                    "bounded worker command did not reach an unambiguous settlement",
                ));
            }
            _ => {
                return Err(bounded_step_error(
                    DedicatedSessionBoundedOutcomeKind::OutcomeUnknown,
                    "bounded worker command returned an invalid settlement state",
                ));
            }
        }
    }
    Err(bounded_step_error(
        DedicatedSessionBoundedOutcomeKind::RetryableUncontactedExhausted,
        "bounded worker exhausted its verified-uncontacted attempt ceiling",
    ))
}

fn bounded_duration_error(detail: impl Into<String>) -> BoundedStepIssueError {
    BoundedStepIssueError {
        outcome: DedicatedSessionBoundedOutcome {
            kind: DedicatedSessionBoundedOutcomeKind::BudgetExhausted,
            dimension: Some(DedicatedSessionBoundedBudgetDimension::Duration),
            approval: None,
        },
        detail: detail.into(),
    }
}

fn bounded_step_idempotency_key(thread_id: &str, step: &str, attempt: u32) -> String {
    format!("bounded:{thread_id}:{step}:attempt:{attempt}")
}

fn is_verified_uncontacted_settlement(result: &Value) -> bool {
    result.as_object().is_some_and(|object| {
        object.len() == 2
            && object.get("error").and_then(Value::as_str)
                == Some("worker epoch ended before contact")
            && object.get("retryable_uncontacted").and_then(Value::as_bool) == Some(true)
    })
}

fn budget_exhausted_dimension(result: &Value) -> Option<DedicatedSessionBoundedBudgetDimension> {
    let object = result.as_object()?;
    if object.len() != 4
        || object.get("error").and_then(Value::as_str) != Some("budget_exhausted")
        || object.get("retryable_uncontacted").and_then(Value::as_bool) != Some(false)
    {
        return None;
    }
    match object.get("budget_dimension").and_then(Value::as_str)? {
        "duration" => Some(DedicatedSessionBoundedBudgetDimension::Duration),
        "provider_contacts" => Some(DedicatedSessionBoundedBudgetDimension::ProviderContacts),
        _ => None,
    }
}

fn validate_bounded_turn_observation(
    observation: &CommandObservation,
    thread_id: &str,
    turn_start_route: &str,
    attempt: u32,
    command_sequence: u64,
) -> Result<()> {
    let exact = observation.placement_thread_id == thread_id
        && !observation.chain_root_id.is_empty()
        && lillux::valid_hash(&observation.admitted_capsule_hash)
        && observation.worker_boot_epoch > 0
        && observation.command_sequence == command_sequence
        && observation.command_kind == "route"
        && observation.idempotency_key
            == bounded_step_idempotency_key(thread_id, "turn-start", attempt)
        && observation.route_id.as_str() == Some(turn_start_route)
        && lillux::valid_hash(&observation.request_digest)
        && observation.command_state == "completed"
        && lillux::valid_hash(&observation.response_digest)
        && observation.operation.kind == "turn"
        && !observation.operation.id.is_empty()
        && lillux::valid_hash(&observation.operation.start_operation_id);
    if !exact {
        bail!("bounded turn observation differs from its exact command coordinate");
    }
    match observation.operation.state.as_str() {
        "running"
            if observation.operation.completion_operation_id.is_none()
                && observation.operation.completion_source.is_null()
                && observation.completion_fence.is_none()
                && observation.child_executions.is_none() => {}
        "completed"
            if observation
                .operation
                .completion_operation_id
                .as_deref()
                .is_some_and(lillux::valid_hash)
                && !observation.operation.completion_source.is_null()
                && observation.completion_fence.is_some()
                && observation.child_executions.is_some() => {}
        _ => bail!("bounded turn observation has an invalid operation state"),
    }
    if let Some(fence) = &observation.completion_fence {
        let exact_fence = fence.placement_thread_id == observation.placement_thread_id
            && fence.admitted_capsule_hash == observation.admitted_capsule_hash
            && fence.worker_boot_epoch == observation.worker_boot_epoch
            && fence.command_sequence == observation.command_sequence
            && fence.request_digest == observation.request_digest
            && fence.turn_id == observation.operation.id
            && observation.operation.completion_operation_id.as_deref()
                == Some(fence.completion_operation_id.as_str());
        if !exact_fence {
            bail!("bounded turn completion fence contradicts its command observation");
        }
    }
    Ok(())
}

async fn cancel_bounded_session(
    client: &UdsRuntimeClient,
    thread_id: &str,
    outcome: DedicatedSessionBoundedOutcome,
    detail: &str,
) -> Result<RuntimeResult> {
    let mut terminal = client
        .terminate_dedicated_session(DedicatedSessionTerminateRequest {
            thread_id: thread_id.to_owned(),
            reason: "cancelled".to_owned(),
            bounded_outcome: Some(outcome.clone()),
        })
        .await
        .map_err(|error| anyhow!(error.to_string()))?;
    annotate_bounded_outcome(&mut terminal, outcome, Some(detail))?;
    Ok(terminal_result(thread_id.to_owned(), terminal))
}

fn annotate_bounded_outcome(
    session: &mut Value,
    outcome: DedicatedSessionBoundedOutcome,
    detail: Option<&str>,
) -> Result<()> {
    let object = session
        .as_object_mut()
        .ok_or_else(|| anyhow!("dedicated termination response is not an object"))?;
    object.insert("bounded_outcome".to_owned(), serde_json::to_value(outcome)?);
    if let Some(detail) = detail {
        object.insert(
            "bounded_detail".to_owned(),
            Value::String(detail.to_owned()),
        );
    }
    Ok(())
}

fn terminal_result(thread_id: String, session: Value) -> RuntimeResult {
    ryeos_runtime::envelope::dedicated_session_terminal_result(thread_id, session)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn completed_observation() -> CommandObservation {
        CommandObservation {
            chain_root_id: "T-root".to_owned(),
            placement_thread_id: "T-worker".to_owned(),
            admitted_capsule_hash: "a".repeat(64),
            worker_boot_epoch: 3,
            command_sequence: 2,
            command_kind: "route".to_owned(),
            idempotency_key: "bounded:T-worker:turn-start:attempt:1".to_owned(),
            route_id: json!("turn.start"),
            request_digest: "b".repeat(64),
            command_state: "completed".to_owned(),
            response_digest: "c".repeat(64),
            operation: TurnOperation {
                kind: "turn".to_owned(),
                id: "turn-7".to_owned(),
                state: "completed".to_owned(),
                start_operation_id: "d".repeat(64),
                completion_operation_id: Some("e".repeat(64)),
                completion_source: json!({"origin":"worker_observation"}),
            },
            completion_fence: Some(HostedCommandCompletionFence {
                placement_thread_id: "T-worker".to_owned(),
                admitted_capsule_hash: "a".repeat(64),
                worker_boot_epoch: 3,
                command_sequence: 2,
                request_digest: "b".repeat(64),
                turn_id: "turn-7".to_owned(),
                completion_operation_id: "e".repeat(64),
            }),
            child_executions: Some(Vec::new()),
        }
    }

    #[test]
    fn terminal_projection_preserves_outcome_instead_of_reporting_success() {
        let completed = terminal_result(
            "completed".to_owned(),
            json!({"terminal_reason":"completed"}),
        );
        assert_eq!(completed.status, RuntimeResultStatus::Completed);
        assert!(completed.success);

        let cancelled = terminal_result(
            "cancelled".to_owned(),
            json!({"terminal_reason":"cancelled"}),
        );
        assert_eq!(cancelled.status, RuntimeResultStatus::Cancelled);
        assert!(!cancelled.success);

        let revoked = terminal_result(
            "revoked".to_owned(),
            json!({"terminal_reason":"credential_revoked"}),
        );
        assert_eq!(revoked.status, RuntimeResultStatus::Failed);
        assert!(!revoked.success);
    }

    #[test]
    fn bounded_config_requires_a_retained_pinned_candidate() {
        let config = WorkerExecutionConfig {
            worker_ref: "worker:codex/hosted".to_owned(),
            required_credential_state: "active".to_owned(),
            route_set: "session".to_owned(),
            allowed_effect_classes: vec!["external_effect".to_owned()],
            credential_home_env: "RYEOS_WORKLOAD_HOME".to_owned(),
            workspace_env: "RYEOS_WORKSPACE".to_owned(),
            project_mode: WorkerProjectMode::PinnedCow,
            required_terminal_publication: "retain_result".to_owned(),
            max_lifetime_seconds: 60,
            recover_upstream_session: true,
            mode: WorkerExecutionMode::BoundedTurn {
                session_start_route: Some("session.start".to_owned()),
                turn_start_route: "turn.start".to_owned(),
                max_uncontacted_attempts: 3,
                require_post_completion_recovery: false,
                continuation: None,
            },
            candidate_disposition: "retained_for_review".to_owned(),
            workload_client_delegation_caps: vec!["ryeos.execute.tool.*".to_owned()],
            credential_subject_contract: None,
            route_fixed_params: None,
        };
        validate_runtime_mode_policy(&config).unwrap();

        let mut owner_decision = config;
        owner_decision.candidate_disposition = "owner_decision".to_owned();
        assert!(validate_runtime_mode_policy(&owner_decision).is_err());
    }

    fn session_config(project_mode: WorkerProjectMode, publication: &str) -> WorkerExecutionConfig {
        WorkerExecutionConfig {
            worker_ref: "worker:codex/hosted".to_owned(),
            required_credential_state: "active".to_owned(),
            route_set: "session".to_owned(),
            allowed_effect_classes: vec!["external_effect".to_owned()],
            credential_home_env: "RYEOS_WORKLOAD_HOME".to_owned(),
            workspace_env: "RYEOS_WORKSPACE".to_owned(),
            project_mode,
            required_terminal_publication: publication.to_owned(),
            max_lifetime_seconds: 60,
            recover_upstream_session: true,
            mode: WorkerExecutionMode::Session,
            candidate_disposition: "owner_decision".to_owned(),
            workload_client_delegation_caps: Vec::new(),
            credential_subject_contract: None,
            route_fixed_params: None,
        }
    }

    #[test]
    fn each_project_mode_admits_exactly_its_one_publication_pairing_at_start() {
        for mode in WorkerProjectMode::ALL {
            for publication in ["retain_result", "any", "none", "discard"] {
                let admitted = validate_runtime_mode_policy(&session_config(mode, publication));
                assert_eq!(
                    admitted.is_ok(),
                    publication == mode.required_terminal_publication(),
                    "{mode:?} with {publication}"
                );
            }
        }
    }

    #[test]
    fn the_runtime_refuses_an_unknown_project_mode_and_the_removed_boolean() {
        let base = json!({
            "worker_ref":"worker:codex/hosted",
            "required_credential_state":"active",
            "route_set":"session",
            "allowed_effect_classes":["external_effect"],
            "credential_home_env":"RYEOS_WORKLOAD_HOME",
            "workspace_env":"RYEOS_WORKSPACE",
            "project_mode":"live",
            "required_terminal_publication":"none",
            "max_lifetime_seconds":60,
            "recover_upstream_session":true,
            "mode":{"kind":"session"},
            "candidate_disposition":"owner_decision",
            "workload_client_delegation_caps":[],
            "credential_subject_contract":null,
        });
        let live: WorkerExecutionConfig = serde_json::from_value(base.clone()).unwrap();
        assert_eq!(live.project_mode, WorkerProjectMode::Live);
        let mut unknown = base.clone();
        unknown["project_mode"] = json!("shared");
        assert!(serde_json::from_value::<WorkerExecutionConfig>(unknown).is_err());
        let mut old_boolean = base;
        old_boolean.as_object_mut().unwrap().remove("project_mode");
        old_boolean["require_pinned_cow"] = json!(true);
        assert!(serde_json::from_value::<WorkerExecutionConfig>(old_boolean).is_err());
    }

    fn bounded_inputs(
        continue_from: Option<&str>,
        session_start: Option<Value>,
    ) -> BoundedTurnInputs {
        serde_json::from_value(json!({
            "credential_profile_id":"profile",
            "continue_from":continue_from,
            "goal":{
                "session_start_payload":session_start,
                "turn_start_payload":{"prompt":"go on"},
            },
        }))
        .unwrap()
    }

    #[test]
    fn a_continuation_takes_continue_from_and_no_session_start_payload() {
        let fresh = bounded_inputs(None, Some(json!({"cwd":"/w"})));
        let continuing = bounded_inputs(Some("T-predecessor"), None);
        validate_bounded_inputs_match_mode(Some("session.start"), None, &fresh).unwrap();
        validate_bounded_inputs_match_mode(
            None,
            Some(CONTINUATION_COMPLETED_PREDECESSOR),
            &continuing,
        )
        .unwrap();
        // Every disagreement between the admitted mode and the inputs is refused.
        assert!(
            validate_bounded_inputs_match_mode(
                None,
                Some(CONTINUATION_COMPLETED_PREDECESSOR),
                &fresh
            )
            .is_err()
        );
        assert!(
            validate_bounded_inputs_match_mode(Some("session.start"), None, &continuing).is_err()
        );
        assert!(
            validate_bounded_inputs_match_mode(
                None,
                Some(CONTINUATION_COMPLETED_PREDECESSOR),
                &bounded_inputs(Some("T-predecessor"), Some(json!({"cwd":"/w"}))),
            )
            .is_err()
        );
        assert!(
            validate_bounded_inputs_match_mode(
                None,
                Some(CONTINUATION_COMPLETED_PREDECESSOR),
                &bounded_inputs(None, None),
            )
            .is_err()
        );
        assert!(
            validate_bounded_inputs_match_mode(None, Some("any_session"), &continuing).is_err()
        );
    }

    #[test]
    fn a_continuation_mode_decodes_without_a_session_start_route() {
        let mode: WorkerExecutionMode = serde_json::from_value(json!({
            "kind":"bounded_turn",
            "continuation":"completed_predecessor",
            "turn_start_route":"turn.start",
            "max_uncontacted_attempts":3,
        }))
        .unwrap();
        assert!(matches!(
            mode,
            WorkerExecutionMode::BoundedTurn {
                session_start_route: None,
                continuation: Some(_),
                ..
            }
        ));
        let mut config = WorkerExecutionConfig {
            worker_ref: "worker:claude-code/hosted".to_owned(),
            required_credential_state: "active".to_owned(),
            route_set: "continue".to_owned(),
            allowed_effect_classes: vec!["external_effect".to_owned()],
            credential_home_env: "RYEOS_WORKLOAD_HOME".to_owned(),
            workspace_env: "RYEOS_WORKSPACE".to_owned(),
            project_mode: WorkerProjectMode::PinnedCow,
            required_terminal_publication: "retain_result".to_owned(),
            max_lifetime_seconds: 60,
            recover_upstream_session: true,
            mode,
            candidate_disposition: "retained_for_review".to_owned(),
            workload_client_delegation_caps: Vec::new(),
            credential_subject_contract: None,
            route_fixed_params: None,
        };
        validate_runtime_mode_policy(&config).unwrap();
        // A continuation that also names a session-start route is a
        // contradictory mode.
        if let WorkerExecutionMode::BoundedTurn {
            session_start_route,
            ..
        } = &mut config.mode
        {
            *session_start_route = Some("session.start".to_owned());
        }
        assert!(validate_runtime_mode_policy(&config).is_err());
    }

    #[test]
    fn only_a_first_boot_that_did_not_prove_the_conversation_idle_is_lost() {
        let session = |epoch: u64, state: &str| json!({"worker_boot_epoch":epoch,"state":state});
        assert!(continuation_conversation_lost(&session(
            1,
            "outcome_unknown"
        )));
        assert!(continuation_conversation_lost(&session(1, "recovering")));
        assert!(!continuation_conversation_lost(&session(1, "idle")));
        assert!(!continuation_conversation_lost(&session(1, "turn_running")));
        // A restart of the continuation itself is an ordinary recovery.
        assert!(!continuation_conversation_lost(&session(
            2,
            "outcome_unknown"
        )));
        assert!(!continuation_conversation_lost(
            &json!({"state":"outcome_unknown"})
        ));
    }

    #[test]
    fn post_completion_recovery_requires_same_authority_at_a_newer_epoch() {
        let completion = completed_observation().completion_fence.unwrap();
        let session = |epoch| {
            json!({
                "placement_thread_id":"T-worker",
                "admitted_capsule_hash":"a".repeat(64),
                "worker_boot_epoch":epoch,
            })
        };
        assert!(!post_completion_recovery_satisfied(&session(3), "T-worker", &completion).unwrap());
        assert!(post_completion_recovery_satisfied(&session(4), "T-worker", &completion).unwrap());
        assert!(post_completion_recovery_satisfied(&session(2), "T-worker", &completion).is_err());

        let mut changed = session(4);
        changed["admitted_capsule_hash"] = json!("f".repeat(64));
        assert!(post_completion_recovery_satisfied(&changed, "T-worker", &completion).is_err());
    }

    #[test]
    fn workload_client_delegation_ceiling_is_explicit_canonical_execution_authority() {
        validate_runtime_delegation_ceiling(&[]).unwrap();
        validate_runtime_delegation_ceiling(&["ryeos.execute.tool.*".to_owned()]).unwrap();
        for invalid in [
            vec!["*".to_owned()],
            vec!["ryeos.runtime.dedicated_session.*".to_owned()],
            vec!["ryeos.execute.tool.*".to_owned(); 2],
            vec![
                "ryeos.execute.tool.z".to_owned(),
                "ryeos.execute.tool.a".to_owned(),
            ],
            vec!["ryeos.execute.tool.*".to_owned(); 257],
        ] {
            assert!(validate_runtime_delegation_ceiling(&invalid).is_err());
        }
    }

    #[test]
    fn bounded_goal_payloads_are_objects_and_bounded() {
        validate_goal_payload("turn-start", &json!({"input":[]})).unwrap();
        assert!(validate_goal_payload("turn-start", &json!([])).is_err());
        assert!(
            validate_goal_payload("turn-start", &json!({"input":"x".repeat(262_145)})).is_err()
        );
    }

    #[test]
    fn bounded_turn_requires_session_start_to_retain_upstream_identity() {
        require_bounded_upstream_session(&json!({"remote_thread_id":"upstream-7"})).unwrap();
        for invalid in [
            json!({}),
            json!({"remote_thread_id":null}),
            json!({"remote_thread_id":""}),
            json!({"remote_thread_id":"x".repeat(4_097)}),
        ] {
            assert!(require_bounded_upstream_session(&invalid).is_err());
        }
    }

    #[test]
    fn exact_completed_observation_requires_its_full_fence() {
        let observation = completed_observation();
        validate_bounded_turn_observation(&observation, "T-worker", "turn.start", 1, 2).unwrap();

        let mut moved = completed_observation();
        moved.completion_fence.as_mut().unwrap().request_digest = "f".repeat(64);
        assert!(validate_bounded_turn_observation(&moved, "T-worker", "turn.start", 1, 2).is_err());
    }

    #[test]
    fn bounded_attempt_coordinate_is_typed_and_only_exact_uncontacted_settlement_retries() {
        assert_eq!(
            bounded_step_idempotency_key("T-worker", "turn-start", 3),
            "bounded:T-worker:turn-start:attempt:3"
        );
        assert!(is_verified_uncontacted_settlement(&json!({
            "error":"worker epoch ended before contact",
            "retryable_uncontacted":true,
        })));
        assert!(!is_verified_uncontacted_settlement(&json!({
            "error":"worker contact failed",
            "retryable_uncontacted":true,
        })));
        assert!(!is_verified_uncontacted_settlement(&json!({
            "error":"worker epoch ended before contact",
            "retryable_uncontacted":true,
            "contacted":false,
        })));
    }
}
