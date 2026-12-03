//! Meaning-blind command delivery for one durable exclusive session.
//!
//! The integration runtime owns command bodies and observation meaning. This
//! service owns only the generic durable contact boundary, event/approval
//! ledgers, worker-epoch fencing, and cleanup proof consumption.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::accounting_db::{ExecutionResourceClaimOutcome, ExecutionResourceDimension};
use crate::hosted_operation::{
    acquire_credential_profile_causal_contact_sync, acquire_credential_profile_contact,
    acquire_credential_profile_operation, acquire_credential_profile_operation_sync,
    begin_hosted_root_operation,
};
use crate::persistent_session::ExclusiveRetirementOutcome;
use crate::process::{IdentityLiveness, ShutdownAction, execution_group_liveness, kill_by_action};
use crate::runtime_db::{WorkerProcessRecord, WorkerProcessState};
use crate::state::AppState;
use crate::state_store::{
    DedicatedSessionRecord, NewDedicatedSessionApproval, NewDedicatedSessionCommand,
    NewEventRecord, ObservationBatchReservation,
};
use ryeos_node_runtime::node_policy::sections::approval_ceiling::ApprovalCeilingPolicy;

/// Readiness for generic workspace capture, under the caller's existing root
/// operation barrier. Pool absence is not worker death, and a missing journal
/// PID is not proof that a failed held launch never contacted the workspace.
/// The returned exact identity still needs quiescence (live capture) or group
/// death (terminal capture); this function grants no signal or new ownership.
pub fn workspace_worker_capture_identity(
    state: &AppState,
    workspace: &crate::runtime_db::WorkspaceRecord,
) -> Result<Option<crate::process::ExecutionProcessIdentity>> {
    let root = workspace
        .thread_id
        .as_deref()
        .ok_or_else(|| anyhow!("workspace capture has no root owner"))?;
    let worker = state
        .state_store
        .workspace_worker_capture_record(workspace)?;
    let pooled_boot = state
        .persistent_sessions
        .exclusive_capture_boot_identity(root)?;
    let Some(worker) = worker else {
        if pooled_boot.is_some() {
            bail!("workspace capture found a pool owner without durable worker authority");
        }
        return Ok(None);
    };
    if let Some(boot) = pooled_boot.as_deref() {
        if boot != worker.boot_identity_hash
            || worker.state != WorkerProcessState::Live
            || worker.cleanup_state != "owned"
        {
            bail!("workspace capture pool and durable worker boot disagree");
        }
    } else {
        crate::process::assert_reaped_process_group_absent(&worker.process_identity)
            .context("absent pool entry does not prove dedicated worker cleanup")?;
    }
    if let Some(raw) = workspace.process_identity.as_deref() {
        let recorded: crate::process::ExecutionProcessIdentity = serde_json::from_str(raw)?;
        if recorded != worker.process_identity {
            bail!("workspace journal and current dedicated worker identities disagree");
        }
    } else {
        // A retained reaped worker need not remain in the journal, but only
        // exact death—not absence—can permit omitting that live owner.
        crate::process::assert_reaped_process_group_absent(&worker.process_identity)?;
    }
    Ok(Some(worker.process_identity))
}

pub use ryeos_runtime::callback::{
    DEDICATED_SESSION_AGGREGATE_TERMINALIZATION_RESERVE_MS, DedicatedSessionBoundedOutcome,
    DedicatedSessionBoundedOutcomeKind, HostedApprovalFence, HostedCommandCompletionFence,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerObservationBatch {
    first_sequence: u64,
    count: u64,
    previous_digest: Option<String>,
    batch_digest: String,
    events: Vec<Value>,
    session_observations: Vec<Value>,
}

const MAX_SESSION_OBSERVATIONS_PER_WORKER_EVENT: usize = 16;
const MAX_WORKER_EVENTS_PER_RESPONSE: usize = 512;
const APPROVAL_REQUEST_TTL_MS: i64 = 15 * 60 * 1000;

fn validate_worker_observation_batch_shape(batch: &WorkerObservationBatch) -> Result<u64> {
    if batch.batch_digest.is_empty()
        || batch.count == 0
        || batch.count > 128
        || batch.events.len() != usize::try_from(batch.count)?
        || batch.session_observations.len()
            > batch
                .events
                .len()
                .saturating_mul(MAX_SESSION_OBSERVATIONS_PER_WORKER_EVENT)
    {
        bail!("worker observation batch shape is invalid or unbounded");
    }
    batch
        .first_sequence
        .checked_add(batch.count - 1)
        .ok_or_else(|| anyhow!("worker observation sequence overflow"))
}

fn validate_session_observation_cardinality(result: &Value, limit: usize) -> Result<()> {
    let values = result
        .get("session_observations")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("worker session observations are not a bounded array"))?;
    if values.len() > limit {
        bail!("worker emitted too many session observations for its admitted ingress");
    }
    Ok(())
}

/// A worker route result whose upstream response carries a JSON-RPC `error`
/// member is a definitive refusal by a contacted workload. The command was
/// delivered and answered, so it is settled, but it did not succeed.
fn command_response_succeeded(result: &Value) -> bool {
    result
        .get("response")
        .and_then(Value::as_object)
        .is_none_or(|response| !response.contains_key("error"))
}

fn canonical_command_observation_batch(result: &Value, observation_limit: usize) -> Result<Value> {
    // Command replies carry session observations, but asynchronous events use
    // the pushed-batch channel and need not appear in a reply. Normalize that
    // omission once for every fact/projection consumer, without changing the
    // raw response (its digest and ephemeral retention remain authoritative).
    validate_session_observation_cardinality(result, observation_limit)?;
    let events = match result.get("events") {
        None => json!([]),
        Some(value) => {
            let values = value
                .as_array()
                .ok_or_else(|| anyhow!("worker events are not a bounded array"))?;
            if values.len() > MAX_WORKER_EVENTS_PER_RESPONSE {
                bail!("worker emitted too many events in one response");
            }
            value.clone()
        }
    };
    Ok(json!({
        "events":events,
        "session_observations":result["session_observations"],
    }))
}

fn pushed_observation_limit(result: &Value) -> Result<usize> {
    let event_count = result
        .get("events")
        .and_then(Value::as_array)
        .map(Vec::len)
        .filter(|count| *count > 0 && *count <= 128)
        .ok_or_else(|| anyhow!("pushed worker event batch is empty or unbounded"))?;
    let limit = event_count
        .checked_mul(MAX_SESSION_OBSERVATIONS_PER_WORKER_EVENT)
        .ok_or_else(|| anyhow!("pushed worker observation limit overflow"))?;
    validate_session_observation_cardinality(result, limit)?;
    Ok(limit)
}

fn projection_signals() -> &'static Mutex<HashMap<String, Weak<tokio::sync::Notify>>> {
    static SIGNALS: OnceLock<Mutex<HashMap<String, Weak<tokio::sync::Notify>>>> = OnceLock::new();
    SIGNALS.get_or_init(Default::default)
}

fn projection_signal(placement_thread_id: &str) -> Arc<tokio::sync::Notify> {
    let mut signals = projection_signals()
        .lock()
        .expect("dedicated projection signal map poisoned");
    signals.retain(|_, signal| signal.strong_count() != 0);
    if let Some(signal) = signals.get(placement_thread_id).and_then(Weak::upgrade) {
        return signal;
    }
    let signal = Arc::new(tokio::sync::Notify::new());
    signals.insert(placement_thread_id.to_owned(), Arc::downgrade(&signal));
    signal
}

fn transition_gates() -> &'static Mutex<HashMap<String, Weak<Mutex<()>>>> {
    static GATES: OnceLock<Mutex<HashMap<String, Weak<Mutex<()>>>>> = OnceLock::new();
    GATES.get_or_init(Default::default)
}

/// Serialize validation, authoritative append, and projection of worker
/// lifecycle observations for one placement. Full-duplex worker I/O remains
/// concurrent; only the short state-acceptance commit is serialized.
fn transition_gate(placement_thread_id: &str) -> Arc<Mutex<()>> {
    let mut gates = transition_gates()
        .lock()
        .expect("dedicated transition gate map poisoned");
    gates.retain(|_, gate| gate.strong_count() != 0);
    if let Some(gate) = gates.get(placement_thread_id).and_then(Weak::upgrade) {
        return gate;
    }
    let gate = Arc::new(Mutex::new(()));
    gates.insert(placement_thread_id.to_owned(), Arc::downgrade(&gate));
    gate
}

pub fn notify_projection_change(placement_thread_id: &str) {
    let signal = projection_signals()
        .lock()
        .expect("dedicated projection signal map poisoned")
        .get(placement_thread_id)
        .and_then(Weak::upgrade);
    if let Some(signal) = signal {
        signal.notify_waiters();
    }
}

pub async fn wait_for_projection_change(
    state: &AppState,
    placement_thread_id: &str,
    observed_updated_at_ms: i64,
    timeout: lillux::time::Duration,
) -> Result<DedicatedSessionRecord> {
    let signal = projection_signal(placement_thread_id);
    let notified = signal.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    let current = current_session(state, placement_thread_id)?;
    if current.updated_at_ms != observed_updated_at_ms || current.state == "terminal" {
        return Ok(current);
    }
    // The pushed signal covers correlated projection ledgers (notably an
    // approval row) as well as fields on the session row itself. Return after
    // any signalled projection commit even when the session timestamp is
    // unchanged so callers can read the newly attached exact authority.
    let _ = tokio::time::timeout(timeout, notified).await;
    current_session(state, placement_thread_id)
}

/// Wait on the pushed dedicated-session projection signal until one exact
/// placement has a durable worker identity, reaches a terminal/recovery
/// boundary, or the caller's bounded deadline expires. The signal is armed
/// before every read, so attachment cannot be lost between observation and
/// sleep. This is the cross-component attachment seam; callers must still
/// validate the exact worker epoch and placement authority after it wakes.
pub async fn wait_for_worker_attachment_projection(
    state: &AppState,
    placement_thread_id: &str,
    timeout: lillux::time::Duration,
) -> Result<Option<DedicatedSessionRecord>> {
    let deadline = lillux::time::MonotonicDeadline::after(timeout);
    loop {
        let signal = projection_signal(placement_thread_id);
        let notified = signal.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let current = state.state_store.dedicated_session(placement_thread_id)?;
        if current.as_ref().is_some_and(|session| {
            (session.worker_instance_id.is_some() && session.worker_boot_epoch.is_some())
                || matches!(
                    session.state.as_str(),
                    "terminal" | "recovering" | "outcome_unknown"
                )
        }) {
            return Ok(current);
        }
        let remaining = deadline.remaining();
        if remaining.is_zero() || tokio::time::timeout(remaining, notified).await.is_err() {
            return state.state_store.dedicated_session(placement_thread_id);
        }
    }
}

pub async fn wait_for_exact_approval_state(
    state: &AppState,
    placement_thread_id: &str,
    approval_id: &str,
    worker_boot_epoch: u64,
    request_digest: &str,
    reservation_token: &str,
    decision_digest: &str,
    approval_state: &str,
    timeout: lillux::time::Duration,
) -> Result<bool> {
    let deadline = lillux::time::MonotonicDeadline::after(timeout);
    loop {
        let signal = projection_signal(placement_thread_id);
        let notified = signal.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if state.state_store.dedicated_approval_has_exact_state(
            placement_thread_id,
            approval_id,
            worker_boot_epoch,
            request_digest,
            reservation_token,
            decision_digest,
            approval_state,
        )? {
            return Ok(true);
        }
        let remaining = deadline.remaining();
        if remaining.is_zero() || tokio::time::timeout(remaining, notified).await.is_err() {
            return state.state_store.dedicated_approval_has_exact_state(
                placement_thread_id,
                approval_id,
                worker_boot_epoch,
                request_digest,
                reservation_token,
                decision_digest,
                approval_state,
            );
        }
    }
}

/// Ingest one worker-pushed observation batch. The caller is the generic
/// session transport, not the worker: no callback capability is delegated to
/// the App Server or any model-launched child.
pub fn ingest_observation_batch(
    state: &AppState,
    placement_thread_id: &str,
    worker_boot_epoch: u64,
    raw: Value,
) -> Result<Value> {
    if serde_json::to_vec(&raw)?.len()
        > ryeos_state::objects::MAX_STRUCTURED_OBSERVATION_BATCH_BYTES
    {
        bail!("worker observation batch exceeds its exact serialized-byte ceiling");
    }
    let initial = current_session(state, placement_thread_id)?;
    let _root_operation =
        begin_hosted_root_operation(&state.state_store, &initial.placement_thread_id)?;
    let _credential_contact = acquire_credential_profile_causal_contact_sync(
        &initial.credential_profile_id,
        placement_thread_id,
    );
    let transition_gate = transition_gate(placement_thread_id);
    let _transition_guard = transition_gate
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let session = current_session(state, placement_thread_id)?;
    if session.credential_profile_id != initial.credential_profile_id {
        bail!("dedicated session credential profile changed across contact admission");
    }
    let mut digest_input = raw.clone();
    let supplied_digest = digest_input
        .as_object_mut()
        .and_then(|object| object.remove("batch_digest"))
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
        .ok_or_else(|| anyhow!("worker observation batch has no digest"))?;
    let computed_digest = ryeos_state::objects::canonical_value_digest(&digest_input)?;
    if supplied_digest != computed_digest {
        bail!("worker observation batch digest mismatch");
    }
    let batch: WorkerObservationBatch = serde_json::from_value(raw)?;
    if batch.batch_digest != supplied_digest {
        bail!("worker observation batch retained a contradictory digest");
    }
    let through_sequence = validate_worker_observation_batch_shape(&batch)?;
    let result = json!({
        "events": batch.events,
        "session_observations": batch.session_observations,
    });
    let exact_replay = state.state_store.exact_dedicated_observation_batch_exists(
        placement_thread_id,
        worker_boot_epoch,
        batch.first_sequence,
        through_sequence,
        batch.previous_digest.as_deref(),
        &batch.batch_digest,
        &result,
    )?;
    if !exact_replay {
        validate_new_state_transition_sequence_for_session(&session, worker_boot_epoch, &result)?;
    }
    let reservation = state.state_store.reserve_dedicated_observation_batch(
        placement_thread_id,
        worker_boot_epoch,
        batch.first_sequence,
        through_sequence,
        batch.previous_digest.as_deref(),
        &batch.batch_digest,
        &result,
    )?;
    if reservation == ObservationBatchReservation::AlreadySettled {
        return Ok(json!({
            "through_sequence": through_sequence,
            "batch_digest": batch.batch_digest,
        }));
    }
    if reservation == ObservationBatchReservation::RebuildProjection {
        if let Some(authoritative) = find_authoritative_batch(
            state,
            &session,
            worker_boot_epoch,
            &batch.batch_digest,
            batch.first_sequence,
            through_sequence,
        )? {
            let observation_limit = pushed_observation_limit(&authoritative)?;
            project_worker_events(state, &session, worker_boot_epoch, &authoritative)?;
            apply_worker_observations(
                state,
                placement_thread_id,
                worker_boot_epoch,
                &authoritative,
                observation_limit,
            )?;
            state.state_store.settle_dedicated_observation_batch(
                placement_thread_id,
                worker_boot_epoch,
                batch.first_sequence,
                &batch.batch_digest,
            )?;
        } else {
            append_authoritative_observation_batch(
                state,
                &session,
                worker_boot_epoch,
                &batch.batch_digest,
                batch.first_sequence,
                through_sequence,
                &result,
            )?;
        }
        notify_projection_change(placement_thread_id);
        return Ok(json!({
            "through_sequence":through_sequence,
            "batch_digest":batch.batch_digest,
            "projection_rebuilt":true,
        }));
    }
    let append = append_authoritative_observation_batch(
        state,
        &session,
        worker_boot_epoch,
        &batch.batch_digest,
        batch.first_sequence,
        through_sequence,
        &result,
    );
    if let Err(error) = append {
        state.state_store.mark_dedicated_observation_batch_unknown(
            placement_thread_id,
            worker_boot_epoch,
            batch.first_sequence,
            &batch.batch_digest,
        )?;
        return Err(error);
    }
    notify_projection_change(placement_thread_id);
    Ok(json!({
        "through_sequence": through_sequence,
        "batch_digest": batch.batch_digest,
    }))
}

fn hosted_observation_batch_operation_id(
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    batch_digest: &str,
    first_sequence: u64,
    through_sequence: u64,
) -> Result<String> {
    ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_observation_batch_operation.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "worker_boot_epoch":worker_boot_epoch,
        "batch_digest":batch_digest,
        "first_sequence":first_sequence,
        "through_sequence":through_sequence,
    }))
}

fn append_authoritative_observation_batch(
    state: &AppState,
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    batch_digest: &str,
    first_sequence: u64,
    through_sequence: u64,
    result: &Value,
) -> Result<()> {
    let observation_limit = pushed_observation_limit(result)?;
    validate_new_state_transition_sequence(
        state,
        &session.placement_thread_id,
        worker_boot_epoch,
        result,
    )?;
    let operation_id = hosted_observation_batch_operation_id(
        session,
        worker_boot_epoch,
        batch_digest,
        first_sequence,
        through_sequence,
    )?;
    let mut observation_events = result
        .get("events")
        .and_then(Value::as_array)
        .expect("validated observation events")
        .iter()
        .map(|event| {
            let event: WorkerEvent = serde_json::from_value(event.clone())?;
            Ok(NewEventRecord {
                event_type: "hosted_worker_observation".to_owned(),
                storage_class: "indexed".to_owned(),
                payload: json!({
                    "schema": 1,
                    "origin": "worker_asserted",
                    "chain_root_id": session.chain_root_id.as_str(),
                    "placement_thread_id": session.placement_thread_id.as_str(),
                    "worker_boot_epoch": worker_boot_epoch,
                    "batch_digest": batch_digest,
                    "first_sequence": first_sequence,
                    "through_sequence": through_sequence,
                    "upstream_event_type": event.event_type,
                    "result": event.result,
                    "observation": event.payload,
                }),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let transition_events = state_transition_fact_events(
        session,
        worker_boot_epoch,
        result,
        json!({
            "kind":"pushed_observation_batch",
            "batch_operation_id":operation_id,
            "batch_digest":batch_digest,
            "first_sequence":first_sequence,
            "through_sequence":through_sequence,
        }),
        None,
    )?;
    require_new_state_transition_facts(state, session, &transition_events)?;
    observation_events.extend(transition_events);
    observation_events.extend(approval_request_fact_events(
        session,
        worker_boot_epoch,
        result,
    )?);
    observation_events.extend(approval_expiry_fact_events(
        session,
        worker_boot_epoch,
        batch_digest,
        first_sequence,
        through_sequence,
        result,
    )?);
    observation_events.extend(approval_pause_fact_events(
        session,
        worker_boot_epoch,
        batch_digest,
        result,
    )?);
    observation_events.extend(late_accept_fact_events(
        session,
        worker_boot_epoch,
        batch_digest,
        result,
    )?);
    crate::authoritative_root_fact::append_once_with_followups(
        state,
        &session.placement_thread_id,
        "hosted_worker_observation_batch",
        &operation_id,
        json!({
            "schema":1,
            "origin":"daemon_observed_io",
            "chain_root_id":session.chain_root_id.as_str(),
            "placement_thread_id":session.placement_thread_id.as_str(),
            "worker_boot_epoch":worker_boot_epoch,
            "batch_digest":batch_digest,
            "first_sequence":first_sequence,
            "through_sequence":through_sequence,
            "canonical_batch":result.clone(),
        }),
        &observation_events,
    )?;
    // The root event chain is the authority. Approval and session tables
    // are rebuildable correlation/projection ledgers and may advance only
    // after the authoritative append has durably succeeded.
    project_worker_events(state, session, worker_boot_epoch, result)?;
    apply_worker_observations(
        state,
        &session.placement_thread_id,
        worker_boot_epoch,
        result,
        observation_limit,
    )?;
    state.state_store.settle_dedicated_observation_batch(
        &session.placement_thread_id,
        worker_boot_epoch,
        first_sequence,
        batch_digest,
    )?;
    Ok(())
}

fn find_authoritative_batch(
    state: &AppState,
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    batch_digest: &str,
    first_sequence: u64,
    through_sequence: u64,
) -> Result<Option<Value>> {
    let operation_id = hosted_observation_batch_operation_id(
        session,
        worker_boot_epoch,
        batch_digest,
        first_sequence,
        through_sequence,
    )?;
    let fact = crate::authoritative_root_fact::lookup(
        state,
        &session.placement_thread_id,
        "hosted_worker_observation_batch",
        &operation_id,
    )?;
    if fact.count > 1 {
        bail!("authoritative observation batch identity is duplicated");
    }
    fact.payload
        .map(|payload| {
            if payload.get("operation_id").and_then(Value::as_str) == Some(operation_id.as_str())
                && payload.get("chain_root_id").and_then(Value::as_str)
                    == Some(session.chain_root_id.as_str())
                && payload.get("placement_thread_id").and_then(Value::as_str)
                    == Some(session.placement_thread_id.as_str())
                && payload.get("worker_boot_epoch").and_then(Value::as_u64)
                    == Some(worker_boot_epoch)
                && payload.get("batch_digest").and_then(Value::as_str) == Some(batch_digest)
                && payload.get("first_sequence").and_then(Value::as_u64) == Some(first_sequence)
                && payload.get("through_sequence").and_then(Value::as_u64) == Some(through_sequence)
            {
                if payload.get("schema").and_then(Value::as_u64) != Some(1)
                    || payload.get("origin").and_then(Value::as_str) != Some("daemon_observed_io")
                {
                    bail!("authoritative observation batch identity is contradictory");
                }
                let batch = payload.get("canonical_batch").cloned().ok_or_else(|| {
                    anyhow!("authoritative observation batch has no canonical payload")
                })?;
                if !batch.get("events").is_some_and(Value::is_array)
                    || !batch
                        .get("session_observations")
                        .is_some_and(Value::is_array)
                {
                    bail!("authoritative observation batch body is malformed");
                }
                validate_authoritative_state_transition_facts(
                    state,
                    session,
                    worker_boot_epoch,
                    &batch,
                    json!({
                        "kind":"pushed_observation_batch",
                        "batch_operation_id":operation_id,
                        "batch_digest":batch_digest,
                        "first_sequence":first_sequence,
                        "through_sequence":through_sequence,
                    }),
                    None,
                )?;
                return Ok(batch);
            }
            bail!("authoritative observation batch identity is contradictory")
        })
        .transpose()
}

/// Repair pushed-observation projection outboxes during startup, after old
/// worker processes have been quiesced but before their retained epochs are
/// detached. The root chain decides whether an append happened; SQLite never
/// guesses across the append boundary.
pub fn reconcile_observation_outboxes(state: &AppState) -> Result<()> {
    for record in state.state_store.dedicated_observation_outbox_records()? {
        let session = current_session(state, &record.placement_thread_id)?;
        let root_operation = crate::hosted_operation::begin_hosted_root_operation_if_appendable(
            &state.state_store,
            &session.placement_thread_id,
        )?;
        let root_appendable = root_operation.is_some();
        let _credential_operation = root_appendable
            .then(|| acquire_credential_profile_operation_sync(&session.credential_profile_id));
        if let Some(authoritative) = find_authoritative_batch(
            state,
            &session,
            record.worker_boot_epoch,
            &record.batch_digest,
            record.first_sequence,
            record.through_sequence,
        )? {
            if root_appendable {
                let observation_limit = pushed_observation_limit(&authoritative)?;
                project_worker_events(state, &session, record.worker_boot_epoch, &authoritative)?;
                apply_worker_observations(
                    state,
                    &record.placement_thread_id,
                    record.worker_boot_epoch,
                    &authoritative,
                    observation_limit,
                )?;
            }
            state.state_store.settle_dedicated_observation_batch(
                &record.placement_thread_id,
                record.worker_boot_epoch,
                record.first_sequence,
                &record.batch_digest,
            )?;
            notify_projection_change(&record.placement_thread_id);
            continue;
        }

        if !root_appendable {
            bail!("terminal hosted root is missing a durably accepted observation batch fact");
        }
        if record.state == "append_contacting" {
            state.state_store.mark_dedicated_observation_batch_unknown(
                &record.placement_thread_id,
                record.worker_boot_epoch,
                record.first_sequence,
                &record.batch_digest,
            )?;
        }
        append_authoritative_observation_batch(
            state,
            &session,
            record.worker_boot_epoch,
            &record.batch_digest,
            record.first_sequence,
            record.through_sequence,
            &record.canonical_batch,
        )?;
        notify_projection_change(&record.placement_thread_id);
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum WorkerObservation {
    RemoteThread {
        id: String,
    },
    RemoteThreadRecovered {
        id: String,
    },
    RemoteThreadRecoveryStatus {
        id: String,
        outcome: String,
    },
    State {
        expected: String,
        next: String,
        #[serde(default)]
        turn_id: Option<String>,
        #[serde(default)]
        completed_turn_id: Option<String>,
    },
    CredentialEnrollmentStarted {
        login_id: String,
        ttl_seconds: u64,
    },
    CredentialEnrollmentObserved {
        account: Value,
    },
    CredentialEnrollmentCancelled {
        login_id: String,
    },
    ApprovalExpired {
        approval_id: String,
    },
}

#[derive(Clone, Debug)]
struct HostedTurnStartAuthority {
    operation_id: String,
    chain_seq: i64,
    command_sequence: Option<u64>,
    request_digest: Option<String>,
}

fn validate_hosted_turn_id(label: &str, turn_id: &str) -> Result<()> {
    if turn_id.is_empty() || turn_id.len() > 256 || turn_id.chars().any(char::is_control) {
        bail!("{label} is not canonical and bounded");
    }
    Ok(())
}

fn hosted_turn_start_operation_id(
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    turn_id: &str,
) -> Result<String> {
    ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_turn_start.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "worker_boot_epoch":worker_boot_epoch,
        "turn_id":turn_id,
    }))
}

/// The root fact type that ends a turn its worker's boot left behind.
pub const HOSTED_TURN_ABANDONED_EVENT: &str = "hosted_session.turn_abandoned";

/// Stable reason of a turn ended because its worker's boot ended mid-turn.
pub const WORKER_RESTARTED_MID_TURN: &str = "worker_restarted_mid_turn";

/// Stable reason of a turn ended because its session was terminated while
/// the turn ran.
pub const SESSION_TERMINATED_MID_TURN: &str = "session_terminated_mid_turn";

/// Whether the session is unattached and recovering: its worker's boot ended.
fn worker_boot_ended(session: &DedicatedSessionRecord) -> bool {
    session.state == "recovering"
        && session.worker_instance_id.is_none()
        && session.worker_boot_epoch.is_none()
}

/// The typed end of the turn an unattached recovering session still names
/// after its worker's boot ended, as its root-fact operation id and payload.
/// The structured-session bridge keeps no state across boots, so a new boot
/// never resumes that turn and never mints a second id for it: the turn ends
/// here, once, under the id it already has. `None` when no turn is held or the
/// session is still attached to a boot.
fn worker_restart_turn_end(session: &DedicatedSessionRecord) -> Result<Option<(String, Value)>> {
    if !worker_boot_ended(session) {
        return Ok(None);
    }
    held_turn_end(session, WORKER_RESTARTED_MID_TURN)
}

/// The typed end of the turn a session still names when it is terminated:
/// the boot-ended end when its worker's boot already ended, otherwise one with
/// `session_terminated_mid_turn`. Both share one operation id per turn, so a
/// turn ends once whichever path reaches it first.
fn termination_turn_end(session: &DedicatedSessionRecord) -> Result<Option<(String, Value)>> {
    if worker_boot_ended(session) {
        return worker_restart_turn_end(session);
    }
    held_turn_end(session, SESSION_TERMINATED_MID_TURN)
}

/// The root-fact operation id and payload ending the turn a session holds,
/// with a stable reason; `None` when it holds none.
fn held_turn_end(
    session: &DedicatedSessionRecord,
    reason: &str,
) -> Result<Option<(String, Value)>> {
    let Some(turn_id) = session.current_turn_id.as_deref() else {
        return Ok(None);
    };
    validate_hosted_turn_id("abandoned turn id", turn_id)?;
    let operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_turn_abandoned.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "turn_id":turn_id,
    }))?;
    let payload = json!({
        "schema":1,
        "origin":"daemon_worker_boot_ended",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "turn_id":turn_id,
        "reason":reason,
    });
    Ok(Some((operation_id, payload)))
}

/// End, typed and once, the turn a session still names before it is
/// terminated, so termination never clears a held turn silently. A root that
/// is no longer running keeps no timeline to record on; its own terminal
/// record closes everything under it, this turn included.
pub fn end_turn_before_termination(state: &AppState, placement_thread_id: &str) -> Result<()> {
    let session = current_session(state, placement_thread_id)?;
    let Some((operation_id, payload)) = termination_turn_end(&session)? else {
        return Ok(());
    };
    let root = state
        .state_store
        .get_thread(&session.placement_thread_id)?
        .ok_or_else(|| anyhow!("hosted execution root thread disappeared"))?;
    if root.status != "running" {
        return Ok(());
    }
    crate::authoritative_root_fact::append_once(
        state,
        &session.placement_thread_id,
        HOSTED_TURN_ABANDONED_EVENT,
        &operation_id,
        payload,
    )
}

/// End, typed and once, the turn a recovering session still names after its
/// worker's boot ended. Called before a new boot is prepared and before an
/// unattached session is terminalized; both then clear the turn.
pub fn end_turn_left_by_ended_worker_boot(
    state: &AppState,
    session: &DedicatedSessionRecord,
) -> Result<()> {
    if let Some((operation_id, payload)) = worker_restart_turn_end(session)? {
        crate::authoritative_root_fact::append_once(
            state,
            &session.placement_thread_id,
            HOSTED_TURN_ABANDONED_EVENT,
            &operation_id,
            payload,
        )?;
    }
    Ok(())
}

fn hosted_turn_completion_operation_id(
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    turn_id: &str,
) -> Result<String> {
    ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_turn_completion.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "worker_boot_epoch":worker_boot_epoch,
        "turn_id":turn_id,
    }))
}

fn validate_hosted_transition_source(
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    source: &Value,
) -> Result<Option<(u64, String)>> {
    let object = source
        .as_object()
        .ok_or_else(|| anyhow!("hosted turn fact source is not an object"))?;
    match object.get("kind").and_then(Value::as_str) {
        Some("command_response" | "command_progress") if object.len() == 4 => {
            let command_sequence = object
                .get("command_sequence")
                .and_then(Value::as_u64)
                .filter(|sequence| *sequence != 0)
                .ok_or_else(|| anyhow!("hosted turn command source has no sequence"))?;
            let request_digest = object
                .get("request_digest")
                .and_then(Value::as_str)
                .filter(|digest| lillux::valid_hash(digest))
                .ok_or_else(|| anyhow!("hosted turn command source has no request digest"))?;
            let expected = command_fact_operation_id(
                session,
                if object["kind"] == "command_progress" {
                    "hosted_worker_command_progress"
                } else {
                    "hosted_worker_command_observation_batch"
                },
                command_sequence,
                request_digest,
            )?;
            if object.get("batch_operation_id").and_then(Value::as_str) != Some(expected.as_str()) {
                bail!("hosted turn command source has a contradictory batch identity");
            }
            Ok(Some((command_sequence, request_digest.to_owned())))
        }
        Some("pushed_observation_batch") if object.len() == 5 => {
            let batch_digest = object
                .get("batch_digest")
                .and_then(Value::as_str)
                .filter(|digest| lillux::valid_hash(digest))
                .ok_or_else(|| anyhow!("hosted turn pushed source has no batch digest"))?;
            let first_sequence = object
                .get("first_sequence")
                .and_then(Value::as_u64)
                .filter(|sequence| *sequence != 0)
                .ok_or_else(|| anyhow!("hosted turn pushed source has no first sequence"))?;
            let through_sequence = object
                .get("through_sequence")
                .and_then(Value::as_u64)
                .filter(|sequence| *sequence >= first_sequence)
                .ok_or_else(|| anyhow!("hosted turn pushed source has no through sequence"))?;
            let expected = hosted_observation_batch_operation_id(
                session,
                worker_boot_epoch,
                batch_digest,
                first_sequence,
                through_sequence,
            )?;
            if object.get("batch_operation_id").and_then(Value::as_str) != Some(expected.as_str()) {
                bail!("hosted turn pushed source has a contradictory batch identity");
            }
            Ok(None)
        }
        _ => bail!("hosted turn fact source is not canonical"),
    }
}

fn hosted_turn_start_authority(
    state: &AppState,
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    turn_id: &str,
) -> Result<Option<HostedTurnStartAuthority>> {
    let operation_id = hosted_turn_start_operation_id(session, worker_boot_epoch, turn_id)?;
    let fact = crate::authoritative_root_fact::lookup(
        state,
        &session.placement_thread_id,
        "hosted_session.turn_started",
        &operation_id,
    )?;
    if fact.count > 1 {
        bail!("hosted turn start identity is duplicated in the root chain");
    }
    let Some(payload) = fact.payload else {
        return Ok(None);
    };
    let command_sequence = payload.get("command_sequence").and_then(Value::as_u64);
    let request_digest = payload
        .get("request_digest")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let source_coordinate = validate_hosted_transition_source(
        session,
        worker_boot_epoch,
        payload.get("source").unwrap_or(&Value::Null),
    )?;
    let command_coordinate_is_exact = match (
        command_sequence,
        request_digest.as_deref(),
        source_coordinate.as_ref(),
    ) {
        (Some(sequence), Some(digest), Some((source_sequence, source_digest))) => {
            lillux::valid_hash(digest) && sequence == *source_sequence && digest == source_digest
        }
        (None, None, None) => true,
        _ => false,
    };
    let exact = payload.get("schema").and_then(Value::as_u64) == Some(1)
        && payload.get("operation_id").and_then(Value::as_str) == Some(operation_id.as_str())
        && payload.get("origin").and_then(Value::as_str)
            == Some("daemon_accepted_worker_observation")
        && payload.get("chain_root_id").and_then(Value::as_str)
            == Some(session.chain_root_id.as_str())
        && payload.get("placement_thread_id").and_then(Value::as_str)
            == Some(session.placement_thread_id.as_str())
        && payload.get("worker_boot_epoch").and_then(Value::as_u64) == Some(worker_boot_epoch)
        && payload.get("turn_id").and_then(Value::as_str) == Some(turn_id)
        && payload.get("expected").and_then(Value::as_str) == Some("idle")
        && payload.get("next").and_then(Value::as_str) == Some("turn_running")
        && command_coordinate_is_exact;
    if !exact {
        bail!("hosted turn start identity is bound to contradictory root testimony");
    }
    Ok(Some(HostedTurnStartAuthority {
        operation_id,
        chain_seq: fact
            .first_chain_seq
            .ok_or_else(|| anyhow!("hosted turn start has no root-chain coordinate"))?,
        command_sequence,
        request_digest,
    }))
}

fn state_transition_fact_events(
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    result: &Value,
    source: Value,
    command_coordinate: Option<(u64, &str)>,
) -> Result<Vec<NewEventRecord>> {
    let values = result
        .get("session_observations")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("worker session observations are not a bounded array"))?;
    let mut local_starts = std::collections::HashSet::<String>::new();
    let mut local_completions = std::collections::HashSet::<String>::new();
    let mut command_started_turn = None::<String>;
    let mut events = Vec::new();
    for value in values {
        let WorkerObservation::State {
            expected,
            next,
            turn_id,
            completed_turn_id,
        } = serde_json::from_value(value.clone())?
        else {
            continue;
        };
        match (expected.as_str(), next.as_str()) {
            ("idle", "turn_running") if completed_turn_id.is_none() => {
                let turn_id = turn_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("turn-start transition has no turn id"))?;
                validate_hosted_turn_id("turn-start id", turn_id)?;
                if command_coordinate.is_some()
                    && command_started_turn.replace(turn_id.to_owned()).is_some()
                {
                    bail!("one hosted command started more than one turn");
                }
                let operation_id =
                    hosted_turn_start_operation_id(session, worker_boot_epoch, turn_id)?;
                let (command_sequence, request_digest) = command_coordinate
                    .map(|(sequence, digest)| {
                        (
                            Some(Value::Number(sequence.into())),
                            Some(Value::String(digest.to_owned())),
                        )
                    })
                    .unwrap_or((None, None));
                let mut payload = json!({
                    "schema":1,
                    "operation_id":operation_id,
                    "origin":"daemon_accepted_worker_observation",
                    "chain_root_id":session.chain_root_id,
                    "placement_thread_id":session.placement_thread_id,
                    "worker_boot_epoch":worker_boot_epoch,
                    "turn_id":turn_id,
                    "expected":"idle",
                    "next":"turn_running",
                    "source":source,
                });
                if let Some(command_sequence) = command_sequence {
                    payload["command_sequence"] = command_sequence;
                }
                if let Some(request_digest) = request_digest {
                    payload["request_digest"] = request_digest;
                }
                if !local_starts.insert(turn_id.to_owned()) {
                    bail!("worker observation batch duplicated a hosted turn start");
                }
                events.push(NewEventRecord {
                    event_type: "hosted_session.turn_started".to_owned(),
                    storage_class: "indexed".to_owned(),
                    payload,
                });
            }
            ("turn_running", "idle") if turn_id.is_none() => {
                let completed_turn_id = completed_turn_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("turn-completion transition has no turn id"))?;
                validate_hosted_turn_id("completed turn id", completed_turn_id)?;
                if !local_completions.insert(completed_turn_id.to_owned()) {
                    bail!("worker observation batch duplicated a hosted turn completion");
                }
                let operation_id = hosted_turn_completion_operation_id(
                    session,
                    worker_boot_epoch,
                    completed_turn_id,
                )?;
                let start_operation_id =
                    hosted_turn_start_operation_id(session, worker_boot_epoch, completed_turn_id)?;
                let payload = json!({
                    "schema":1,
                    "operation_id":operation_id,
                    "origin":"daemon_accepted_worker_observation",
                    "chain_root_id":session.chain_root_id,
                    "placement_thread_id":session.placement_thread_id,
                    "worker_boot_epoch":worker_boot_epoch,
                    "turn_id":completed_turn_id,
                    "start_operation_id":start_operation_id,
                    "expected":"turn_running",
                    "next":"idle",
                    "source":source,
                });
                events.push(NewEventRecord {
                    event_type: "hosted_session.turn_completed".to_owned(),
                    storage_class: "indexed".to_owned(),
                    payload,
                });
            }
            _ => bail!("worker emitted an invalid generic session observation shape"),
        }
    }
    Ok(events)
}

/// Prove that every lifecycle transition in one newly observed batch is
/// admissible from the exact current placement projection before any of those
/// transitions become root testimony. The per-placement transition gate
/// keeps this read/simulation/append/apply sequence single-writer.
fn validate_new_state_transition_sequence(
    state: &AppState,
    placement_thread_id: &str,
    worker_boot_epoch: u64,
    result: &Value,
) -> Result<()> {
    let session = current_session(state, placement_thread_id)?;
    validate_new_state_transition_sequence_for_session(&session, worker_boot_epoch, result)
}

fn validate_new_state_transition_sequence_for_session(
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    result: &Value,
) -> Result<()> {
    if session.worker_boot_epoch != Some(worker_boot_epoch) {
        bail!("worker lifecycle observation belongs to another boot epoch");
    }
    let mut projected_state = session.state.clone();
    let mut projected_turn_id = session.current_turn_id.clone();
    let values = result
        .get("session_observations")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("worker session observations are not a bounded array"))?;
    for value in values {
        let WorkerObservation::State {
            expected,
            next,
            turn_id,
            completed_turn_id,
        } = serde_json::from_value(value.clone())?
        else {
            continue;
        };
        if projected_state != expected {
            bail!("worker lifecycle observation lost its exact predecessor state");
        }
        match (expected.as_str(), next.as_str()) {
            ("idle", "turn_running")
                if completed_turn_id.is_none()
                    && projected_turn_id.is_none()
                    && turn_id.is_some() =>
            {
                projected_state = next;
                projected_turn_id = turn_id;
            }
            ("turn_running", "idle")
                if turn_id.is_none()
                    && completed_turn_id.as_deref() == projected_turn_id.as_deref() =>
            {
                projected_state = next;
                projected_turn_id = None;
            }
            _ => bail!("worker emitted an invalid generic session observation shape"),
        }
    }
    Ok(())
}

fn validate_authoritative_state_transition_facts(
    state: &AppState,
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    result: &Value,
    source: Value,
    command_coordinate: Option<(u64, &str)>,
) -> Result<()> {
    for expected in state_transition_fact_events(
        session,
        worker_boot_epoch,
        result,
        source,
        command_coordinate,
    )? {
        let operation_id = expected
            .payload
            .get("operation_id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("accepted hosted transition has no operation id"))?;
        let fact = crate::authoritative_root_fact::lookup(
            state,
            &session.placement_thread_id,
            &expected.event_type,
            operation_id,
        )?;
        if fact.count != 1
            || !fact.payload.as_ref().is_some_and(|actual| {
                actual == &expected.payload
                    || corroborates_command_progress(session, &expected, actual)
            })
        {
            bail!("hosted worker batch has no exact daemon-accepted transition testimony");
        }
        if fact
            .payload
            .as_ref()
            .is_some_and(|actual| actual != &expected.payload)
        {
            // A corroborating final needs the actual earlier batch as well
            // as the start fact; a source-shaped claim alone is insufficient.
            let (sequence, digest) = command_coordinate
                .ok_or_else(|| anyhow!("corroborating start has no command coordinate"))?;
            let progress =
                retained_command_progress(state, session, worker_boot_epoch, sequence, digest)?
                    .ok_or_else(|| {
                        anyhow!("corroborating start lacks its original progress batch")
                    })?;
            if progress["session_observations"][0]["turn_id"] != expected.payload["turn_id"] {
                bail!("corroborating start contradicts its progress batch");
            }
        }
    }
    Ok(())
}

/// Only the final response of the very same command may corroborate its
/// previously accepted start. This never blesses an unrelated duplicate
/// transition, nor lets a later command relabel the original source fact.
fn corroborates_command_progress(
    session: &DedicatedSessionRecord,
    expected: &NewEventRecord,
    actual: &Value,
) -> bool {
    if expected.event_type != "hosted_session.turn_started"
        || expected
            .payload
            .pointer("/source/kind")
            .and_then(Value::as_str)
            != Some("command_response")
        || actual.pointer("/source/kind").and_then(Value::as_str) != Some("command_progress")
    {
        return false;
    }
    let Some(epoch) = expected.payload["worker_boot_epoch"].as_u64() else {
        return false;
    };
    let Ok(Some((sequence, digest))) =
        validate_hosted_transition_source(session, epoch, &actual["source"])
    else {
        return false;
    };
    if expected.payload["command_sequence"].as_u64() != Some(sequence)
        || expected.payload["request_digest"].as_str() != Some(digest.as_str())
    {
        return false;
    }
    let mut corroborated = actual.clone();
    corroborated["source"] = expected.payload["source"].clone();
    corroborated == expected.payload
}

fn require_new_state_transition_facts(
    state: &AppState,
    session: &DedicatedSessionRecord,
    transitions: &[NewEventRecord],
) -> Result<()> {
    for transition in transitions {
        let operation_id = transition
            .payload
            .get("operation_id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("accepted hosted transition has no operation id"))?;
        let existing = crate::authoritative_root_fact::lookup(
            state,
            &session.placement_thread_id,
            &transition.event_type,
            operation_id,
        )?;
        if existing.count != 0 || existing.payload.is_some() {
            bail!("worker lifecycle transition reuses prior accepted turn authority");
        }
    }
    Ok(())
}

fn apply_worker_observations(
    state: &AppState,
    placement_thread_id: &str,
    worker_boot_epoch: u64,
    result: &Value,
    observation_limit: usize,
) -> Result<()> {
    let Some(values) = result.get("session_observations") else {
        return Ok(());
    };
    let values = values
        .as_array()
        .ok_or_else(|| anyhow!("worker session observations are not a bounded array"))?;
    validate_session_observation_cardinality(result, observation_limit)?;
    for value in values {
        match serde_json::from_value(value.clone())? {
            WorkerObservation::RemoteThread { id } => {
                let session = state
                    .state_store
                    .dedicated_session(placement_thread_id)?
                    .ok_or_else(|| anyhow!("dedicated session disappeared"))?;
                let worker_instance_id = session
                    .worker_instance_id
                    .ok_or_else(|| anyhow!("remote-thread observation has no attached worker"))?;
                state.state_store.bind_dedicated_remote_thread(
                    placement_thread_id,
                    &worker_instance_id,
                    worker_boot_epoch,
                    &id,
                )?;
            }
            WorkerObservation::RemoteThreadRecovered { id } => {
                state.state_store.observe_dedicated_remote_reattach(
                    placement_thread_id,
                    worker_boot_epoch,
                    &id,
                )?;
            }
            WorkerObservation::RemoteThreadRecoveryStatus { id, outcome } => {
                state.state_store.settle_dedicated_remote_recovery_status(
                    placement_thread_id,
                    worker_boot_epoch,
                    &id,
                    &outcome,
                )?;
            }
            WorkerObservation::State {
                expected,
                next,
                turn_id,
                completed_turn_id,
            } => {
                let (expected_turn_id, next_turn_id) = match (expected.as_str(), next.as_str()) {
                    ("idle", "turn_running") if completed_turn_id.is_none() => {
                        (None, turn_id.as_deref())
                    }
                    ("turn_running", "idle") if turn_id.is_none() => {
                        (completed_turn_id.as_deref(), None)
                    }
                    _ => bail!("worker emitted an invalid generic session observation shape"),
                };
                state.state_store.observe_dedicated_session_state(
                    placement_thread_id,
                    worker_boot_epoch,
                    &expected,
                    &next,
                    expected_turn_id,
                    next_turn_id,
                )?;
            }
            WorkerObservation::CredentialEnrollmentStarted {
                login_id,
                ttl_seconds,
            } => {
                let session = current_session(state, placement_thread_id)?;
                let worker_instance_id =
                    session.worker_instance_id.as_deref().ok_or_else(|| {
                        anyhow!("credential enrollment observation has no attached worker")
                    })?;
                let expires_at_ms = (lillux::time::timestamp_millis() as i64)
                    .checked_add(i64::try_from(ttl_seconds.clamp(1, 15 * 60))? * 1000)
                    .ok_or_else(|| anyhow!("credential enrollment expiry overflow"))?;
                let profile = state
                    .state_store
                    .credential_profile(&session.credential_profile_id)?
                    .ok_or_else(|| anyhow!("credential profile disappeared"))?;
                if !(profile.state == "enrolling"
                    && profile.active_login_id.as_deref() == Some(login_id.as_str()))
                {
                    state.state_store.begin_credential_enrollment(
                        &session.credential_profile_id,
                        worker_instance_id,
                        &login_id,
                        expires_at_ms,
                    )?;
                }
            }
            WorkerObservation::CredentialEnrollmentObserved { account } => {
                let session = current_session(state, placement_thread_id)?;
                let worker_instance_id =
                    session.worker_instance_id.as_deref().ok_or_else(|| {
                        anyhow!("credential completion observation has no attached worker")
                    })?;
                let profile = state
                    .state_store
                    .credential_profile(&session.credential_profile_id)?
                    .ok_or_else(|| anyhow!("credential profile disappeared"))?;
                let already_observed = profile.state == "confirming"
                    && profile.sanitized_account.as_ref() == Some(&account);
                if profile.state != "active" && !already_observed {
                    state.state_store.observe_session_credential_enrollment(
                        placement_thread_id,
                        worker_instance_id,
                        worker_boot_epoch,
                        &account,
                    )?;
                }
            }
            WorkerObservation::CredentialEnrollmentCancelled { login_id } => {
                let session = current_session(state, placement_thread_id)?;
                let worker_instance_id =
                    session.worker_instance_id.as_deref().ok_or_else(|| {
                        anyhow!("credential cancellation observation has no attached worker")
                    })?;
                let profile = state
                    .state_store
                    .credential_profile(&session.credential_profile_id)?
                    .ok_or_else(|| anyhow!("credential profile disappeared"))?;
                if profile.state != "unauthenticated" {
                    state.state_store.cancel_credential_enrollment(
                        &session.credential_profile_id,
                        worker_instance_id,
                        &login_id,
                        profile.login_epoch,
                    )?;
                }
            }
            WorkerObservation::ApprovalExpired { approval_id } => {
                state.state_store.expire_dedicated_session_approval(
                    placement_thread_id,
                    &approval_id,
                    worker_boot_epoch,
                )?;
            }
        }
    }
    Ok(())
}

fn current_session(state: &AppState, placement_thread_id: &str) -> Result<DedicatedSessionRecord> {
    state
        .state_store
        .dedicated_session(placement_thread_id)?
        .ok_or_else(|| anyhow!("dedicated session disappeared"))
}

fn aggregate_hosted_contact_coordinate(placement_thread_id: &str, command_sequence: u64) -> String {
    format!("hosted-command:{placement_thread_id}:{command_sequence}")
}

fn execution_budget_id_for_hosted_root(
    state: &AppState,
    placement_thread_id: &str,
) -> Result<Option<String>> {
    let launch = state
        .state_store
        .admitted_launch_capsule(placement_thread_id)?
        .ok_or_else(|| anyhow!("hosted root lost its admitted launch capsule"))?;
    Ok(launch
        .accounting_scope
        .map(|scope| scope.execution_budget_id))
}

fn admitted_worker_execution_config(
    launch: &ryeos_state::objects::AdmittedLaunchCapsule,
) -> Result<&Value> {
    let ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
        prepared_runtime_launch,
        ..
    } = &launch.execution_closure
    else {
        bail!("hosted root has no managed runtime closure");
    };
    prepared_runtime_launch
        .get("runtime_data")
        .and_then(|value| value.get("worker_execution"))
        .filter(|value| value.is_object())
        .ok_or_else(|| anyhow!("hosted root has no admitted worker-execution config"))
}

/// The one admitted value of a bounded-turn mode's `continuation` field.
pub const CONTINUATION_COMPLETED_PREDECESSOR: &str = "completed_predecessor";

/// Whether an admitted bounded mode continues a completed predecessor's
/// upstream conversation instead of starting a session. Absent means a fresh
/// turn; any value other than the admitted one is a contradictory mode.
pub fn bounded_mode_is_continuation(worker_execution: &Value) -> Result<bool> {
    let mode = worker_execution
        .get("mode")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("hosted root has no admitted worker-execution mode"))?;
    match mode.get("continuation") {
        None => Ok(false),
        Some(Value::String(kind)) if kind == CONTINUATION_COMPLETED_PREDECESSOR => {
            if mode.contains_key("session_start_route") {
                bail!("bounded continuation mode names a session-start route");
            }
            Ok(true)
        }
        Some(_) => bail!("bounded worker mode has an unknown continuation kind"),
    }
}

fn admitted_bounded_command_step(
    worker_execution: &Value,
    parameters: &Value,
    placement_thread_id: &str,
    idempotency_key: &str,
    command_kind: &str,
    payload: &Value,
) -> Result<Option<(&'static str, u32)>> {
    let mode = worker_execution
        .get("mode")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("hosted root has no admitted worker-execution mode"))?;
    match mode.get("kind").and_then(Value::as_str) {
        Some("session") => Ok(None),
        Some("bounded_turn") => {
            // Fixed daemon recovery resumes/inspects the existing upstream
            // session; it is not another admitted model-turn attempt.
            if command_kind == "reattach" {
                return Ok(None);
            }
            let (step, attempt) = bounded_attempt_key(placement_thread_id, idempotency_key)?
                .ok_or_else(|| anyhow!("bounded worker command has no admitted step coordinate"))?;
            if command_kind != "route" {
                bail!("bounded worker command is not a route command");
            }
            let maximum = mode
                .get("max_uncontacted_attempts")
                .and_then(Value::as_u64)
                .filter(|value| (1..=8).contains(value))
                .ok_or_else(|| anyhow!("bounded worker mode lost its admitted attempt ceiling"))?;
            if u64::from(attempt) > maximum {
                bail!("bounded worker command exceeds its signed attempt ceiling");
            }
            let (route_field, payload_field) = match step {
                "session-start" => ("session_start_route", "session_start_payload"),
                "turn-start" => ("turn_start_route", "turn_start_payload"),
                _ => unreachable!("bounded attempt parser returned an unknown step"),
            };
            let admitted_route = mode
                .get(route_field)
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("bounded worker mode lost its admitted route"))?;
            let admitted_payload = parameters
                .get("goal")
                .and_then(|goal| goal.get(payload_field))
                .filter(|value| value.is_object())
                .ok_or_else(|| anyhow!("bounded worker invocation lost its sealed goal payload"))?;
            if *payload != json!({"route_id":admitted_route,"payload":admitted_payload}) {
                bail!("bounded worker command contradicts its sealed route or goal payload");
            }
            Ok(Some((step, attempt)))
        }
        _ => bail!("hosted root has an unknown admitted worker-execution mode"),
    }
}

fn is_admitted_bounded_turn_contact(
    state: &AppState,
    session: &DedicatedSessionRecord,
    record: &crate::runtime_db::DedicatedSessionCommandRecord,
) -> Result<bool> {
    let launch = state
        .state_store
        .admitted_launch_capsule(&session.placement_thread_id)?
        .ok_or_else(|| anyhow!("hosted root lost its admitted launch capsule"))?;
    Ok(admitted_bounded_command_step(
        admitted_worker_execution_config(&launch)?,
        &launch.sealed_invocation["parameters"],
        &session.placement_thread_id,
        &record.idempotency_key,
        &record.command_kind,
        &record.payload,
    )?
    .is_some_and(|(step, _)| step == "turn-start"))
}

fn validate_bounded_command_admission(
    state: &AppState,
    session: &DedicatedSessionRecord,
    idempotency_key: &str,
    command_kind: &str,
    payload: &Value,
    command_sequence: Option<u64>,
) -> Result<()> {
    let launch = state
        .state_store
        .admitted_launch_capsule(&session.placement_thread_id)?
        .ok_or_else(|| anyhow!("hosted root lost its admitted launch capsule"))?;
    let config = admitted_worker_execution_config(&launch)?;
    let parameters = &launch.sealed_invocation["parameters"];
    let Some((step, attempt)) = admitted_bounded_command_step(
        config,
        parameters,
        &session.placement_thread_id,
        idempotency_key,
        command_kind,
        payload,
    )?
    else {
        return Ok(());
    };
    let mut session_attempts = Vec::new();
    let mut turn_attempts = Vec::new();
    for record in state
        .state_store
        .dedicated_session_commands(&session.placement_thread_id)?
    {
        // The exact current reservation is checked separately. All other
        // attempts must already have rooted, immutable contact testimony.
        if record.idempotency_key == idempotency_key {
            continue;
        }
        let Some((prior_step, prior_attempt)) = admitted_bounded_command_step(
            config,
            parameters,
            &session.placement_thread_id,
            &record.idempotency_key,
            &record.command_kind,
            &record.payload,
        )?
        else {
            continue;
        };
        let contact = bounded_command_contact(state, session, &record)?;
        match prior_step {
            "session-start" => session_attempts.push((prior_attempt, record, contact)),
            "turn-start" => turn_attempts.push((prior_attempt, record, contact)),
            _ => unreachable!("bounded attempt parser returned an unknown step"),
        }
    }
    validate_next_bounded_attempt(
        bounded_mode_is_continuation(config)?,
        step,
        attempt,
        command_sequence,
        &mut session_attempts,
        &mut turn_attempts,
    )
}

/// The lifetime in seconds a worker execution states, refused when zero or
/// above the signed kind ceiling frozen in the admitted session capsule.
pub fn admitted_lifetime_seconds(config: &Value, ceiling_seconds: u64) -> Result<u64> {
    config
        .get("max_lifetime_seconds")
        .and_then(Value::as_u64)
        .filter(|value| *value > 0 && *value <= ceiling_seconds)
        .ok_or_else(|| anyhow!("worker execution has no signed lifetime within its kind ceiling"))
}

/// The signed lifetime ceiling frozen into the session's admitted capsule.
fn session_lifetime_ceiling(state: &AppState, session: &DedicatedSessionRecord) -> Result<u64> {
    Ok(
        admitted_session_capsule(state, &session.admitted_capsule_hash)?
            .lifecycle
            .max_lifetime_seconds_ceiling,
    )
}

fn bounded_session_deadline(
    config: &Value,
    created_at_ms: i64,
    ceiling_seconds: u64,
) -> Result<Option<i64>> {
    match config
        .get("mode")
        .and_then(|mode| mode.get("kind"))
        .and_then(Value::as_str)
    {
        Some("session") => Ok(None),
        Some("bounded_turn") => {
            let lifetime_seconds = admitted_lifetime_seconds(config, ceiling_seconds)
                .context("bounded worker closure has no signed lifetime")?;
            let lifetime_ms = i64::try_from(lifetime_seconds)?
                .checked_mul(1_000)
                .ok_or_else(|| anyhow!("bounded worker lifetime exceeds timestamp range"))?;
            Ok(Some(created_at_ms.checked_add(lifetime_ms).ok_or_else(
                || anyhow!("bounded worker deadline exceeds timestamp range"),
            )?))
        }
        _ => bail!("hosted root has an unknown admitted worker-execution mode"),
    }
}

fn validate_hosted_contact_deadlines(
    session_deadline: Option<i64>,
    aggregate_deadline: Option<i64>,
    now_ms: i64,
) -> Result<()> {
    if session_deadline.is_some_and(|deadline| now_ms >= deadline) {
        bail!("budget_exhausted: bounded worker absolute lifetime expired before contact");
    }
    if aggregate_deadline.is_some_and(|deadline| now_ms >= deadline) {
        bail!("budget_exhausted: aggregate execution absolute deadline expired before contact");
    }
    Ok(())
}

/// The session's absolute deadline, its own bounded lifetime or its
/// aggregate budget's deadline, whichever comes first, refused once passed.
/// It is fixed for the session: a placement measures it against the lease it
/// would get, and each route against the lease it holds.
pub(crate) fn ensure_hosted_contact_deadline(
    state: &AppState,
    session: &DedicatedSessionRecord,
) -> Result<Option<i64>> {
    let launch = state
        .state_store
        .admitted_launch_capsule(&session.placement_thread_id)?
        .ok_or_else(|| anyhow!("hosted root lost its admitted launch capsule"))?;
    let session_deadline = bounded_session_deadline(
        admitted_worker_execution_config(&launch)?,
        session.created_at_ms,
        session_lifetime_ceiling(state, session)?,
    )?;
    let aggregate_deadline = if let Some(scope) = launch.accounting_scope.as_ref() {
        let tree_deadline = state
            .accounting
            .as_ref()
            .ok_or_else(|| anyhow!("hosted root accounting scope has no live ledger"))?
            .execution_resource_budget_snapshot(&scope.execution_budget_id)?
            .ok_or_else(|| anyhow!("hosted root lost its aggregate budget authority"))?
            .deadline_at_ms;
        // The root ends with the hold-back sealed at its launch, which leaves
        // its ancestors their reserve (the same end `bounded_duration_authority_reached`
        // reads).
        let hold_back_ms = state
            .state_store
            .get_launch_metadata(&session.placement_thread_id)?
            .and_then(|metadata| metadata.deadline_hold_back_ms)
            .unwrap_or(0);
        crate::run_deadline::effective_end_at_ms(tree_deadline, hold_back_ms)
    } else {
        None
    };
    validate_hosted_contact_deadlines(
        session_deadline,
        aggregate_deadline,
        lillux::time::timestamp_millis(),
    )?;
    Ok(match (session_deadline, aggregate_deadline) {
        (Some(session), Some(aggregate)) => Some(session.min(aggregate)),
        (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
        (None, None) => None,
    })
}

fn claim_bounded_turn_contact(
    state: &AppState,
    session: &DedicatedSessionRecord,
    record: &crate::runtime_db::DedicatedSessionCommandRecord,
) -> Result<Option<String>> {
    if !is_admitted_bounded_turn_contact(state, session, record)? {
        return Ok(None);
    }
    let Some(execution_budget_id) =
        execution_budget_id_for_hosted_root(state, &session.placement_thread_id)?
    else {
        return Ok(None);
    };
    let accounting = state
        .accounting
        .as_ref()
        .ok_or_else(|| anyhow!("hosted root accounting scope has no live ledger"))?;
    let coordinate =
        aggregate_hosted_contact_coordinate(&session.placement_thread_id, record.command_sequence);
    match accounting.claim_execution_resource(
        &execution_budget_id,
        ExecutionResourceDimension::ProviderContact,
        &coordinate,
        &record.request_digest,
        lillux::time::timestamp_millis(),
    )? {
        ExecutionResourceClaimOutcome::Admitted { .. } => Ok(None),
        ExecutionResourceClaimOutcome::ReleasedUncontacted { .. } => {
            bail!("released aggregate provider-contact coordinate cannot be contacted again")
        }
        ExecutionResourceClaimOutcome::Denied { reason, .. } => Ok(Some(reason)),
    }
}

fn release_bounded_turn_contact_if_verified_uncontacted(
    state: &AppState,
    session: &DedicatedSessionRecord,
    record: &crate::runtime_db::DedicatedSessionCommandRecord,
) -> Result<()> {
    if !is_admitted_bounded_turn_contact(state, session, record)? {
        return Ok(());
    }
    let Some(execution_budget_id) =
        execution_budget_id_for_hosted_root(state, &session.placement_thread_id)?
    else {
        return Ok(());
    };
    let accounting = state
        .accounting
        .as_ref()
        .ok_or_else(|| anyhow!("hosted root accounting scope has no live ledger"))?;
    accounting.release_provider_contact_uncontacted(
        &execution_budget_id,
        &aggregate_hosted_contact_coordinate(&session.placement_thread_id, record.command_sequence),
        &record.request_digest,
        lillux::time::timestamp_millis(),
    )?;
    Ok(())
}

fn retained_bounded_turn_contact_claim(
    state: &AppState,
    session: &DedicatedSessionRecord,
    record: &crate::runtime_db::DedicatedSessionCommandRecord,
) -> Result<Option<ExecutionResourceClaimOutcome>> {
    if !is_admitted_bounded_turn_contact(state, session, record)? {
        return Ok(None);
    }
    let Some(execution_budget_id) =
        execution_budget_id_for_hosted_root(state, &session.placement_thread_id)?
    else {
        return Ok(None);
    };
    let accounting = state
        .accounting
        .as_ref()
        .ok_or_else(|| anyhow!("hosted root accounting scope has no live ledger"))?;
    accounting.execution_resource_claim_outcome(
        &execution_budget_id,
        ExecutionResourceDimension::ProviderContact,
        &aggregate_hosted_contact_coordinate(&session.placement_thread_id, record.command_sequence),
        &record.request_digest,
    )
}

fn aggregate_contact_budget_refusal(reason: &str) -> Result<Value> {
    let dimension = match reason {
        "aggregate_duration_exhausted" => "duration",
        "aggregate_provider_contacts_exhausted" => "provider_contacts",
        _ => bail!("aggregate hosted contact refusal has an unknown budget reason"),
    };
    Ok(json!({
        "error":"budget_exhausted",
        "budget_dimension":dimension,
        "budget_reason":reason,
        "retryable_uncontacted":false,
    }))
}

fn append_contact_budget_refusal_fact(
    state: &AppState,
    session: &DedicatedSessionRecord,
    record: &crate::runtime_db::DedicatedSessionCommandRecord,
    result: &Value,
    recovered: bool,
) -> Result<()> {
    let mut payload = json!({
        "schema":1,
        "origin":"daemon_budget_authority",
        "worker_boot_epoch":record.worker_boot_epoch,
        "retryable_uncontacted":false,
        "budget_exhausted":true,
        "budget_dimension":result.get("budget_dimension"),
        "budget_reason":result.get("budget_reason"),
    });
    if recovered {
        payload
            .as_object_mut()
            .expect("budget refusal fact is an object")
            .insert("recovered".to_owned(), Value::Bool(true));
        append_recovered_command_fact_once(
            state,
            session,
            "hosted_command.failed_uncontacted",
            record.command_sequence,
            &record.request_digest,
            record.worker_boot_epoch,
            payload,
        )
    } else {
        append_command_fact_once(
            state,
            session,
            "hosted_command.failed_uncontacted",
            record.command_sequence,
            &record.request_digest,
            payload,
        )
    }
}

fn retained_contact_budget_refusal(
    state: &AppState,
    session: &DedicatedSessionRecord,
    record: &crate::runtime_db::DedicatedSessionCommandRecord,
) -> Result<Option<Value>> {
    let Some(payload) = command_fact_payload(
        state,
        session,
        "hosted_command.failed_uncontacted",
        record.command_sequence,
        &record.request_digest,
        record.worker_boot_epoch,
    )?
    else {
        return Ok(None);
    };
    if payload.get("origin").and_then(Value::as_str) != Some("daemon_budget_authority") {
        return Ok(None);
    }
    let reason = payload
        .get("budget_reason")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("retained budget refusal has no reason"))?;
    let result = aggregate_contact_budget_refusal(reason)?;
    if payload.get("budget_exhausted").and_then(Value::as_bool) != Some(true)
        || payload
            .get("retryable_uncontacted")
            .and_then(Value::as_bool)
            != Some(false)
        || payload.get("budget_dimension") != result.get("budget_dimension")
    {
        bail!("retained budget refusal fact has contradictory authority");
    }
    let execution_budget_id =
        execution_budget_id_for_hosted_root(state, &session.placement_thread_id)?
            .ok_or_else(|| anyhow!("retained budget refusal has no execution budget"))?;
    let accounting = state
        .accounting
        .as_ref()
        .ok_or_else(|| anyhow!("retained budget refusal has no live accounting ledger"))?;
    let claim = accounting.execution_resource_claim_outcome(
        &execution_budget_id,
        ExecutionResourceDimension::ProviderContact,
        &aggregate_hosted_contact_coordinate(&session.placement_thread_id, record.command_sequence),
        &record.request_digest,
    )?;
    match claim {
        Some(ExecutionResourceClaimOutcome::Denied {
            reason: retained_reason,
            ..
        }) if retained_reason == reason => Ok(Some(result)),
        _ => bail!("retained budget refusal contradicts its aggregate resource claim"),
    }
}

/// Complete canonical command testimony after restart from the durable
/// command outbox. This never contacts a worker. A possible-contact row is
/// reconciled only to outcome-unknown; it is never replayed.
pub fn reconcile_command_outboxes(state: &AppState) -> Result<()> {
    for mut record in state.state_store.dedicated_command_outbox_records()? {
        let session = current_session(state, &record.placement_thread_id)?;
        let fenced_uncontacted = json!({
            "error":"worker epoch ended before contact",
            "retryable_uncontacted":true,
        });
        if record.state == "failed"
            && record.result.as_ref() == Some(&fenced_uncontacted)
            && let Some(result) = retained_contact_budget_refusal(state, &session, &record)?
        {
            // Root testimony and the aggregate ledger both prove this was a
            // budget denial, but the daemon crashed before its rebuildable
            // command row crossed the same boundary. Repair only that exact
            // worker-fenced projection.
            state
                .state_store
                .repair_fenced_dedicated_command_budget_refusal(
                    &record.placement_thread_id,
                    record.command_sequence,
                    record.worker_boot_epoch,
                    &result,
                )?;
            record.result = Some(result);
            notify_projection_change(&record.placement_thread_id);
        }
        if record.state == "committed"
            && let Some(ExecutionResourceClaimOutcome::Denied { reason, .. }) =
                retained_bounded_turn_contact_claim(state, &session, &record)?
        {
            if command_fact_exists(
                state,
                &session,
                "hosted_command.contacting",
                record.command_sequence,
                &record.request_digest,
                record.worker_boot_epoch,
            )? {
                bail!(
                    "aggregate provider-contact denial contradicts exact possible-contact testimony"
                );
            }
            // The shared ledger crossed its authoritative refusal boundary,
            // but the daemon crashed before publishing the refusal fact and
            // advancing the rebuildable command row. Complete that exact
            // denial while the old worker epoch is quiescent and before its
            // committed rows can be fenced as retryable-uncontacted.
            let result = aggregate_contact_budget_refusal(&reason)?;
            append_contact_budget_refusal_fact(state, &session, &record, &result, true)?;
            state.state_store.settle_dedicated_command_uncontacted(
                &record.placement_thread_id,
                record.command_sequence,
                record.worker_boot_epoch,
                &result,
            )?;
            record.state = "failed".to_owned();
            record.result = Some(result);
            notify_projection_change(&record.placement_thread_id);
        }
        if record.state == "committed"
            && command_fact_exists(
                state,
                &session,
                "hosted_command.contacting",
                record.command_sequence,
                &record.request_digest,
                record.worker_boot_epoch,
            )?
        {
            // The root fact is the possible-contact boundary. A crash between
            // that append and the rebuildable SQLite transition must never let
            // worker fencing reclassify this command as retryable-uncontacted.
            state
                .state_store
                .mark_committed_dedicated_command_contact_unknown(
                    &record.placement_thread_id,
                    record.command_sequence,
                    record.worker_boot_epoch,
                )?;
            record.state = "outcome_unknown".to_owned();
            notify_projection_change(&record.placement_thread_id);
        }
        let root_operation = crate::hosted_operation::begin_hosted_root_operation_if_appendable(
            &state.state_store,
            &session.placement_thread_id,
        )?;
        if root_operation.is_none() {
            // A terminal chain cannot accept repair facts. Its existing facts
            // are nevertheless sufficient to classify every valid crash
            // boundary: committed without contacting is uncontacted;
            // contacting without a response batch is outcome-unknown; and a
            // response batch is an authoritative completed response. Do not
            // turn one historical session's unappendable projection repair
            // into a node-wide startup outage.
            if !committed_command_fact_exists(state, &session, &record)? {
                tracing::warn!(
                    placement_thread_id = %record.placement_thread_id,
                    command_sequence = record.command_sequence,
                    "terminal hosted root has an untestified uncontacted command reservation"
                );
                continue;
            }
            if matches!(record.state.as_str(), "dispatched" | "outcome_unknown") {
                if let Some((canonical_batch, response_digest, succeeded)) =
                    find_authoritative_command_observation_batch(
                        state,
                        &session,
                        record.worker_boot_epoch,
                        record.command_sequence,
                        &record.request_digest,
                    )?
                {
                    // The batch and its projected events were admitted before
                    // this root became terminal. Replaying lifecycle
                    // observations now could resurrect or mutate authority for
                    // a dead worker epoch; repair only the historical command
                    // row from the terminal root's exact testimony.
                    let _ = canonical_batch;
                    state
                        .state_store
                        .settle_terminal_recovered_dedicated_command(
                            &record.placement_thread_id,
                            record.command_sequence,
                            record.worker_boot_epoch,
                            succeeded,
                            &json!({
                                "redacted":true,
                                "response_digest":response_digest,
                                "recovered_from_root_chain":true,
                            }),
                        )?;
                    notify_projection_change(&record.placement_thread_id);
                    continue;
                }
                let contacted = command_fact_exists(
                    state,
                    &session,
                    "hosted_command.contacting",
                    record.command_sequence,
                    &record.request_digest,
                    record.worker_boot_epoch,
                )?;
                if record.state == "dispatched" {
                    state.state_store.mark_dedicated_command_outcome_unknown(
                        &record.placement_thread_id,
                        record.command_sequence,
                        record.worker_boot_epoch,
                    )?;
                }
                tracing::warn!(
                    placement_thread_id = %record.placement_thread_id,
                    command_sequence = record.command_sequence,
                    contacted,
                    "terminal hosted root retains a command without a response batch"
                );
                continue;
            }
            let expected_terminal_fact = match record.state.as_str() {
                "committed" => None,
                "completed" | "failed" => Some(
                    if record.result.as_ref().is_some_and(|result| {
                        result
                            .get("retryable_uncontacted")
                            .and_then(Value::as_bool)
                            .is_some()
                    }) {
                        "hosted_command.failed_uncontacted"
                    } else {
                        "hosted_command.settled"
                    },
                ),
                other => bail!("dedicated command outbox has invalid state `{other}`"),
            };
            if let Some(event_type) = expected_terminal_fact
                && !command_fact_exists(
                    state,
                    &session,
                    event_type,
                    record.command_sequence,
                    &record.request_digest,
                    record.worker_boot_epoch,
                )?
            {
                bail!(
                    "terminal hosted command projection has no authoritative `{event_type}` fact"
                );
            }
            if expected_terminal_fact.is_some()
                && !authoritative_settled_command_replay(state, &session, &record)?
            {
                bail!("terminal hosted command projection contradicts its root testimony");
            }
            continue;
        }
        let _credential_operation =
            acquire_credential_profile_operation_sync(&session.credential_profile_id);
        // A contacted command must already have crossed the root-chain
        // committed boundary. When that exact fact exists, recovery derives
        // authority from it and does not introduce an unnecessary dependency
        // on mutable CAS availability before reading the response testimony.
        if !committed_command_fact_exists(state, &session, &record)? {
            let (profile_hash, schema_hashes) =
                structured_protocol_identity(state, &session.admitted_capsule_hash)?;
            append_command_fact_once(
                state,
                &session,
                "hosted_command.committed",
                record.command_sequence,
                &record.request_digest,
                json!({
                    "schema":1,
                    "origin":"daemon_observed_io",
                    "worker_boot_epoch":record.worker_boot_epoch,
                    "command_kind":&record.command_kind,
                    "route_id":record.payload.get("route_id").and_then(Value::as_str),
                    "idempotency_key":&record.idempotency_key,
                    "canonical_command":&record.payload,
                    "admitted_session_capsule_hash":&session.admitted_capsule_hash,
                    "protocol_profile_hash":profile_hash,
                    "protocol_schema_hashes":schema_hashes,
                    "recovered":true,
                }),
            )?;
        }
        if let Some(progress) = retained_command_progress(
            state,
            &session,
            record.worker_boot_epoch,
            record.command_sequence,
            &record.request_digest,
        )? {
            let current = current_session(state, &session.placement_thread_id)?;
            let turn_id = progress["session_observations"][0]["turn_id"]
                .as_str()
                .ok_or_else(|| anyhow!("retained command progress lost its turn identity"))?;
            // Replay only a lagging start projection in its original boot.
            // Completion or recovery is a later frontier, never permission
            // to resurrect an old turn as newly running.
            if current.worker_boot_epoch == Some(record.worker_boot_epoch)
                && current.state == "idle"
                && current.current_turn_id.is_none()
                && hosted_turn_completion_payload(
                    state,
                    &session,
                    record.worker_boot_epoch,
                    turn_id,
                )?
                .is_none()
            {
                apply_worker_observations(
                    state,
                    &session.placement_thread_id,
                    record.worker_boot_epoch,
                    &progress,
                    1,
                )?;
            }
        }
        match record.state.as_str() {
            "committed" => {}
            "dispatched" | "outcome_unknown" => {
                if let Some((canonical_batch, response_digest, succeeded)) =
                    find_authoritative_command_observation_batch(
                        state,
                        &session,
                        record.worker_boot_epoch,
                        record.command_sequence,
                        &record.request_digest,
                    )?
                {
                    let observation_limit = command_observation_limit(&record.command_kind)?;
                    validate_session_observation_cardinality(&canonical_batch, observation_limit)?;
                    if current_session(state, &record.placement_thread_id)?
                        .worker_instance_id
                        .is_none()
                    {
                        // The command's worker epoch was fenced before this
                        // settlement, so no worker is attached to receive its
                        // lifecycle observations. Replaying them could
                        // resurrect authority for a dead epoch, and one
                        // historical session must not become a node-wide
                        // startup outage. The appendable root still gets the
                        // true settled fact, and only the command row is
                        // repaired; the session row is left untouched.
                        append_recovered_command_fact_once(
                            state,
                            &session,
                            "hosted_command.settled",
                            record.command_sequence,
                            &record.request_digest,
                            record.worker_boot_epoch,
                            json!({
                                "schema":1,
                                "origin":"daemon_observed_io",
                                "worker_boot_epoch":record.worker_boot_epoch,
                                "response_digest":response_digest,
                                "succeeded":succeeded,
                                "recovered":true,
                            }),
                        )?;
                        state
                            .state_store
                            .settle_terminal_recovered_dedicated_command(
                                &record.placement_thread_id,
                                record.command_sequence,
                                record.worker_boot_epoch,
                                succeeded,
                                &json!({
                                    "redacted":true,
                                    "response_digest":response_digest,
                                    "recovered_from_root_chain":true,
                                }),
                            )?;
                        tracing::warn!(
                            placement_thread_id = %record.placement_thread_id,
                            command_sequence = record.command_sequence,
                            "hosted command settled from testimony after its worker was fenced"
                        );
                        notify_projection_change(&record.placement_thread_id);
                        continue;
                    }
                    let remaining = command_batch_after_progress(
                        state,
                        &session,
                        record.worker_boot_epoch,
                        record.command_sequence,
                        &record.request_digest,
                        &canonical_batch,
                    )?;
                    project_worker_events(
                        state,
                        &session,
                        record.worker_boot_epoch,
                        &canonical_batch,
                    )?;
                    apply_worker_observations(
                        state,
                        &record.placement_thread_id,
                        record.worker_boot_epoch,
                        &remaining,
                        observation_limit,
                    )?;
                    append_recovered_command_fact_once(
                        state,
                        &session,
                        "hosted_command.settled",
                        record.command_sequence,
                        &record.request_digest,
                        record.worker_boot_epoch,
                        json!({
                            "schema":1,
                            "origin":"daemon_observed_io",
                            "worker_boot_epoch":record.worker_boot_epoch,
                            "response_digest":response_digest,
                            "succeeded":succeeded,
                            "recovered":true,
                        }),
                    )?;
                    state.state_store.settle_recovered_dedicated_command(
                        &record.placement_thread_id,
                        record.command_sequence,
                        record.worker_boot_epoch,
                        succeeded,
                        &json!({
                            "redacted":true,
                            "response_digest":response_digest,
                            "recovered_from_root_chain":true,
                        }),
                    )?;
                    notify_projection_change(&record.placement_thread_id);
                    continue;
                }
                append_recovered_command_fact_once(
                    state,
                    &session,
                    "hosted_command.contacting",
                    record.command_sequence,
                    &record.request_digest,
                    record.worker_boot_epoch,
                    json!({
                        "schema":1,
                        "origin":"daemon_observed_io",
                        "worker_boot_epoch":record.worker_boot_epoch,
                        "recovered":true,
                    }),
                )?;
                if record.state == "dispatched" {
                    state.state_store.mark_dedicated_command_outcome_unknown(
                        &record.placement_thread_id,
                        record.command_sequence,
                        record.worker_boot_epoch,
                    )?;
                }
                append_recovered_command_fact_once(
                    state,
                    &session,
                    "hosted_command.outcome_unknown",
                    record.command_sequence,
                    &record.request_digest,
                    record.worker_boot_epoch,
                    json!({
                        "schema":1,
                        "origin":"daemon_observed_io",
                        "worker_boot_epoch":record.worker_boot_epoch,
                        "cleanup_state":"restart_reconciliation",
                        "recovered":true,
                    }),
                )?;
            }
            "failed"
                if record.result.as_ref().is_some_and(|result| {
                    result.get("error").and_then(Value::as_str) == Some("budget_exhausted")
                        && result.get("retryable_uncontacted").and_then(Value::as_bool)
                            == Some(false)
                }) =>
            {
                let result = record.result.as_ref().expect("budget result checked above");
                append_recovered_command_fact_once(
                    state,
                    &session,
                    "hosted_command.failed_uncontacted",
                    record.command_sequence,
                    &record.request_digest,
                    record.worker_boot_epoch,
                    json!({
                        "schema":1,
                        "origin":"daemon_budget_authority",
                        "worker_boot_epoch":record.worker_boot_epoch,
                        "retryable_uncontacted":false,
                        "budget_exhausted":true,
                        "budget_dimension":result.get("budget_dimension"),
                        "budget_reason":result.get("budget_reason"),
                        "recovered":true,
                    }),
                )?;
            }
            "completed" => {
                let result = record.result.as_ref().unwrap_or(&Value::Null);
                let response_digest = result
                    .get("response_digest")
                    .and_then(Value::as_str)
                    .filter(|digest| lillux::valid_hash(digest))
                    .map(ToOwned::to_owned)
                    .unwrap_or(ryeos_state::objects::canonical_value_digest(result)?);
                append_recovered_command_fact_once(
                    state,
                    &session,
                    "hosted_command.settled",
                    record.command_sequence,
                    &record.request_digest,
                    record.worker_boot_epoch,
                    json!({
                        "schema":1,
                        "origin":"daemon_observed_io",
                        "worker_boot_epoch":record.worker_boot_epoch,
                        "response_digest":response_digest,
                        "succeeded":true,
                        "recovered":true,
                    }),
                )?;
            }
            "failed"
                if record.result.as_ref().is_some_and(|result| {
                    result.get("retryable_uncontacted").and_then(Value::as_bool) == Some(true)
                }) =>
            {
                if let Some(reason) = claim_bounded_turn_contact(state, &session, &record)? {
                    // A crash can land after the shared ledger's denial but
                    // before either the root fact or SQLite settlement. The
                    // old worker epoch proves no contact, so complete the
                    // already-decided refusal instead of converting it into a
                    // retry that could escape its aggregate budget.
                    let result = aggregate_contact_budget_refusal(&reason)?;
                    append_contact_budget_refusal_fact(state, &session, &record, &result, true)?;
                    state
                        .state_store
                        .repair_fenced_dedicated_command_budget_refusal(
                            &record.placement_thread_id,
                            record.command_sequence,
                            record.worker_boot_epoch,
                            &result,
                        )?;
                    notify_projection_change(&record.placement_thread_id);
                    continue;
                }
                append_recovered_command_fact_once(
                    state,
                    &session,
                    "hosted_command.failed_uncontacted",
                    record.command_sequence,
                    &record.request_digest,
                    record.worker_boot_epoch,
                    json!({
                        "schema":1,
                        "origin":"daemon_verified_process",
                        "worker_boot_epoch":record.worker_boot_epoch,
                        "retryable_uncontacted":true,
                        "recovered":true,
                    }),
                )?;
                if !authoritative_settled_command_replay(state, &session, &record)? {
                    bail!("recovered uncontacted command has no exact root testimony");
                }
            }
            "failed" => {
                let result = record.result.as_ref().unwrap_or(&Value::Null);
                let response_digest = result
                    .get("response_digest")
                    .and_then(Value::as_str)
                    .filter(|digest| lillux::valid_hash(digest))
                    .map(ToOwned::to_owned)
                    .unwrap_or(ryeos_state::objects::canonical_value_digest(result)?);
                append_recovered_command_fact_once(
                    state,
                    &session,
                    "hosted_command.settled",
                    record.command_sequence,
                    &record.request_digest,
                    record.worker_boot_epoch,
                    json!({
                        "schema":1,
                        "origin":"daemon_observed_io",
                        "worker_boot_epoch":record.worker_boot_epoch,
                        "response_digest":response_digest,
                        "succeeded":false,
                        "recovered":true,
                    }),
                )?;
            }
            other => bail!("dedicated command outbox has invalid state `{other}`"),
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerEvent {
    event_type: String,
    payload: Value,
    /// Set by the worker on the one notification its profile marks as the
    /// execution's result; absent on every other event.
    #[serde(default)]
    result: bool,
}

#[derive(Clone)]
struct ApprovalRequestAuthority {
    fence: HostedApprovalFence,
    operation_class: String,
    requested_authority: Value,
    /// The worker's three fixed replies, as `{reply_digest,
    /// worker_option_label, worker_option_scope}` per choice: digests, labels
    /// and scopes only.
    replies: Value,
    /// Digest over `replies`, recomputed here from what the worker reported.
    option_set_digest: String,
}

/// The fixed choices of one approval request, in their recorded order.
pub const APPROVAL_REPLY_CHOICES: [&str; 3] = ["accept", "decline", "expire"];

const MAX_WORKER_OPTION_LABEL_BYTES: usize = 128;

/// The reply recorded for one choice of an approval: its digest, the worker's
/// own label for the option, and how far the option reaches (`once` or
/// `turn`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalReplyChoice {
    pub reply_digest: String,
    pub worker_option_label: String,
    pub worker_option_scope: String,
}

/// One `{reply_digest, worker_option_label, worker_option_scope}` entry of an
/// approval's fixed replies, checked for shape.
fn approval_reply_entry_shape(entry: &Value) -> Result<ApprovalReplyChoice> {
    let entry = entry
        .as_object()
        .filter(|entry| entry.len() == 3)
        .ok_or_else(|| {
            anyhow!("approval reply entry is not exactly a digest, a label and a scope")
        })?;
    let reply_digest = entry
        .get("reply_digest")
        .and_then(Value::as_str)
        .filter(|digest| lillux::valid_hash(digest))
        .ok_or_else(|| anyhow!("approval reply entry has no canonical reply digest"))?;
    let label = entry
        .get("worker_option_label")
        .and_then(Value::as_str)
        .filter(|label| {
            !label.is_empty()
                && label.len() <= MAX_WORKER_OPTION_LABEL_BYTES
                && !label.chars().any(char::is_control)
        })
        .ok_or_else(|| anyhow!("approval reply entry has no bounded worker option label"))?;
    let scope = entry
        .get("worker_option_scope")
        .and_then(Value::as_str)
        .filter(|scope| matches!(*scope, "once" | "turn"))
        .ok_or_else(|| anyhow!("approval reply entry has no admitted worker option scope"))?;
    Ok(ApprovalReplyChoice {
        reply_digest: reply_digest.to_owned(),
        worker_option_label: label.to_owned(),
        worker_option_scope: scope.to_owned(),
    })
}

/// The option-set digest of a worker's reported approval replies: exactly the
/// three choices, each a reply digest, the worker's own label and the
/// option's scope. It is
/// computed only from what the worker reported; reply values never reach the
/// daemon.
pub fn approval_option_set_digest(replies: &Value) -> Result<String> {
    let object = replies
        .as_object()
        .filter(|object| {
            object.len() == APPROVAL_REPLY_CHOICES.len()
                && APPROVAL_REPLY_CHOICES
                    .iter()
                    .all(|choice| object.contains_key(*choice))
        })
        .ok_or_else(|| anyhow!("approval replies are not exactly accept, decline and expire"))?;
    for entry in object.values() {
        approval_reply_entry_shape(entry)?;
    }
    ryeos_state::objects::canonical_value_digest(replies)
}

/// The reply recorded for one choice of an approval.
pub fn approval_reply_choice(replies: &Value, choice: &str) -> Result<ApprovalReplyChoice> {
    if !APPROVAL_REPLY_CHOICES.contains(&choice) {
        bail!("approval reply choice is outside its fixed vocabulary");
    }
    approval_reply_entry_shape(
        replies
            .get(choice)
            .ok_or_else(|| anyhow!("approval replies have no `{choice}` entry"))?,
    )
}

/// What the admitted profile's rule for a request's method says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RuleVerdict {
    /// The method is named, its class matches, and the rule is not deny-only.
    Acceptable,
    /// The method's rule is deny-only.
    DenyOnly,
    /// The profile names no rule for the method (or the request carries none).
    UnnamedMethod,
    /// The worker reported an operation class other than the rule's.
    ClassMismatch { profile_class: String },
}

/// Judge a request by the frozen profile, from its upstream method: the rule
/// for that method fixes the operation class and whether accept is possible at
/// all. The class the worker reports must be the rule's; it is a claim, not a
/// source.
fn rule_verdict(contract: &Value, method: Option<&str>, reported_class: &str) -> RuleVerdict {
    let Some(method) = method.filter(|method| !method.is_empty()) else {
        return RuleVerdict::UnnamedMethod;
    };
    let rules: Vec<&Value> = contract
        .get("server_requests")
        .and_then(Value::as_array)
        .map(|rules| {
            rules
                .iter()
                .filter(|rule| rule.get("method").and_then(Value::as_str) == Some(method))
                .collect()
        })
        .unwrap_or_default();
    if rules.is_empty() {
        return RuleVerdict::UnnamedMethod;
    }
    for rule in &rules {
        let class = rule
            .get("operation_class")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if class != reported_class {
            return RuleVerdict::ClassMismatch {
                profile_class: class.to_owned(),
            };
        }
    }
    if rules
        .iter()
        .any(|rule| rule.get("deny_only").and_then(Value::as_bool) == Some(true))
    {
        return RuleVerdict::DenyOnly;
    }
    RuleVerdict::Acceptable
}

fn request_method(requested_authority: &Value) -> Option<&str> {
    requested_authority.get("method").and_then(Value::as_str)
}

/// Refuse, when a worker's approval request arrives, a method the frozen
/// profile does not name and an operation class that is not that method's rule
/// class. The class is derived from the method through the profile; what the
/// worker reports must agree.
fn validate_approval_rule(
    state: &AppState,
    session: &DedicatedSessionRecord,
    authority: &ApprovalRequestAuthority,
) -> Result<()> {
    let profile = admitted_structured_protocol(state, &session.admitted_capsule_hash)?;
    match rule_verdict(
        &profile.contract,
        request_method(&authority.requested_authority),
        &authority.operation_class,
    ) {
        RuleVerdict::UnnamedMethod => bail!(
            "approval_method_unnamed: the admitted profile names no rule for the request's method"
        ),
        RuleVerdict::ClassMismatch { profile_class } => bail!(
            "approval_class_mismatch: the worker reported operation class `{}` but the admitted \
             profile's rule for that method says `{profile_class}`",
            authority.operation_class
        ),
        RuleVerdict::Acceptable | RuleVerdict::DenyOnly => Ok(()),
    }
}

/// Why an owner's accept is not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptRefusal {
    /// The retained request was not offered as acceptable (the worker's own
    /// report says so; it can only narrow).
    NotOffered,
    /// The admitted profile's rule for the request's method is deny-only.
    RefusedByProfile { operation_class: String },
    /// The profile names no rule for the request's method.
    UnnamedMethod,
    /// The worker's class is not the class of the profile's rule.
    ClassMismatch { profile_class: String },
    /// The run records no host class of its own: it was placed on an external
    /// allocation, or its launch recorded no isolation. Nothing measured it,
    /// so nothing is accepted.
    UnmeasuredPlacement,
    /// The run's latest launch record says it did not run enclosed: its
    /// isolation mode is not `enforce`, or it ran host-direct.
    NotEnforced {
        host_class: String,
        isolation_mode: String,
    },
    /// The node's approval ceiling does not list this class `allow` under the
    /// host class the run recorded.
    RefusedByNodePolicy {
        operation_class: String,
        host_class: String,
    },
    /// The request's rule names where its reviewable content is delivered,
    /// and none is delivered for its item: nothing was shown to review.
    ReviewContentNotDelivered,
    /// The accept names reviewable content other than the newest delivered
    /// for the request's item.
    ReviewContentMismatch { review_digest: String },
}

/// The host class and isolation one run recorded at its own launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedRunEnclosure {
    /// No host class was recorded for the run.
    Unmeasured,
    /// The run's latest launch record: the host class the node ran it under,
    /// the isolation mode of that launch, and whether it ran host-direct
    /// (outside the isolation lane, whatever the lane's mode).
    Recorded {
        host_class: String,
        isolation_mode: ryeos_engine::isolation::IsolationMode,
        host_direct: bool,
    },
}

impl RecordedRunEnclosure {
    /// The enclosure a launch record states. A run with no recorded isolation
    /// is unmeasured.
    pub fn from_launch_isolation(
        isolation: Option<&ryeos_engine::isolation::IsolationLaunchProvenance>,
    ) -> Self {
        match isolation {
            None => Self::Unmeasured,
            Some(provenance) => Self::Recorded {
                host_class: provenance.host_class.clone(),
                isolation_mode: provenance.mode,
                host_direct: provenance.execution_posture.is_some(),
            },
        }
    }
}

/// Read the host class and isolation recorded for the run with this thread
/// id, from that run's own launch record. The record is the run's latest: a
/// new launch attempt of the same run replaces it, and a continuation is a
/// different run with its own thread id and record. A run placed on an
/// external allocation is unmeasured whatever else it records, since the
/// worker does not run in this node's enclosure.
pub fn recorded_run_enclosure(
    state: &AppState,
    run_thread_id: &str,
) -> Result<RecordedRunEnclosure> {
    if state
        .state_store
        .external_allocation(run_thread_id)?
        .is_some()
    {
        return Ok(RecordedRunEnclosure::Unmeasured);
    }
    let launch = state.state_store.get_launch_metadata(run_thread_id)?;
    Ok(RecordedRunEnclosure::from_launch_isolation(
        launch.as_ref().and_then(|launch| launch.isolation.as_ref()),
    ))
}

/// Whether an owner's accept of a pending approval may be taken: the worker's
/// report must allow it, the admitted profile's rule for the request's method
/// must, and the node's ceiling must for the host class and isolation recorded
/// for the run `run_thread_id`. `None` means it may.
pub fn check_accept(
    state: &AppState,
    run_thread_id: &str,
    capsule_hash: &str,
    operation_class: &str,
    requested_authority: &Value,
) -> Result<Option<AcceptRefusal>> {
    let profile = admitted_structured_protocol(state, capsule_hash)?;
    // Read at accept time, so tightening the policy takes effect on approvals
    // that are already pending.
    let ceiling = state.node_policy.require::<ApprovalCeilingPolicy>()?;
    let run = recorded_run_enclosure(state, run_thread_id)?;
    Ok(decide_accept(
        &profile.contract,
        ceiling,
        &run,
        operation_class,
        requested_authority,
    ))
}

/// The accept decision over the frozen profile contract, the run's recorded
/// enclosure and the node's approval ceiling: the worker's report, then the
/// profile's rule for the request's method, then the run's recorded host
/// class and isolation, then the node's ceiling for that host class and the
/// request's class. Each can only narrow what the one before allowed.
fn decide_accept(
    contract: &Value,
    ceiling: &ApprovalCeilingPolicy,
    run: &RecordedRunEnclosure,
    operation_class: &str,
    requested_authority: &Value,
) -> Option<AcceptRefusal> {
    if let Some(refusal) = decide_accept_offer(contract, operation_class, requested_authority) {
        return Some(refusal);
    }
    let RecordedRunEnclosure::Recorded {
        host_class,
        isolation_mode,
        host_direct,
    } = run
    else {
        return Some(AcceptRefusal::UnmeasuredPlacement);
    };
    if *host_direct || *isolation_mode != ryeos_engine::isolation::IsolationMode::Enforce {
        let isolation_mode = match (*host_direct, isolation_mode) {
            (true, _) => "host_direct",
            (false, ryeos_engine::isolation::IsolationMode::Enforce) => "enforce",
            (false, ryeos_engine::isolation::IsolationMode::Disabled) => "disabled",
        };
        return Some(AcceptRefusal::NotEnforced {
            host_class: host_class.clone(),
            isolation_mode: isolation_mode.to_owned(),
        });
    }
    (!ceiling.allows(host_class, *isolation_mode, operation_class)).then(|| {
        AcceptRefusal::RefusedByNodePolicy {
            operation_class: operation_class.to_owned(),
            host_class: host_class.clone(),
        }
    })
}

/// The part of the accept decision that reads no run: the worker's report,
/// then the admitted profile's rule for the request's method.
fn decide_accept_offer(
    contract: &Value,
    operation_class: &str,
    requested_authority: &Value,
) -> Option<AcceptRefusal> {
    if requested_authority
        .get("accept_allowed")
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Some(AcceptRefusal::NotOffered);
    }
    match rule_verdict(
        contract,
        request_method(requested_authority),
        operation_class,
    ) {
        RuleVerdict::Acceptable => None,
        RuleVerdict::DenyOnly => Some(AcceptRefusal::RefusedByProfile {
            operation_class: operation_class.to_owned(),
        }),
        RuleVerdict::UnnamedMethod => Some(AcceptRefusal::UnnamedMethod),
        RuleVerdict::ClassMismatch { profile_class } => {
            Some(AcceptRefusal::ClassMismatch { profile_class })
        }
    }
}

/// Whether a person's late accept of a paused approval may be recorded: the
/// worker's report and the admitted profile's rule must allow it. The run's
/// enclosure and the node's ceiling are judged later, on the restored run's
/// own fresh launch record, never on the run that paused.
pub fn check_paused_accept_offer(
    state: &AppState,
    capsule_hash: &str,
    operation_class: &str,
    requested_authority: &Value,
) -> Result<Option<AcceptRefusal>> {
    let profile = admitted_structured_protocol(state, capsule_hash)?;
    Ok(decide_accept_offer(
        &profile.contract,
        operation_class,
        requested_authority,
    ))
}

/// The control that arms a recorded late accept in a restored session's
/// bridge, for the first turn the session starts.
pub fn paused_accept_control(
    approval: &crate::runtime_db::DedicatedSessionApprovalRecord,
    pause: &crate::runtime_db::DedicatedSessionApprovalPause,
) -> Result<Value> {
    let accept = approval_reply_choice(&approval.replies, "accept")?;
    let decision_digest = approval
        .decision_digest
        .as_deref()
        .ok_or_else(|| anyhow!("a recorded late accept has no decision digest"))?;
    let method = request_method(&approval.requested_authority)
        .ok_or_else(|| anyhow!("a paused approval names no method"))?;
    Ok(json!({
        "kind":"paused_accept",
        "approval_id":approval.approval_id,
        "request_digest":approval.request_digest,
        "method":method,
        "match_digest":pause.match_digest,
        "review_digest":pause.review_digest,
        "reply_digest":accept.reply_digest,
        "worker_option_label":accept.worker_option_label,
        "decision_digest":decision_digest,
    }))
}

/// Judge a recorded late accept on the restored run: the full accept check,
/// reading the run's fresh launch record (a restore is a new launch of the
/// same run, whose record replaces the one the run paused under). A refusal
/// ends the paused approval `expired_paused`, so nothing is ever delivered for
/// it; an allowed accept returns the control that arms it in the restored
/// bridge.
pub fn claim_late_accept_on_restored_run(
    state: &AppState,
    session: &DedicatedSessionRecord,
    approval_id: &str,
) -> Result<std::result::Result<Value, AcceptRefusal>> {
    let approval = state
        .state_store
        .dedicated_session_approval(&session.placement_thread_id, approval_id)?
        .filter(|approval| approval.state == "decided_paused_accept")
        .ok_or_else(|| anyhow!("no recorded late accept is open for this approval"))?;
    let pause = state
        .state_store
        .dedicated_session_approval_pause(&session.placement_thread_id, approval_id)?
        .ok_or_else(|| anyhow!("a recorded late accept has no pause"))?;
    if let Some(refusal) = check_accept(
        state,
        &session.placement_thread_id,
        &session.admitted_capsule_hash,
        &approval.operation_class,
        &approval.requested_authority,
    )? {
        state
            .state_store
            .end_paused_dedicated_session_approval(&session.placement_thread_id, approval_id)?;
        return Ok(Err(refusal));
    }
    Ok(Ok(paused_accept_control(&approval, &pause)?))
}

const LATE_ACCEPT_RESUMED_FACT: &str = "hosted_approval.resumed_with_decision";

/// One recorded late accept reserved for the session's current worker, with
/// the control that arms it there.
#[derive(Debug, Clone)]
pub struct LateAcceptArming {
    pub approval_id: String,
    pub decision_digest: String,
    pub control: Value,
}

/// Reserve the session's oldest recorded late accept for its current worker,
/// when the session is idle with a worker attached and no other accept is
/// armed. The accept is judged on the restored run's own launch record first
/// (a refusal ends it `expired_paused`). The root fact
/// `hosted_approval.resumed_with_decision` is written before the reservation,
/// and the reservation before any contact, so a crash can never arm one
/// accept twice: a reservation whose worker ends lapses.
pub fn reserve_late_accept_arming(
    state: &AppState,
    placement_thread_id: &str,
) -> Result<Option<LateAcceptArming>> {
    let session = current_session(state, placement_thread_id)?;
    let Some(worker_boot_epoch) = session.worker_boot_epoch else {
        return Ok(None);
    };
    if session.state != "idle"
        || session.worker_instance_id.is_none()
        || session.current_turn_id.is_some()
        || !state
            .state_store
            .armed_paused_accept_ids(placement_thread_id)?
            .is_empty()
    {
        return Ok(None);
    }
    for approval_id in state
        .state_store
        .decided_paused_accept_ids(placement_thread_id)?
    {
        let control = match claim_late_accept_on_restored_run(state, &session, &approval_id)? {
            Ok(control) => control,
            Err(refusal) => {
                tracing::warn!(
                    placement_thread_id,
                    approval_id = %approval_id,
                    refusal = ?refusal,
                    "a recorded late accept was refused on the restored run and ended"
                );
                continue;
            }
        };
        let decision_digest = control
            .get("decision_digest")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("late accept control has no decision digest"))?
            .to_owned();
        let operation_id = ryeos_state::objects::canonical_value_digest(&json!({
            "schema":"ryeos.hosted_approval_resumed_with_decision.v1",
            "chain_root_id":session.chain_root_id,
            "placement_thread_id":placement_thread_id,
            "approval_id":approval_id,
            "decision_digest":decision_digest,
        }))?;
        crate::authoritative_root_fact::append_once(
            state,
            placement_thread_id,
            LATE_ACCEPT_RESUMED_FACT,
            &operation_id,
            json!({
                "schema":1,
                "origin":"daemon_reserved_io",
                "chain_root_id":session.chain_root_id,
                "placement_thread_id":placement_thread_id,
                "approval_id":approval_id,
                "worker_boot_epoch":worker_boot_epoch,
                "decision":"accept",
                "decision_digest":decision_digest,
                "request_digest":control["request_digest"],
                "match_digest":control["match_digest"],
                "review_digest":control["review_digest"],
                "reply_digest":control["reply_digest"],
                "worker_option_label":control["worker_option_label"],
            }),
        )?;
        state
            .state_store
            .arm_paused_accept(placement_thread_id, &approval_id, &decision_digest)?;
        notify_projection_change(placement_thread_id);
        return Ok(Some(LateAcceptArming {
            approval_id,
            decision_digest,
            control,
        }));
    }
    Ok(None)
}

/// Whether a failed arming control provably armed nothing: the session had
/// no attached worker, or the bridge refused, typed, before arming.
fn arming_provably_refused(error: &anyhow::Error) -> bool {
    let text = format!("{error:#}");
    text.contains("paused_accept_not_armable")
        || text.contains("exclusive persistent session is not attached")
}

/// Arm the session's oldest recorded late accept in its current worker, for
/// the first turn that worker starts. Called when the person's accept is
/// recorded, before a public route command reaches an idle session (the next
/// turn a person starts), and after a recovered worker reattaches. The caller
/// holds the session's approval-delivery, root and credential guards. A
/// refusal the bridge proves armed nothing returns the reservation; any other
/// failure lapses it, so an accept is never armed twice.
pub async fn arm_late_accepts(state: &AppState, placement_thread_id: &str) -> Result<bool> {
    let Some(arming) = reserve_late_accept_arming(state, placement_thread_id)? else {
        return Ok(false);
    };
    let registry = Arc::clone(&state.persistent_sessions);
    let session_id = placement_thread_id.to_owned();
    let control = arming.control.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        registry.execute_exclusive_control(&session_id, control)
    })
    .await
    .map_err(|error| anyhow!("late accept arming task failed: {error}"))?;
    match outcome {
        Ok(result) if result.get("armed").and_then(Value::as_bool) == Some(true) => Ok(true),
        Err(error) if arming_provably_refused(&error) => {
            state.state_store.release_paused_accept_arming(
                placement_thread_id,
                &arming.approval_id,
                &arming.decision_digest,
            )?;
            Ok(false)
        }
        _ => {
            state.state_store.lapse_paused_accept(
                placement_thread_id,
                &arming.approval_id,
                &arming.decision_digest,
            )?;
            tracing::warn!(
                placement_thread_id,
                approval_id = %arming.approval_id,
                "a late accept's arming outcome is unknown; it lapsed and is never armed again"
            );
            Ok(false)
        }
    }
}

/// Whether surfaces may offer accept for this request in this session: the
/// admitted profile's rule, the run's recorded enclosure and the node's
/// ceiling, failing closed when the session or its profile cannot be read.
pub fn approval_accept_ceiling(
    state: &AppState,
    placement_thread_id: &str,
    operation_class: &str,
    requested_authority: &Value,
) -> bool {
    state
        .state_store
        .dedicated_session(placement_thread_id)
        .ok()
        .flatten()
        .and_then(|session| {
            let refusal = check_accept(
                state,
                &session.placement_thread_id,
                &session.admitted_capsule_hash,
                operation_class,
                requested_authority,
            )
            .ok()?;
            // Content the rule delivers separately must have been delivered,
            // or there is nothing to review and accept is not offered.
            let review = approval_review_content(
                state,
                &session.placement_thread_id,
                &session.admitted_capsule_hash,
                session.worker_boot_epoch?,
                requested_authority,
            )
            .ok()?;
            Some(refusal.is_none() && review != ApprovalReviewContent::NotDelivered)
        })
        .unwrap_or(false)
}

/// What surfaces show of one pending approval's reviewable content: whether
/// its rule delivers the content separately, the digest an accept must name,
/// and a reference to the event that delivered the content, which the surface
/// shows. Unreadable, it fails closed: content is required
/// and nothing is delivered, so no accept can be offered.
pub fn approval_review_projection(
    state: &AppState,
    approval: &crate::runtime_db::DedicatedSessionApprovalRecord,
) -> Value {
    let review = state
        .state_store
        .dedicated_session(&approval.placement_thread_id)
        .and_then(|session| {
            let session = session.ok_or_else(|| anyhow!("approval has no dedicated session"))?;
            approval_review_content(
                state,
                &approval.placement_thread_id,
                &session.admitted_capsule_hash,
                approval.worker_boot_epoch,
                &approval.requested_authority,
            )
        });
    if approval.state == "paused" && !matches!(review, Ok(ApprovalReviewContent::NotRequired)) {
        // A late accept binds the content delivered when the approval paused,
        // which the pause recorded; nothing delivered since is what it saw.
        let pause = state
            .state_store
            .dedicated_session_approval_pause(&approval.placement_thread_id, &approval.approval_id)
            .ok()
            .flatten();
        return json!({
            "review_required": true,
            "review_digest": pause.and_then(|pause| pause.review_digest),
            "review_event": null,
        });
    }
    match review {
        Ok(ApprovalReviewContent::NotRequired) => json!({
            "review_required": false,
            "review_digest": null,
            "review_event": null,
        }),
        Ok(ApprovalReviewContent::Delivered {
            review_digest,
            event,
            ..
        }) => json!({
            "review_required": true,
            "review_digest": review_digest,
            "review_event": event,
        }),
        Ok(ApprovalReviewContent::NotDelivered) | Err(_) => json!({
            "review_required": true,
            "review_digest": null,
            "review_event": null,
        }),
    }
}

/// The reviewable content an accept of one pending approval must bind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalReviewContent {
    /// The request's rule declares no separately delivered content.
    NotRequired,
    /// The rule declares it, and no content is delivered for the request's
    /// item in this session.
    NotDelivered,
    /// The newest content delivered for the request's item in this session,
    /// with its canonical digest and the event that delivered it.
    Delivered {
        review_digest: String,
        content: Value,
        event: Value,
    },
}

impl ApprovalReviewContent {
    /// The digest an accept must name, when content is delivered.
    pub fn review_digest(&self) -> Option<&str> {
        match self {
            Self::Delivered { review_digest, .. } => Some(review_digest),
            Self::NotRequired | Self::NotDelivered => None,
        }
    }
}

/// The worker observation event every pushed worker event is recorded as on
/// its session's placement thread.
const WORKER_OBSERVATION_EVENT: &str = "hosted_worker_observation";

/// Read the reviewable content for one pending approval, as its frozen
/// profile's rule declares it: the newest worker event of the declared type,
/// recorded on this session's own placement thread by the same worker boot,
/// whose item is the item the request names. The content is the value at the
/// declared pointer of that event; its digest is what an accept binds.
pub fn approval_review_content(
    state: &AppState,
    placement_thread_id: &str,
    capsule_hash: &str,
    worker_boot_epoch: u64,
    requested_authority: &Value,
) -> Result<ApprovalReviewContent> {
    let profile = admitted_structured_protocol(state, capsule_hash)?;
    let Some(review) = review_content_rule(&profile.contract, request_method(requested_authority))
    else {
        return Ok(ApprovalReviewContent::NotRequired);
    };
    let Some(item) = requested_authority
        .get("review_item")
        .and_then(Value::as_str)
        .filter(|item| !item.is_empty() && item.len() <= 256)
    else {
        return Ok(ApprovalReviewContent::NotDelivered);
    };
    let event = state.state_store.newest_thread_event_matching(
        placement_thread_id,
        WORKER_OBSERVATION_EVENT,
        |payload| {
            payload.get("placement_thread_id").and_then(Value::as_str) == Some(placement_thread_id)
                && payload.get("worker_boot_epoch").and_then(Value::as_u64)
                    == Some(worker_boot_epoch)
                && payload.get("upstream_event_type").and_then(Value::as_str)
                    == Some(review.event_type.as_str())
                && payload
                    .get("observation")
                    .and_then(|observation| observation.pointer(&review.event_item_pointer))
                    .and_then(Value::as_str)
                    == Some(item)
        },
    )?;
    let Some(event) = event else {
        return Ok(ApprovalReviewContent::NotDelivered);
    };
    let Some(content) = event
        .payload
        .get("observation")
        .and_then(|observation| observation.pointer(&review.content_pointer))
        .filter(|content| !content.is_null())
    else {
        return Ok(ApprovalReviewContent::NotDelivered);
    };
    Ok(ApprovalReviewContent::Delivered {
        review_digest: ryeos_state::objects::canonical_value_digest(content)?,
        content: content.clone(),
        event: json!({
            "chain_root_id": event.chain_root_id,
            "thread_id": event.thread_id,
            "chain_seq": event.chain_seq,
            "thread_seq": event.thread_seq,
            "event_hash": event.event_hash,
        }),
    })
}

/// A rule's declaration of where its reviewable content is delivered.
struct ReviewContentRule {
    event_type: String,
    event_item_pointer: String,
    content_pointer: String,
}

/// The review-content declaration of the frozen profile's rule for a
/// request's method, if it declares one.
fn review_content_rule(contract: &Value, method: Option<&str>) -> Option<ReviewContentRule> {
    let method = method.filter(|method| !method.is_empty())?;
    let review = contract
        .get("server_requests")
        .and_then(Value::as_array)?
        .iter()
        .find(|rule| rule.get("method").and_then(Value::as_str) == Some(method))?
        .get("review_content")?;
    let text = |key: &str| review.get(key).and_then(Value::as_str).map(str::to_owned);
    Some(ReviewContentRule {
        event_type: text("event_type")?,
        event_item_pointer: text("event_item_pointer")?,
        content_pointer: text("content_pointer")?,
    })
}

/// Whether an accept that names `named_review_digest` binds the reviewable
/// content `review` requires. `None` means it does.
pub fn review_content_refusal(
    review: &ApprovalReviewContent,
    named_review_digest: Option<&str>,
) -> Option<AcceptRefusal> {
    match review {
        ApprovalReviewContent::NotRequired => None,
        ApprovalReviewContent::NotDelivered => Some(AcceptRefusal::ReviewContentNotDelivered),
        ApprovalReviewContent::Delivered { review_digest, .. } => (named_review_digest
            != Some(review_digest.as_str()))
        .then(|| AcceptRefusal::ReviewContentMismatch {
            review_digest: review_digest.clone(),
        }),
    }
}

/// Public, presentation-safe portion of a retained worker approval request.
/// Upstream request/session/operation coordinates are delivery authority and
/// must remain inside the dedicated-session owner.
pub fn public_approval_authority(requested_authority: &Value) -> Value {
    json!({
        "accept_allowed": requested_authority
            .get("accept_allowed")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "display": requested_authority.get("display").cloned().unwrap_or(Value::Null),
    })
}

fn approval_request_authority(
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    payload: &Value,
    require_current_turn: bool,
) -> Result<ApprovalRequestAuthority> {
    let upstream_request_id = payload
        .get("request_id")
        .ok_or_else(|| anyhow!("approval event has no request id"))?;
    let operation_class = payload
        .get("operation_class")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 256)
        .ok_or_else(|| anyhow!("approval event has no bounded operation class"))?;
    payload
        .get("display")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("approval event has no typed display authority"))?;
    let request_digest = payload
        .get("request_digest")
        .and_then(Value::as_str)
        .filter(|digest| lillux::valid_hash(digest))
        .ok_or_else(|| anyhow!("approval event has no canonical request digest"))?;
    let observed_thread = payload
        .get("upstream_session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("approval event has no upstream-session correlation"))?;
    let turn_id = payload
        .get("operation_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("approval event has no operation correlation"))?;
    validate_hosted_turn_id("approval turn id", turn_id)?;
    if session.remote_thread_id.as_deref() != Some(observed_thread)
        || (require_current_turn && session.current_turn_id.as_deref() != Some(turn_id))
    {
        bail!("approval event does not correlate to the retained thread and turn");
    }
    let replies = payload
        .get("replies")
        .ok_or_else(|| anyhow!("approval event has no fixed replies"))?;
    let option_set_digest = approval_option_set_digest(replies)?;
    if payload.get("option_set_digest").and_then(Value::as_str) != Some(option_set_digest.as_str())
    {
        bail!(
            "approval_option_set_mismatch: the worker's option-set digest is not the digest of \
             its reported replies"
        );
    }
    let approval_id = ryeos_state::objects::canonical_value_digest(&json!({
        "worker_boot_epoch":worker_boot_epoch,
        "upstream_request_id":upstream_request_id,
        "request_digest":request_digest,
    }))?;
    let approval_operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_approval_request.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "admitted_capsule_hash":session.admitted_capsule_hash,
        "worker_boot_epoch":worker_boot_epoch,
        "turn_id":turn_id,
        "approval_id":approval_id,
        "request_digest":request_digest,
        "option_set_digest":option_set_digest,
    }))?;
    Ok(ApprovalRequestAuthority {
        fence: HostedApprovalFence {
            chain_root_id: session.chain_root_id.clone(),
            placement_thread_id: session.placement_thread_id.clone(),
            admitted_capsule_hash: session.admitted_capsule_hash.clone(),
            worker_boot_epoch,
            turn_id: turn_id.to_owned(),
            approval_id,
            request_digest: request_digest.to_owned(),
            approval_operation_id,
        },
        operation_class: operation_class.to_owned(),
        requested_authority: payload.clone(),
        replies: replies.clone(),
        option_set_digest,
    })
}

/// The approval identity a worker's `approval.expired` observation projects
/// to: one exact worker incarnation, upstream request id and request digest.
fn observed_expiry_approval_id(
    worker_boot_epoch: u64,
    upstream_request_id: &Value,
    request_digest: &str,
) -> Result<String> {
    ryeos_state::objects::canonical_value_digest(&json!({
        "worker_boot_epoch":worker_boot_epoch,
        "upstream_request_id":upstream_request_id,
        "request_digest":request_digest,
    }))
}

const APPROVAL_EXPIRY_FACT: &str = "hosted_session.approval_expired";

/// The reply an `approval.expired` observation says the worker was sent: the
/// request's fixed `expire` reply.
fn observed_expiry_reply(payload: &Value) -> Result<ApprovalReplyChoice> {
    let entry = json!({
        "reply_digest":payload.get("reply_digest"),
        "worker_option_label":payload.get("worker_option_label"),
        "worker_option_scope":payload.get("worker_option_scope"),
    });
    approval_reply_entry_shape(&entry)
        .map_err(|error| anyhow!("expired approval event names no exact expire reply: {error}"))
}

fn approval_expiry_fact_operation_id(
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    approval_id: &str,
) -> Result<String> {
    ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_approval_expiry_observation.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "worker_boot_epoch":worker_boot_epoch,
        "approval_id":approval_id,
    }))
}

/// Root testimony for each `approval.expired` event a pushed batch carries,
/// naming the exact observation sequence of the event. A later owner decision
/// that the worker answers as absent cites this fact as its explanation.
fn approval_expiry_fact_events(
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    batch_digest: &str,
    first_sequence: u64,
    through_sequence: u64,
    result: &Value,
) -> Result<Vec<NewEventRecord>> {
    let mut facts = Vec::new();
    let events = result
        .get("events")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("worker events are not a bounded array"))?;
    for (index, event) in events.iter().enumerate() {
        let event: WorkerEvent = serde_json::from_value(event.clone())?;
        // A pause is an expiry too: the worker was sent the `expire` reply.
        if event.event_type != "approval.expired" && event.event_type != "approval.paused" {
            continue;
        }
        let upstream_request_id = event
            .payload
            .get("request_id")
            .ok_or_else(|| anyhow!("expired approval event has no request id"))?;
        let request_digest = event
            .payload
            .get("request_digest")
            .and_then(Value::as_str)
            .filter(|digest| lillux::valid_hash(digest))
            .ok_or_else(|| anyhow!("expired approval event has no canonical request digest"))?;
        let expire_reply = observed_expiry_reply(&event.payload)?;
        let event_sequence = first_sequence
            .checked_add(u64::try_from(index)?)
            .filter(|sequence| *sequence <= through_sequence)
            .ok_or_else(|| anyhow!("expired approval event lies outside its batch sequence"))?;
        let approval_id =
            observed_expiry_approval_id(worker_boot_epoch, upstream_request_id, request_digest)?;
        facts.push(NewEventRecord {
            event_type: APPROVAL_EXPIRY_FACT.to_owned(),
            storage_class: "indexed".to_owned(),
            payload: json!({
                "schema":1,
                "operation_id":approval_expiry_fact_operation_id(
                    session,
                    worker_boot_epoch,
                    &approval_id,
                )?,
                "origin":"daemon_accepted_worker_observation",
                "chain_root_id":session.chain_root_id,
                "placement_thread_id":session.placement_thread_id,
                "worker_boot_epoch":worker_boot_epoch,
                "approval_id":approval_id,
                "upstream_request_id":upstream_request_id,
                "request_digest":request_digest,
                "reply_digest":expire_reply.reply_digest,
                "worker_option_label":expire_reply.worker_option_label,
                "worker_option_scope":expire_reply.worker_option_scope,
                "batch_digest":batch_digest,
                "first_sequence":first_sequence,
                "through_sequence":through_sequence,
                "event_sequence":event_sequence,
            }),
        });
    }
    Ok(facts)
}

/// The acknowledged worker observation that recorded one approval's expiry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedApprovalExpiry {
    pub batch_digest: String,
    pub first_sequence: u64,
    pub through_sequence: u64,
    pub event_sequence: u64,
    /// The fixed `expire` reply the worker reported sending.
    pub reply_digest: String,
    pub worker_option_label: String,
    pub worker_option_scope: String,
}

/// Explain a worker's typed `absent` answer to a reserved owner decision.
///
/// The bridge forgets an expired approval once RyeOS acknowledges the batch
/// carrying its expiry, so a decision reserved before that expiry was
/// projected can reach the worker after it is forgotten. That answer is
/// explained only by this exact worker incarnation's own acknowledged
/// `approval.expired` observation for this exact upstream request: the same
/// placement, worker boot epoch, request id and request digest, with this
/// reservation's row already projected `expired`. Anything else returns
/// `None`, and the caller keeps treating the delivery as unknown.
#[allow(clippy::too_many_arguments)]
pub fn observed_expiry_explaining_absent_delivery(
    state: &AppState,
    session: &DedicatedSessionRecord,
    approval_id: &str,
    worker_boot_epoch: u64,
    request_digest: &str,
    reservation_token: &str,
    decision_digest: &str,
    upstream_request_id: &Value,
) -> Result<Option<ObservedApprovalExpiry>> {
    if observed_expiry_approval_id(worker_boot_epoch, upstream_request_id, request_digest)?
        != approval_id
    {
        return Ok(None);
    }
    if !state.state_store.dedicated_approval_has_exact_state(
        &session.placement_thread_id,
        approval_id,
        worker_boot_epoch,
        request_digest,
        reservation_token,
        decision_digest,
        "expired",
    )? {
        return Ok(None);
    }
    let operation_id = approval_expiry_fact_operation_id(session, worker_boot_epoch, approval_id)?;
    let fact = crate::authoritative_root_fact::lookup(
        state,
        &session.placement_thread_id,
        APPROVAL_EXPIRY_FACT,
        &operation_id,
    )?;
    if fact.count != 1 {
        return Ok(None);
    }
    let Some(payload) = fact.payload else {
        return Ok(None);
    };
    let exact = payload.get("schema").and_then(Value::as_u64) == Some(1)
        && payload.get("origin").and_then(Value::as_str)
            == Some("daemon_accepted_worker_observation")
        && payload.get("chain_root_id").and_then(Value::as_str)
            == Some(session.chain_root_id.as_str())
        && payload.get("placement_thread_id").and_then(Value::as_str)
            == Some(session.placement_thread_id.as_str())
        && payload.get("worker_boot_epoch").and_then(Value::as_u64) == Some(worker_boot_epoch)
        && payload.get("approval_id").and_then(Value::as_str) == Some(approval_id)
        && payload.get("upstream_request_id") == Some(upstream_request_id)
        && payload.get("request_digest").and_then(Value::as_str) == Some(request_digest);
    if !exact {
        return Ok(None);
    }
    let sequence = |key: &str| payload.get(key).and_then(Value::as_u64);
    let (Some(batch_digest), Some(first_sequence), Some(through_sequence), Some(event_sequence)) = (
        payload.get("batch_digest").and_then(Value::as_str),
        sequence("first_sequence"),
        sequence("through_sequence"),
        sequence("event_sequence"),
    ) else {
        return Ok(None);
    };
    if !(first_sequence..=through_sequence).contains(&event_sequence) {
        return Ok(None);
    }
    let Ok(expire_reply) = observed_expiry_reply(&payload) else {
        return Ok(None);
    };
    Ok(Some(ObservedApprovalExpiry {
        batch_digest: batch_digest.to_owned(),
        first_sequence,
        through_sequence,
        event_sequence,
        reply_digest: expire_reply.reply_digest,
        worker_option_label: expire_reply.worker_option_label,
        worker_option_scope: expire_reply.worker_option_scope,
    }))
}

fn approval_request_fact_events(
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    result: &Value,
) -> Result<Vec<NewEventRecord>> {
    result
        .get("events")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("worker events are not a bounded array"))?
        .iter()
        .filter_map(|event| {
            let event: WorkerEvent = match serde_json::from_value(event.clone()) {
                Ok(event) => event,
                Err(error) => return Some(Err(error.into())),
            };
            if event.event_type != "approval.requested" {
                return None;
            }
            Some(
                approval_request_authority(session, worker_boot_epoch, &event.payload, true).map(
                    |authority| NewEventRecord {
                        event_type: "hosted_session.approval_requested".to_owned(),
                        storage_class: "indexed".to_owned(),
                        payload: json!({
                            "schema":1,
                            "operation_id":authority.fence.approval_operation_id,
                            "origin":"daemon_accepted_worker_observation",
                            "chain_root_id":authority.fence.chain_root_id,
                            "placement_thread_id":authority.fence.placement_thread_id,
                            "admitted_capsule_hash":authority.fence.admitted_capsule_hash,
                            "worker_boot_epoch":authority.fence.worker_boot_epoch,
                            "turn_id":authority.fence.turn_id,
                            "approval_id":authority.fence.approval_id,
                            "request_digest":authority.fence.request_digest,
                            "replies":authority.replies,
                            "option_set_digest":authority.option_set_digest,
                            "observation":authority.requested_authority,
                        }),
                    },
                ),
            )
        })
        .collect()
}

fn validate_approval_request_fact(
    state: &AppState,
    session: &DedicatedSessionRecord,
    authority: &ApprovalRequestAuthority,
) -> Result<i64> {
    let fence = &authority.fence;
    let fact = crate::authoritative_root_fact::lookup(
        state,
        &session.placement_thread_id,
        "hosted_session.approval_requested",
        &fence.approval_operation_id,
    )?;
    if fact.count != 1 {
        bail!("pending approval has no unique authoritative root fact");
    }
    let payload = fact
        .payload
        .ok_or_else(|| anyhow!("pending approval root fact has no retained payload"))?;
    let exact = payload.get("schema").and_then(Value::as_u64) == Some(1)
        && payload.get("operation_id").and_then(Value::as_str)
            == Some(fence.approval_operation_id.as_str())
        && payload.get("origin").and_then(Value::as_str)
            == Some("daemon_accepted_worker_observation")
        && payload.get("chain_root_id").and_then(Value::as_str)
            == Some(fence.chain_root_id.as_str())
        && payload.get("placement_thread_id").and_then(Value::as_str)
            == Some(fence.placement_thread_id.as_str())
        && payload.get("admitted_capsule_hash").and_then(Value::as_str)
            == Some(fence.admitted_capsule_hash.as_str())
        && payload.get("worker_boot_epoch").and_then(Value::as_u64)
            == Some(fence.worker_boot_epoch)
        && payload.get("turn_id").and_then(Value::as_str) == Some(fence.turn_id.as_str())
        && payload.get("approval_id").and_then(Value::as_str) == Some(fence.approval_id.as_str())
        && payload.get("request_digest").and_then(Value::as_str)
            == Some(fence.request_digest.as_str())
        && payload.get("replies") == Some(&authority.replies)
        && payload.get("option_set_digest").and_then(Value::as_str)
            == Some(authority.option_set_digest.as_str())
        && payload.get("observation") == Some(&authority.requested_authority);
    if !exact {
        bail!("pending approval root fact contradicts its exact coordinate");
    }
    let turn_start =
        hosted_turn_start_authority(state, session, fence.worker_boot_epoch, &fence.turn_id)?
            .ok_or_else(|| anyhow!("pending approval turn has no authoritative start fact"))?;
    let approval_chain_seq = fact
        .first_chain_seq
        .ok_or_else(|| anyhow!("pending approval has no root-chain coordinate"))?;
    if turn_start.chain_seq >= approval_chain_seq {
        bail!("pending approval does not follow its exact turn start");
    }
    let accepted_at_ms = ryeos_state::objects::thread_snapshot::parse_canonical_timestamp(
        fact.first_event_ts
            .as_deref()
            .ok_or_else(|| anyhow!("pending approval has no authoritative event timestamp"))?,
    )?
    .checked_mul(1_000)
    .ok_or_else(|| anyhow!("pending approval timestamp exceeds range"))?;
    accepted_at_ms
        .checked_add(APPROVAL_REQUEST_TTL_MS)
        .ok_or_else(|| anyhow!("pending approval expiry exceeds timestamp range"))
}

fn approval_fence_from_record(
    state: &AppState,
    session: &DedicatedSessionRecord,
    record: &crate::runtime_db::DedicatedSessionApprovalRecord,
    require_pending: bool,
) -> Result<HostedApprovalFence> {
    let authority = approval_request_authority(
        session,
        record.worker_boot_epoch,
        &record.requested_authority,
        false,
    )?;
    if record.placement_thread_id != session.placement_thread_id
        || record.approval_id != authority.fence.approval_id
        || record.request_digest != authority.fence.request_digest
        || record.operation_class != authority.operation_class
        || record.replies != authority.replies
        || record.option_set_digest != authority.option_set_digest
    {
        bail!("approval projection contradicts its exact worker/root identity");
    }
    if record.decision_principal.is_some()
        || record.decision.is_some()
        || record.decision_digest.is_some()
        || record.reservation_token.is_some()
        || record.delivery_contacted_at_ms.is_some()
        || record.delivery_settled_at_ms.is_some()
    {
        bail!("approval projection contains a decision or possible delivery");
    }
    let authoritative_expires_at_ms = validate_approval_request_fact(state, session, &authority)?;
    if record.expires_at_ms != authoritative_expires_at_ms {
        bail!("approval projection expiry contradicts its authoritative root fact");
    }
    let current_worker_matches = match (
        session.worker_instance_id.as_deref(),
        session.worker_boot_epoch,
    ) {
        (Some(worker_instance_id), Some(worker_boot_epoch)) => {
            worker_instance_id == record.worker_instance_id
                && worker_boot_epoch == record.worker_boot_epoch
        }
        (None, None) => !require_pending,
        _ => false,
    };
    if !current_worker_matches {
        bail!("approval projection belongs to another current worker epoch");
    }
    if require_pending {
        if record.state != "pending"
            || session.current_turn_id.as_deref() != Some(authority.fence.turn_id.as_str())
            || record.expires_at_ms <= lillux::time::timestamp_millis() as i64
            || record.resolved_at_ms.is_some()
        {
            bail!("approval projection is not pending for the current worker turn");
        }
    } else if record.state != "stale_epoch" || record.resolved_at_ms.is_none() {
        bail!("terminal approval testimony was not retired from an unresolved request");
    }
    Ok(authority.fence)
}

fn exact_pending_approval_projection(
    state: &AppState,
    session: &DedicatedSessionRecord,
) -> Result<Option<HostedApprovalFence>> {
    let approvals = state
        .state_store
        .pending_dedicated_session_approvals(&session.placement_thread_id)?;
    if approvals.is_empty() {
        if session.state == "awaiting_approval" {
            bail!("approval-waiting session has no exact durable pending request");
        }
        return Ok(None);
    }
    if approvals.len() != 1 {
        bail!("dedicated session has ambiguous unresolved approval authority");
    }
    Ok(Some(approval_fence_from_record(
        state,
        session,
        &approvals[0],
        true,
    )?))
}

/// Return one exact unresolved approval only after the rebuildable approval
/// row, current session epoch/turn, and immutable root testimony all agree.
/// Any competing decision or ambiguous cardinality fails closed.
pub fn exact_pending_approval(
    state: &AppState,
    placement_thread_id: &str,
) -> Result<Option<HostedApprovalFence>> {
    let root_operation = crate::hosted_operation::begin_hosted_root_operation_if_appendable(
        &state.state_store,
        placement_thread_id,
    )?;
    let session = current_session(state, placement_thread_id)?;
    let approval = exact_pending_approval_projection(state, &session)?;
    if approval.is_some() && root_operation.is_none() {
        bail!("nonappendable hosted root retains unresolved approval authority");
    }
    Ok(approval)
}

/// Preserve a bounded unattended approval refusal across daemon restart.
/// Approval outbox reconciliation runs first, while the old worker epoch is
/// still attached. Only one exact pending row that agrees with immutable root
/// testimony may reserve `ApprovalRequired`; every ambiguous, decided, or
/// contact-uncertain approval is left unreserved so ordinary worker fencing
/// classifies the session outcome as unknown.
pub fn reserve_restart_pending_approval_outcomes(state: &AppState) -> Result<usize> {
    let current_generation = crate::runtime_db::daemon_generation_id();
    let mut reserved = 0usize;
    for worker in state.state_store.live_worker_processes()? {
        if worker.daemon_generation_id == current_generation {
            continue;
        }
        let root_operation = crate::hosted_operation::begin_hosted_root_operation_if_appendable(
            &state.state_store,
            &worker.placement_thread_id,
        )?;
        let Some(session) = state
            .state_store
            .dedicated_session(&worker.placement_thread_id)?
        else {
            continue;
        };
        if session.state != "awaiting_approval"
            || session.candidate_disposition
                != crate::runtime_db::DedicatedCandidateDisposition::RetainedForReview
            || session.bounded_outcome.is_some()
        {
            continue;
        }
        if root_operation.is_none() {
            tracing::warn!(
                placement_thread_id = %session.placement_thread_id,
                worker_boot_epoch = worker.boot_epoch,
                "restart pending approval belongs to a nonappendable hosted root"
            );
            continue;
        }
        let fence = match exact_pending_approval_projection(state, &session) {
            Ok(Some(fence)) => fence,
            Ok(None) => continue,
            Err(error) => {
                tracing::warn!(
                    placement_thread_id = %session.placement_thread_id,
                    worker_boot_epoch = worker.boot_epoch,
                    error = %format!("{error:#}"),
                    "restart could not prove one exact pending hosted approval; preserving outcome-unknown classification"
                );
                continue;
            }
        };
        if fence.worker_boot_epoch != worker.boot_epoch
            || session.worker_instance_id.as_deref() != Some(worker.worker_instance_id.as_str())
        {
            tracing::warn!(
                placement_thread_id = %session.placement_thread_id,
                worker_boot_epoch = worker.boot_epoch,
                "restart pending approval belongs to another worker epoch"
            );
            continue;
        }
        let outcome = DedicatedSessionBoundedOutcome {
            kind: DedicatedSessionBoundedOutcomeKind::ApprovalRequired,
            dimension: None,
            approval: Some(fence),
        };
        validate_bounded_budget_outcome_authority(state, &session, &outcome)?;
        state
            .state_store
            .reserve_dedicated_session_bounded_outcome(&session.placement_thread_id, &outcome)?;
        notify_projection_change(&session.placement_thread_id);
        reserved += 1;
    }
    Ok(reserved)
}

fn project_worker_events(
    state: &AppState,
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    result: &Value,
) -> Result<()> {
    let Some(values) = result.get("events") else {
        return Ok(());
    };
    let values = values
        .as_array()
        .ok_or_else(|| anyhow!("worker events are not a bounded array"))?;
    if values.len() > MAX_WORKER_EVENTS_PER_RESPONSE {
        bail!("worker emitted too many events in one response");
    }
    for value in values {
        let event: WorkerEvent = serde_json::from_value(value.clone())?;
        if event.event_type == "approval.requested" {
            let authority =
                approval_request_authority(session, worker_boot_epoch, &event.payload, true)?;
            let worker_instance_id = session
                .worker_instance_id
                .as_deref()
                .ok_or_else(|| anyhow!("approval event has no attached worker"))?;
            validate_approval_rule(state, session, &authority)?;
            let expires_at_ms = validate_approval_request_fact(state, session, &authority)?;
            state
                .state_store
                .create_dedicated_session_approval(NewDedicatedSessionApproval {
                    placement_thread_id: &session.placement_thread_id,
                    approval_id: &authority.fence.approval_id,
                    worker_instance_id,
                    worker_boot_epoch,
                    request_digest: &authority.fence.request_digest,
                    operation_class: &authority.operation_class,
                    requested_authority: &authority.requested_authority,
                    replies: &authority.replies,
                    option_set_digest: &authority.option_set_digest,
                    expires_at_ms,
                })?;
        } else if event.event_type == "approval.expired" {
            let upstream_request_id = event
                .payload
                .get("request_id")
                .ok_or_else(|| anyhow!("expired approval event has no request id"))?;
            let request_digest = event
                .payload
                .get("request_digest")
                .and_then(Value::as_str)
                .filter(|digest| lillux::valid_hash(digest))
                .ok_or_else(|| anyhow!("expired approval event has no canonical request digest"))?;
            let observed_thread = event
                .payload
                .get("upstream_session_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    anyhow!("expired approval event has no upstream-session correlation")
                })?;
            let observed_turn = event
                .payload
                .get("operation_id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("expired approval event has no operation correlation"))?;
            if session.remote_thread_id.as_deref() != Some(observed_thread)
                || session.current_turn_id.as_deref() != Some(observed_turn)
            {
                bail!("expired approval event does not correlate to the retained thread and turn");
            }
            let approval_id = observed_expiry_approval_id(
                worker_boot_epoch,
                upstream_request_id,
                request_digest,
            )?;
            // The worker must report sending the `expire` reply it fixed when
            // the request arrived.
            let expire_reply = observed_expiry_reply(&event.payload)?;
            if let Some(approval) = state
                .state_store
                .dedicated_session_approval(&session.placement_thread_id, &approval_id)?
                && approval_reply_choice(&approval.replies, "expire")? != expire_reply
            {
                bail!(
                    "approval_reply_digest_mismatch: the expired approval's reply is not the \
                     expire reply recorded when the request arrived"
                );
            }
            state
                .state_store
                .observe_dedicated_session_approval_expiry(
                    &session.placement_thread_id,
                    &approval_id,
                    worker_boot_epoch,
                    request_digest,
                )?;
        } else if event.event_type == "approval.paused" {
            project_approval_pause(state, session, worker_boot_epoch, &event.payload)?;
        } else if let Some(stage) = late_accept_stage(&event.event_type) {
            let (approval_id, decision_digest) = late_accept_identity(&event.payload)?;
            match stage {
                LateAcceptStage::Delivered => state.state_store.settle_paused_accept_delivered(
                    &session.placement_thread_id,
                    &approval_id,
                    &decision_digest,
                )?,
                LateAcceptStage::Lapsed => state.state_store.lapse_paused_accept(
                    &session.placement_thread_id,
                    &approval_id,
                    &decision_digest,
                )?,
            }
        }
    }
    Ok(())
}

/// What a worker's `approval.paused` observation reports, checked against the
/// retained thread and turn and the replies recorded when the request
/// arrived.
struct ObservedApprovalPause {
    approval_id: String,
    upstream_request_id: Value,
    request_digest: String,
    option_set_digest: String,
    match_digest: String,
    review_digest: Option<String>,
    method: String,
    pause_lifetime_seconds: u64,
}

fn observed_approval_pause(
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    payload: &Value,
) -> Result<ObservedApprovalPause> {
    let digest = |key: &str| {
        payload
            .get(key)
            .and_then(Value::as_str)
            .filter(|digest| lillux::valid_hash(digest))
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("paused approval event has no canonical {key}"))
    };
    let upstream_request_id = payload
        .get("request_id")
        .cloned()
        .ok_or_else(|| anyhow!("paused approval event has no request id"))?;
    let request_digest = digest("request_digest")?;
    let observed_thread = payload
        .get("upstream_session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("paused approval event has no upstream-session correlation"))?;
    let observed_turn = payload
        .get("operation_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("paused approval event has no operation correlation"))?;
    if session.remote_thread_id.as_deref() != Some(observed_thread)
        || session.current_turn_id.as_deref() != Some(observed_turn)
    {
        bail!("paused approval event does not correlate to the retained thread and turn");
    }
    let review_digest = match payload.get("review_digest") {
        None | Some(Value::Null) => None,
        Some(_) => Some(digest("review_digest")?),
    };
    let method = payload
        .get("method")
        .and_then(Value::as_str)
        .filter(|method| !method.is_empty() && method.len() <= 256)
        .ok_or_else(|| anyhow!("paused approval event has no bounded method"))?
        .to_owned();
    let pause_lifetime_seconds = payload
        .get("pause_lifetime_seconds")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("paused approval event has no pause lifetime"))?;
    Ok(ObservedApprovalPause {
        approval_id: observed_expiry_approval_id(
            worker_boot_epoch,
            &upstream_request_id,
            &request_digest,
        )?,
        upstream_request_id,
        request_digest,
        option_set_digest: digest("option_set_digest")?,
        match_digest: digest("match_digest")?,
        review_digest,
        method,
        pause_lifetime_seconds,
    })
}

/// The pause lifetime a paused approval gets: the lifetime the admitted
/// profile's rule for its method declares, which the worker must report
/// exactly, lowered to the node's current ceiling. `None` when the rule does
/// not pause or the node now allows no pause, so the approval simply expires.
fn admitted_pause_lifetime_seconds(
    state: &AppState,
    session: &DedicatedSessionRecord,
    pause: &ObservedApprovalPause,
) -> Result<Option<u64>> {
    let profile = admitted_structured_protocol(state, &session.admitted_capsule_hash)?;
    let declared = profile
        .contract
        .get("server_requests")
        .and_then(Value::as_array)
        .and_then(|rules| {
            rules
                .iter()
                .find(|rule| rule.get("method").and_then(Value::as_str) == Some(pause.method.as_str()))
        })
        .and_then(ryeos_engine::structured_session_profile::rule_pause_lifetime_seconds)
        .ok_or_else(|| {
            anyhow!("approval_pause_not_admitted: the admitted profile's rule for the request's method does not pause")
        })?;
    if declared != pause.pause_lifetime_seconds {
        bail!(
            "approval_pause_lifetime_mismatch: the worker reported a pause lifetime other than \
             the admitted rule's"
        );
    }
    let ceiling = state
        .node_policy
        .require::<ApprovalCeilingPolicy>()?
        .max_pause_lifetime_seconds;
    Ok(Some(declared.min(ceiling)).filter(|seconds| *seconds > 0))
}

/// Project a worker's report that an approval expired undecided under a
/// pausing rule. The pause deadline counts from the approval's own recorded
/// expiry, never projection time, so replay lands on the same deadline.
fn project_approval_pause(
    state: &AppState,
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    payload: &Value,
) -> Result<()> {
    let pause = observed_approval_pause(session, worker_boot_epoch, payload)?;
    let expire_reply = observed_expiry_reply(payload)?;
    let approval = state
        .state_store
        .dedicated_session_approval(&session.placement_thread_id, &pause.approval_id)?
        .ok_or_else(|| anyhow!("paused approval event names no recorded approval"))?;
    if approval_reply_choice(&approval.replies, "expire")? != expire_reply {
        bail!(
            "approval_reply_digest_mismatch: the paused approval's reply is not the expire reply \
             recorded when the request arrived"
        );
    }
    if approval.option_set_digest != pause.option_set_digest
        || request_method(&approval.requested_authority) != Some(pause.method.as_str())
    {
        bail!("paused approval event contradicts the approval recorded when the request arrived");
    }
    let Some(lifetime) = admitted_pause_lifetime_seconds(state, session, &pause)? else {
        return state.state_store.observe_dedicated_session_approval_expiry(
            &session.placement_thread_id,
            &pause.approval_id,
            worker_boot_epoch,
            &pause.request_digest,
        );
    };
    let pause_expires_at_ms = i64::try_from(lifetime)?
        .checked_mul(1000)
        .and_then(|lifetime| approval.expires_at_ms.checked_add(lifetime))
        .ok_or_else(|| anyhow!("approval pause deadline overflow"))?;
    state.state_store.observe_dedicated_session_approval_pause(
        crate::runtime_db::ObservedDedicatedSessionApprovalPause {
            placement_thread_id: &session.placement_thread_id,
            approval_id: &pause.approval_id,
            worker_boot_epoch,
            request_digest: &pause.request_digest,
            option_set_digest: &pause.option_set_digest,
            match_digest: &pause.match_digest,
            review_digest: pause.review_digest.as_deref(),
            pause_expires_at_ms,
        },
    )
}

const APPROVAL_PAUSE_FACT: &str = "hosted_approval.paused";

/// What became of an armed late accept, as the worker's bridge reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LateAcceptStage {
    Delivered,
    Lapsed,
}

impl LateAcceptStage {
    fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Lapsed => "lapsed",
        }
    }
}

fn late_accept_stage(event_type: &str) -> Option<LateAcceptStage> {
    match event_type {
        "approval.paused_accept_delivered" => Some(LateAcceptStage::Delivered),
        "approval.paused_accept_lapsed" => Some(LateAcceptStage::Lapsed),
        _ => None,
    }
}

/// The approval and late-decision digest a late-accept event names.
fn late_accept_identity(payload: &Value) -> Result<(String, String)> {
    let approval_id = payload
        .get("approval_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 256)
        .ok_or_else(|| anyhow!("late accept event has no bounded approval id"))?;
    let decision_digest = payload
        .get("decision_digest")
        .and_then(Value::as_str)
        .filter(|digest| lillux::valid_hash(digest))
        .ok_or_else(|| anyhow!("late accept event has no canonical decision digest"))?;
    Ok((approval_id.to_owned(), decision_digest.to_owned()))
}

/// Root testimony for each late accept a pushed batch reports delivered or
/// lapsed, keyed by the late decision's digest:
/// `hosted_approval.paused_accept_delivered` (with the re-request's digests)
/// or `hosted_approval.paused_accept_lapsed`.
fn late_accept_fact_events(
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    batch_digest: &str,
    result: &Value,
) -> Result<Vec<NewEventRecord>> {
    let mut facts = Vec::new();
    let events = result
        .get("events")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("worker events are not a bounded array"))?;
    for event in events {
        let event: WorkerEvent = serde_json::from_value(event.clone())?;
        let Some(stage) = late_accept_stage(&event.event_type) else {
            continue;
        };
        let (approval_id, decision_digest) = late_accept_identity(&event.payload)?;
        facts.push(NewEventRecord {
            event_type: format!("hosted_approval.paused_accept_{}", stage.as_str()),
            storage_class: "indexed".to_owned(),
            payload: json!({
                "schema":1,
                "operation_id":ryeos_state::objects::canonical_value_digest(&json!({
                    "schema":"ryeos.hosted_approval_late_accept.v1",
                    "chain_root_id":session.chain_root_id,
                    "placement_thread_id":session.placement_thread_id,
                    "approval_id":approval_id,
                    "decision_digest":decision_digest,
                    "stage":stage.as_str(),
                }))?,
                "origin":"daemon_accepted_worker_observation",
                "chain_root_id":session.chain_root_id,
                "placement_thread_id":session.placement_thread_id,
                "worker_boot_epoch":worker_boot_epoch,
                "approval_id":approval_id,
                "decision_digest":decision_digest,
                "observation":event.payload,
                "batch_digest":batch_digest,
            }),
        });
    }
    Ok(facts)
}

/// Root testimony for each `approval.paused` event a pushed batch carries:
/// the approval, its request and match digests, the option set and review
/// digest a late accept is bound to, and the pause lifetime the worker
/// reported. The projection checks the lifetime against the admitted rule
/// and the node ceiling.
fn approval_pause_fact_events(
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    batch_digest: &str,
    result: &Value,
) -> Result<Vec<NewEventRecord>> {
    let mut facts = Vec::new();
    let events = result
        .get("events")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("worker events are not a bounded array"))?;
    for event in events {
        let event: WorkerEvent = serde_json::from_value(event.clone())?;
        if event.event_type != "approval.paused" {
            continue;
        }
        let pause = observed_approval_pause(session, worker_boot_epoch, &event.payload)?;
        facts.push(NewEventRecord {
            event_type: APPROVAL_PAUSE_FACT.to_owned(),
            storage_class: "indexed".to_owned(),
            payload: json!({
                "schema":1,
                "operation_id":ryeos_state::objects::canonical_value_digest(&json!({
                    "schema":"ryeos.hosted_approval_pause_observation.v1",
                    "chain_root_id":session.chain_root_id,
                    "placement_thread_id":session.placement_thread_id,
                    "worker_boot_epoch":worker_boot_epoch,
                    "approval_id":pause.approval_id,
                }))?,
                "origin":"daemon_accepted_worker_observation",
                "chain_root_id":session.chain_root_id,
                "placement_thread_id":session.placement_thread_id,
                "worker_boot_epoch":worker_boot_epoch,
                "approval_id":pause.approval_id,
                "upstream_request_id":pause.upstream_request_id,
                "request_digest":pause.request_digest,
                "match_digest":pause.match_digest,
                "option_set_digest":pause.option_set_digest,
                "review_digest":pause.review_digest,
                "method":pause.method,
                "pause_lifetime_seconds":pause.pause_lifetime_seconds,
                "batch_digest":batch_digest,
            }),
        });
    }
    Ok(facts)
}

/// Refuse, at a session's admission, a profile any of whose rules declares a
/// pause lifetime above the node's ceiling. A node whose ceiling is 0 admits
/// no pausing rule.
pub fn refuse_pause_lifetime_above_node_ceiling(
    state: &AppState,
    capsule_hash: &str,
) -> Result<()> {
    let Some(profile) = admitted_session_capsule(state, capsule_hash)?.structured_session_profile
    else {
        return Ok(());
    };
    let ceiling = state
        .node_policy
        .require::<ApprovalCeilingPolicy>()?
        .max_pause_lifetime_seconds;
    pause_lifetime_within_ceiling(&profile.contract, ceiling)
}

/// The admission rule behind [`refuse_pause_lifetime_above_node_ceiling`].
pub fn pause_lifetime_within_ceiling(contract: &Value, ceiling_seconds: u64) -> Result<()> {
    match ryeos_engine::structured_session_profile::longest_pause_lifetime_seconds(contract) {
        Some(declared) if declared > ceiling_seconds => bail!(
            "pause_lifetime_above_node_ceiling: the admitted profile pauses an approval for \
             {declared} seconds, above this node's approval_ceiling max_pause_lifetime_seconds \
             {ceiling_seconds}"
        ),
        _ => Ok(()),
    }
}

/// Execute one opaque integration-owned request across a durable at-most-once
/// contact boundary. The only privileged command class is the fixed generic
/// upstream-session recovery control; public route meaning remains opaque.
/// Stable code for a new bounded route on a session that is not idle: a
/// terminal session (or one waiting on an approval) never takes another
/// contacting command, and the refusal comes before any provider-contact
/// claim is made.
pub const BOUNDED_ROUTE_SESSION_NOT_IDLE: &str = "bounded_route_session_not_idle";

/// The typed refusal of a new bounded route on a session that is not idle,
/// carried as an error so the route can map it to a structured refusal with
/// this code and the session's state as fields.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "bounded_route_session_not_idle: bounded worker route requires an approval-free idle session; the session is `{session_state}`, and no provider contact is claimed"
)]
pub struct BoundedRouteSessionNotIdle {
    pub session_state: String,
}

/// The stable code of a termination refused because the session's worker is
/// not proved gone, so its credential lock and workspace cannot be released.
pub const WORKER_CLEANUP_UNPROVED: &str = "worker_cleanup_unproved";

/// The typed refusal of terminating a session whose worker cannot be proved
/// gone. It names the session, the worker and the proof the host could not
/// make. Three paths return it, and they write different things:
/// - a worker an earlier boot already fenced `dead` with its cleanup
///   `unproved`, whose identity cannot be read from this host, is refused
///   before anything is written;
/// - an unattached session whose credential profile is still locked is
///   refused before anything is written, naming the lock owner;
/// - a worker that was still recorded live could not be stopped and proved
///   gone: this is a recovery step, so before it refuses it has recorded the
///   outcome reservation and the worker row's `unproved` fence, which is the
///   durable fact that this worker's cleanup is unproved.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "worker_cleanup_unproved: the worker `{worker_instance_id}` of this `{session_state}` session is not proved gone ({missing_proof}); its credential profile and workspace stay held"
)]
pub struct WorkerCleanupUnproved {
    pub session_state: String,
    pub worker_instance_id: String,
    pub missing_proof: String,
}

pub async fn execute_command(
    state: &AppState,
    placement_thread_id: &str,
    idempotency_key: &str,
    command_kind: &str,
    payload: Value,
) -> Result<Value> {
    let initial = current_session(state, placement_thread_id)?;
    let request_digest = ryeos_state::objects::canonical_value_digest(&json!({
        "command_kind": command_kind,
        "payload": payload,
    }))?;
    // A settled duplicate is a read of retained authority, not a new hosted
    // operation. Resolve it before the appendability/credential/worker gates
    // so an exact retry remains available after the root is terminal without
    // reopening history or touching the old worker.
    if let Some(record) = state.state_store.settled_dedicated_session_command_replay(
        placement_thread_id,
        idempotency_key,
        command_kind,
        &request_digest,
        &payload,
    )? && authoritative_settled_command_replay(state, &initial, &record)?
    {
        return Ok(json!({
            "command_sequence": record.command_sequence,
            "state": record.state,
            "result": record.result,
        }));
    }
    let _root_operation = crate::hosted_operation::begin_hosted_root_operation_async(
        &state.state_store,
        &initial.placement_thread_id,
    )
    .await?;
    let _credential_contact =
        acquire_credential_profile_contact(&initial.credential_profile_id, placement_thread_id)
            .await?;
    let session = current_session(state, placement_thread_id)?;
    // An unavailable caller route must not reserve a command or cross possible
    // contact: the bridge treats a protocol refusal as a worker failure. Consult the
    // same frozen profile/route selection used at launch, not live bundle
    // definitions. Runtime recovery has its separate daemon-owned surface.
    let public_protocol = if command_kind == "route" {
        let launch = state
            .state_store
            .admitted_launch_capsule(placement_thread_id)?
            .ok_or_else(|| anyhow!("hosted root lost its admitted launch capsule"))?;
        let profile = admitted_structured_protocol(state, &session.admitted_capsule_hash)?;
        validate_public_command_surface(
            &profile.contract,
            admitted_worker_execution_config(&launch)?,
            &payload,
        )?;
        Some(profile)
    } else {
        None
    };
    if command_kind == "route"
        && session.candidate_disposition
            == crate::runtime_db::DedicatedCandidateDisposition::RetainedForReview
        && session.state != "idle"
    {
        // Exact settled replay returned above without contacting a worker.
        // A new bounded route is legal only from the approval-free idle
        // boundary; approval resolution uses its separate owner-authorized
        // service and cannot be smuggled through a generic route command.
        return Err(anyhow::Error::new(BoundedRouteSessionNotIdle {
            session_state: session.state.clone(),
        }));
    }
    let session_deadline_at_ms = ensure_hosted_contact_deadline(state, &session)?;
    validate_bounded_command_admission(
        state,
        &session,
        idempotency_key,
        command_kind,
        &payload,
        None,
    )?;
    // Only a route can start model work on the guest. The other admitted
    // kind, the daemon's fixed `reattach` recovery, runs exactly the resume
    // and inspect routes the admission compiler froze, which reattach to and
    // read the existing upstream session and start no turn, so it is not
    // measured against the lease.
    if command_kind == "route" {
        // Placement already refused a session whose deadline plus the node's
        // turn-end margin passes the lease's end; this repeats that measure
        // against the lease actually held, before any command is reserved.
        // Only an idle session's lease is fenced on refusal: a turn in
        // progress keeps its lease.
        crate::external_placement::admit_turn_on_external_lease(
            state,
            placement_thread_id,
            session_deadline_at_ms,
            session.state == "idle" && session.current_turn_id.is_none(),
        )?;
    }
    let worker_boot_epoch = session
        .worker_boot_epoch
        .ok_or_else(|| anyhow!("dedicated session has no attached worker"))?;
    let (protocol_profile_hash, protocol_schema_hashes) = match public_protocol {
        Some(profile) => (profile.profile_hash, profile.schema_hashes),
        None => structured_protocol_identity(state, &session.admitted_capsule_hash)?,
    };
    let observation_limit = command_observation_limit(command_kind)?;
    let record =
        state
            .state_store
            .reserve_dedicated_session_command(NewDedicatedSessionCommand {
                placement_thread_id,
                idempotency_key,
                worker_boot_epoch,
                command_kind,
                request_digest: &request_digest,
                payload: &payload,
            })?;
    match record.state.as_str() {
        "completed" | "failed" => {
            if !authoritative_settled_command_replay(state, &session, &record)? {
                bail!("settled command projection has no exact authoritative root testimony");
            }
            return Ok(json!({
                "command_sequence": record.command_sequence,
                "state": record.state,
                "result": record.result,
            }));
        }
        "outcome_unknown" | "dispatched" => {
            bail!("command may have contacted its worker and will not be resent")
        }
        "committed" => {}
        _ => bail!("dedicated command has an invalid durable state"),
    }
    if command_fact_exists(
        state,
        &session,
        "hosted_command.contacting",
        record.command_sequence,
        &request_digest,
        record.worker_boot_epoch,
    )? {
        // A failed append/CAS response can leave the projection committed
        // after its root already crossed possible contact, without a daemon
        // restart. Neither that coordinate nor its retained budget claim
        // authorizes another send.
        bail!("committed command has possible-contact testimony and will not be resent");
    }
    // The committed reservation excludes another active command. Repeat the
    // bounded ledger check here to close a race with a command that settled
    // between the initial validation and this reservation.
    validate_bounded_command_admission(
        state,
        &session,
        idempotency_key,
        command_kind,
        &payload,
        Some(record.command_sequence),
    )?;
    append_command_fact_once(
        state,
        &session,
        "hosted_command.committed",
        record.command_sequence,
        &request_digest,
        json!({
            "schema":1,
            "origin":"daemon_observed_io",
            "worker_boot_epoch":worker_boot_epoch,
            "command_kind":command_kind,
            "route_id":payload.get("route_id").and_then(Value::as_str),
            "idempotency_key":idempotency_key,
            "canonical_command":payload,
            "admitted_session_capsule_hash":session.admitted_capsule_hash,
            "protocol_profile_hash":protocol_profile_hash,
            "protocol_schema_hashes":protocol_schema_hashes,
        }),
    )?;
    if let Some(reason) = claim_bounded_turn_contact(state, &session, &record)? {
        let result = aggregate_contact_budget_refusal(&reason)?;
        append_contact_budget_refusal_fact(state, &session, &record, &result, false)?;
        state.state_store.settle_dedicated_command_uncontacted(
            placement_thread_id,
            record.command_sequence,
            worker_boot_epoch,
            &result,
        )?;
        notify_projection_change(placement_thread_id);
        return Ok(json!({
            "command_sequence":record.command_sequence,
            "state":"failed",
            "result":result,
        }));
    }
    let contact_deadline_at_ms = {
        // Pushed observations hold this same gate through root append and
        // approval/session projection. The successful contact CAS below is
        // the send linearization: an earlier approval prevents contact; an
        // approval accepted after it is an ordinary post-contact event.
        // Never carry this synchronous gate into an await or worker I/O.
        let transition_gate = transition_gate(placement_thread_id);
        let _transition_guard = transition_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.state_store.require_bounded_route_contact_admission(
            placement_thread_id,
            worker_boot_epoch,
            command_kind,
        )?;
        // A retained Admitted claim reserves count, not permission for first
        // contact after an absolute deadline, including committed replays.
        ensure_hosted_contact_deadline(state, &session)?;
        // Root testimony must precede the rebuildable dispatched projection.
        append_command_fact_once(
            state,
            &session,
            "hosted_command.contacting",
            record.command_sequence,
            &request_digest,
            json!({
                "schema":1,
                "origin":"daemon_reserved_io",
                "worker_boot_epoch":worker_boot_epoch,
            }),
        )
        .context("persist command possible-contact boundary")?;
        // If the append blocked past expiry, retain conservative contact
        // testimony but do not send. Exact replay may classify, never resend.
        let deadline = ensure_hosted_contact_deadline(state, &session)?;
        state.state_store.mark_dedicated_command_contacted(
            placement_thread_id,
            record.command_sequence,
            worker_boot_epoch,
        )?;
        deadline
    };
    let pool = Arc::clone(&state.persistent_sessions);
    let execution_session_id = placement_thread_id.to_string();
    let resource_request_identity = crate::persistent_session::PersistentSessionRequestIdentity {
        thread_id: placement_thread_id.to_owned(),
        request_digest: ryeos_accounting::HexDigest::new(request_digest.clone())
            .map_err(anyhow::Error::msg)?,
    };
    let is_runtime_recovery = command_kind == "reattach";
    let progress_state = state.clone();
    let progress_session = session.clone();
    let progress_sequence = record.command_sequence;
    let progress_digest = request_digest.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        let contact_deadline = contact_deadline_at_ms.map(|deadline_at_ms| {
            let remaining_ms = deadline_at_ms
                .saturating_sub(lillux::time::timestamp_millis())
                .max(0) as u64;
            lillux::time::MonotonicDeadline::after(lillux::time::Duration::from_millis(
                remaining_ms,
            ))
        });
        if is_runtime_recovery {
            let recovery = payload
                .as_object()
                .ok_or_else(|| anyhow!("runtime recovery payload is not an object"))?;
            if recovery.len() != 1 {
                bail!("runtime recovery payload has an unknown field");
            }
            let upstream_session_id = recovery
                .get("upstream_session_id")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty() && value.len() <= 256)
                .ok_or_else(|| anyhow!("runtime recovery has no bounded upstream session id"))?;
            let body = json!({
                "kind":"runtime_recover",
                "upstream_session_id":upstream_session_id,
            });
            pool.execute_exclusive_control_with_deadline(
                &execution_session_id,
                body,
                contact_deadline,
            )
        } else {
            // Recheck at the pool's actual pre-write boundary, after blocking
            // task scheduling and pool-lock acquisition. A retained count
            // reservation cannot turn queueing past expiry into new contact.
            pool.execute_exclusive_attributed_with_deadline(
                &execution_session_id,
                Some(&resource_request_identity),
                payload,
                || {
                    contact_deadline_at_ms
                        .is_some_and(|deadline| lillux::time::timestamp_millis() >= deadline)
                },
                |delta| {
                    let gate = transition_gate(&execution_session_id);
                    let _guard = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    let batch = canonical_command_observation_batch(&delta, 1)?;
                    validate_command_progress_batch(&batch)?;
                    validate_new_state_transition_sequence(&progress_state, &execution_session_id, worker_boot_epoch, &batch)?;
                    // The enclosing command already owns root and credential
                    // contact leases. This is its causal settlement, not new
                    // ingress: reacquiring a root gate here can deadlock stop.
                    append_command_observation_batch_phase(&progress_state, &progress_session, worker_boot_epoch,
                        progress_sequence, &progress_digest, &delta, &batch, true)?;
                    apply_worker_observations(&progress_state, &execution_session_id, worker_boot_epoch, &batch, 1)?;
                    notify_projection_change(&execution_session_id);
                    Ok(Some(json!({"command_progress_digest":ryeos_state::objects::canonical_value_digest(&delta)?})))
                },
                contact_deadline,
            )
        }
    })
    .await?;
    match outcome {
        Ok(result) => {
            let transition_gate = transition_gate(placement_thread_id);
            let _transition_guard = transition_gate
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Err(error) = canonical_command_observation_batch(&result, observation_limit)
                .and_then(|canonical_batch| {
                    let remaining = command_batch_after_progress(
                        state,
                        &session,
                        worker_boot_epoch,
                        record.command_sequence,
                        &request_digest,
                        &canonical_batch,
                    )?;
                    validate_new_state_transition_sequence(
                        state,
                        placement_thread_id,
                        worker_boot_epoch,
                        &remaining,
                    )?;
                    append_command_observation_batch(
                        state,
                        &session,
                        worker_boot_epoch,
                        record.command_sequence,
                        &request_digest,
                        &result,
                        &canonical_batch,
                    )?;
                    project_worker_events(state, &session, worker_boot_epoch, &canonical_batch)?;
                    apply_worker_observations(
                        state,
                        placement_thread_id,
                        worker_boot_epoch,
                        &remaining,
                        observation_limit,
                    )
                })
            {
                state.state_store.mark_dedicated_command_outcome_unknown(
                    placement_thread_id,
                    record.command_sequence,
                    worker_boot_epoch,
                )?;
                return Err(error);
            }
            let succeeded = command_response_succeeded(&result);
            let persisted_result =
                if result.get("result_retention").and_then(Value::as_str) == Some("ephemeral") {
                    json!({
                        "redacted": true,
                        "response_digest": ryeos_state::objects::canonical_value_digest(&result)?,
                    })
                } else {
                    result.clone()
                };
            append_command_fact_once(
                state,
                &session,
                "hosted_command.settled",
                record.command_sequence,
                &request_digest,
                json!({
                    "schema":1,
                    "origin":"daemon_observed_io",
                    "worker_boot_epoch":worker_boot_epoch,
                    "response_digest":ryeos_state::objects::canonical_value_digest(&result)?,
                    "succeeded":succeeded,
                }),
            )?;
            state.state_store.settle_dedicated_command(
                placement_thread_id,
                record.command_sequence,
                worker_boot_epoch,
                succeeded,
                &persisted_result,
            )?;
            notify_projection_change(placement_thread_id);
            // The qualification gate is deliberately after both immutable
            // settlement testimony and the rebuildable outbox projection, but
            // before the caller can receive an acknowledgement. The parent
            // SIGKILLs this daemon at the gate; no unwind or request cleanup
            // is allowed to manufacture the recovered result.
            #[cfg(feature = "crash-qualification-test-support")]
            test_support::reach_settled_command_before_response(
                placement_thread_id,
                idempotency_key,
                record.command_sequence,
                &request_digest,
                &result,
            )?;
            Ok(json!({
                "command_sequence": record.command_sequence,
                "state": if succeeded { "completed" } else { "failed" },
                "result": result,
            }))
        }
        Err(error) => {
            let cleanup_state = state
                .persistent_sessions
                .take_exclusive_failure_cleanup_state_or_unproved(placement_thread_id)?;
            let worker_instance_id = session
                .worker_instance_id
                .as_deref()
                .ok_or_else(|| anyhow!("failed command has no worker identity"))?;
            if let Err(cleanup_error) = state.state_store.fence_abandoned_worker_process(
                worker_instance_id,
                placement_thread_id,
                worker_boot_epoch,
                cleanup_state,
            ) {
                bail!(
                    "worker contact failed: {error:#}; local worker cleanup is {cleanup_state}, but durable fencing failed: {cleanup_error}"
                );
            }
            append_command_fact_once(
                state,
                &session,
                "hosted_command.outcome_unknown",
                record.command_sequence,
                &request_digest,
                json!({
                    "schema":1,
                    "origin":"daemon_observed_io",
                    "worker_boot_epoch":worker_boot_epoch,
                    "cleanup_state":cleanup_state,
                }),
            )?;
            notify_projection_change(placement_thread_id);
            bail!(
                "worker contact failed; command outcome is unknown, cleanup is {cleanup_state}, and it will not be resent: {error}"
            )
        }
    }
}

/// Feature-only process-kill qualification of the lost-acknowledgement cut.
/// Production builds do not compile or accept this inherited channel.
#[cfg(feature = "crash-qualification-test-support")]
pub mod test_support {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, OnceLock};

    use anyhow::{Context as _, Result, anyhow, bail, ensure};
    use serde::{Deserialize, Serialize};
    use serde_json::Value;

    pub const COMMAND_SETTLED_KEY_ENV: &str = "RYEOSD_TEST_COMMAND_SETTLED_KEY";
    pub const COMMAND_SETTLED_FD_ENV: &str = "RYEOSD_TEST_COMMAND_SETTLED_FD";
    pub const COMMAND_SETTLED_SCHEMA: &str = "ryeos.test.command_settled_before_response.v1";

    static GATE: OnceLock<SettledCommandGate> = OnceLock::new();

    struct SettledCommandGate {
        selected_idempotency_key: String,
        reached: AtomicBool,
        channel: Mutex<lillux::InheritedDuplexChannel>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct SettledCommandCutEvidence {
        pub schema: String,
        pub placement_thread_id: String,
        pub idempotency_key: String,
        pub command_sequence: u64,
        pub request_digest: String,
        pub response_digest: String,
    }

    impl SettledCommandCutEvidence {
        pub fn validate(&self) -> Result<()> {
            ensure!(
                self.schema == COMMAND_SETTLED_SCHEMA,
                "command cut schema changed"
            );
            ensure!(
                !self.placement_thread_id.is_empty() && self.placement_thread_id.len() <= 256,
                "command cut has no bounded placement identity"
            );
            ensure!(
                valid_key(&self.idempotency_key),
                "command cut has no bounded selected key"
            );
            ensure!(self.command_sequence > 0, "command cut has no sequence");
            ensure!(
                lillux::valid_hash(&self.request_digest)
                    && lillux::valid_hash(&self.response_digest),
                "command cut has a noncanonical digest"
            );
            Ok(())
        }
    }

    fn valid_key(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    }

    /// Adopt the parent's exact inherited Lillux channel before any hosted
    /// worker can start. Partial configuration fails daemon startup closed.
    pub fn initialize_from_env() -> Result<()> {
        let selected = std::env::var(COMMAND_SETTLED_KEY_ENV).ok();
        let descriptor = std::env::var(COMMAND_SETTLED_FD_ENV).ok();
        let (Some(selected), Some(_)) = (selected, descriptor) else {
            if std::env::var_os(COMMAND_SETTLED_KEY_ENV).is_some()
                || std::env::var_os(COMMAND_SETTLED_FD_ENV).is_some()
            {
                bail!("command settlement crash key and channel must be supplied together");
            }
            return Ok(());
        };
        ensure!(
            valid_key(&selected),
            "command settlement crash key is invalid"
        );
        // SAFETY: this feature-only daemon is spawned by the qualification
        // parent, which minted the exact connected Lillux channel and granted
        // this child unique authority to consume its inherited descriptor.
        let channel =
            unsafe { lillux::take_inherited_duplex_channel_from_env(COMMAND_SETTLED_FD_ENV) }
                .map_err(anyhow::Error::msg)
                .context("adopt inherited command-settlement crash channel")?;
        GATE.set(SettledCommandGate {
            selected_idempotency_key: selected,
            reached: AtomicBool::new(false),
            channel: Mutex::new(channel),
        })
        .map_err(|_| anyhow!("command settlement crash gate initialized twice"))
    }

    pub(super) fn reach_settled_command_before_response(
        placement_thread_id: &str,
        idempotency_key: &str,
        command_sequence: u64,
        request_digest: &str,
        response: &Value,
    ) -> Result<()> {
        let Some(gate) = GATE.get() else {
            return Ok(());
        };
        if gate.selected_idempotency_key != idempotency_key {
            return Ok(());
        }
        ensure!(
            !gate.reached.swap(true, Ordering::AcqRel),
            "selected command settlement crash gate reached twice"
        );
        let evidence = SettledCommandCutEvidence {
            schema: COMMAND_SETTLED_SCHEMA.to_owned(),
            placement_thread_id: placement_thread_id.to_owned(),
            idempotency_key: idempotency_key.to_owned(),
            command_sequence,
            request_digest: request_digest.to_owned(),
            response_digest: ryeos_state::objects::canonical_value_digest(response)?,
        };
        evidence.validate()?;
        let mut channel = gate
            .channel
            .lock()
            .map_err(|_| anyhow!("command settlement crash channel lock poisoned"))?;
        serde_json::to_writer(&mut *channel, &evidence)
            .context("write exact command-settlement crash evidence")?;
        channel.write_all(b"\n")?;
        channel.flush()?;
        drop(channel);
        loop {
            std::thread::park();
        }
    }
}

fn structured_protocol_identity(
    state: &AppState,
    capsule_hash: &str,
) -> Result<(String, std::collections::BTreeMap<String, String>)> {
    let profile = admitted_structured_protocol(state, capsule_hash)?;
    Ok((profile.profile_hash, profile.schema_hashes))
}

fn admitted_structured_protocol(
    state: &AppState,
    capsule_hash: &str,
) -> Result<ryeos_state::objects::AdmittedStructuredSessionProfile> {
    admitted_session_capsule(state, capsule_hash)?
        .structured_session_profile
        .ok_or_else(|| anyhow!("structured session capsule has no admitted protocol profile"))
}

fn admitted_session_capsule(
    state: &AppState,
    capsule_hash: &str,
) -> Result<ryeos_state::objects::AdmittedPersistentSessionCapsule> {
    state
        .state_store
        .admitted_persistent_session_capsule(capsule_hash)
        .map_err(|error| {
            let predecessor = error
                .downcast_ref::<ryeos_state::IncompatibleCurrentObjectSchema>()
                .is_some_and(ryeos_state::IncompatibleCurrentObjectSchema::is_predecessor);
            if predecessor {
                error.context(format!(
                    "admitted session capsule {capsule_hash} predates the current schema; stop the daemon and run `{}` before restarting",
                    crate::execution_history_reset::OBJECT_SCHEMA_CUTOVER_COMMAND
                ))
            } else {
                error
            }
        })
}

/// Select from already-compiled launch authority; this is not another profile
/// compiler or provider request-schema validator. The bridge still validates
/// payload semantics and runtime session binding. Visibility is checked here
/// because even sending a refused command crosses the durable contact boundary.
fn validate_public_command_surface(
    contract: &Value,
    worker_execution: &Value,
    payload: &Value,
) -> Result<()> {
    let command = payload
        .as_object()
        .filter(|command| {
            command.len() == 2
                && command.contains_key("route_id")
                && command.contains_key("payload")
        })
        .ok_or_else(|| {
            anyhow!("public structured-session command requires only route_id and payload")
        })?;
    let route_id = command["route_id"]
        .as_str()
        .ok_or_else(|| anyhow!("public structured-session command has no route id"))?;
    let route_set = worker_execution
        .get("route_set")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("hosted root lost its admitted route selection"))?;
    let selected = contract
        .get("route_sets")
        .and_then(|sets| sets.get(route_set))
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("admitted structured-session route set disappeared"))?;
    if !selected.iter().any(|id| id.as_str() == Some(route_id)) {
        bail!("structured-session route is not admitted for this execution");
    }
    let route = contract
        .get("routes")
        .and_then(Value::as_array)
        .and_then(|routes| {
            routes
                .iter()
                .find(|route| route.get("id").and_then(Value::as_str) == Some(route_id))
        })
        .ok_or_else(|| anyhow!("admitted structured-session route is undefined"))?;
    // Omitted audience means public in the existing signed profile contract.
    // Null/unknown values are not omitted and cannot acquire public authority.
    if route
        .get("audience")
        .is_some_and(|audience| audience.as_str() != Some("public"))
    {
        bail!("structured-session route is not available on this command surface");
    }
    Ok(())
}

fn command_observation_limit(command_kind: &str) -> Result<usize> {
    match command_kind {
        "route" => Ok(MAX_SESSION_OBSERVATIONS_PER_WORKER_EVENT),
        // Runtime recovery executes exactly the two routes frozen by the
        // structured-session admission compiler (resume, then inspect).
        "reattach" => MAX_SESSION_OBSERVATIONS_PER_WORKER_EVENT
            .checked_mul(2)
            .ok_or_else(|| anyhow!("recovery observation limit overflow")),
        other => bail!("dedicated command kind `{other}` is not admitted"),
    }
}

/// Testify the exact retained project generation on the still-running hosted
/// execution root before the mutable session projection may expose it for
/// validation or publication.
///
/// The workspace journal corroborates capture and recovery, but it is not the
/// durable authorization history. This idempotent root fact makes the
/// candidate identity, base, admitted capsule, credential generation, and
/// workspace owner reconstructable from the root chain.
pub fn append_candidate_capture_fact(
    state: &AppState,
    placement_thread_id: &str,
    candidate_snapshot_hash: &str,
) -> Result<()> {
    let root_operation = begin_hosted_root_operation(&state.state_store, placement_thread_id)?;
    append_candidate_capture_fact_under_lease(
        state,
        placement_thread_id,
        candidate_snapshot_hash,
        &root_operation,
    )
}

/// Variant for a caller that already holds the root lease across the complete
/// workspace-close → fact → projection-bind transaction.
pub fn append_candidate_capture_fact_under_lease(
    state: &AppState,
    placement_thread_id: &str,
    candidate_snapshot_hash: &str,
    _root_operation: &crate::hosted_operation::HostedRootOperationLease,
) -> Result<()> {
    if !lillux::valid_hash(candidate_snapshot_hash) {
        bail!("hosted candidate snapshot hash is not canonical");
    }
    let session = current_session(state, placement_thread_id)?;
    if session.placement_thread_id != placement_thread_id
        || !session.candidate_required
        || session.terminal_reason.as_deref() != Some("completed")
        || !matches!(session.state.as_str(), "freezing" | "frozen")
    {
        bail!("hosted candidate capture contradicts the dedicated-session lifecycle");
    }
    let thread = state
        .state_store
        .get_thread(&session.placement_thread_id)?
        .ok_or_else(|| anyhow!("hosted execution root thread disappeared"))?;
    if thread.status != "running" {
        bail!("hosted candidate capture requires a running root thread");
    }
    let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
        base_snapshot_hash,
        ..
    } = thread
        .project_authority
        .as_ref()
        .ok_or_else(|| anyhow!("hosted execution root has no project authority"))?
    else {
        bail!("hosted candidate capture requires pinned project authority");
    };
    let operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_candidate_capture_operation.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "candidate_snapshot_hash":candidate_snapshot_hash,
    }))?;
    crate::authoritative_root_fact::append_once(
        state,
        &session.placement_thread_id,
        "hosted_candidate.captured",
        &operation_id,
        json!({
            "schema":1,
            "origin":"filesystem_verified",
            "chain_root_id":session.chain_root_id,
            "placement_thread_id":session.placement_thread_id,
            "workspace_id":session.workspace_id,
            "candidate_snapshot_hash":candidate_snapshot_hash,
            "base_snapshot_hash":base_snapshot_hash,
            "admitted_capsule_hash":session.admitted_capsule_hash,
            "credential_profile_id":session.credential_profile_id,
            "credential_generation":session.credential_generation,
        }),
    )
}

fn append_command_fact_once(
    state: &AppState,
    session: &DedicatedSessionRecord,
    event_type: &str,
    command_sequence: u64,
    request_digest: &str,
    payload: Value,
) -> Result<()> {
    append_command_fact_once_with_followups(
        state,
        session,
        event_type,
        command_sequence,
        request_digest,
        payload,
        &[],
    )
}

fn command_fact_operation_id(
    session: &DedicatedSessionRecord,
    event_type: &str,
    command_sequence: u64,
    request_digest: &str,
) -> Result<String> {
    ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_command_fact.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "command_sequence":command_sequence,
        "request_digest":request_digest,
        "event_type":event_type,
    }))
}

fn append_command_fact_once_with_followups(
    state: &AppState,
    session: &DedicatedSessionRecord,
    event_type: &str,
    command_sequence: u64,
    request_digest: &str,
    mut payload: Value,
    followups: &[NewEventRecord],
) -> Result<()> {
    let operation_id =
        command_fact_operation_id(session, event_type, command_sequence, request_digest)?;
    let object = payload
        .as_object_mut()
        .ok_or_else(|| anyhow!("hosted command fact payload is not an object"))?;
    object.insert(
        "chain_root_id".to_owned(),
        Value::String(session.chain_root_id.clone()),
    );
    object.insert(
        "placement_thread_id".to_owned(),
        Value::String(session.placement_thread_id.clone()),
    );
    object.insert(
        "command_sequence".to_owned(),
        Value::Number(command_sequence.into()),
    );
    object.insert(
        "request_digest".to_owned(),
        Value::String(request_digest.to_owned()),
    );
    crate::authoritative_root_fact::append_once_with_followups(
        state,
        &session.placement_thread_id,
        event_type,
        &operation_id,
        payload,
        followups,
    )
    .map(|_| ())
}

/// Startup recovery completes a missing fact but never rewrites testimony that
/// already crossed the authoritative root boundary. The live and recovered
/// payloads may legitimately differ in diagnostic recovery fields; the stable
/// operation identity, command digest, and worker epoch remain exact.
fn append_recovered_command_fact_once(
    state: &AppState,
    session: &DedicatedSessionRecord,
    event_type: &str,
    command_sequence: u64,
    request_digest: &str,
    worker_boot_epoch: u64,
    payload: Value,
) -> Result<()> {
    if command_fact_exists(
        state,
        session,
        event_type,
        command_sequence,
        request_digest,
        worker_boot_epoch,
    )? {
        return Ok(());
    }
    append_command_fact_once(
        state,
        session,
        event_type,
        command_sequence,
        request_digest,
        payload,
    )
}

fn command_fact_exists(
    state: &AppState,
    session: &DedicatedSessionRecord,
    event_type: &str,
    command_sequence: u64,
    request_digest: &str,
    worker_boot_epoch: u64,
) -> Result<bool> {
    Ok(command_fact_payload(
        state,
        session,
        event_type,
        command_sequence,
        request_digest,
        worker_boot_epoch,
    )?
    .is_some())
}

fn command_fact_payload(
    state: &AppState,
    session: &DedicatedSessionRecord,
    event_type: &str,
    command_sequence: u64,
    request_digest: &str,
    worker_boot_epoch: u64,
) -> Result<Option<Value>> {
    let operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_command_fact.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "command_sequence":command_sequence,
        "request_digest":request_digest,
        "event_type":event_type,
    }))?;
    let fact = crate::authoritative_root_fact::lookup(
        state,
        &session.placement_thread_id,
        event_type,
        &operation_id,
    )?;
    if fact.count > 1 {
        bail!("hosted command operation is duplicated in the root chain");
    }
    if let Some(payload) = fact.payload {
        let exact = payload.get("schema").and_then(Value::as_u64) == Some(1)
            && payload.get("operation_id").and_then(Value::as_str) == Some(operation_id.as_str())
            && payload.get("chain_root_id").and_then(Value::as_str)
                == Some(session.chain_root_id.as_str())
            && payload.get("placement_thread_id").and_then(Value::as_str)
                == Some(session.placement_thread_id.as_str())
            && payload.get("command_sequence").and_then(Value::as_u64) == Some(command_sequence)
            && payload.get("request_digest").and_then(Value::as_str) == Some(request_digest)
            && payload.get("worker_boot_epoch").and_then(Value::as_u64) == Some(worker_boot_epoch);
        if !exact {
            bail!("hosted command operation id is bound to contradictory root testimony");
        }
        return Ok(Some(payload));
    }
    Ok(None)
}

fn authoritative_settled_command_replay(
    state: &AppState,
    session: &DedicatedSessionRecord,
    record: &crate::runtime_db::DedicatedSessionCommandRecord,
) -> Result<bool> {
    if !matches!(record.state.as_str(), "completed" | "failed") {
        return Ok(false);
    }
    if !committed_command_fact_exists(state, session, record)? {
        return Ok(false);
    }
    let retryable_uncontacted = record.result.as_ref().is_some_and(|result| {
        result.get("retryable_uncontacted").and_then(Value::as_bool) == Some(true)
    });
    let budget_uncontacted = record.result.as_ref().is_some_and(|result| {
        result.get("error").and_then(Value::as_str) == Some("budget_exhausted")
            && result.get("retryable_uncontacted").and_then(Value::as_bool) == Some(false)
    });
    if retryable_uncontacted || budget_uncontacted {
        if record.state != "failed" {
            bail!("uncontacted command projection is not failed");
        }
        if command_fact_exists(
            state,
            session,
            "hosted_command.contacting",
            record.command_sequence,
            &record.request_digest,
            record.worker_boot_epoch,
        )? {
            bail!("uncontacted command has exact possible-contact testimony");
        }
        if retryable_uncontacted {
            let expected_result = json!({
                "error":"worker epoch ended before contact",
                "retryable_uncontacted":true,
            });
            if record.result.as_ref() != Some(&expected_result) {
                bail!("retryable uncontacted command projection has a contradictory result");
            }
        } else {
            let result = record.result.as_ref().expect("budget result checked above");
            let object = result
                .as_object()
                .ok_or_else(|| anyhow!("budget refusal result is not an object"))?;
            let dimension = object.get("budget_dimension").and_then(Value::as_str);
            let reason = object.get("budget_reason").and_then(Value::as_str);
            if object.len() != 4
                || !matches!(
                    (dimension, reason),
                    (Some("duration"), Some("aggregate_duration_exhausted"))
                        | (
                            Some("provider_contacts"),
                            Some("aggregate_provider_contacts_exhausted")
                        )
                )
            {
                bail!("budget refusal command projection has a contradictory result");
            }
        }
        let fact = command_fact_payload(
            state,
            session,
            "hosted_command.failed_uncontacted",
            record.command_sequence,
            &record.request_digest,
            record.worker_boot_epoch,
        )?;
        let valid = fact.is_some_and(|payload| {
            if retryable_uncontacted {
                payload.get("origin").and_then(Value::as_str) == Some("daemon_verified_process")
                    && payload
                        .get("retryable_uncontacted")
                        .and_then(Value::as_bool)
                        == Some(true)
            } else {
                payload.get("origin").and_then(Value::as_str) == Some("daemon_budget_authority")
                    && payload.get("budget_exhausted").and_then(Value::as_bool) == Some(true)
                    && payload
                        .get("retryable_uncontacted")
                        .and_then(Value::as_bool)
                        == Some(false)
                    && payload.get("budget_dimension")
                        == record
                            .result
                            .as_ref()
                            .and_then(|result| result.get("budget_dimension"))
                    && payload.get("budget_reason")
                        == record
                            .result
                            .as_ref()
                            .and_then(|result| result.get("budget_reason"))
            }
        });
        if valid && retryable_uncontacted {
            release_bounded_turn_contact_if_verified_uncontacted(state, session, record)?;
        }
        return Ok(valid);
    }

    let result = record.result.as_ref().unwrap_or(&Value::Null);
    let redacted = result.get("redacted").and_then(Value::as_bool) == Some(true);
    let recovered_from_root_chain = result
        .get("recovered_from_root_chain")
        .and_then(Value::as_bool)
        == Some(true);
    let projected_response_digest = if redacted {
        let object = result
            .as_object()
            .ok_or_else(|| anyhow!("redacted command projection is not an object"))?;
        let exact_shape = object.len() == 2
            || (object.len() == 3
                && object
                    .get("recovered_from_root_chain")
                    .and_then(Value::as_bool)
                    == Some(true));
        if !exact_shape
            || !object.contains_key("redacted")
            || !object.contains_key("response_digest")
        {
            bail!("redacted command projection has a contradictory shape");
        }
        result
            .get("response_digest")
            .and_then(Value::as_str)
            .filter(|digest| lillux::valid_hash(digest))
            .ok_or_else(|| anyhow!("redacted command projection has no response digest"))?
            .to_owned()
    } else {
        ryeos_state::objects::canonical_value_digest(result)?
    };
    if let Some(payload) = command_fact_payload(
        state,
        session,
        "hosted_command.settled",
        record.command_sequence,
        &record.request_digest,
        record.worker_boot_epoch,
    )? {
        let exact = payload.get("origin").and_then(Value::as_str) == Some("daemon_observed_io")
            && payload.get("response_digest").and_then(Value::as_str)
                == Some(projected_response_digest.as_str())
            && payload.get("succeeded").and_then(Value::as_bool)
                == Some(record.state == "completed");
        if !exact {
            bail!("settled command projection contradicts authoritative root testimony");
        }
        return Ok(true);
    }
    if !redacted || !recovered_from_root_chain {
        return Ok(false);
    }
    // A command recovered from the root chain settles exactly the outcome its
    // observation batch recorded: completed for success, failed for a
    // workload error response.
    Ok(find_authoritative_command_observation_batch(
        state,
        session,
        record.worker_boot_epoch,
        record.command_sequence,
        &record.request_digest,
    )?
    .is_some_and(|(_, response_digest, succeeded)| {
        succeeded == (record.state == "completed") && response_digest == projected_response_digest
    }))
}

fn committed_command_fact_exists(
    state: &AppState,
    session: &DedicatedSessionRecord,
    record: &crate::runtime_db::DedicatedSessionCommandRecord,
) -> Result<bool> {
    let Some(payload) = retained_committed_command_fact(state, session, record)? else {
        return Ok(false);
    };
    let (protocol_profile_hash, protocol_schema_hashes) =
        structured_protocol_identity(state, &session.admitted_capsule_hash)?;
    if payload.get("protocol_profile_hash").and_then(Value::as_str)
        != Some(protocol_profile_hash.as_str())
        || payload.get("protocol_schema_hashes")
            != Some(&serde_json::to_value(protocol_schema_hashes)?)
    {
        bail!("authoritative hosted command fact does not retain its exact command contract");
    }
    Ok(true)
}

/// Immutable command/capsule association only. Current replay additionally
/// validates the frozen protocol in `committed_command_fact_exists`; opaque
/// historical retention must never be mistaken for that stronger authority.
fn retained_committed_command_fact(
    state: &AppState,
    session: &DedicatedSessionRecord,
    record: &crate::runtime_db::DedicatedSessionCommandRecord,
) -> Result<Option<Value>> {
    if !command_fact_exists(
        state,
        session,
        "hosted_command.committed",
        record.command_sequence,
        &record.request_digest,
        record.worker_boot_epoch,
    )? {
        return Ok(None);
    }
    let operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_command_fact.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "command_sequence":record.command_sequence,
        "request_digest":record.request_digest,
        "event_type":"hosted_command.committed",
    }))?;
    let fact = crate::authoritative_root_fact::lookup(
        state,
        &session.placement_thread_id,
        "hosted_command.committed",
        &operation_id,
    )?;
    if fact.count != 1 {
        bail!("hosted command fact disappeared or duplicated during authoritative lookup");
    }
    let payload = fact
        .payload
        .ok_or_else(|| anyhow!("authoritative hosted command fact has no canonical payload"))?;
    let route_matches = match record.payload.get("route_id").and_then(Value::as_str) {
        Some(route_id) => payload.get("route_id").and_then(Value::as_str) == Some(route_id),
        None => payload.get("route_id").is_some_and(Value::is_null),
    };
    let exact = payload.get("origin").and_then(Value::as_str) == Some("daemon_observed_io")
        && payload.get("worker_boot_epoch").and_then(Value::as_u64)
            == Some(record.worker_boot_epoch)
        && payload.get("command_kind").and_then(Value::as_str)
            == Some(record.command_kind.as_str())
        && route_matches
        && payload.get("idempotency_key").and_then(Value::as_str)
            == Some(record.idempotency_key.as_str())
        && payload.get("canonical_command") == Some(&record.payload)
        && payload
            .get("admitted_session_capsule_hash")
            .and_then(Value::as_str)
            == Some(session.admitted_capsule_hash.as_str());
    if !exact {
        bail!("authoritative hosted command fact does not retain its exact command contract");
    }
    Ok(Some(payload))
}

fn append_command_observation_batch(
    state: &AppState,
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    command_sequence: u64,
    request_digest: &str,
    result: &Value,
    canonical_batch: &Value,
) -> Result<()> {
    append_command_observation_batch_phase(
        state,
        session,
        worker_boot_epoch,
        command_sequence,
        request_digest,
        result,
        canonical_batch,
        false,
    )
}

fn validate_command_progress_batch(batch: &Value) -> Result<()> {
    if batch
        .get("events")
        .and_then(Value::as_array)
        .is_none_or(|events| !events.is_empty())
    {
        bail!("command progress must not carry unrelated events");
    }
    let values = batch
        .get("session_observations")
        .and_then(Value::as_array)
        .filter(|values| values.len() == 1)
        .ok_or_else(|| anyhow!("command progress must contain one lifecycle start"))?;
    match serde_json::from_value::<WorkerObservation>(values[0].clone())? {
        WorkerObservation::State {
            expected,
            next,
            turn_id: Some(turn_id),
            completed_turn_id: None,
        } if expected == "idle" && next == "turn_running" => {
            validate_hosted_turn_id("command progress turn", &turn_id)
        }
        _ => bail!("command progress is not a turn-start observation"),
    }
}

fn retained_command_progress(
    state: &AppState,
    session: &DedicatedSessionRecord,
    epoch: u64,
    sequence: u64,
    request_digest: &str,
) -> Result<Option<Value>> {
    let Some(fact) = command_fact_payload(
        state,
        session,
        "hosted_worker_command_progress",
        sequence,
        request_digest,
        epoch,
    )?
    else {
        return Ok(None);
    };
    let batch = fact
        .get("canonical_batch")
        .ok_or_else(|| anyhow!("command progress lacks its canonical batch"))?;
    validate_command_progress_batch(batch)?;
    validate_authoritative_state_transition_facts(
        state,
        session,
        epoch,
        batch,
        json!({
            "kind":"command_progress","batch_operation_id":fact["operation_id"],
            "command_sequence":sequence,"request_digest":request_digest,
        }),
        Some((sequence, request_digest)),
    )?;
    Ok(Some(batch.clone()))
}

fn command_batch_after_progress(
    state: &AppState,
    session: &DedicatedSessionRecord,
    epoch: u64,
    sequence: u64,
    request_digest: &str,
    batch: &Value,
) -> Result<Value> {
    let Some(progress) =
        retained_command_progress(state, session, epoch, sequence, request_digest)?
    else {
        return Ok(batch.clone());
    };
    let early = &progress["session_observations"][0];
    let mut remaining = batch.clone();
    let observations = remaining["session_observations"]
        .as_array_mut()
        .ok_or_else(|| anyhow!("command observations are absent"))?;
    if observations.iter().filter(|value| *value == early).count() != 1 {
        bail!("final command batch does not corroborate its exact early start");
    }
    observations.retain(|value| value != early);
    Ok(remaining)
}

fn append_command_observation_batch_phase(
    state: &AppState,
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    command_sequence: u64,
    request_digest: &str,
    result: &Value,
    canonical_batch: &Value,
    progress: bool,
) -> Result<()> {
    let event_type = if progress {
        "hosted_worker_command_progress"
    } else {
        "hosted_worker_command_observation_batch"
    };
    let response_digest = ryeos_state::objects::canonical_value_digest(result)?;
    let batch_operation_id =
        command_fact_operation_id(session, event_type, command_sequence, request_digest)?;
    let mut followups = state_transition_fact_events(
        session,
        worker_boot_epoch,
        canonical_batch,
        json!({
            "kind":if progress { "command_progress" } else { "command_response" },
            "batch_operation_id":batch_operation_id,
            "command_sequence":command_sequence,
            "request_digest":request_digest,
        }),
        Some((command_sequence, request_digest)),
    )?;
    if !progress {
        let mut new = Vec::new();
        for transition in followups {
            let existing = crate::authoritative_root_fact::lookup(
                state,
                &session.placement_thread_id,
                &transition.event_type,
                transition.payload["operation_id"]
                    .as_str()
                    .ok_or_else(|| anyhow!("transition has no operation identity"))?,
            )?;
            if existing.count == 1
                && existing.payload.as_ref().is_some_and(|actual| {
                    corroborates_command_progress(session, &transition, actual)
                })
            {
                continue;
            }
            new.push(transition);
        }
        followups = new;
    }
    require_new_state_transition_facts(state, session, &followups)?;
    followups.extend(approval_request_fact_events(
        session,
        worker_boot_epoch,
        canonical_batch,
    )?);
    append_command_fact_once_with_followups(
        state,
        session,
        event_type,
        command_sequence,
        request_digest,
        json!({
            "schema":1,
            "origin":"daemon_observed_io",
            "worker_boot_epoch":worker_boot_epoch,
            "response_digest":response_digest,
            "succeeded":command_response_succeeded(result),
            "canonical_batch":canonical_batch,
        }),
        &followups,
    )
}

fn find_authoritative_command_observation_batch(
    state: &AppState,
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    command_sequence: u64,
    request_digest: &str,
) -> Result<Option<(Value, String, bool)>> {
    let operation_id = ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_command_fact.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "command_sequence":command_sequence,
        "request_digest":request_digest,
        "event_type":"hosted_worker_command_observation_batch",
    }))?;
    let fact = crate::authoritative_root_fact::lookup(
        state,
        &session.placement_thread_id,
        "hosted_worker_command_observation_batch",
        &operation_id,
    )?;
    if fact.count > 1 {
        bail!("authoritative command batch identity is duplicated");
    }
    let Some(payload) = fact.payload else {
        return Ok(None);
    };
    if payload.get("chain_root_id").and_then(Value::as_str) != Some(session.chain_root_id.as_str())
        || payload.get("placement_thread_id").and_then(Value::as_str)
            != Some(session.placement_thread_id.as_str())
        || payload.get("worker_boot_epoch").and_then(Value::as_u64) != Some(worker_boot_epoch)
        || payload.get("command_sequence").and_then(Value::as_u64) != Some(command_sequence)
        || payload.get("request_digest").and_then(Value::as_str) != Some(request_digest)
    {
        bail!("authoritative command batch identity is contradictory");
    }
    if payload.get("operation_id").and_then(Value::as_str) != Some(operation_id.as_str())
        || payload.get("schema").and_then(Value::as_u64) != Some(1)
        || payload.get("origin").and_then(Value::as_str) != Some("daemon_observed_io")
    {
        bail!("authoritative command batch identity is contradictory");
    }
    let response_digest = payload
        .get("response_digest")
        .and_then(Value::as_str)
        .filter(|digest| lillux::valid_hash(digest))
        .ok_or_else(|| anyhow!("authoritative command batch has no response digest"))?;
    let succeeded = payload
        .get("succeeded")
        .and_then(Value::as_bool)
        .ok_or_else(|| anyhow!("authoritative command batch has no outcome"))?;
    let batch = payload
        .get("canonical_batch")
        .cloned()
        .ok_or_else(|| anyhow!("authoritative command batch has no canonical body"))?;
    if !batch.get("events").is_some_and(Value::is_array)
        || !batch
            .get("session_observations")
            .is_some_and(Value::is_array)
    {
        bail!("authoritative command batch body is malformed");
    }
    validate_authoritative_state_transition_facts(
        state,
        session,
        worker_boot_epoch,
        &batch,
        json!({
            "kind":"command_response",
            "batch_operation_id":operation_id,
            "command_sequence":command_sequence,
            "request_digest":request_digest,
        }),
        Some((command_sequence, request_digest)),
    )?;
    Ok(Some((batch, response_digest.to_owned(), succeeded)))
}

fn hosted_turn_completion_payload(
    state: &AppState,
    session: &DedicatedSessionRecord,
    worker_boot_epoch: u64,
    turn_id: &str,
) -> Result<Option<(String, Value)>> {
    let operation_id = hosted_turn_completion_operation_id(session, worker_boot_epoch, turn_id)?;
    let fact = crate::authoritative_root_fact::lookup(
        state,
        &session.placement_thread_id,
        "hosted_session.turn_completed",
        &operation_id,
    )?;
    if fact.count > 1 {
        bail!("hosted turn completion identity is duplicated in the root chain");
    }
    let Some(payload) = fact.payload else {
        return Ok(None);
    };
    let completion_chain_seq = fact
        .first_chain_seq
        .ok_or_else(|| anyhow!("hosted turn completion has no root-chain coordinate"))?;
    let start = hosted_turn_start_authority(state, session, worker_boot_epoch, turn_id)?
        .ok_or_else(|| anyhow!("hosted turn completion has no matching accepted start"))?;
    validate_hosted_transition_source(
        session,
        worker_boot_epoch,
        payload.get("source").unwrap_or(&Value::Null),
    )?;
    let exact = payload.get("schema").and_then(Value::as_u64) == Some(1)
        && payload.get("operation_id").and_then(Value::as_str) == Some(operation_id.as_str())
        && payload.get("origin").and_then(Value::as_str)
            == Some("daemon_accepted_worker_observation")
        && payload.get("chain_root_id").and_then(Value::as_str)
            == Some(session.chain_root_id.as_str())
        && payload.get("placement_thread_id").and_then(Value::as_str)
            == Some(session.placement_thread_id.as_str())
        && payload.get("worker_boot_epoch").and_then(Value::as_u64) == Some(worker_boot_epoch)
        && payload.get("turn_id").and_then(Value::as_str) == Some(turn_id)
        && payload.get("start_operation_id").and_then(Value::as_str)
            == Some(start.operation_id.as_str())
        && payload.get("expected").and_then(Value::as_str) == Some("turn_running")
        && payload.get("next").and_then(Value::as_str) == Some("idle")
        && start.chain_seq < completion_chain_seq;
    if !exact {
        bail!("hosted turn completion identity is bound to contradictory root testimony");
    }
    Ok(Some((operation_id, payload)))
}

/// Project one exact placement-local command and the asynchronous turn, if
/// any, that its authoritative response started. SQLite selects the bounded
/// coordinate; immutable placement-thread facts grant all returned authority.
pub fn command_observation(
    state: &AppState,
    placement_thread_id: &str,
    command_sequence: u64,
) -> Result<Value> {
    let session = state
        .state_store
        .dedicated_session(placement_thread_id)?
        .ok_or_else(|| anyhow!("dedicated session is not admitted"))?;
    let record = state
        .state_store
        .dedicated_session_command(placement_thread_id, command_sequence)?
        .ok_or_else(|| anyhow!("dedicated session command does not exist"))?;
    if record.placement_thread_id != session.placement_thread_id
        || record.command_sequence != command_sequence
    {
        bail!("dedicated command projection contradicts its requested coordinate");
    }
    let committed = command_fact_payload(
        state,
        &session,
        "hosted_command.committed",
        record.command_sequence,
        &record.request_digest,
        record.worker_boot_epoch,
    )?
    .ok_or_else(|| anyhow!("dedicated command has no authoritative committed fact"))?;
    if !committed_command_fact_exists(state, &session, &record)? {
        bail!("dedicated command committed fact is not authoritative");
    }
    if !matches!(record.state.as_str(), "completed" | "failed") {
        bail!("dedicated command is not authoritatively settled");
    }
    if !authoritative_settled_command_replay(state, &session, &record)? {
        bail!("settled command projection has no exact authoritative root testimony");
    }
    let route_id = committed.get("route_id").cloned().unwrap_or(Value::Null);
    let mut result = json!({
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "admitted_capsule_hash":session.admitted_capsule_hash,
        "worker_boot_epoch":record.worker_boot_epoch,
        "command_sequence":record.command_sequence,
        "command_kind":record.command_kind,
        "idempotency_key":record.idempotency_key,
        "route_id":route_id,
        "request_digest":record.request_digest,
        "command_state":record.state,
        "operation":Value::Null,
    });
    if record.state != "completed" {
        return Ok(result);
    }
    let Some((batch, response_digest, _)) = find_authoritative_command_observation_batch(
        state,
        &session,
        record.worker_boot_epoch,
        record.command_sequence,
        &record.request_digest,
    )?
    else {
        bail!("completed command has no authoritative observation batch");
    };
    result["response_digest"] = Value::String(response_digest);
    let mut turn_ids = Vec::new();
    for value in batch
        .get("session_observations")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("authoritative command observation batch is malformed"))?
    {
        if let WorkerObservation::State {
            expected,
            next,
            turn_id,
            completed_turn_id,
        } = serde_json::from_value(value.clone())?
            && expected == "idle"
            && next == "turn_running"
            && completed_turn_id.is_none()
        {
            let turn_id =
                turn_id.ok_or_else(|| anyhow!("authoritative turn start has no turn id"))?;
            validate_hosted_turn_id("authoritative turn-start id", &turn_id)?;
            turn_ids.push(turn_id);
        }
    }
    if turn_ids.len() > 1 {
        bail!("one hosted command started more than one turn");
    }
    let Some(turn_id) = turn_ids.pop() else {
        return Ok(result);
    };
    let start =
        hosted_turn_start_authority(state, &session, record.worker_boot_epoch, &turn_id)?
            .ok_or_else(|| anyhow!("command-started turn has no exact authoritative start fact"))?;
    if start.command_sequence != Some(record.command_sequence)
        || start.request_digest.as_deref() != Some(record.request_digest.as_str())
    {
        bail!("hosted turn start is bound to another command coordinate");
    }
    let completion =
        hosted_turn_completion_payload(state, &session, record.worker_boot_epoch, &turn_id)?;
    let (state_name, completion_operation_id, completion_source) = match completion {
        Some((operation_id, payload)) => (
            "completed",
            Some(operation_id),
            payload.get("source").cloned().unwrap_or(Value::Null),
        ),
        None => ("running", None, Value::Null),
    };
    result["operation"] = json!({
        "kind":"turn",
        "id":turn_id,
        "state":state_name,
        "start_operation_id":start.operation_id,
        "completion_operation_id":completion_operation_id.clone(),
        "completion_source":completion_source,
    });
    if let Some(completion_operation_id) = completion_operation_id {
        let upstream_session_id = session.remote_thread_id.as_deref().ok_or_else(|| {
            anyhow!("completed command-started turn has no retained upstream session")
        })?;
        let child_executions =
            workload_child_execution_facts(state, &session, upstream_session_id, &turn_id)?;
        result["completion_fence"] = serde_json::to_value(HostedCommandCompletionFence {
            placement_thread_id: session.placement_thread_id,
            admitted_capsule_hash: session.admitted_capsule_hash,
            worker_boot_epoch: record.worker_boot_epoch,
            command_sequence: record.command_sequence,
            request_digest: record.request_digest,
            turn_id,
            completion_operation_id,
        })?;
        result["child_executions"] = child_executions;
    }
    Ok(result)
}

/// Project every retained workload-client child execution of one exact
/// structured-session turn from existing state: typed runtime action intents
/// joined to each child thread's authoritative terminal snapshot. This is an
/// observation read for the hosted operator, who cannot reach the generic
/// thread-children listing surface; it re-executes nothing and grants
/// nothing. A dispatch whose child snapshot contradicts the placement's
/// ownership fails closed instead of projecting mixed authority.
fn workload_child_execution_facts(
    state: &AppState,
    session: &DedicatedSessionRecord,
    upstream_session_id: &str,
    upstream_operation_id: &str,
) -> Result<Value> {
    let dispatches = state.state_store.workload_child_dispatches(
        &session.placement_thread_id,
        upstream_session_id,
        upstream_operation_id,
    )?;
    let owner = session.owner_principal.as_str();
    let mut children = Vec::with_capacity(dispatches.len());
    for dispatch in dispatches {
        // The intent's mode names where its child lives: an inline child is a
        // thread in the placement's chain with the placement as upstream, an
        // awaited or detached child is its own chain root.
        let child_chain_root_id = match dispatch.mode {
            crate::runtime_db::RuntimeActionMode::Inline => session.chain_root_id.as_str(),
            crate::runtime_db::RuntimeActionMode::AwaitedRoot
            | crate::runtime_db::RuntimeActionMode::Detached => dispatch.child_thread_id.as_str(),
        };
        let (child, _last_event, _chain_head_hash) = state
            .state_store
            .get_authoritative_thread_snapshot_with_last_event(
                child_chain_root_id,
                &dispatch.child_thread_id,
            )?
            .ok_or_else(|| {
                anyhow!(
                    "workload child dispatch `{}` has no authoritative snapshot",
                    dispatch.operation_id
                )
            })?;
        validate_workload_child_identity(
            owner,
            dispatch.mode,
            &session.placement_thread_id,
            &session.chain_root_id,
            &dispatch.child_thread_id,
            WorkloadChildPlacement {
                thread_id: &child.thread_id,
                chain_root_id: &child.chain_root_id,
                upstream_thread_id: child.upstream_thread_id.as_deref(),
                requested_by: child.requested_by.as_deref(),
            },
        )?;
        children.push(json!({
            "operation_id": dispatch.operation_id,
            "mode": dispatch.mode.as_str(),
            "child_thread_id": dispatch.child_thread_id,
            "created_at_ms": dispatch.created_at_ms,
            "invocation": dispatch.workload_invocation,
            "item_ref": child.item_ref,
            "status": child.status.as_str(),
            "outcome_code": child.outcome_code,
            "finished_at": child.finished_at,
            "error": child.error,
            "admitted_launch_capsule_hash": child.admitted_launch_capsule_hash,
            "result": child.result,
        }));
    }
    Ok(Value::Array(children))
}

/// A workload child must be the exact thread its intent dispatched, owned by
/// the placement owner, at the placement the intent's mode implies: an inline
/// child in the placement's chain with the placement thread as upstream, an
/// awaited or detached child as its own chain root.
/// The authoritative placement facts of one workload child thread.
struct WorkloadChildPlacement<'a> {
    thread_id: &'a str,
    chain_root_id: &'a str,
    upstream_thread_id: Option<&'a str>,
    requested_by: Option<&'a str>,
}

fn validate_workload_child_identity(
    owner: &str,
    mode: crate::runtime_db::RuntimeActionMode,
    placement_thread_id: &str,
    placement_chain_root_id: &str,
    dispatched_child_thread_id: &str,
    child: WorkloadChildPlacement<'_>,
) -> Result<()> {
    if child.thread_id != dispatched_child_thread_id || child.requested_by != Some(owner) {
        bail!("workload child dispatch contradicts its placement ownership");
    }
    let placed = match mode {
        crate::runtime_db::RuntimeActionMode::Inline => {
            child.chain_root_id == placement_chain_root_id
                && child.chain_root_id != child.thread_id
                && child.upstream_thread_id == Some(placement_thread_id)
        }
        crate::runtime_db::RuntimeActionMode::AwaitedRoot
        | crate::runtime_db::RuntimeActionMode::Detached => {
            child.chain_root_id == dispatched_child_thread_id
        }
    };
    if !placed {
        bail!("workload child dispatch contradicts its placement ownership");
    }
    Ok(())
}

fn bounded_attempt_key(
    placement_thread_id: &str,
    idempotency_key: &str,
) -> Result<Option<(&'static str, u32)>> {
    let prefix = format!("bounded:{placement_thread_id}:");
    let Some(remainder) = idempotency_key.strip_prefix(&prefix) else {
        if idempotency_key.starts_with("bounded:") {
            bail!("bounded command key names another placement");
        }
        return Ok(None);
    };
    for step in ["session-start", "turn-start"] {
        let attempt_prefix = format!("{step}:attempt:");
        let Some(raw_attempt) = remainder.strip_prefix(&attempt_prefix) else {
            continue;
        };
        let attempt = raw_attempt
            .parse::<u32>()
            .context("parse bounded command attempt")?;
        if !(1..=8).contains(&attempt) || raw_attempt != attempt.to_string() {
            bail!("bounded command attempt is not canonical");
        }
        return Ok(Some((step, attempt)));
    }
    bail!("bounded command key has an unknown step")
}

fn bounded_command_contact(
    state: &AppState,
    session: &DedicatedSessionRecord,
    record: &crate::runtime_db::DedicatedSessionCommandRecord,
) -> Result<&'static str> {
    if record.command_kind != "route" || !committed_command_fact_exists(state, session, record)? {
        bail!("bounded command has no exact committed route testimony");
    }
    let contacting = command_fact_exists(
        state,
        session,
        "hosted_command.contacting",
        record.command_sequence,
        &record.request_digest,
        record.worker_boot_epoch,
    )?;
    match record.state.as_str() {
        "completed" => {
            if !contacting || !authoritative_settled_command_replay(state, session, record)? {
                bail!("completed bounded command has no exact contact settlement");
            }
            Ok("contacted_settled")
        }
        "failed"
            if record.result.as_ref().is_some_and(|result| {
                result.as_object().is_some_and(|object| {
                    object.len() == 2
                        && object.get("error").and_then(Value::as_str)
                            == Some("worker epoch ended before contact")
                        && object.get("retryable_uncontacted").and_then(Value::as_bool)
                            == Some(true)
                })
            }) =>
        {
            if contacting || !authoritative_settled_command_replay(state, session, record)? {
                bail!("uncontacted bounded command has contradictory contact testimony");
            }
            Ok("verified_uncontacted")
        }
        "failed"
            if record.result.as_ref().is_some_and(|result| {
                result.get("error").and_then(Value::as_str) == Some("budget_exhausted")
                    && result.get("retryable_uncontacted").and_then(Value::as_bool) == Some(false)
            }) =>
        {
            if contacting || !authoritative_settled_command_replay(state, session, record)? {
                bail!("budget-exhausted command has contradictory contact testimony");
            }
            Ok("budget_exhausted_uncontacted")
        }
        "failed" => {
            if !contacting || !authoritative_settled_command_replay(state, session, record)? {
                bail!("failed bounded command has no exact contact settlement");
            }
            Ok("contacted_failed")
        }
        "committed" if !contacting => Ok("reserved_uncontacted"),
        "committed" | "dispatched" | "outcome_unknown" if contacting => Ok("outcome_unknown"),
        _ => bail!("bounded command has a contradictory durable contact state"),
    }
}

fn validate_next_bounded_attempt(
    continuation: bool,
    step: &str,
    attempt: u32,
    command_sequence: Option<u64>,
    session_attempts: &mut Vec<(
        u32,
        crate::runtime_db::DedicatedSessionCommandRecord,
        &'static str,
    )>,
    turn_attempts: &mut Vec<(
        u32,
        crate::runtime_db::DedicatedSessionCommandRecord,
        &'static str,
    )>,
) -> Result<()> {
    let (_, session_settled, session_contact) = canonical_bounded_attempts(session_attempts)?;
    let (_, _, turn_contact) = canonical_bounded_attempts(turn_attempts)?;
    if let Some(sequence) = command_sequence
        && session_attempts
            .iter()
            .chain(turn_attempts.iter())
            .any(|(_, record, _)| record.command_sequence >= sequence)
    {
        bail!("bounded command reservation does not follow its predecessor ledger");
    }
    let (prior_count, prior_contact) = match step {
        "session-start" => {
            if !turn_attempts.is_empty() {
                bail!("bounded session start cannot follow a turn attempt");
            }
            (session_attempts.len(), session_contact)
        }
        "turn-start" if continuation => {
            // A continuation resumes an existing upstream session and never
            // starts one, so its ledger holds no session-start attempt.
            if !session_attempts.is_empty() {
                bail!("bounded continuation cannot carry a session-start attempt");
            }
            (turn_attempts.len(), turn_contact)
        }
        "turn-start" => {
            let (_, session_sequence) = session_settled
                .ok_or_else(|| anyhow!("bounded turn requires an exactly settled session start"))?;
            if turn_attempts
                .iter()
                .any(|(_, record, _)| record.command_sequence <= session_sequence)
            {
                bail!("bounded turn attempts precede their settled session start");
            }
            (turn_attempts.len(), turn_contact)
        }
        _ => bail!("bounded command has an unknown step"),
    };
    if attempt != u32::try_from(prior_count + 1)? {
        bail!("bounded command attempt does not immediately follow its predecessor ledger");
    }
    if prior_count > 0 && prior_contact != Some("verified_uncontacted") {
        bail!("bounded command retry requires exact verified-uncontacted predecessor testimony");
    }
    Ok(())
}

fn canonical_bounded_attempts(
    attempts: &mut Vec<(
        u32,
        crate::runtime_db::DedicatedSessionCommandRecord,
        &'static str,
    )>,
) -> Result<(Vec<Value>, Option<(u32, u64)>, Option<&'static str>)> {
    attempts.sort_by_key(|(attempt, _, _)| *attempt);
    let mut projected = Vec::with_capacity(attempts.len());
    let mut settled = None;
    let mut last_contact = None;
    let mut last_sequence = 0;
    for (index, (attempt, record, contact)) in attempts.iter().enumerate() {
        let expected_attempt = u32::try_from(index + 1)?;
        if *attempt != expected_attempt || record.command_sequence <= last_sequence {
            bail!("bounded command attempts are not a contiguous ordered ledger");
        }
        if settled.is_some() {
            bail!("bounded command ledger continued after a settled attempt");
        }
        if index + 1 < attempts.len() && *contact != "verified_uncontacted" {
            bail!("bounded command advanced without verified-uncontacted testimony");
        }
        if record.state == "completed" {
            settled = Some((*attempt, record.command_sequence));
        }
        last_sequence = record.command_sequence;
        last_contact = Some(*contact);
        projected.push(json!({
            "attempt":attempt,
            "command_sequence":record.command_sequence,
            "idempotency_key":record.idempotency_key,
            "worker_boot_epoch":record.worker_boot_epoch,
            "request_digest":record.request_digest,
            "state":record.state,
            "contact":contact,
        }));
    }
    Ok((projected, settled, last_contact))
}

fn bounded_duration_authority_reached(
    state: &AppState,
    session: &DedicatedSessionRecord,
) -> Result<bool> {
    let launch = state
        .state_store
        .admitted_launch_capsule(&session.placement_thread_id)?
        .ok_or_else(|| anyhow!("bounded worker admitted launch capsule disappeared"))?;
    let session_deadline = bounded_session_deadline(
        admitted_worker_execution_config(&launch)?,
        session.created_at_ms,
        session_lifetime_ceiling(state, session)?,
    )?
    .ok_or_else(|| anyhow!("retained worker session was not admitted as a bounded turn"))?;
    let now_ms = lillux::time::timestamp_millis();
    if now_ms >= session_deadline {
        return Ok(true);
    }
    let Some(scope) = launch.accounting_scope.as_ref() else {
        return Ok(false);
    };
    let accounting = state
        .accounting
        .as_ref()
        .ok_or_else(|| anyhow!("bounded worker accounting scope has no live ledger"))?;
    let budget = accounting
        .execution_resource_budget_snapshot(&scope.execution_budget_id)?
        .ok_or_else(|| anyhow!("bounded worker lost its aggregate budget authority"))?;
    // The session ends with the thread that placed it, which leaves its
    // ancestors the hold-back sealed at that thread's launch.
    let hold_back_ms = state
        .state_store
        .get_launch_metadata(&session.placement_thread_id)?
        .and_then(|metadata| metadata.deadline_hold_back_ms)
        .unwrap_or(0);
    Ok(
        crate::run_deadline::effective_end_at_ms(budget.deadline_at_ms, hold_back_ms).is_some_and(
            |deadline| {
                let terminalization_boundary = deadline
                    .checked_sub(DEDICATED_SESSION_AGGREGATE_TERMINALIZATION_RESERVE_MS)
                    .unwrap_or(i64::MIN);
                now_ms >= terminalization_boundary
            },
        ),
    )
}

fn validate_hosted_approval_fence(
    state: &AppState,
    session: &DedicatedSessionRecord,
    outcome: &DedicatedSessionBoundedOutcome,
    fence: &HostedApprovalFence,
) -> Result<()> {
    if fence.chain_root_id != session.chain_root_id
        || fence.placement_thread_id != session.placement_thread_id
        || fence.admitted_capsule_hash != session.admitted_capsule_hash
        || fence.worker_boot_epoch == 0
        || !lillux::valid_hash(&fence.admitted_capsule_hash)
        || !lillux::valid_hash(&fence.approval_id)
        || !lillux::valid_hash(&fence.request_digest)
        || !lillux::valid_hash(&fence.approval_operation_id)
    {
        bail!("bounded approval fence differs from its hosted placement");
    }
    validate_hosted_turn_id("bounded approval turn id", &fence.turn_id)?;
    let record = state
        .state_store
        .dedicated_session_approval(&fence.placement_thread_id, &fence.approval_id)?
        .ok_or_else(|| anyhow!("bounded approval fence has no durable approval projection"))?;
    let require_pending = match record.state.as_str() {
        "pending" => true,
        "stale_epoch" if session.bounded_outcome.as_ref() == Some(outcome) => false,
        _ => bail!("bounded approval fence is not unresolved at its terminal boundary"),
    };
    let projected = approval_fence_from_record(state, session, &record, require_pending)?;
    if projected != *fence {
        bail!("bounded approval fence names another durable approval request");
    }
    Ok(())
}

fn validate_bounded_budget_outcome_authority(
    state: &AppState,
    session: &DedicatedSessionRecord,
    outcome: &DedicatedSessionBoundedOutcome,
) -> Result<()> {
    if outcome.kind == DedicatedSessionBoundedOutcomeKind::ApprovalRequired {
        if outcome.dimension.is_some() {
            bail!("bounded approval outcome cannot carry a budget dimension");
        }
        let fence = outcome
            .approval
            .as_ref()
            .ok_or_else(|| anyhow!("bounded approval outcome has no exact approval fence"))?;
        return validate_hosted_approval_fence(state, session, outcome, fence);
    }
    if outcome.approval.is_some() {
        bail!("only bounded approval-required may carry an approval fence");
    }
    if outcome.kind != DedicatedSessionBoundedOutcomeKind::BudgetExhausted {
        if outcome.dimension.is_some() {
            bail!("only bounded budget exhaustion may carry a dimension");
        }
        return Ok(());
    }
    match outcome.dimension {
        Some(ryeos_runtime::callback::DedicatedSessionBoundedBudgetDimension::Duration) => {
            if !bounded_duration_authority_reached(state, session)? {
                bail!("bounded duration exhaustion has no reached durable deadline");
            }
        }
        Some(ryeos_runtime::callback::DedicatedSessionBoundedBudgetDimension::ProviderContacts) => {
            let mut proved = false;
            for record in state
                .state_store
                .dedicated_session_commands(&session.placement_thread_id)?
            {
                if bounded_attempt_key(&session.placement_thread_id, &record.idempotency_key)?
                    .is_some_and(|(step, _)| step == "turn-start")
                    && bounded_command_contact(state, session, &record)?
                        == "budget_exhausted_uncontacted"
                    && record.result.as_ref().is_some_and(|result| {
                        result.get("budget_dimension").and_then(Value::as_str)
                            == Some("provider_contacts")
                            && result.get("budget_reason").and_then(Value::as_str)
                                == Some("aggregate_provider_contacts_exhausted")
                    })
                {
                    proved = true;
                }
            }
            if !proved {
                bail!("bounded provider-contact exhaustion has no exact uncontacted budget fact");
            }
        }
        Some(ryeos_runtime::callback::DedicatedSessionBoundedBudgetDimension::WorkerExecutions) => {
            bail!("worker-execution exhaustion is valid only before session admission")
        }
        None => bail!("bounded budget exhaustion requires its exact dimension"),
    }
    Ok(())
}

fn candidate_publication_error(
    error: impl std::fmt::Display,
) -> crate::handler_error::HandlerError {
    crate::handler_error::HandlerError::Internal(error.to_string())
}

#[derive(serde::Deserialize)]
pub struct CandidatePublicationAuthority {
    pub source_candidate_snapshot_hash: String,
    pub candidate_snapshot_hash: String,
    pub candidate_validation_hash: String,
    #[serde(rename = "expected_previous_hash")]
    pub base_snapshot_hash: String,
    pub principal_key: String,
    pub project_hash: String,
    pub candidate_evaluation_hash: String,
}

pub fn candidate_publication_operation_id(
    publication_root_id: &str,
    session: &crate::state_store::DedicatedSessionRecord,
    authority: &CandidatePublicationAuthority,
) -> Result<String, crate::handler_error::HandlerError> {
    ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.hosted_candidate_publication_operation.v2",
        "publication_root_id":publication_root_id,
        "source_chain_root_id":session.chain_root_id,
        "source_placement_thread_id":session.placement_thread_id,
        "source_candidate_snapshot_hash":authority.source_candidate_snapshot_hash,
        "candidate_snapshot_hash":authority.candidate_snapshot_hash,
        "expected_previous_hash":authority.base_snapshot_hash,
        "candidate_validation_hash":authority.candidate_validation_hash,
        "candidate_evaluation_hash":authority.candidate_evaluation_hash,
        "principal_key":authority.principal_key,
        "project_hash":authority.project_hash,
    }))
    .map_err(candidate_publication_error)
}

pub fn candidate_publication_reservation_payload(
    session: &crate::state_store::DedicatedSessionRecord,
    authority: &CandidatePublicationAuthority,
    publication_root_id: &str,
) -> Value {
    json!({
        "schema":2,
        "origin":"owner_authorized",
        "owner_principal":session.owner_principal,
        "publication_root_id":publication_root_id,
        "source_chain_root_id":session.chain_root_id,
        "source_placement_thread_id":session.placement_thread_id,
        "source_candidate_snapshot_hash":authority.source_candidate_snapshot_hash,
        "candidate_snapshot_hash":authority.candidate_snapshot_hash,
        "expected_previous_hash":authority.base_snapshot_hash,
        "candidate_validation_hash":authority.candidate_validation_hash,
        "candidate_evaluation_hash":authority.candidate_evaluation_hash,
        "principal_key":authority.principal_key,
        "project_hash":authority.project_hash,
    })
}

pub fn candidate_publication_result_payload(
    session: &crate::state_store::DedicatedSessionRecord,
    authority: &CandidatePublicationAuthority,
    publication_root_id: &str,
    operation_id: &str,
    outcome: &str,
    recovered_after_head_contact: bool,
) -> Value {
    json!({
        "schema":2,
        "origin":"project_head_cas_observed",
        "owner_principal":session.owner_principal,
        "publication_root_id":publication_root_id,
        "source_chain_root_id":session.chain_root_id,
        "source_placement_thread_id":session.placement_thread_id,
        "source_candidate_snapshot_hash":authority.source_candidate_snapshot_hash,
        "candidate_snapshot_hash":authority.candidate_snapshot_hash,
        "expected_previous_hash":authority.base_snapshot_hash,
        "candidate_validation_hash":authority.candidate_validation_hash,
        "candidate_evaluation_hash":authority.candidate_evaluation_hash,
        "principal_key":authority.principal_key,
        "project_hash":authority.project_hash,
        "reservation_operation_id":operation_id,
        "outcome":outcome,
        "recovered_after_head_contact":recovered_after_head_contact,
    })
}

/// Rooted fact for a publication whose admitted base HEAD was superseded:
/// the project HEAD moved to `observed_head` (none when the project has no
/// HEAD), so the candidate can never publish against its admitted base. The
/// candidate stays retained as evidence and the session settles terminal.
pub const CANDIDATE_PUBLICATION_SUPERSEDED_EVENT: &str = "hosted_candidate.publication_superseded";

pub fn candidate_publication_superseded_payload(
    session: &crate::state_store::DedicatedSessionRecord,
    authority: &CandidatePublicationAuthority,
    publication_root_id: &str,
    operation_id: &str,
    observed_head: Option<&str>,
) -> Value {
    let mut payload = candidate_publication_result_payload(
        session,
        authority,
        publication_root_id,
        operation_id,
        "base_superseded",
        false,
    );
    let object = payload
        .as_object_mut()
        .expect("candidate publication result is an object");
    object.insert("reason".into(), Value::String("head_moved".into()));
    object.insert(
        "observed_head".into(),
        observed_head.map_or(Value::Null, |head| Value::String(head.to_owned())),
    );
    payload
}

/// The rooted superseded fact of this publication operation, if any, as the
/// HEAD it observed. `Some(None)` means the project had no HEAD.
pub fn verify_candidate_publication_superseded(
    state: &AppState,
    session: &crate::state_store::DedicatedSessionRecord,
    authority: &CandidatePublicationAuthority,
    publication_root_id: &str,
    operation_id: &str,
) -> Result<Option<Option<String>>, crate::handler_error::HandlerError> {
    let fact = crate::authoritative_root_fact::lookup(
        state,
        publication_root_id,
        CANDIDATE_PUBLICATION_SUPERSEDED_EVENT,
        operation_id,
    )
    .map_err(candidate_publication_error)?;
    if fact.count == 0 {
        return Ok(None);
    }
    let contradiction = || {
        candidate_publication_error(
            "candidate publication superseded fact contradicts its reservation",
        )
    };
    let payload = match (fact.count, fact.payload) {
        (1, Some(payload)) => payload,
        _ => return Err(contradiction()),
    };
    let observed_head = match payload.get("observed_head") {
        Some(Value::Null) => None,
        Some(Value::String(head)) if lillux::valid_hash(head) => Some(head.clone()),
        _ => return Err(contradiction()),
    };
    let mut expected = candidate_publication_superseded_payload(
        session,
        authority,
        publication_root_id,
        operation_id,
        observed_head.as_deref(),
    );
    expected
        .as_object_mut()
        .expect("candidate publication result is an object")
        .insert(
            "operation_id".into(),
            Value::String(operation_id.to_owned()),
        );
    if payload != expected {
        return Err(contradiction());
    }
    Ok(Some(observed_head))
}

pub fn verify_candidate_publication_reservation(
    state: &AppState,
    session: &crate::state_store::DedicatedSessionRecord,
    authority: &CandidatePublicationAuthority,
    publication_root_id: &str,
    operation_id: &str,
) -> Result<(), crate::handler_error::HandlerError> {
    let expected_operation_id =
        candidate_publication_operation_id(publication_root_id, session, authority)?;
    if operation_id != expected_operation_id {
        return Err(candidate_publication_error(
            "candidate publication projection names a contradictory operation",
        ));
    }
    let publication = state
        .state_store
        .get_thread(publication_root_id)
        .map_err(candidate_publication_error)?
        .ok_or_else(|| {
            candidate_publication_error("candidate publication operation root disappeared")
        })?;
    let (source, _, _) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &session.chain_root_id,
            &session.placement_thread_id,
        )
        .map_err(candidate_publication_error)?
        .ok_or_else(|| candidate_publication_error("candidate source root disappeared"))?;
    if publication.thread_id != publication_root_id
        || publication.chain_root_id != publication_root_id
        || publication_root_id == session.chain_root_id
        || publication.item_ref != "service:worker-executions/publish"
        || publication.requested_by.as_deref() != Some(session.owner_principal.as_str())
        || publication.current_site_id != source.current_site_id
        || publication.origin_site_id != source.origin_site_id
    {
        return Err(candidate_publication_error(
            "candidate publication operation root has contradictory authority",
        ));
    }
    let mut expected =
        candidate_publication_reservation_payload(session, authority, publication_root_id);
    expected
        .as_object_mut()
        .expect("candidate publication reservation is an object")
        .insert(
            "operation_id".into(),
            Value::String(operation_id.to_owned()),
        );
    let fact = crate::authoritative_root_fact::lookup(
        state,
        publication_root_id,
        "hosted_candidate.publication_reserved",
        operation_id,
    )
    .map_err(candidate_publication_error)?;
    if fact.count != 1 || fact.payload.as_ref() != Some(&expected) {
        return Err(candidate_publication_error(
            "candidate publication projection has no exact append-only reservation",
        ));
    }
    Ok(())
}

pub fn verify_candidate_publication_result(
    state: &AppState,
    session: &crate::state_store::DedicatedSessionRecord,
    authority: &CandidatePublicationAuthority,
    publication_root_id: &str,
    operation_id: &str,
    event_type: &str,
    outcome: &str,
) -> Result<bool, crate::handler_error::HandlerError> {
    let fact = crate::authoritative_root_fact::lookup(
        state,
        publication_root_id,
        event_type,
        operation_id,
    )
    .map_err(candidate_publication_error)?;
    if fact.count == 0 {
        return Ok(false);
    }
    let mut expected_live = candidate_publication_result_payload(
        session,
        authority,
        publication_root_id,
        operation_id,
        outcome,
        false,
    );
    expected_live
        .as_object_mut()
        .expect("candidate publication result is an object")
        .insert(
            "operation_id".into(),
            Value::String(operation_id.to_owned()),
        );
    let mut expected_recovered = candidate_publication_result_payload(
        session,
        authority,
        publication_root_id,
        operation_id,
        outcome,
        true,
    );
    expected_recovered
        .as_object_mut()
        .expect("candidate publication result is an object")
        .insert(
            "operation_id".into(),
            Value::String(operation_id.to_owned()),
        );
    if fact.count != 1
        || !matches!(fact.payload.as_ref(), Some(payload) if payload == &expected_live || payload == &expected_recovered)
    {
        return Err(candidate_publication_error(
            "candidate publication result fact contradicts its reservation",
        ));
    }
    Ok(true)
}

fn terminal_candidate_publication_outcome(
    session: &DedicatedSessionRecord,
    source_candidate_snapshot_hash: &str,
    authority: &CandidatePublicationAuthority,
) -> Result<&'static str> {
    let evaluation = session
        .candidate_evaluation
        .as_ref()
        .ok_or_else(|| anyhow!("terminal candidate publication has no accepted evaluation"))?;
    if session.state != "terminal"
        || session.terminal_reason.as_deref() != Some("completed")
        || session.candidate_snapshot_hash.as_deref() != Some(source_candidate_snapshot_hash)
        || authority.source_candidate_snapshot_hash != source_candidate_snapshot_hash
        || session.candidate_evaluation_hash.as_deref()
            != Some(authority.candidate_evaluation_hash.as_str())
        || ryeos_state::objects::canonical_value_digest(evaluation)?
            != authority.candidate_evaluation_hash
        || evaluation
            .pointer("/result/accepted")
            .and_then(Value::as_bool)
            != Some(true)
        || evaluation
            .pointer("/candidate/candidate_snapshot_hash")
            .and_then(Value::as_str)
            != Some(authority.candidate_snapshot_hash.as_str())
        || evaluation
            .pointer("/candidate/candidate_validation_hash")
            .and_then(Value::as_str)
            != Some(authority.candidate_validation_hash.as_str())
        || evaluation
            .pointer("/candidate/base_snapshot_hash")
            .and_then(Value::as_str)
            != Some(authority.base_snapshot_hash.as_str())
        || [
            &authority.source_candidate_snapshot_hash,
            &authority.candidate_snapshot_hash,
            &authority.candidate_validation_hash,
            &authority.candidate_evaluation_hash,
            &authority.base_snapshot_hash,
        ]
        .into_iter()
        .any(|hash| !lillux::valid_hash(hash))
    {
        bail!("terminal candidate publication contradicts its source or accepted target");
    }
    let published = format!("published:{}", authority.candidate_snapshot_hash);
    let unknown = format!("publication_unknown:{}", authority.candidate_snapshot_hash);
    let superseded = format!("base_superseded:{}", authority.candidate_snapshot_hash);
    match session.publication_result.as_deref() {
        Some(result) if result == published => Ok("published"),
        Some(result) if result == unknown => Ok("unknown"),
        Some(result) if result == superseded => Ok("base_superseded"),
        _ => bail!("terminal candidate publication result names another target or outcome"),
    }
}

/// Verify a settled worker disposition without treating its retained C as the
/// publication target D. The exact publication root's reservation and unique
/// result are commit authority, including after a later unrelated HEAD move.
pub fn verify_terminal_candidate_publication(
    state: &AppState,
    session: &DedicatedSessionRecord,
    source_candidate_snapshot_hash: &str,
) -> Result<()> {
    let root_id = session
        .candidate_disposition_root_id
        .as_deref()
        .ok_or_else(|| anyhow!("terminal candidate publication has no reserved root"))?;
    let operation_id = session
        .candidate_disposition_operation_id
        .as_deref()
        .ok_or_else(|| anyhow!("terminal candidate publication has no reserved operation"))?;
    let reservation = crate::authoritative_root_fact::lookup(
        state,
        root_id,
        "hosted_candidate.publication_reserved",
        operation_id,
    )?;
    if reservation.count != 1 {
        bail!("terminal candidate publication has no unique rooted reservation");
    }
    let authority: CandidatePublicationAuthority = serde_json::from_value(
        reservation
            .payload
            .ok_or_else(|| anyhow!("publication reservation payload is absent"))?,
    )?;
    let outcome = terminal_candidate_publication_outcome(
        session,
        source_candidate_snapshot_hash,
        &authority,
    )?;
    verify_candidate_publication_reservation(state, session, &authority, root_id, operation_id)?;
    let (source, _, _) = state
        .state_store
        .get_authoritative_thread_snapshot_with_last_event(
            &session.chain_root_id,
            &session.placement_thread_id,
        )?
        .ok_or_else(|| anyhow!("candidate source root disappeared"))?;
    if !matches!(
        &source.project_authority,
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration { base_snapshot_hash, .. }
            if base_snapshot_hash == &authority.base_snapshot_hash
    ) {
        bail!("terminal candidate publication changed its admitted base");
    }
    let mut rooted_outcome = None;
    for (event_type, fact_outcome) in [
        ("hosted_candidate.published", "published"),
        ("hosted_candidate.publication_not_applied", "not_applied"),
        ("hosted_candidate.publication_unknown", "unknown"),
    ] {
        if verify_candidate_publication_result(
            state,
            session,
            &authority,
            root_id,
            operation_id,
            event_type,
            fact_outcome,
        )? && rooted_outcome.replace(fact_outcome).is_some()
        {
            bail!("terminal candidate publication has contradictory result facts");
        }
    }
    if verify_candidate_publication_superseded(state, session, &authority, root_id, operation_id)?
        .is_some()
        && rooted_outcome.replace("base_superseded").is_some()
    {
        bail!("terminal candidate publication has contradictory result facts");
    }
    if rooted_outcome != Some(outcome) {
        bail!("terminal candidate publication has no exact rooted result");
    }
    Ok(())
}

/// The closed classification a following parent branches on. It is derived
/// only from the durable bounded outcome and the lifecycle terminal reason:
/// `completed`, `deadline` (budget exhausted on the duration dimension),
/// `budget` (any other budget dimension), `approval_required`,
/// `outcome_unknown`, `worker_failure`, `cancelled` (no bounded outcome, the
/// session was cancelled) or `failed` (retry exhaustion without contact, or no
/// bounded outcome and any other terminal reason).
pub fn terminal_outcome_kind(
    terminal_reason: Option<&str>,
    outcome: Option<&DedicatedSessionBoundedOutcome>,
) -> &'static str {
    use ryeos_runtime::callback::DedicatedSessionBoundedBudgetDimension as Dimension;
    match outcome {
        Some(outcome) => match outcome.kind {
            DedicatedSessionBoundedOutcomeKind::Completed => "completed",
            DedicatedSessionBoundedOutcomeKind::BudgetExhausted => {
                if outcome.dimension == Some(Dimension::Duration) {
                    "deadline"
                } else {
                    "budget"
                }
            }
            DedicatedSessionBoundedOutcomeKind::ApprovalRequired => "approval_required",
            DedicatedSessionBoundedOutcomeKind::RetryableUncontactedExhausted => "failed",
            DedicatedSessionBoundedOutcomeKind::OutcomeUnknown => "outcome_unknown",
            DedicatedSessionBoundedOutcomeKind::WorkerFailure => "worker_failure",
        },
        None => match terminal_reason {
            Some("completed") => "completed",
            Some("cancelled") => "cancelled",
            _ => "failed",
        },
    }
}

/// The durable payload of the result-marked notification for the turn named by
/// the session's completion fence, read back from the retained observation
/// batch that carried the turn's completion. `Null` when the session has no
/// completion fence or the batch carried no result-marked event. Reading is
/// pure: it only follows the already-validated completion fact to its batch.
fn completion_worker_result(state: &AppState, session: &DedicatedSessionRecord) -> Result<Value> {
    let Some(fence) = session.completion_fence.as_ref() else {
        return Ok(Value::Null);
    };
    let Some((_, completion)) =
        hosted_turn_completion_payload(state, session, fence.worker_boot_epoch, &fence.turn_id)?
    else {
        return Ok(Value::Null);
    };
    let source = completion.get("source").unwrap_or(&Value::Null);
    let batch = match source.get("kind").and_then(Value::as_str) {
        Some("pushed_observation_batch") => {
            let digest = source.get("batch_digest").and_then(Value::as_str);
            let first = source.get("first_sequence").and_then(Value::as_u64);
            let through = source.get("through_sequence").and_then(Value::as_u64);
            match (digest, first, through) {
                (Some(digest), Some(first), Some(through)) => find_authoritative_batch(
                    state,
                    session,
                    fence.worker_boot_epoch,
                    digest,
                    first,
                    through,
                )?,
                _ => None,
            }
        }
        Some("command_response") => {
            let sequence = source.get("command_sequence").and_then(Value::as_u64);
            let digest = source.get("request_digest").and_then(Value::as_str);
            match (sequence, digest) {
                (Some(sequence), Some(digest)) => find_authoritative_command_observation_batch(
                    state,
                    session,
                    fence.worker_boot_epoch,
                    sequence,
                    digest,
                )?
                .map(|(batch, _, _)| batch),
                _ => None,
            }
        }
        _ => None,
    };
    Ok(batch
        .map(|batch| select_result_payload(&batch, &fence.turn_id))
        .unwrap_or(Value::Null))
}

/// One declaration of the result-marked notification in the admitted profile
/// (`result_cost` or `result_status`), or `Null` when the profile marks no
/// result or declares none. Runtime mapping applies it to the result payload
/// and assumes no payload shape of its own.
fn result_declaration(state: &AppState, capsule_hash: &str, field: &str) -> Result<Value> {
    let profile = admitted_structured_protocol(state, capsule_hash)?;
    Ok(profile
        .contract
        .get("notifications")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|rule| rule.get("result").and_then(Value::as_bool) == Some(true))
        .and_then(|rule| rule.get(field))
        .cloned()
        .unwrap_or(Value::Null))
}

/// Where the admitted profile says the result payload reports its usage.
fn result_cost_declaration(state: &AppState, capsule_hash: &str) -> Result<Value> {
    result_declaration(state, capsule_hash, "result_cost")
}

/// Which value of the result payload the admitted profile says reports a
/// failed workload turn: `{pointer, failure_values}` or `Null`.
fn result_status_declaration(state: &AppState, capsule_hash: &str) -> Result<Value> {
    result_declaration(state, capsule_hash, "result_status")
}

/// A turn that completed in the protocol sense (`completed`) but whose result
/// payload carries a declared failure value is a `worker_failure`. Any other
/// kind, an absent declaration, or a pointer that selects anything other than
/// a declared string leaves the kind unchanged.
fn apply_result_status(
    outcome_kind: &'static str,
    worker_result: &Value,
    declared: &Value,
) -> &'static str {
    if outcome_kind != "completed" {
        return outcome_kind;
    }
    let reported = declared
        .get("pointer")
        .and_then(Value::as_str)
        .and_then(|pointer| worker_result.pointer(pointer))
        .and_then(Value::as_str);
    let failed = match (
        reported,
        declared.get("failure_values").and_then(Value::as_array),
    ) {
        (Some(reported), Some(values)) => {
            values.iter().any(|value| value.as_str() == Some(reported))
        }
        _ => false,
    };
    if failed {
        "worker_failure"
    } else {
        outcome_kind
    }
}

/// Pick the result payload for `turn_id` from one canonical batch. One
/// result-marked event is that turn's result; when a batch carries several,
/// the payload's own `turn_id` must name the fence's turn.
fn select_result_payload(batch: &Value, turn_id: &str) -> Value {
    let marked: Vec<&Value> = batch
        .get("events")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|event| event.get("result").and_then(Value::as_bool) == Some(true))
        .filter_map(|event| event.get("payload"))
        .collect();
    match marked.as_slice() {
        [only] => (*only).clone(),
        many => many
            .iter()
            .find(|payload| payload.get("turn_id").and_then(Value::as_str) == Some(turn_id))
            .map_or(Value::Null, |payload| (*payload).clone()),
    }
}

/// Build the bounded worker's compact terminal evidence from its existing
/// durable authorities. The controller's process-local return value is never
/// retained as proof: command contact is revalidated against root facts, the
/// candidate base comes from the owned workspace, and accounting remains an
/// explicit unavailable value when this launch admitted no financial ledger.
/// The first command past a bounded session's completion fence that may have
/// contacted its provider: its command sequence and its contact class. A
/// command at or before the fence, or one proved uncontacted, is not one.
///
/// Admission refuses any new route to a session past its terminal before a
/// contacting fact can be written, so no real path leaves such a command; this
/// is the readiness check's defence in depth, and the rule is kept pure so
/// that it can be tested without a store.
fn first_contact_past_fence(
    fence_sequence: u64,
    commands: impl IntoIterator<Item = (u64, &'static str)>,
) -> Option<(u64, &'static str)> {
    commands.into_iter().find(|(sequence, contact)| {
        // The classes proved not to have contacted are listed; every other
        // class, including one added later, counts as contact, so the check
        // fails closed.
        *sequence > fence_sequence
            && !matches!(
                *contact,
                "verified_uncontacted" | "reserved_uncontacted" | "budget_exhausted_uncontacted"
            )
    })
}

/// The first route command past a bounded session's completion fence that may
/// have contacted its provider (see [`first_contact_past_fence`]).
pub fn bounded_contact_after_completion_fence(
    state: &AppState,
    session: &DedicatedSessionRecord,
) -> Result<Option<(u64, &'static str)>> {
    let Some(fence) = session.completion_fence.as_ref() else {
        return Ok(None);
    };
    let mut commands = Vec::new();
    for record in state
        .state_store
        .dedicated_session_commands(&session.placement_thread_id)?
    {
        if record.command_kind != "route" || record.command_sequence <= fence.command_sequence {
            continue;
        }
        commands.push((
            record.command_sequence,
            bounded_command_contact(state, session, &record)?,
        ));
    }
    Ok(first_contact_past_fence(fence.command_sequence, commands))
}

pub fn canonical_terminal_session_projection(
    state: &AppState,
    placement_thread_id: &str,
) -> Result<Value> {
    let session = state
        .state_store
        .dedicated_session(placement_thread_id)?
        .ok_or_else(|| anyhow!("dedicated session is not admitted"))?;
    if session.state != "terminal" {
        bail!("canonical terminal session projection requires terminal state");
    }
    let mut result = serde_json::to_value(&session)?;
    // Both sit beside, never inside, `bounded_execution`: the outcome
    // testimony digests only the bounded execution, so these presentation
    // fields cannot disturb it.
    let worker_result = completion_worker_result(state, &session)?;
    let worker_result_cost = result_cost_declaration(state, &session.admitted_capsule_hash)?;
    let worker_result_status = result_status_declaration(state, &session.admitted_capsule_hash)?;
    let outcome_kind = apply_result_status(
        terminal_outcome_kind(
            session.terminal_reason.as_deref(),
            session.bounded_outcome.as_ref(),
        ),
        &worker_result,
        &worker_result_status,
    );
    {
        let object = result
            .as_object_mut()
            .ok_or_else(|| anyhow!("dedicated session projection is not an object"))?;
        object.insert("worker_result".to_owned(), worker_result);
        object.insert("worker_result_cost".to_owned(), worker_result_cost);
        object.insert(
            "outcome_kind".to_owned(),
            Value::String(outcome_kind.to_owned()),
        );
    }
    if session.candidate_disposition
        != crate::runtime_db::DedicatedCandidateDisposition::RetainedForReview
    {
        return Ok(result);
    }
    let workspace = state
        .state_store
        .execution_workspace(&session.workspace_id)?
        .ok_or_else(|| anyhow!("bounded worker workspace disappeared"))?;
    if workspace.thread_id.as_deref() != Some(placement_thread_id) {
        bail!("bounded worker workspace belongs to another thread");
    }

    let mut session_attempts = Vec::new();
    let mut turn_attempts = Vec::new();
    for record in state
        .state_store
        .dedicated_session_commands(placement_thread_id)?
    {
        let Some((step, attempt)) =
            bounded_attempt_key(placement_thread_id, &record.idempotency_key)?
        else {
            if record.command_kind == "route" {
                bail!("bounded worker ledger contains a route outside its admitted steps");
            }
            continue;
        };
        let contact = bounded_command_contact(state, &session, &record)?;
        match step {
            "session-start" => session_attempts.push((attempt, record, contact)),
            "turn-start" => turn_attempts.push((attempt, record, contact)),
            _ => unreachable!("bounded attempt parser returns only admitted steps"),
        }
    }
    let (session_attempts, session_settled, session_contact) =
        canonical_bounded_attempts(&mut session_attempts)?;
    let (turn_attempts, turn_settled, turn_contact) =
        canonical_bounded_attempts(&mut turn_attempts)?;
    let launch_capsule = state
        .state_store
        .admitted_launch_capsule(placement_thread_id)?
        .ok_or_else(|| anyhow!("bounded worker admitted launch capsule disappeared"))?;
    let continuation =
        bounded_mode_is_continuation(admitted_worker_execution_config(&launch_capsule)?)?;
    if continuation && !session_attempts.is_empty() {
        bail!("bounded continuation carries a session-start attempt");
    }
    if !continuation && !turn_attempts.is_empty() && session_settled.is_none() {
        bail!("bounded turn was attempted before session start settled");
    }
    if let (Some((_, session_sequence)), Some((_, turn_sequence))) = (session_settled, turn_settled)
        && session_sequence >= turn_sequence
    {
        bail!("bounded step command order is contradictory");
    }
    if let Some(fence) = session.completion_fence.as_ref() {
        if turn_settled.map(|(_, sequence)| sequence) != Some(fence.command_sequence) {
            bail!("bounded completion fence names another turn attempt");
        }
    } else if session.terminal_reason.as_deref() == Some("completed") {
        bail!("completed bounded worker has no completion fence");
    }

    let contact_outcome = if session.completion_fence.is_some() {
        "turn_completed"
    } else if matches!(turn_contact, Some("outcome_unknown" | "contacted_failed")) {
        "turn_outcome_unknown"
    } else if turn_settled.is_some() {
        "turn_contacted_not_completed"
    } else if turn_contact == Some("budget_exhausted_uncontacted") {
        "turn_budget_exhausted"
    } else if turn_contact == Some("verified_uncontacted") {
        "turn_verified_uncontacted"
    } else if matches!(
        session_contact,
        Some("outcome_unknown" | "contacted_failed")
    ) {
        "session_outcome_unknown"
    } else if session_settled.is_some() {
        "turn_not_contacted"
    } else if session_contact == Some("verified_uncontacted") {
        "session_verified_uncontacted"
    } else {
        "no_command_contact"
    };
    let ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
        prepared_runtime_launch,
        ..
    } = &launch_capsule.execution_closure
    else {
        bail!("bounded worker does not have a managed runtime closure");
    };
    let admitted_mode = prepared_runtime_launch
        .get("runtime_data")
        .and_then(|value| value.get("worker_execution"))
        .and_then(|value| value.get("mode"))
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("bounded worker closure has no admitted mode"))?;
    if admitted_mode.get("kind").and_then(Value::as_str) != Some("bounded_turn") {
        bail!("retained worker session was not admitted as a bounded turn");
    }
    let max_uncontacted_attempts = admitted_mode
        .get("max_uncontacted_attempts")
        .and_then(Value::as_u64)
        .filter(|value| (1..=8).contains(value))
        .ok_or_else(|| anyhow!("bounded worker closure has no attempt ceiling"))?;
    let accounting_scope = serde_json::to_value(&launch_capsule.accounting_scope)?;
    let spend_authority = if launch_capsule.accounting_scope.is_some() {
        "unavailable"
    } else {
        "not_admitted"
    };
    let bounded_outcome = session
        .bounded_outcome
        .as_ref()
        .ok_or_else(|| anyhow!("terminal bounded worker has no durable bounded outcome"))?;
    validate_bounded_budget_outcome_authority(state, &session, bounded_outcome)?;
    let terminal_turn = turn_settled
        .map(|(_, command_sequence)| {
            match command_observation(state, placement_thread_id, command_sequence) {
                Ok(value) => value
                    .get("operation")
                    .cloned()
                    .ok_or_else(|| anyhow!("bounded turn command lost its operation coordinate")),
                Err(_)
                    if bounded_outcome.kind
                        == DedicatedSessionBoundedOutcomeKind::OutcomeUnknown =>
                {
                    Ok(Value::Null)
                }
                Err(error) => Err(error),
            }
        })
        .transpose()?;
    if (session.terminal_reason.as_deref() == Some("completed"))
        != (bounded_outcome.kind == DedicatedSessionBoundedOutcomeKind::Completed)
    {
        bail!("durable bounded outcome contradicts its lifecycle terminal reason");
    }
    let terminal_contact = turn_contact.or(session_contact);
    let exhausted_attempts = if turn_attempts.is_empty() {
        session_attempts.len()
    } else {
        turn_attempts.len()
    };
    match bounded_outcome.kind {
        DedicatedSessionBoundedOutcomeKind::Completed if session.completion_fence.is_none() => {
            bail!("completed bounded outcome has no exact completion fence")
        }
        DedicatedSessionBoundedOutcomeKind::RetryableUncontactedExhausted
            if terminal_contact != Some("verified_uncontacted")
                || u64::try_from(exhausted_attempts)? != max_uncontacted_attempts =>
        {
            bail!("bounded retry exhaustion is not proved by its admitted attempt ledger")
        }
        // A continuation whose predecessor conversation could not be resumed
        // fails before any turn is contacted, so its ledger holds no attempt
        // at all; that is the only worker failure without contact testimony.
        DedicatedSessionBoundedOutcomeKind::WorkerFailure
            if terminal_contact != Some("contacted_failed")
                && !(continuation && terminal_contact.is_none()) =>
        {
            bail!("bounded worker failure has no exact failed-contact testimony")
        }
        _ => {}
    }
    let profile_ref = launch_capsule
        .exact_program
        .get("item_ref")
        .and_then(Value::as_str)
        .filter(|value| value.starts_with("worker_execution:"))
        .ok_or_else(|| anyhow!("bounded launch exact program has no worker-execution profile"))?;
    let bounded_execution = json!({
        "schema":"ryeos.bounded_worker_execution.v1",
        "profile":{
            "item_ref":profile_ref,
            "exact_program_hash":launch_capsule.exact_program_hash,
            "max_uncontacted_attempts":max_uncontacted_attempts,
        },
        "session_start":{
            "attempts":session_attempts,
            "settled":session_settled.map(|(attempt, command_sequence)| json!({
                "attempt":attempt,
                "command_sequence":command_sequence,
            })),
        },
        "turn_start":{
            "attempts":turn_attempts,
            "settled":turn_settled.map(|(attempt, command_sequence)| json!({
                "attempt":attempt,
                "command_sequence":command_sequence,
            })),
            "turn":terminal_turn,
        },
        "contact_outcome":contact_outcome,
        "spend":{
            "authority":spend_authority,
            "accounting_scope":accounting_scope,
            "value":Value::Null,
        },
    });
    let terminal_command = bounded_execution["turn_start"]["attempts"]
        .as_array()
        .and_then(|values| values.last())
        .map(|value| json!({"step":"turn_start","coordinate":value}))
        .or_else(|| {
            bounded_execution["session_start"]["attempts"]
                .as_array()
                .and_then(|values| values.last())
                .map(|value| json!({"step":"session_start","coordinate":value}))
        });
    let testimony = json!({
        "schema":"ryeos.bounded_worker_outcome.v1",
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":session.placement_thread_id,
        "admitted_capsule_hash":session.admitted_capsule_hash,
        "profile":{
            "item_ref":profile_ref,
            "exact_program_hash":launch_capsule.exact_program_hash,
        },
        "workspace":{
            "workspace_id":session.workspace_id,
            "base_snapshot_hash":workspace.base_snapshot,
            "candidate_snapshot_hash":session.candidate_snapshot_hash,
        },
        "outcome":bounded_outcome,
        "terminal_reason":session.terminal_reason,
        "terminal_command":terminal_command,
        "completion_fence":session.completion_fence,
        "execution":bounded_execution,
    });
    let testimony_operation_id = ryeos_state::objects::canonical_value_digest(&testimony)?;
    crate::authoritative_root_fact::append_once(
        state,
        &session.placement_thread_id,
        "hosted_bounded_execution.terminal_outcome",
        &testimony_operation_id,
        testimony,
    )?;
    let object = result
        .as_object_mut()
        .ok_or_else(|| anyhow!("dedicated session projection is not an object"))?;
    object.insert(
        "base_snapshot_hash".to_owned(),
        Value::String(workspace.base_snapshot),
    );
    object.insert("bounded_execution".to_owned(), bounded_execution);
    object.insert(
        "bounded_outcome_testimony_operation_id".to_owned(),
        Value::String(testimony_operation_id),
    );
    Ok(result)
}

/// Retire one exact durable worker identity without treating registry absence
/// as process-death proof. Durable identity recovery is permitted only when
/// the registry owner is absent, never to overrule a current owner's pending
/// attachment or unproved reap obligation.
pub fn retire_worker_process(
    state: &AppState,
    placement_thread_id: &str,
    worker: &WorkerProcessRecord,
) -> Result<&'static str> {
    let registry_outcome = state
        .persistent_sessions
        .retire_exclusive(placement_thread_id)?;
    let terminal_was_observed =
        std::cell::Cell::new(registry_outcome == ExclusiveRetirementOutcome::Reaped);
    let prove_from_identity = || match execution_group_liveness(&worker.process_identity) {
        IdentityLiveness::DeadOrStale => true,
        IdentityLiveness::Alive => {
            let killed = kill_by_action(&worker.process_identity, ShutdownAction::Hard);
            let dead = killed.success
                && execution_group_liveness(&worker.process_identity)
                    == IdentityLiveness::DeadOrStale;
            terminal_was_observed.set(dead);
            dead
        }
        IdentityLiveness::Unavailable => false,
    };
    let outcome = resolve_worker_retirement(registry_outcome, prove_from_identity);
    if outcome == "reaped" {
        let proposed = if terminal_was_observed.get() {
            crate::runtime_db::ProcessResourceCleanupEvidence::capture(&worker.process_identity)?
        } else {
            crate::runtime_db::ProcessResourceCleanupEvidence::capture_unobserved_terminal(
                &worker.process_identity,
            )?
        };
        let evidence = state.state_store.prove_dedicated_resource_owner_cleanup(
            &worker.worker_instance_id,
            &worker.process_identity,
            &proposed,
        )?;
        crate::execution_resources::settle_process_resource_operations_after_cleanup(
            state,
            &worker.process_identity,
            &evidence,
        )?;
    }
    Ok(outcome)
}

fn resolve_worker_retirement(
    registry_outcome: ExclusiveRetirementOutcome,
    prove_from_identity: impl FnOnce() -> bool,
) -> &'static str {
    match registry_outcome {
        ExclusiveRetirementOutcome::Reaped => "reaped",
        // The current owner still has an attachment or a failed reap duty.
        // An empty scope/absent group cannot overrule that positive evidence.
        ExclusiveRetirementOutcome::Reserved | ExclusiveRetirementOutcome::Unproved => "unproved",
        ExclusiveRetirementOutcome::Absent => {
            if prove_from_identity() {
                "reaped"
            } else {
                "unproved"
            }
        }
    }
}

fn validate_hosted_command_completion_fence(
    state: &AppState,
    session: &DedicatedSessionRecord,
    fence: &HostedCommandCompletionFence,
) -> Result<()> {
    if fence.placement_thread_id != session.placement_thread_id
        || fence.admitted_capsule_hash != session.admitted_capsule_hash
        || fence.command_sequence == 0
        || !lillux::valid_hash(&fence.request_digest)
        || !lillux::valid_hash(&fence.completion_operation_id)
    {
        bail!("completed termination fence differs from the current hosted placement");
    }
    validate_hosted_turn_id("completed termination turn id", &fence.turn_id)?;
    let observation =
        command_observation(state, &fence.placement_thread_id, fence.command_sequence)?;
    let operation = observation
        .get("operation")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("completed termination command did not start a turn"))?;
    let exact = observation.get("chain_root_id").and_then(Value::as_str)
        == Some(session.chain_root_id.as_str())
        && observation
            .get("admitted_capsule_hash")
            .and_then(Value::as_str)
            == Some(fence.admitted_capsule_hash.as_str())
        && observation.get("worker_boot_epoch").and_then(Value::as_u64)
            == Some(fence.worker_boot_epoch)
        && observation.get("command_sequence").and_then(Value::as_u64)
            == Some(fence.command_sequence)
        && observation.get("request_digest").and_then(Value::as_str)
            == Some(fence.request_digest.as_str())
        && operation.get("id").and_then(Value::as_str) == Some(fence.turn_id.as_str())
        && operation.get("state").and_then(Value::as_str) == Some("completed")
        && operation
            .get("completion_operation_id")
            .and_then(Value::as_str)
            == Some(fence.completion_operation_id.as_str());
    if !exact {
        bail!("completed termination fence has no exact authoritative turn completion");
    }
    Ok(())
}

fn require_persisted_completion_fence(
    session: &DedicatedSessionRecord,
    fence: &HostedCommandCompletionFence,
) -> Result<()> {
    if session.completion_fence.as_ref() != Some(fence) {
        bail!("completed termination fence differs from the durable completion reservation");
    }
    Ok(())
}

fn dedicated_session_has_external_candidate(
    state: &AppState,
    session: &DedicatedSessionRecord,
) -> Result<bool> {
    let capsule = state
        .state_store
        .admitted_persistent_session_capsule(&session.admitted_capsule_hash)?;
    capsule.validate()?;
    Ok(capsule.external_candidate.is_some())
}

/// Settle the remote candidate independently of the local provider process.
/// The completed path first requires exact C import; cancellation skips import
/// but still durably revokes input and proves occurrence termination. Tokio's
/// notification is only a wake hint: the deadline and every completion fact
/// are sampled from Lillux/durable state on each pass.
async fn prepare_external_candidate_termination(
    state: &AppState,
    session: &DedicatedSessionRecord,
    reason: &str,
    completion_fence: Option<&HostedCommandCompletionFence>,
) -> Result<Option<lillux::time::MonotonicDeadline>> {
    if !dedicated_session_has_external_candidate(state, session)? {
        return Ok(None);
    }
    if reason == "cancelled"
        && crate::external_placement::external_candidate_cleanup_is_proved(
            state,
            &session.placement_thread_id,
        )?
    {
        return Ok(None);
    }
    let timeout = crate::external_placement::external_candidate_settlement_timeout(
        state,
        &session.placement_thread_id,
    )?;
    let deadline = lillux::time::MonotonicDeadline::after(timeout);
    if reason == "completed" {
        let completion = completion_fence
            .context("completed external candidate has no exact completion fence")?;
        loop {
            match crate::external_placement::advance_external_candidate_completion(
                state,
                &session.placement_thread_id,
                &completion.request_digest,
            )? {
                crate::external_placement::ExternalCandidateCompletionProgress::Imported(_) => {
                    break;
                }
                crate::external_placement::ExternalCandidateCompletionProgress::AwaitingImport => {
                    wait_for_external_candidate_progress(
                        state,
                        session,
                        deadline,
                        "candidate import",
                    )
                    .await?;
                }
            }
        }
    }
    crate::external_placement::request_external_candidate_cleanup(
        state,
        &session.placement_thread_id,
    )?;
    Ok(Some(deadline))
}

async fn settle_external_candidate_termination(
    state: &AppState,
    session: &DedicatedSessionRecord,
    deadline: Option<lillux::time::MonotonicDeadline>,
) -> Result<()> {
    let Some(deadline) = deadline else {
        return Ok(());
    };
    // Process retirement releases the relay owner, but only its durable
    // closure proves that protocol I/O settled. A failed Drop/join must not
    // be converted into allocation or capacity settlement.
    if !state
        .state_store
        .external_connector_retired(&session.placement_thread_id)?
    {
        bail!("external connector retirement remains unproved");
    }
    loop {
        match crate::external_placement::advance_external_candidate_cleanup(
            state,
            &session.placement_thread_id,
        )? {
            crate::external_placement::ExternalCandidateCleanupProgress::Proved => return Ok(()),
            crate::external_placement::ExternalCandidateCleanupProgress::Pending => {
                wait_for_external_candidate_progress(
                    state,
                    session,
                    deadline,
                    "occurrence cleanup",
                )
                .await?;
            }
        }
    }
}

async fn wait_for_external_candidate_progress(
    state: &AppState,
    session: &DedicatedSessionRecord,
    deadline: lillux::time::MonotonicDeadline,
    operation: &str,
) -> Result<()> {
    let remaining = deadline.remaining();
    if remaining.is_zero() {
        bail!("external candidate {operation} exceeded its retained settlement timeout");
    }
    // Keep the wake bounded so a missed/coalesced notification can delay but
    // never strand reconciliation. Monotonic expiry remains Lillux-owned.
    let wake = remaining.min(lillux::time::Duration::from_millis(50));
    let current = current_session(state, &session.placement_thread_id)?;
    wait_for_projection_change(
        state,
        &session.placement_thread_id,
        current.updated_at_ms,
        wake,
    )
    .await?;
    Ok(())
}

/// Drain and terminally settle one session after its caller has already
/// proved owner/root authority. This is shared by authenticated services and
/// the callback-owned controller so duration expiry cannot orphan a worker.
pub async fn terminate_session(
    state: &AppState,
    placement_thread_id: &str,
    reason: &str,
    completion_fence: Option<&HostedCommandCompletionFence>,
) -> Result<Value> {
    terminate_session_with_bounded_outcome(
        state,
        placement_thread_id,
        reason,
        completion_fence,
        None,
    )
    .await
}

pub async fn terminate_session_with_bounded_outcome(
    state: &AppState,
    placement_thread_id: &str,
    reason: &str,
    completion_fence: Option<&HostedCommandCompletionFence>,
    requested_bounded_outcome: Option<&DedicatedSessionBoundedOutcome>,
) -> Result<Value> {
    if !matches!(reason, "completed" | "cancelled") {
        bail!("terminal reason must be completed or cancelled");
    }
    if reason == "completed" && completion_fence.is_none() {
        bail!("completed termination requires an exact completed-command fence");
    }
    if reason == "cancelled" && completion_fence.is_some() {
        bail!("cancelled termination cannot carry a completed-command fence");
    }
    let initial = current_session(state, placement_thread_id)?;
    let bounded_outcome = match initial.candidate_disposition {
        crate::runtime_db::DedicatedCandidateDisposition::OwnerDecision => {
            if requested_bounded_outcome.is_some() {
                bail!("interactive dedicated sessions cannot carry a bounded outcome");
            }
            None
        }
        crate::runtime_db::DedicatedCandidateDisposition::RetainedForReview => {
            let outcome = if reason == "completed" {
                if requested_bounded_outcome.is_some() {
                    bail!("completed bounded outcome is derived from its completion fence");
                }
                DedicatedSessionBoundedOutcome {
                    kind: DedicatedSessionBoundedOutcomeKind::Completed,
                    dimension: None,
                    approval: None,
                }
            } else {
                requested_bounded_outcome
                    .cloned()
                    .unwrap_or(DedicatedSessionBoundedOutcome {
                        kind: DedicatedSessionBoundedOutcomeKind::OutcomeUnknown,
                        dimension: None,
                        approval: None,
                    })
            };
            if (reason == "completed")
                != (outcome.kind == DedicatedSessionBoundedOutcomeKind::Completed)
            {
                bail!("bounded outcome contradicts the dedicated lifecycle reason");
            }
            Some(outcome)
        }
    };
    if let Some(outcome) = bounded_outcome.as_ref() {
        validate_bounded_budget_outcome_authority(state, &initial, outcome)?;
    }
    // Session termination is a state transition, not another concurrent root
    // operation. The exclusive existing root gate first drains any admitted
    // workload child/capture, then prevents a new one from starting while the
    // worker is retired. This guard is deliberately not committed: the root
    // runner owns the later authoritative thread terminalization.
    let root_terminalization = if initial.state == "terminal" {
        None
    } else {
        // Draining a workload child may require that child's async task to
        // resume and release its root lease. Never park a Tokio worker here.
        Some(
            crate::hosted_operation::begin_hosted_root_terminalization_async(
                &state.state_store,
                &initial.placement_thread_id,
            )
            .await?,
        )
    };
    let _credential_operation =
        acquire_credential_profile_operation(&initial.credential_profile_id).await?;
    let session = current_session(state, placement_thread_id)?;
    if let Some(outcome) = bounded_outcome.as_ref() {
        // Validation above rejects malformed requests before taking the root
        // lease. Repeat it under that lease so an owner approval decision
        // cannot race an unattended approval-required terminal reservation.
        validate_bounded_budget_outcome_authority(state, &session, outcome)?;
    }
    if session.state == "terminal" {
        if !crate::external_placement::external_candidate_cleanup_is_proved(
            state,
            placement_thread_id,
        )? {
            bail!("terminal dedicated session retains unresolved external cleanup");
        }
        if let Some(outcome) = bounded_outcome.as_ref() {
            state
                .state_store
                .reserve_dedicated_session_bounded_outcome(placement_thread_id, outcome)?;
        }
        if session.terminal_reason.as_deref() != Some(reason) {
            bail!("terminal session reason conflicts with the requested retry");
        }
        if let Some(fence) = completion_fence {
            require_persisted_completion_fence(&session, fence)?;
            validate_hosted_command_completion_fence(state, &session, fence)?;
            state.state_store.require_dedicated_session_route_frontier(
                placement_thread_id,
                fence.command_sequence,
            )?;
        }
        finish_terminal_credential_cleanup(state, &session)?;
        notify_projection_change(placement_thread_id);
        let mut result = json!({
            "chain_root_id":session.chain_root_id,
            "placement_thread_id":placement_thread_id,
            "state":"terminal",
            "reason":reason,
            "idempotent":true,
        });
        if bounded_outcome.is_some() {
            result = canonical_terminal_session_projection(state, placement_thread_id)?;
        }
        return Ok(result);
    }
    let _root_terminalization = root_terminalization
        .ok_or_else(|| anyhow!("nonterminal session has a terminal hosted execution root"))?;
    if session.worker_instance_id.is_none() && session.worker_boot_epoch.is_none() {
        if !matches!(session.state.as_str(), "recovering" | "outcome_unknown") {
            bail!("unattached dedicated session is not recoverable or ambiguous");
        }
        if reason == "completed" {
            bail!("an unattached session cannot be declared completed");
        }
        end_turn_before_termination(state, placement_thread_id)?;
        let profile = state
            .state_store
            .credential_profile(&session.credential_profile_id)?
            .ok_or_else(|| anyhow!("dedicated session credential profile disappeared"))?;
        if profile.lock_owner.is_some() {
            return Err(anyhow::Error::new(WorkerCleanupUnproved {
                session_state: session.state.clone(),
                worker_instance_id: profile.lock_owner.clone().unwrap_or_default(),
                missing_proof: format!(
                    "no worker was ever recorded for this session, and the credential profile's lock owner `{}` has not released it",
                    profile.lock_owner.as_deref().unwrap_or_default()
                ),
            }));
        }
        if let Some(outcome) = bounded_outcome.as_ref() {
            state
                .state_store
                .reserve_dedicated_session_bounded_outcome(placement_thread_id, outcome)?;
        }
        let deadline =
            prepare_external_candidate_termination(state, &session, reason, None).await?;
        settle_external_candidate_termination(state, &session, deadline).await?;
        state
            .state_store
            .terminalize_unattached_dedicated_session(placement_thread_id, reason)?;
        notify_projection_change(placement_thread_id);
        if bounded_outcome.is_some() {
            return canonical_terminal_session_projection(state, placement_thread_id);
        }
        return Ok(json!({
            "chain_root_id":session.chain_root_id,
            "placement_thread_id":placement_thread_id,
            "state":"terminal",
            "reason":reason,
            "prior_outcome":"unknown",
        }));
    }
    let worker_instance_id = session
        .worker_instance_id
        .as_deref()
        .ok_or_else(|| anyhow!("dedicated session has no attached worker"))?;
    let worker_boot_epoch = session
        .worker_boot_epoch
        .ok_or_else(|| anyhow!("dedicated session has no worker epoch"))?;
    if state
        .state_store
        .worker_process(worker_instance_id)?
        .is_none()
    {
        return terminate_session_without_worker_row(
            state,
            &session,
            worker_instance_id,
            worker_boot_epoch,
            reason,
            bounded_outcome.as_ref(),
        )
        .await;
    }
    // A worker an earlier boot already fenced `dead` with its cleanup
    // `unproved` is settled only by a proof the host can make now. When it
    // still cannot be made, refuse before anything is written: the outcome
    // reservation, the external termination and the worker row stay as they
    // were, and the fence compare-and-swap (which only matches a live row) is
    // never attempted on a row that is already fenced.
    if let Some(row) = state.state_store.worker_process(worker_instance_id)?
        && row.state == WorkerProcessState::Dead
        && row.cleanup_state == "unproved"
        && execution_group_liveness(&row.process_identity) == IdentityLiveness::Unavailable
    {
        return Err(anyhow::Error::new(WorkerCleanupUnproved {
            session_state: session.state.clone(),
            worker_instance_id: worker_instance_id.to_owned(),
            missing_proof: "its process identity cannot be read from this host's pid namespace"
                .to_owned(),
        }));
    }
    if let Some(fence) = completion_fence {
        validate_hosted_command_completion_fence(state, &session, fence)?;
    }
    if reason == "completed"
        && !matches!(
            session.state.as_str(),
            "recovering"
                | "freezing"
                | "frozen"
                | "verifying"
                | "qualifying"
                | "publish_ready"
                | "publishing"
                | "discarding"
        )
    {
        let fence = completion_fence.expect("completed termination fence checked above");
        if let Some(outcome) = bounded_outcome.as_ref() {
            state
                .state_store
                .reserve_dedicated_session_bounded_completion(
                    placement_thread_id,
                    worker_boot_epoch,
                    fence,
                    outcome,
                )?;
        } else {
            state.state_store.reserve_dedicated_session_completion(
                placement_thread_id,
                worker_boot_epoch,
                fence,
            )?;
        }
    } else if reason == "completed" {
        require_persisted_completion_fence(
            &session,
            completion_fence.expect("completed termination fence checked above"),
        )?;
        if let Some(outcome) = bounded_outcome.as_ref() {
            state
                .state_store
                .reserve_dedicated_session_bounded_outcome(placement_thread_id, outcome)?;
        }
    } else if let Some(outcome) = bounded_outcome.as_ref() {
        state
            .state_store
            .reserve_dedicated_session_bounded_outcome(placement_thread_id, outcome)?;
    }
    let external_deadline =
        prepare_external_candidate_termination(state, &session, reason, completion_fence).await?;
    let worker = state
        .state_store
        .worker_process(worker_instance_id)?
        .ok_or_else(|| anyhow!("dedicated worker process projection disappeared"))?;
    if worker.state != WorkerProcessState::Dead || worker.cleanup_state != "reaped" {
        let cleanup_state = retire_worker_process(state, placement_thread_id, &worker)?;
        if cleanup_state != "reaped" {
            state.state_store.fence_abandoned_worker_process(
                worker_instance_id,
                placement_thread_id,
                worker_boot_epoch,
                cleanup_state,
            )?;
            return Err(anyhow::Error::new(WorkerCleanupUnproved {
                session_state: session.state.clone(),
                worker_instance_id: worker_instance_id.to_owned(),
                missing_proof: "the live worker could not be stopped and proved gone".to_owned(),
            }));
        }
    }
    settle_external_candidate_termination(state, &session, external_deadline).await?;
    let after_retire = current_session(state, placement_thread_id)?;
    if !matches!(
        after_retire.state.as_str(),
        "recovering"
            | "freezing"
            | "frozen"
            | "verifying"
            | "qualifying"
            | "publish_ready"
            | "publishing"
            | "discarding"
            | "terminal"
    ) {
        state.state_store.settle_worker_process(
            worker_instance_id,
            placement_thread_id,
            worker_boot_epoch,
            "reaped",
            reason,
        )?;
    }
    let after_settle = current_session(state, placement_thread_id)?;
    if after_settle.state == "recovering" {
        end_turn_before_termination(state, placement_thread_id)?;
        state.state_store.terminalize_dedicated_session(
            placement_thread_id,
            worker_instance_id,
            worker_boot_epoch,
            reason,
        )?;
    } else if reason != "completed" && after_settle.state != "terminal" {
        bail!("cancelled termination cannot override a retained candidate disposition");
    }
    finish_terminal_credential_cleanup(state, &session)?;
    let terminal = current_session(state, placement_thread_id)?;
    notify_projection_change(placement_thread_id);
    if terminal.state == "terminal" && bounded_outcome.is_some() {
        return canonical_terminal_session_projection(state, placement_thread_id);
    }
    Ok(json!({
        "chain_root_id":terminal.chain_root_id,
        "placement_thread_id":placement_thread_id,
        "state":terminal.state,
        "reason":reason
    }))
}

/// A session whose worker row is missing: the launcher may or may not have
/// existed. Only the host lifetime recorded before its spawn can prove it gone,
/// through the same function boot reconciliation uses. The daemon evaluates
/// that proof holding the node state lock, which proves the recording node has
/// exited. Anything else refuses and says what is true.
async fn terminate_session_without_worker_row(
    state: &AppState,
    session: &DedicatedSessionRecord,
    worker_instance_id: &str,
    worker_boot_epoch: u64,
    reason: &str,
    bounded_outcome: Option<&DedicatedSessionBoundedOutcome>,
) -> Result<Value> {
    use crate::runtime_db::UnattachedTrustedHoldingProof as Proof;
    let placement_thread_id = session.placement_thread_id.as_str();
    if reason == "completed" {
        bail!("a session without a recorded worker cannot be declared completed");
    }
    match state.state_store.unattached_trusted_holding_proof(
        placement_thread_id,
        worker_instance_id,
        worker_boot_epoch,
    )? {
        Proof::Ended => {}
        Proof::NotEnded => bail!(
            "the session's worker was never recorded and its launcher is not proved gone; \
             cleanup is unproved until this node starts under a new host lifetime"
        ),
        Proof::Undecided(why) => bail!(
            "the session's worker was never recorded and its host lifetime cannot be decided \
             ({why}); cleanup is unproved until this node starts under a new host lifetime"
        ),
        Proof::Absent => {
            // No trusted holding. A scope reservation means the session was
            // launched as a contained process scope, whose retained evidence
            // (not a host lifetime) is what settles it; otherwise nothing at
            // all was recorded for the launcher.
            if state
                .state_store
                .dedicated_worker_scope(placement_thread_id, worker_instance_id, worker_boot_epoch)?
                .is_some()
            {
                bail!(
                    "the session's worker was never recorded and its launcher belongs to a \
                     contained process scope; only the retained scope evidence can settle it, \
                     and a host lifetime does not apply to this form"
                )
            }
            bail!(
                "the session's worker was never recorded and no host lifetime or scope was \
                 recorded for its launcher; cleanup cannot be proved"
            )
        }
    }
    if let Some(outcome) = bounded_outcome {
        state
            .state_store
            .reserve_dedicated_session_bounded_outcome(placement_thread_id, outcome)?;
    }
    let deadline = prepare_external_candidate_termination(state, session, reason, None).await?;
    settle_external_candidate_termination(state, session, deadline).await?;
    state.state_store.fail_dedicated_session_start(
        placement_thread_id,
        worker_instance_id,
        worker_boot_epoch,
        reason,
        true,
    )?;
    notify_projection_change(placement_thread_id);
    if bounded_outcome.is_some() {
        return canonical_terminal_session_projection(state, placement_thread_id);
    }
    Ok(json!({
        "chain_root_id":session.chain_root_id,
        "placement_thread_id":placement_thread_id,
        "state":"terminal",
        "reason":reason,
        "prior_outcome":"unknown",
    }))
}

pub fn finish_terminal_credential_cleanup(
    state: &AppState,
    session: &DedicatedSessionRecord,
) -> Result<()> {
    let Some(worker_instance_id) = session.worker_instance_id.as_deref() else {
        return Ok(());
    };
    let worker_boot_epoch = session
        .worker_boot_epoch
        .ok_or_else(|| anyhow!("terminal session has a partial worker identity"))?;
    let worker = state
        .state_store
        .worker_process(worker_instance_id)?
        .ok_or_else(|| anyhow!("terminal session worker projection disappeared"))?;
    if worker.placement_thread_id != session.placement_thread_id
        || worker.boot_epoch != worker_boot_epoch
    {
        bail!("terminal session worker identity does not match its durable owner");
    }
    if worker.state != WorkerProcessState::Dead || worker.cleanup_state != "reaped" {
        bail!("terminal credential cleanup requires proved worker death and reap");
    }
    let profile = state
        .state_store
        .credential_profile(&session.credential_profile_id)?
        .ok_or_else(|| anyhow!("dedicated session credential profile disappeared"))?;
    if profile.state == "enrolling" && profile.lock_owner.as_deref() == Some(worker_instance_id) {
        let login_id = profile
            .active_login_id
            .as_deref()
            .ok_or_else(|| anyhow!("enrolling profile has no active login identity"))?;
        state.state_store.cancel_credential_enrollment(
            &session.credential_profile_id,
            worker_instance_id,
            login_id,
            profile.login_epoch,
        )?;
    }
    let refreshed = state
        .state_store
        .credential_profile(&session.credential_profile_id)?
        .ok_or_else(|| anyhow!("dedicated session credential profile disappeared"))?;
    match refreshed.lock_owner.as_deref() {
        Some(owner) if owner == worker_instance_id => state
            .state_store
            .release_credential_profile(&session.credential_profile_id, worker_instance_id)?,
        None => {}
        // This terminal session may be historical: after its exact worker was
        // proved reaped and its lease released, the same profile can safely
        // serve a later session. Idempotent cleanup must never release or
        // reject that later exact owner.
        Some(_) => {}
    }
    Ok(())
}

/// What a restart does with the root thread of a dedicated session in a given
/// state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRootResume {
    /// The session is running or recoverable: the root may be resumed or
    /// relaunched under its ordinary budget.
    Resume,
    /// The session holds or builds a candidate (freeze, verification,
    /// qualification, publication, discard): the root is left exactly as it
    /// is. No resume budget is spent and the chain head does not move.
    Hold,
    /// The session already settled: its worker is gone and its root can only
    /// be finalised.
    Finalise,
}

/// Stable typed reason recorded when a restart holds a root because its
/// dedicated session holds or builds a candidate.
pub const DEDICATED_SESSION_HOLDS_CANDIDATE: &str = "dedicated_session_holds_candidate";

/// How the session-state-keyed decisions treat one dedicated-session state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionStatePolicy {
    pub state: &'static str,
    /// Owner-drop retirement may cancel the session before a candidate is
    /// captured. States that hold or build a candidate (`freezing`, `frozen`,
    /// `verifying`, `qualifying`, `publish_ready`, `discarding`) are retired
    /// only through the candidate path; `publishing` is refused by
    /// retirement; `terminal` has no worker left to retire.
    pub retires_before_capture: bool,
    pub root_resume: SessionRootResume,
    /// A session in this state whose worker is gone (or never attached) may be
    /// settled terminal from local rows alone once its ground is proved. The
    /// candidate-holding states are excluded: their settlement is the
    /// candidate path's.
    pub settles_without_worker: bool,
    /// The abandoned-worker fence moves a session of this state to
    /// `recovering` (or `outcome_unknown`). `false` states are left to their
    /// own path and the fence refuses them: the candidate-holding states and
    /// `terminal`. A candidate state never meets a live worker today (its
    /// worker is dead and reaped before the session leaves `recovering` for
    /// the candidate path), so the refusal is a guard, not a behaviour.
    pub worker_fence_moves_session: bool,
    /// A session of this state that names no worker identity may be settled
    /// terminal by the unattached settlement. It is `settles_without_worker`
    /// less `binding`: a binding session has already recorded the worker it is
    /// binding, so it is never unattached.
    pub settles_unattached: bool,
    /// A session of this state keeps its credential profile's lock against the
    /// boot orphan release even when no worker row, session worker identity or
    /// reservation names the lock: its start may have contacted a worker it
    /// has not recorded yet (`admitted`, `binding`) or never settled whether it
    /// did (`outcome_unknown`). A `recovering` session recorded its worker, so
    /// its claim on the lock is through that worker identity.
    pub start_claims_profile_lock: bool,
}

/// One row per dedicated-session state, pinned to the runtime schema's state
/// set by a test. Every state-keyed decision reads this table.
pub const SESSION_STATE_POLICY: [SessionStatePolicy; 16] = [
    SessionStatePolicy {
        state: "admitted",
        retires_before_capture: true,
        root_resume: SessionRootResume::Resume,
        settles_without_worker: true,
        settles_unattached: true,
        worker_fence_moves_session: true,
        start_claims_profile_lock: true,
    },
    SessionStatePolicy {
        state: "binding",
        retires_before_capture: true,
        root_resume: SessionRootResume::Resume,
        settles_without_worker: true,
        settles_unattached: false,
        worker_fence_moves_session: true,
        start_claims_profile_lock: true,
    },
    SessionStatePolicy {
        state: "idle",
        retires_before_capture: true,
        root_resume: SessionRootResume::Resume,
        settles_without_worker: false,
        settles_unattached: false,
        worker_fence_moves_session: true,
        start_claims_profile_lock: false,
    },
    SessionStatePolicy {
        state: "turn_running",
        retires_before_capture: true,
        root_resume: SessionRootResume::Resume,
        settles_without_worker: false,
        settles_unattached: false,
        worker_fence_moves_session: true,
        start_claims_profile_lock: false,
    },
    SessionStatePolicy {
        state: "awaiting_approval",
        retires_before_capture: true,
        root_resume: SessionRootResume::Resume,
        settles_without_worker: false,
        settles_unattached: false,
        worker_fence_moves_session: true,
        start_claims_profile_lock: false,
    },
    SessionStatePolicy {
        state: "recovering",
        retires_before_capture: true,
        root_resume: SessionRootResume::Resume,
        settles_without_worker: true,
        settles_unattached: true,
        worker_fence_moves_session: true,
        start_claims_profile_lock: false,
    },
    SessionStatePolicy {
        state: "outcome_unknown",
        retires_before_capture: true,
        root_resume: SessionRootResume::Resume,
        settles_without_worker: true,
        settles_unattached: true,
        worker_fence_moves_session: true,
        start_claims_profile_lock: true,
    },
    SessionStatePolicy {
        state: "draining",
        retires_before_capture: true,
        root_resume: SessionRootResume::Resume,
        settles_without_worker: false,
        settles_unattached: false,
        worker_fence_moves_session: true,
        start_claims_profile_lock: false,
    },
    SessionStatePolicy {
        state: "freezing",
        retires_before_capture: false,
        root_resume: SessionRootResume::Hold,
        settles_without_worker: false,
        settles_unattached: false,
        worker_fence_moves_session: false,
        start_claims_profile_lock: false,
    },
    SessionStatePolicy {
        state: "frozen",
        retires_before_capture: false,
        root_resume: SessionRootResume::Hold,
        settles_without_worker: false,
        settles_unattached: false,
        worker_fence_moves_session: false,
        start_claims_profile_lock: false,
    },
    SessionStatePolicy {
        state: "verifying",
        retires_before_capture: false,
        root_resume: SessionRootResume::Hold,
        settles_without_worker: false,
        settles_unattached: false,
        worker_fence_moves_session: false,
        start_claims_profile_lock: false,
    },
    SessionStatePolicy {
        state: "qualifying",
        retires_before_capture: false,
        root_resume: SessionRootResume::Hold,
        settles_without_worker: false,
        settles_unattached: false,
        worker_fence_moves_session: false,
        start_claims_profile_lock: false,
    },
    SessionStatePolicy {
        state: "publish_ready",
        retires_before_capture: false,
        root_resume: SessionRootResume::Hold,
        settles_without_worker: false,
        settles_unattached: false,
        worker_fence_moves_session: false,
        start_claims_profile_lock: false,
    },
    SessionStatePolicy {
        state: "publishing",
        retires_before_capture: false,
        root_resume: SessionRootResume::Hold,
        settles_without_worker: false,
        settles_unattached: false,
        worker_fence_moves_session: false,
        start_claims_profile_lock: false,
    },
    SessionStatePolicy {
        state: "discarding",
        retires_before_capture: false,
        root_resume: SessionRootResume::Hold,
        settles_without_worker: false,
        settles_unattached: false,
        worker_fence_moves_session: false,
        start_claims_profile_lock: false,
    },
    SessionStatePolicy {
        state: "terminal",
        retires_before_capture: false,
        root_resume: SessionRootResume::Finalise,
        settles_without_worker: false,
        settles_unattached: false,
        worker_fence_moves_session: false,
        start_claims_profile_lock: false,
    },
];

/// The states a policy column selects, as an SQL list. Every element is a
/// static state name from [`SESSION_STATE_POLICY`], so the list needs no
/// escaping.
fn states_sql(selected: impl Fn(&SessionStatePolicy) -> bool) -> String {
    SESSION_STATE_POLICY
        .iter()
        .filter(|policy| selected(policy))
        .map(|policy| format!("'{}'", policy.state))
        .collect::<Vec<_>>()
        .join(",")
}

/// The SQL list of states the abandoned-worker fence moves.
pub fn worker_fence_moved_states_sql() -> String {
    states_sql(|policy| policy.worker_fence_moves_session)
}

/// The SQL list of states a failed start may settle: a session with no live
/// worker settles from local rows.
pub fn failed_start_settled_states_sql() -> String {
    states_sql(|policy| policy.settles_without_worker)
}

/// The SQL list of states the unattached settlement may settle.
pub fn unattached_settled_states_sql() -> String {
    states_sql(|policy| policy.settles_unattached)
}

/// The SQL list of states whose start keeps the profile lock against the boot
/// orphan release.
pub fn start_claimed_lock_states_sql() -> String {
    states_sql(|policy| policy.start_claims_profile_lock)
}

fn session_state_policy(session_state: &str) -> Option<&'static SessionStatePolicy> {
    SESSION_STATE_POLICY
        .iter()
        .find(|policy| policy.state == session_state)
}

/// Positive allow-list: an unknown state is never retired early.
pub fn session_state_retires_before_capture(session_state: &str) -> bool {
    session_state_policy(session_state).is_some_and(|policy| policy.retires_before_capture)
}

/// What a restart does with a root whose dedicated session is in
/// `session_state`. A thread with no dedicated session resumes as before; an
/// unknown state is held, never resumed.
pub fn session_root_resume(session_state: Option<&str>) -> SessionRootResume {
    match session_state {
        None => SessionRootResume::Resume,
        Some(state) => {
            session_state_policy(state).map_or(SessionRootResume::Hold, |policy| policy.root_resume)
        }
    }
}

/// Typed terminal reason of a session settled because its external
/// allocation reached a settled phase while no local holding was ever
/// recorded.
pub const SESSION_SETTLED_ALLOCATION_REASON: &str = "external_allocation_settled";
/// Typed terminal reason of a session settled because reconcile finalised its
/// root thread.
pub const SESSION_SETTLED_ROOT_FINALIZED_REASON: &str = "root_finalized";

/// What proves that a session with no live worker may be settled from local
/// rows alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionSettleGround {
    /// The session's external allocation is settled (provider terminal
    /// observed, or never contacted). Required: an allocation row exists.
    AllocationSettled,
    /// Reconcile finalised the session's root thread, so nothing will run the
    /// session again. An allocation, if any, must be settled.
    RootFinalized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLocalSettle {
    /// The session is terminal and its credential lock released.
    Settled,
    /// The root was finalised while the session's worker was not proved gone,
    /// and the worker's retirement was not proved either: the worker row is
    /// fenced as unproved and the session and its credential lock stay held
    /// for the paths that own an unproved worker.
    WorkerFenced,
    /// Nothing was changed; the reason names the unmet precondition.
    Skipped(&'static str),
}

/// Settle a dedicated session whose worker is gone, from local rows only (no
/// provider I/O): the session goes terminal with a typed reason and its
/// credential lock is released in the same runtime-database transaction as the
/// transition, through the writer that already carries the CAS guards. A
/// session that recorded a worker scope or trusted holding is left to the
/// holding-proof paths. A session whose worker is not proved dead and reaped is
/// left to the worker fence, except on the `RootFinalized` ground: nothing
/// will drive that session's worker again, so a running or recoverable session
/// has its worker retired by its recorded process identity (no provider I/O)
/// and, on a proved reap, is settled; an unproved reap fences the worker and
/// keeps the credential lock. Candidate-holding states are never touched.
pub fn settle_session_without_worker(
    state: &AppState,
    placement_thread_id: &str,
    ground: SessionSettleGround,
) -> Result<SessionLocalSettle> {
    let Some(session) = state.state_store.dedicated_session(placement_thread_id)? else {
        return Ok(SessionLocalSettle::Skipped("no_session"));
    };
    let allocation = state.state_store.external_allocation(placement_thread_id)?;
    match (&allocation, ground) {
        (Some(record), _) if !record.phase.is_settled() => {
            return Ok(SessionLocalSettle::Skipped("allocation_unsettled"));
        }
        (None, SessionSettleGround::AllocationSettled) => {
            return Ok(SessionLocalSettle::Skipped("no_allocation"));
        }
        _ => {}
    }
    let reason = match ground {
        SessionSettleGround::AllocationSettled => SESSION_SETTLED_ALLOCATION_REASON,
        SessionSettleGround::RootFinalized => SESSION_SETTLED_ROOT_FINALIZED_REASON,
    };
    let _credential_operation =
        acquire_credential_profile_operation_sync(&session.credential_profile_id);
    if session.state == "terminal" {
        // Settled earlier; only the idempotent lock cleanup can remain.
        if let Some(worker_id) = session.worker_instance_id.as_deref() {
            let reaped = state
                .state_store
                .worker_process(worker_id)?
                .is_none_or(|worker| {
                    worker.state == WorkerProcessState::Dead && worker.cleanup_state == "reaped"
                });
            if !reaped {
                return Ok(SessionLocalSettle::Skipped("worker_not_reaped"));
            }
            finish_terminal_credential_cleanup(state, &session)?;
        }
        return Ok(SessionLocalSettle::Settled);
    }
    if ground == SessionSettleGround::RootFinalized
        && session_state_policy(&session.state)
            .is_some_and(|policy| policy.worker_fence_moves_session)
        && let (Some(worker_id), Some(epoch)) = (
            session.worker_instance_id.as_deref(),
            session.worker_boot_epoch,
        )
        && let Some(worker) = state.state_store.worker_process(worker_id)?
        && !(worker.state == WorkerProcessState::Dead && worker.cleanup_state == "reaped")
    {
        return retire_worker_of_finalized_root(state, &session, &worker, epoch, reason);
    }
    if !session_state_policy(&session.state).is_some_and(|policy| policy.settles_without_worker) {
        return Ok(SessionLocalSettle::Skipped("state_not_settleable"));
    }
    match (
        session.worker_instance_id.as_deref(),
        session.worker_boot_epoch,
    ) {
        (Some(worker_id), Some(epoch)) => match state.state_store.worker_process(worker_id)? {
            None => {
                if state
                    .state_store
                    .dedicated_worker_scope(placement_thread_id, worker_id, epoch)?
                    .is_some()
                    || state
                        .state_store
                        .dedicated_worker_trusted_holding(placement_thread_id, worker_id, epoch)?
                        .is_some()
                {
                    return Ok(SessionLocalSettle::Skipped("holding_recorded"));
                }
                state.state_store.fail_dedicated_session_start(
                    placement_thread_id,
                    worker_id,
                    epoch,
                    reason,
                    true,
                )?;
            }
            Some(worker)
                if worker.state == WorkerProcessState::Dead
                    && worker.cleanup_state == "reaped"
                    && session.state == "recovering" =>
            {
                end_turn_before_termination(state, placement_thread_id)?;
                state.state_store.terminalize_dedicated_session(
                    placement_thread_id,
                    worker_id,
                    epoch,
                    reason,
                )?;
                finish_terminal_credential_cleanup(state, &session)?;
            }
            Some(_) => return Ok(SessionLocalSettle::Skipped("worker_not_proved_gone")),
        },
        (None, None) => {
            end_turn_before_termination(state, placement_thread_id)?;
            state
                .state_store
                .terminalize_unattached_dedicated_session(placement_thread_id, reason)?;
        }
        _ => return Ok(SessionLocalSettle::Skipped("partial_worker_identity")),
    }
    Ok(SessionLocalSettle::Settled)
}

/// Retire the live worker of a session whose root reconcile finalised, then
/// settle the session. The caller holds the credential-profile operation lock.
/// Reuses [`retire_worker_process`]; an unproved reap fences the worker row
/// (unless an earlier fence already did) and keeps the credential lock.
fn retire_worker_of_finalized_root(
    state: &AppState,
    session: &DedicatedSessionRecord,
    worker: &WorkerProcessRecord,
    epoch: u64,
    reason: &str,
) -> Result<SessionLocalSettle> {
    let cleanup_state = retire_worker_process(state, &session.placement_thread_id, worker)?;
    if cleanup_state != "reaped" {
        if worker.state != WorkerProcessState::Dead {
            state.state_store.fence_abandoned_worker_process(
                &worker.worker_instance_id,
                &session.placement_thread_id,
                epoch,
                cleanup_state,
            )?;
        }
        return Ok(SessionLocalSettle::WorkerFenced);
    }
    state.state_store.settle_worker_process(
        &worker.worker_instance_id,
        &session.placement_thread_id,
        epoch,
        "reaped",
        reason,
    )?;
    end_turn_before_termination(state, &session.placement_thread_id)?;
    state.state_store.terminalize_dedicated_session(
        &session.placement_thread_id,
        &worker.worker_instance_id,
        epoch,
        reason,
    )?;
    finish_terminal_credential_cleanup(state, session)?;
    Ok(SessionLocalSettle::Settled)
}

/// Node-owned owner-drop cancellation path used by the root execution guard.
/// It does not depend on the cooperative controller still being alive.
/// This owner retires only session/worker/credential authority. Filesystem
/// closure belongs to the launch guard holding the ORIGINAL workspace view;
/// constructing a fresh path guard here would invent physical-close proof.
pub fn abort_session_for_root_stop(state: &AppState, placement_thread_id: &str) -> Result<()> {
    let Some(session) = state.state_store.dedicated_session(placement_thread_id)? else {
        return Ok(());
    };
    let _credential_operation =
        acquire_credential_profile_operation_sync(&session.credential_profile_id);
    if session.state == "terminal" {
        if !crate::external_placement::external_candidate_cleanup_is_proved(
            state,
            placement_thread_id,
        )? {
            bail!("terminal root-owned session retains unresolved external cleanup");
        }
        finish_terminal_credential_cleanup(state, &session)?;
        return Ok(());
    }
    if matches!(
        session.state.as_str(),
        "freezing" | "frozen" | "verifying" | "qualifying" | "publish_ready" | "discarding"
    ) {
        if !crate::external_placement::external_candidate_cleanup_is_proved(
            state,
            placement_thread_id,
        )? {
            bail!("candidate disposition retained unresolved external cleanup");
        }
        state
            .state_store
            .cancel_dedicated_candidate_for_root_stop(&session.placement_thread_id)?;
        finish_terminal_credential_cleanup(state, &session)?;
        return Ok(());
    }
    if session.state == "publishing" {
        bail!("candidate publication is already at a possible irreversible contact boundary");
    }
    if crate::external_placement::advance_external_candidate_cleanup(state, placement_thread_id)?
        != crate::external_placement::ExternalCandidateCleanupProgress::Proved
    {
        bail!("root-owned external candidate cleanup remains unresolved");
    }
    match (
        session.worker_instance_id.as_deref(),
        session.worker_boot_epoch,
    ) {
        (Some(worker_instance_id), Some(worker_boot_epoch)) => {
            let worker = state
                .state_store
                .worker_process(worker_instance_id)?
                .ok_or_else(|| anyhow!("root-owned worker process projection disappeared"))?;
            let cleanup_state =
                if worker.state == WorkerProcessState::Dead && worker.cleanup_state == "reaped" {
                    "reaped"
                } else {
                    retire_worker_process(state, &session.placement_thread_id, &worker)?
                };
            if cleanup_state != "reaped" {
                state.state_store.fence_abandoned_worker_process(
                    worker_instance_id,
                    &session.placement_thread_id,
                    worker_boot_epoch,
                    cleanup_state,
                )?;
                bail!("root-owned worker cleanup remains unproved");
            }
            state.state_store.settle_worker_process(
                worker_instance_id,
                &session.placement_thread_id,
                worker_boot_epoch,
                "reaped",
                "root_owner_dropped",
            )?;
            end_turn_before_termination(state, &session.placement_thread_id)?;
            state.state_store.terminalize_dedicated_session(
                &session.placement_thread_id,
                worker_instance_id,
                worker_boot_epoch,
                "cancelled",
            )?;
            finish_terminal_credential_cleanup(state, &session)?;
        }
        (None, None) if matches!(session.state.as_str(), "recovering" | "outcome_unknown") => {
            end_turn_before_termination(state, &session.placement_thread_id)?;
            state.state_store.terminalize_unattached_dedicated_session(
                &session.placement_thread_id,
                "cancelled",
            )?;
        }
        (None, None) => bail!("root-owned session has no worker and is not recoverable"),
        _ => bail!("root-owned session has a partial worker identity"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ceiling(host_classes: serde_json::Value) -> ApprovalCeilingPolicy {
        serde_json::from_value(json!({
            "schema": 2,
            "host_classes": host_classes,
            "max_pause_lifetime_seconds": 0,
        }))
        .unwrap()
    }

    /// A profile whose rules pause for longer than the node's ceiling is
    /// refused at admission, typed; a ceiling of 0 admits no pausing rule,
    /// and a profile that pauses nothing is admitted under any ceiling.
    #[test]
    fn a_pause_lifetime_above_the_node_ceiling_is_refused() {
        let pausing = json!({"server_requests": [
            {"method": "m/exec", "operation_class": "command_execution",
             "on_expiry": "pause", "pause_lifetime_seconds": 3600},
            {"method": "m/file", "operation_class": "file_change",
             "on_expiry": "pause", "pause_lifetime_seconds": 7200},
            {"method": "m/perm", "operation_class": "additional_permissions",
             "on_expiry": "expire_reply"},
        ]});
        pause_lifetime_within_ceiling(&pausing, 86400).unwrap();
        pause_lifetime_within_ceiling(&pausing, 7200).unwrap();
        for ceiling in [7199, 3600, 0] {
            let error = pause_lifetime_within_ceiling(&pausing, ceiling).unwrap_err();
            assert!(
                format!("{error:#}").starts_with("pause_lifetime_above_node_ceiling"),
                "{error:#}"
            );
        }
        pause_lifetime_within_ceiling(&accept_contract(), 0).unwrap();
    }

    /// The isolation a launch records, as the launch record stores it.
    fn recorded_isolation(
        host_class: &str,
        mode: &str,
    ) -> ryeos_engine::isolation::IsolationLaunchProvenance {
        serde_json::from_value(json!({
            "policy_digest": null,
            "host_class": host_class,
            "mode": mode,
            "backend": null,
            "backend_status": "available",
            "bundle_manifest_digest": null,
            "signer_fingerprint": null,
            "adapter_digest": null,
            "adapter_protocol": null,
            "payloads": {},
            "effective_capabilities": [],
            "process_scope_capabilities": [],
            "network_runtime_files": {},
            "plan_digest": null,
        }))
        .unwrap()
    }

    fn run(host_class: &str, mode: &str) -> RecordedRunEnclosure {
        RecordedRunEnclosure::from_launch_isolation(Some(&recorded_isolation(host_class, mode)))
    }

    fn accept_contract() -> serde_json::Value {
        json!({"server_requests": [
            {"method": "m/exec", "operation_class": "command_execution"},
            {"method": "m/file", "operation_class": "file_change"},
            {"method": "m/perm", "operation_class": "additional_permissions", "deny_only": true},
        ]})
    }

    fn offered(method: &str) -> serde_json::Value {
        json!({"accept_allowed": true, "method": method})
    }

    #[test]
    fn the_node_ceiling_can_only_narrow_and_refuses_what_it_does_not_list() {
        let contract = json!({"server_requests": [
            {"method": "m/exec", "operation_class": "command_execution", "deny_only": true},
            {"method": "m/file", "operation_class": "file_change"},
        ]});
        let local = run("local", "enforce");
        // A policy that lists nothing: an acceptable-by-profile request is
        // still refused, by the node, naming the run's host class.
        assert_eq!(
            decide_accept(
                &contract,
                &ceiling(json!({})),
                &local,
                "file_change",
                &offered("m/file")
            ),
            Some(AcceptRefusal::RefusedByNodePolicy {
                operation_class: "file_change".to_owned(),
                host_class: "local".to_owned(),
            })
        );
        // Listed allow under the run's host class, and the profile allows:
        // accepted.
        let allowing = ceiling(json!({"local": {"file_change": "allow"}}));
        assert_eq!(
            decide_accept(
                &contract,
                &allowing,
                &local,
                "file_change",
                &offered("m/file")
            ),
            None
        );
        // Listed refuse is final.
        assert!(matches!(
            decide_accept(
                &contract,
                &ceiling(json!({"local": {"file_change": "refuse"}})),
                &local,
                "file_change",
                &offered("m/file")
            ),
            Some(AcceptRefusal::RefusedByNodePolicy { .. })
        ));
        // `allow` never widens a deny-only profile rule: the profile answers first.
        assert_eq!(
            decide_accept(
                &contract,
                &ceiling(json!({"local": {"command_execution": "allow"}})),
                &local,
                "command_execution",
                &offered("m/exec")
            ),
            Some(AcceptRefusal::RefusedByProfile {
                operation_class: "command_execution".to_owned()
            })
        );
        // The same request under a tightened policy is refused: the policy is
        // an input to every decision, so a pending approval follows it.
        assert!(
            decide_accept(
                &contract,
                &allowing,
                &local,
                "file_change",
                &offered("m/file")
            )
            .is_none()
        );
        assert!(
            decide_accept(
                &contract,
                &ceiling(json!({})),
                &local,
                "file_change",
                &offered("m/file")
            )
            .is_some()
        );
        // A worker that did not offer accept is not accepted whatever the policy says.
        assert_eq!(
            decide_accept(
                &contract,
                &allowing,
                &local,
                "file_change",
                &json!({"accept_allowed": false, "method": "m/file"})
            ),
            Some(AcceptRefusal::NotOffered)
        );
    }

    /// The ceiling is read for the host class the run's own launch record
    /// names. The decision takes no daemon state at all: the same policy
    /// accepts for a run recorded under an allowed class and refuses, naming
    /// the class, for a run recorded under another.
    #[test]
    fn accept_reads_the_runs_recorded_host_class_not_the_daemons() {
        let contract = accept_contract();
        let policy = ceiling(json!({
            "local": {"file_change": "allow", "command_execution": "allow"},
        }));
        for (method, class) in [("m/file", "file_change"), ("m/exec", "command_execution")] {
            assert_eq!(
                decide_accept(
                    &contract,
                    &policy,
                    &run("local", "enforce"),
                    class,
                    &offered(method)
                ),
                None
            );
            assert_eq!(
                decide_accept(
                    &contract,
                    &policy,
                    &run("hosted_enforced", "enforce"),
                    class,
                    &offered(method)
                ),
                Some(AcceptRefusal::RefusedByNodePolicy {
                    operation_class: class.to_owned(),
                    host_class: "hosted_enforced".to_owned(),
                })
            );
        }
        // A class the policy does not list under the run's host class stays
        // refused, and a deny-only profile rule is refused before the node.
        assert_eq!(
            decide_accept(
                &contract,
                &policy,
                &run("local", "enforce"),
                "additional_permissions",
                &offered("m/perm")
            ),
            Some(AcceptRefusal::RefusedByProfile {
                operation_class: "additional_permissions".to_owned()
            })
        );
    }

    #[test]
    fn a_remote_placement_accepts_nothing() {
        let contract = accept_contract();
        let policy = ceiling(json!({
            "local": {"file_change": "allow", "command_execution": "allow"},
        }));
        assert_eq!(
            RecordedRunEnclosure::from_launch_isolation(None),
            RecordedRunEnclosure::Unmeasured
        );
        for (method, class) in [("m/file", "file_change"), ("m/exec", "command_execution")] {
            assert_eq!(
                decide_accept(
                    &contract,
                    &policy,
                    &RecordedRunEnclosure::Unmeasured,
                    class,
                    &offered(method)
                ),
                Some(AcceptRefusal::UnmeasuredPlacement)
            );
        }
    }

    #[test]
    fn a_run_whose_latest_recorded_isolation_is_not_enforce_is_refused_for_both_classes() {
        let contract = accept_contract();
        // The policy allows both classes even for the unconfined class, so the
        // refusal comes from the recorded isolation, not from the policy.
        let policy = ceiling(json!({
            "local": {"file_change": "allow", "command_execution": "allow"},
        }));
        // What the run's latest launch record says is what counts: here it
        // ran with isolation disabled under an otherwise allowed host class.
        let latest = run("local", "disabled");
        for (method, class) in [("m/file", "file_change"), ("m/exec", "command_execution")] {
            assert_eq!(
                decide_accept(&contract, &policy, &latest, class, &offered(method)),
                Some(AcceptRefusal::NotEnforced {
                    host_class: "local".to_owned(),
                    isolation_mode: "disabled".to_owned(),
                })
            );
        }
    }

    /// An accept binds reviewable content only where the rule requires it:
    /// none delivered refuses, another digest refuses naming the current one,
    /// and the delivered digest passes.
    #[test]
    fn an_accept_must_name_the_newest_delivered_review_content() {
        let delivered = ApprovalReviewContent::Delivered {
            review_digest: "a".repeat(64),
            content: json!([{"diff": "+a"}]),
            event: json!({}),
        };
        assert_eq!(
            review_content_refusal(&ApprovalReviewContent::NotRequired, None),
            None
        );
        assert_eq!(
            review_content_refusal(&ApprovalReviewContent::NotDelivered, Some(&"a".repeat(64))),
            Some(AcceptRefusal::ReviewContentNotDelivered)
        );
        assert_eq!(
            review_content_refusal(&delivered, Some(&"a".repeat(64))),
            None
        );
        for named in [None, Some("b".repeat(64))] {
            assert_eq!(
                review_content_refusal(&delivered, named.as_deref()),
                Some(AcceptRefusal::ReviewContentMismatch {
                    review_digest: "a".repeat(64)
                })
            );
        }
        // The rule's declaration is read from the frozen contract by method.
        let contract = json!({"server_requests": [
            {"method": "m/file", "operation_class": "file_change", "review_content": {
                "event_type": "item.patch", "item_pointer": "/message/params/itemId",
                "event_item_pointer": "/item_id", "content_pointer": "/changes"}},
            {"method": "m/exec", "operation_class": "command_execution"},
        ]});
        let rule = review_content_rule(&contract, Some("m/file")).unwrap();
        assert_eq!(rule.event_type, "item.patch");
        assert_eq!(rule.event_item_pointer, "/item_id");
        assert_eq!(rule.content_pointer, "/changes");
        assert!(review_content_rule(&contract, Some("m/exec")).is_none());
        assert!(review_content_rule(&contract, None).is_none());
    }

    #[test]
    fn the_admitted_profile_not_the_worker_decides_whether_accept_is_allowed() {
        let contract = json!({"server_requests": [
            {"method": "m/exec", "operation_class": "command_execution", "deny_only": true},
            {"method": "m/file", "operation_class": "file_change"},
        ]});
        // A worker that reports accept for a deny-only method is not believed.
        assert_eq!(
            rule_verdict(&contract, Some("m/exec"), "command_execution"),
            RuleVerdict::DenyOnly
        );
        assert_eq!(
            rule_verdict(&contract, Some("m/file"), "file_change"),
            RuleVerdict::Acceptable
        );
        // The class is the rule's: a worker cannot move a deny-only method
        // into an acceptable class by reporting another class.
        assert_eq!(
            rule_verdict(&contract, Some("m/exec"), "file_change"),
            RuleVerdict::ClassMismatch {
                profile_class: "command_execution".to_owned()
            }
        );
        // A method the profile does not name, or a request with none, is refused.
        assert_eq!(
            rule_verdict(&contract, Some("m/invented"), "file_change"),
            RuleVerdict::UnnamedMethod
        );
        assert_eq!(
            rule_verdict(&contract, None, "file_change"),
            RuleVerdict::UnnamedMethod
        );
        assert_eq!(
            rule_verdict(&json!({}), Some("m/file"), "file_change"),
            RuleVerdict::UnnamedMethod
        );
    }

    #[test]
    fn the_worker_fence_moves_only_running_or_recoverable_sessions() {
        for policy in SESSION_STATE_POLICY {
            assert_eq!(
                policy.worker_fence_moves_session,
                matches!(
                    policy.state,
                    "admitted"
                        | "binding"
                        | "idle"
                        | "turn_running"
                        | "awaiting_approval"
                        | "recovering"
                        | "outcome_unknown"
                        | "draining"
                ),
                "{}",
                policy.state
            );
        }
        let list = worker_fence_moved_states_sql();
        assert_eq!(list.split(',').count(), 8);
        for excluded in [
            "terminal",
            "frozen",
            "publish_ready",
            "freezing",
            "verifying",
            "qualifying",
            "publishing",
            "discarding",
        ] {
            assert!(!list.contains(excluded), "{excluded}");
        }
    }

    #[test]
    fn only_running_or_recoverable_states_settle_without_a_worker() {
        let settleable: Vec<&str> = SESSION_STATE_POLICY
            .iter()
            .filter(|policy| policy.settles_without_worker)
            .map(|policy| policy.state)
            .collect();
        assert_eq!(
            settleable,
            ["admitted", "binding", "recovering", "outcome_unknown"]
        );
    }

    #[test]
    fn every_generated_settle_list_is_exactly_the_states_it_names() {
        // Each list was a literal in its SQL before the table generated it;
        // these are those literals, in table order.
        assert_eq!(
            worker_fence_moved_states_sql(),
            "'admitted','binding','idle','turn_running','awaiting_approval','recovering',\
             'outcome_unknown','draining'"
        );
        assert_eq!(
            failed_start_settled_states_sql(),
            "'admitted','binding','recovering','outcome_unknown'"
        );
        assert_eq!(
            unattached_settled_states_sql(),
            "'admitted','recovering','outcome_unknown'"
        );
        assert_eq!(
            start_claimed_lock_states_sql(),
            "'admitted','binding','outcome_unknown'"
        );
        // The unattached settlement is the worker-less settlement less the one
        // state that has always recorded its worker.
        for policy in SESSION_STATE_POLICY {
            assert_eq!(
                policy.settles_unattached,
                policy.settles_without_worker && policy.state != "binding",
                "{}",
                policy.state
            );
        }
    }

    fn bounded(
        kind: DedicatedSessionBoundedOutcomeKind,
        dimension: Option<ryeos_runtime::callback::DedicatedSessionBoundedBudgetDimension>,
    ) -> DedicatedSessionBoundedOutcome {
        DedicatedSessionBoundedOutcome {
            kind,
            dimension,
            approval: None,
        }
    }

    #[test]
    fn terminal_outcome_kind_maps_every_bounded_outcome() {
        use DedicatedSessionBoundedOutcomeKind as Kind;
        use ryeos_runtime::callback::DedicatedSessionBoundedBudgetDimension as Dimension;
        let cases = [
            (
                bounded(Kind::Completed, None),
                Some("completed"),
                "completed",
            ),
            (
                bounded(Kind::BudgetExhausted, Some(Dimension::Duration)),
                Some("cancelled"),
                "deadline",
            ),
            (
                bounded(Kind::BudgetExhausted, Some(Dimension::WorkerExecutions)),
                Some("cancelled"),
                "budget",
            ),
            (
                bounded(Kind::BudgetExhausted, Some(Dimension::ProviderContacts)),
                Some("cancelled"),
                "budget",
            ),
            (
                bounded(Kind::ApprovalRequired, None),
                Some("cancelled"),
                "approval_required",
            ),
            (
                bounded(Kind::OutcomeUnknown, None),
                Some("cancelled"),
                "outcome_unknown",
            ),
            (
                bounded(Kind::WorkerFailure, None),
                Some("cancelled"),
                "worker_failure",
            ),
            (
                bounded(Kind::RetryableUncontactedExhausted, None),
                Some("cancelled"),
                "failed",
            ),
        ];
        for (outcome, reason, expected) in cases {
            assert_eq!(
                terminal_outcome_kind(reason, Some(&outcome)),
                expected,
                "{outcome:?}"
            );
        }
        // With no bounded outcome the lifecycle terminal reason decides.
        assert_eq!(terminal_outcome_kind(Some("cancelled"), None), "cancelled");
        assert_eq!(terminal_outcome_kind(Some("completed"), None), "completed");
        assert_eq!(
            terminal_outcome_kind(Some("credential_revoked"), None),
            "failed"
        );
        assert_eq!(terminal_outcome_kind(None, None), "failed");
    }

    #[test]
    fn a_declared_failure_value_turns_a_completed_turn_into_worker_failure() {
        let declared = json!({"pointer": "/status", "failure_values": ["crashed", "failed"]});
        for (status, expected) in [
            ("crashed", "worker_failure"),
            ("failed", "worker_failure"),
            ("completed", "completed"),
            ("interrupted", "completed"),
        ] {
            assert_eq!(
                apply_result_status("completed", &json!({"status": status}), &declared),
                expected,
                "{status}"
            );
        }
        // No declaration, an absent or non-string value: unchanged.
        for result in [
            json!({"status": "crashed"}),
            json!({}),
            json!({"status": 1}),
            Value::Null,
        ] {
            assert_eq!(
                apply_result_status("completed", &result, &Value::Null),
                "completed"
            );
        }
        for result in [json!({}), json!({"status": ["failed"]}), Value::Null] {
            assert_eq!(
                apply_result_status("completed", &result, &declared),
                "completed"
            );
        }
        // Only a completed turn is reclassified; other outcomes stand.
        for kind in [
            "deadline",
            "budget",
            "cancelled",
            "failed",
            "approval_required",
        ] {
            assert_eq!(
                apply_result_status(kind, &json!({"status": "crashed"}), &declared),
                kind
            );
        }
    }

    #[test]
    fn the_result_payload_is_the_marked_event_for_the_fence_turn() {
        let marked = |turn: &str, text: &str| {
            json!({"event_type":"turn.completed","result":true,
                   "payload":{"turn_id":turn,"result":{"text":text}}})
        };
        let plain = json!({"event_type":"turn.started","payload":{"turn_id":"t1"}});
        let batch =
            json!({"events":[plain.clone(), marked("t1", "one")],"session_observations":[]});
        assert_eq!(
            select_result_payload(&batch, "t1"),
            json!({"turn_id":"t1","result":{"text":"one"}})
        );
        // Several marked events in one batch: the payload names its own turn.
        let two = json!({"events":[marked("t1", "one"), marked("t2", "two")],
                         "session_observations":[]});
        assert_eq!(select_result_payload(&two, "t2")["result"]["text"], "two");
        assert_eq!(select_result_payload(&two, "t3"), Value::Null);
        // No marked event, no result.
        let none = json!({"events":[plain],"session_observations":[]});
        assert_eq!(select_result_payload(&none, "t1"), Value::Null);
    }

    #[test]
    fn a_worker_event_may_carry_the_result_marker_and_defaults_to_unmarked() {
        let marked: WorkerEvent = serde_json::from_value(
            json!({"event_type":"turn.completed","payload":{},"result":true}),
        )
        .unwrap();
        assert!(marked.result);
        let plain: WorkerEvent =
            serde_json::from_value(json!({"event_type":"turn.started","payload":{}})).unwrap();
        assert!(!plain.result);
        assert!(
            serde_json::from_value::<WorkerEvent>(json!({"event_type":"x","payload":{},"extra":1}))
                .is_err()
        );
    }

    #[test]
    fn workload_child_identity_refuses_thread_root_and_owner_contradictions() {
        use crate::runtime_db::RuntimeActionMode;
        let check = |mode, thread: &str, root: &str, upstream: Option<&str>, owner| {
            validate_workload_child_identity(
                "fp:owner",
                mode,
                "T-placement",
                "T-root",
                "T-child",
                WorkloadChildPlacement {
                    thread_id: thread,
                    chain_root_id: root,
                    upstream_thread_id: upstream,
                    requested_by: owner,
                },
            )
        };
        // An awaited or detached child is its own chain root.
        for mode in [RuntimeActionMode::AwaitedRoot, RuntimeActionMode::Detached] {
            assert!(check(mode, "T-child", "T-child", None, Some("fp:owner")).is_ok());
            for (thread, root, owner) in [
                ("T-other", "T-child", Some("fp:owner")),
                ("T-child", "T-root", Some("fp:owner")),
                ("T-child", "T-child", Some("fp:other")),
                ("T-child", "T-child", None),
            ] {
                assert!(check(mode, thread, root, None, owner).is_err());
            }
        }
        // An inline child lives in the placement's chain with the placement
        // thread as upstream.
        assert!(
            check(
                RuntimeActionMode::Inline,
                "T-child",
                "T-root",
                Some("T-placement"),
                Some("fp:owner")
            )
            .is_ok()
        );
        for (thread, root, upstream, owner) in [
            ("T-other", "T-root", Some("T-placement"), Some("fp:owner")),
            ("T-child", "T-child", Some("T-placement"), Some("fp:owner")),
            ("T-child", "T-root", None, Some("fp:owner")),
            ("T-child", "T-root", Some("T-other"), Some("fp:owner")),
            ("T-child", "T-root", Some("T-placement"), Some("fp:other")),
            ("T-child", "T-root", Some("T-placement"), None),
        ] {
            assert!(check(RuntimeActionMode::Inline, thread, root, upstream, owner).is_err());
        }
    }

    #[test]
    fn public_command_surface_uses_only_frozen_selected_public_routes() {
        let contract = json!({
            "route_sets": {"selected": ["public.explicit", "public.default", "recovery.inspect"]},
            "routes": [
                {"id": "public.explicit", "audience": "public"},
                {"id": "public.default"},
                {"id": "recovery.inspect", "audience": "runtime"},
                {"id": "other.public", "audience": "public"}
            ]
        });
        let config = json!({"route_set": "selected"});
        for route_id in ["public.explicit", "public.default"] {
            validate_public_command_surface(
                &contract,
                &config,
                &json!({"route_id": route_id, "payload": {}}),
            )
            .unwrap();
        }
        for route_id in ["recovery.inspect", "other.public", "unknown"] {
            assert!(
                validate_public_command_surface(
                    &contract,
                    &config,
                    &json!({"route_id": route_id, "payload": {}}),
                )
                .is_err(),
                "{route_id} must be rejected before reservation or worker contact"
            );
        }
        for payload in [
            json!({"route_id": "public.explicit"}),
            json!({"route_id": 1, "payload": {}}),
            json!({"route_id": "public.explicit", "payload": {}, "ryeos_control": {}}),
        ] {
            assert!(validate_public_command_surface(&contract, &config, &payload).is_err());
        }
        let command = json!({"route_id": "public.explicit", "payload": {}});
        for config in [json!({}), json!({"route_set": "other"})] {
            assert!(validate_public_command_surface(&contract, &config, &command).is_err());
        }
        for audience in [Value::Null, json!("unknown")] {
            let mut changed = contract.clone();
            changed["routes"][0]["audience"] = audience;
            assert!(validate_public_command_surface(&changed, &config, &command).is_err());
        }
    }

    #[test]
    fn retirement_recovery_cannot_overrule_a_retained_process_owner() {
        for outcome in [
            ExclusiveRetirementOutcome::Reserved,
            ExclusiveRetirementOutcome::Unproved,
        ] {
            assert_eq!(
                resolve_worker_retirement(outcome, || {
                    panic!("a current owner must not be overridden by identity-based recovery")
                }),
                "unproved"
            );
        }
        assert_eq!(
            resolve_worker_retirement(ExclusiveRetirementOutcome::Reaped, || {
                panic!("proved owner settlement must not signal a potentially reused process")
            }),
            "reaped"
        );
        for (proved, expected) in [(true, "reaped"), (false, "unproved")] {
            assert_eq!(
                resolve_worker_retirement(ExclusiveRetirementOutcome::Absent, || proved),
                expected
            );
        }
    }

    fn bounded_command(
        attempt: u32,
        sequence: u64,
        state: &str,
    ) -> crate::runtime_db::DedicatedSessionCommandRecord {
        crate::runtime_db::DedicatedSessionCommandRecord {
            placement_thread_id: "T-placement".to_owned(),
            command_sequence: sequence,
            idempotency_key: format!("bounded:T-placement:turn-start:attempt:{attempt}"),
            worker_boot_epoch: u64::from(attempt),
            command_kind: "route".to_owned(),
            request_digest: "a".repeat(64),
            payload: json!({"route_id":"turn.start","payload":{}}),
            state: state.to_owned(),
            result: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        }
    }

    #[test]
    fn bounded_attempt_projection_advances_only_after_verified_uncontacted() {
        let mut attempts = vec![
            (1, bounded_command(1, 2, "failed"), "verified_uncontacted"),
            (2, bounded_command(2, 4, "completed"), "contacted_settled"),
        ];
        let (projection, settled, last_contact) =
            canonical_bounded_attempts(&mut attempts).unwrap();
        assert_eq!(projection.len(), 2);
        assert_eq!(settled, Some((2, 4)));
        assert_eq!(last_contact, Some("contacted_settled"));

        let mut advanced_after_unknown = vec![
            (
                1,
                bounded_command(1, 2, "outcome_unknown"),
                "outcome_unknown",
            ),
            (2, bounded_command(2, 3, "completed"), "contacted_settled"),
        ];
        assert!(canonical_bounded_attempts(&mut advanced_after_unknown).is_err());

        let mut gap = vec![(2, bounded_command(2, 2, "completed"), "contacted_settled")];
        assert!(canonical_bounded_attempts(&mut gap).is_err());
    }

    #[test]
    fn the_not_idle_error_reads_with_its_code_and_names_the_state() {
        let error = BoundedRouteSessionNotIdle {
            session_state: "turn_running".to_owned(),
        };
        assert!(
            error
                .to_string()
                .starts_with(&format!("{BOUNDED_ROUTE_SESSION_NOT_IDLE}: ")),
            "{error}"
        );
        assert!(error.to_string().contains("`turn_running`"), "{error}");
    }

    #[test]
    fn a_contact_past_the_completion_fence_is_found_and_one_at_or_before_it_is_not() {
        // The fence is the completed turn's command (sequence 2).
        assert_eq!(
            first_contact_past_fence(2, [(1, "contacted_settled"), (2, "contacted_settled")]),
            None
        );
        assert_eq!(
            first_contact_past_fence(2, [(2, "contacted_settled"), (3, "outcome_unknown")]),
            Some((3, "outcome_unknown"))
        );
        assert_eq!(
            first_contact_past_fence(2, [(3, "contacted_failed"), (4, "contacted_settled")]),
            Some((3, "contacted_failed"))
        );
        // A command past the fence that was proved uncontacted does not count.
        for uncontacted in [
            "verified_uncontacted",
            "reserved_uncontacted",
            "budget_exhausted_uncontacted",
        ] {
            assert_eq!(first_contact_past_fence(2, [(3, uncontacted)]), None);
        }
        // A class this rule has never heard of counts as contact.
        assert_eq!(
            first_contact_past_fence(2, [(3, "a_future_contact_class")]),
            Some((3, "a_future_contact_class"))
        );
        assert_eq!(first_contact_past_fence(2, []), None);
    }

    #[test]
    fn bounded_attempt_key_is_exactly_placement_and_step_scoped() {
        assert_eq!(
            bounded_attempt_key("T-placement", "bounded:T-placement:session-start:attempt:3")
                .unwrap(),
            Some(("session-start", 3))
        );
        assert!(
            bounded_attempt_key("T-placement", "bounded:T-other:turn-start:attempt:1").is_err()
        );
        assert!(
            bounded_attempt_key("T-placement", "bounded:T-placement:turn-start:attempt:01")
                .is_err()
        );
    }

    fn bounded_admission_config() -> Value {
        json!({
            "max_lifetime_seconds":60,
            "mode":{
                "kind":"bounded_turn",
                "session_start_route":"session.start",
                "turn_start_route":"turn.start",
                "max_uncontacted_attempts":3,
            },
        })
    }

    #[test]
    fn bounded_command_admission_binds_signed_ceiling_and_sealed_goal() {
        let config = bounded_admission_config();
        let parameters = json!({
            "goal":{
                "session_start_payload":{"workspace":"candidate"},
                "turn_start_payload":{"prompt":"admitted task"},
            },
        });
        let admitted = json!({"route_id":"turn.start","payload":{"prompt":"admitted task"}});
        let check = |key: &str, payload: &Value| {
            admitted_bounded_command_step(
                &config,
                &parameters,
                "T-placement",
                key,
                "route",
                payload,
            )
        };
        assert_eq!(
            check("bounded:T-placement:turn-start:attempt:3", &admitted).unwrap(),
            Some(("turn-start", 3)),
        );
        assert!(check("bounded:T-placement:turn-start:attempt:4", &admitted).is_err());
        assert!(
            check(
                "bounded:T-placement:turn-start:attempt:2",
                &json!({"route_id":"turn.start","payload":{"prompt":"replacement task"}}),
            )
            .is_err()
        );
        assert!(
            check(
                "bounded:T-placement:turn-start:attempt:1",
                &json!({"route_id":"session.start","payload":{"prompt":"admitted task"}}),
            )
            .is_err()
        );
        assert!(
            check(
                "bounded:T-placement:turn-start:attempt:1",
                &json!({"route_id":"turn.start","payload":{"prompt":"admitted task"},"extra":true}),
            )
            .is_err()
        );
        assert!(
            admitted_bounded_command_step(
                &config,
                &json!({}),
                "T-placement",
                "bounded:T-placement:turn-start:attempt:1",
                "route",
                &admitted,
            )
            .is_err()
        );
        assert_eq!(
            admitted_bounded_command_step(
                &json!({"mode":{"kind":"session"}}),
                &json!({}),
                "T-placement",
                "owner-command",
                "route",
                &json!({"payload":"interactive"}),
            )
            .unwrap(),
            None
        );
    }

    fn continuation_admission_config() -> Value {
        json!({
            "max_lifetime_seconds":60,
            "mode":{
                "kind":"bounded_turn",
                "continuation":"completed_predecessor",
                "turn_start_route":"turn.start",
                "max_uncontacted_attempts":3,
            },
        })
    }

    #[test]
    fn workload_error_response_is_a_failed_command() {
        assert!(command_response_succeeded(&json!({
            "response":{"result":{"ok":true}},"session_observations":[],
        })));
        assert!(command_response_succeeded(
            &json!({"session_observations":[]})
        ));
        assert!(!command_response_succeeded(&json!({
            "response":{"error":{"code":-32000,"message":"refused"}},
            "session_observations":[],
        })));
    }

    #[test]
    fn continuation_mode_is_recognised_and_closed() {
        assert!(!bounded_mode_is_continuation(&bounded_admission_config()).unwrap());
        assert!(bounded_mode_is_continuation(&continuation_admission_config()).unwrap());
        let mut with_session_start = continuation_admission_config();
        with_session_start["mode"]["session_start_route"] = json!("session.start");
        assert!(bounded_mode_is_continuation(&with_session_start).is_err());
        let mut unknown = continuation_admission_config();
        unknown["mode"]["continuation"] = json!("any_session");
        assert!(bounded_mode_is_continuation(&unknown).is_err());
        assert!(bounded_mode_is_continuation(&json!({})).is_err());
    }

    #[test]
    fn a_continuation_admits_its_turn_start_and_never_a_session_start() {
        let config = continuation_admission_config();
        let parameters = json!({
            "continue_from":"T-predecessor",
            "goal":{"turn_start_payload":{"prompt":"go on"}},
        });
        let turn = json!({"route_id":"turn.start","payload":{"prompt":"go on"}});
        assert_eq!(
            admitted_bounded_command_step(
                &config,
                &parameters,
                "T-placement",
                "bounded:T-placement:turn-start:attempt:1",
                "route",
                &turn,
            )
            .unwrap(),
            Some(("turn-start", 1)),
        );
        assert!(
            admitted_bounded_command_step(
                &config,
                &parameters,
                "T-placement",
                "bounded:T-placement:session-start:attempt:1",
                "route",
                &json!({"route_id":"session.start","payload":{}}),
            )
            .is_err(),
            "a continuation has no admitted session-start route"
        );
    }

    #[test]
    fn a_continuation_turn_needs_no_settled_session_start() {
        assert!(
            validate_next_bounded_attempt(
                false,
                "turn-start",
                1,
                Some(1),
                &mut Vec::new(),
                &mut Vec::new(),
            )
            .is_err()
        );
        assert!(
            validate_next_bounded_attempt(
                true,
                "turn-start",
                1,
                Some(1),
                &mut Vec::new(),
                &mut Vec::new(),
            )
            .is_ok()
        );
        let mut session_start = bounded_command(1, 1, "completed");
        session_start.idempotency_key = "bounded:T-placement:session-start:attempt:1".to_owned();
        assert!(
            validate_next_bounded_attempt(
                true,
                "turn-start",
                1,
                Some(2),
                &mut vec![(1, session_start, "contacted_settled")],
                &mut Vec::new(),
            )
            .is_err(),
            "a continuation ledger never holds a session-start attempt"
        );
    }

    #[test]
    fn bounded_contact_admission_requires_exact_uncontacted_predecessors() {
        let session_start = || {
            let mut record = bounded_command(1, 1, "completed");
            record.idempotency_key = "bounded:T-placement:session-start:attempt:1".to_owned();
            record.payload = json!({"route_id":"session.start","payload":{}});
            vec![(1, record, "contacted_settled")]
        };
        assert!(
            validate_next_bounded_attempt(
                false,
                "turn-start",
                1,
                Some(1),
                &mut Vec::new(),
                &mut Vec::new(),
            )
            .is_err()
        );
        assert!(
            validate_next_bounded_attempt(
                false,
                "turn-start",
                1,
                Some(2),
                &mut session_start(),
                &mut Vec::new(),
            )
            .is_ok()
        );
        assert!(
            validate_next_bounded_attempt(
                false,
                "session-start",
                2,
                Some(2),
                &mut session_start(),
                &mut Vec::new(),
            )
            .is_err()
        );
        for (state, contact) in [
            ("completed", "contacted_settled"),
            ("outcome_unknown", "outcome_unknown"),
            ("failed", "budget_exhausted_uncontacted"),
            ("committed", "reserved_uncontacted"),
        ] {
            let mut prior = vec![(1, bounded_command(1, 2, state), contact)];
            assert!(
                validate_next_bounded_attempt(
                    false,
                    "turn-start",
                    2,
                    Some(3),
                    &mut session_start(),
                    &mut prior,
                )
                .is_err()
            );
        }
        let mut uncontacted = vec![(1, bounded_command(1, 2, "failed"), "verified_uncontacted")];
        assert!(
            validate_next_bounded_attempt(
                false,
                "turn-start",
                2,
                Some(3),
                &mut session_start(),
                &mut uncontacted,
            )
            .is_ok()
        );
        assert!(
            validate_next_bounded_attempt(
                false,
                "turn-start",
                3,
                Some(3),
                &mut session_start(),
                &mut uncontacted,
            )
            .is_err()
        );
        assert!(
            validate_next_bounded_attempt(
                false,
                "turn-start",
                2,
                Some(2),
                &mut session_start(),
                &mut uncontacted,
            )
            .is_err()
        );
    }

    #[test]
    fn a_passed_lifetime_deadline_only_refuses_the_next_contact() {
        // Pins current behaviour. The deadline check is a refusal evaluated
        // when a contact is admitted; it names which deadline passed and
        // carries the `budget_exhausted` code. Nothing in it retires an idle
        // worker, so an idle session past its deadline is still refused only
        // on its next turn.
        let lifetime = validate_hosted_contact_deadlines(Some(1_000), None, 1_000)
            .unwrap_err()
            .to_string();
        assert!(lifetime.starts_with("budget_exhausted:"), "{lifetime}");
        assert!(lifetime.contains("absolute lifetime"), "{lifetime}");
        let aggregate = validate_hosted_contact_deadlines(None, Some(1_000), 1_000)
            .unwrap_err()
            .to_string();
        assert!(aggregate.starts_with("budget_exhausted:"), "{aggregate}");
        assert!(aggregate.contains("aggregate execution"), "{aggregate}");
        // The session lifetime is checked first when both have passed.
        let both = validate_hosted_contact_deadlines(Some(1_000), Some(1_000), 5_000)
            .unwrap_err()
            .to_string();
        assert!(both.contains("absolute lifetime"), "{both}");
        // Just before the deadline the contact is still admitted.
        assert!(validate_hosted_contact_deadlines(Some(1_000), Some(1_000), 999).is_ok());
    }

    #[test]
    fn bounded_contact_deadline_is_creation_anchored_and_checked_for_overflow() {
        let config = bounded_admission_config();
        assert_eq!(
            bounded_session_deadline(&config, 123, 603_600).unwrap(),
            Some(60_123)
        );
        assert!(bounded_session_deadline(&config, i64::MAX - 1, 603_600).is_err());
        let mut invalid = config;
        invalid["max_lifetime_seconds"] = json!(0);
        assert!(bounded_session_deadline(&invalid, 123, 603_600).is_err());
        // The ceiling is read from the signed kind data it is given, not a
        // fixed number: the same stated lifetime passes or fails with it.
        invalid["max_lifetime_seconds"] = json!(603_601);
        assert!(bounded_session_deadline(&invalid, 123, 603_600).is_err());
        assert!(bounded_session_deadline(&invalid, 123, 604_800).is_ok());
        invalid["max_lifetime_seconds"] = json!(100);
        assert!(bounded_session_deadline(&invalid, 123, 99).is_err());
        assert_eq!(
            bounded_session_deadline(&json!({"mode":{"kind":"session"}}), 123, 603_600,).unwrap(),
            None
        );
        assert!(validate_hosted_contact_deadlines(Some(60_123), Some(70_000), 60_122).is_ok());
        assert!(validate_hosted_contact_deadlines(Some(60_123), Some(70_000), 60_123).is_err());
        assert!(validate_hosted_contact_deadlines(Some(60_123), Some(60_000), 60_000).is_err());
        assert!(validate_hosted_contact_deadlines(None, Some(60_000), 60_000).is_err());
        assert!(validate_hosted_contact_deadlines(None, None, i64::MAX).is_ok());
    }

    fn session_fixture() -> DedicatedSessionRecord {
        DedicatedSessionRecord {
            placement_thread_id: "T-placement".to_owned(),
            chain_root_id: "T-root".to_owned(),
            owner_principal: "fp:owner".to_owned(),
            admitted_capsule_hash: "a".repeat(64),
            worker_instance_id: Some("worker-one".to_owned()),
            worker_boot_epoch: Some(3),
            workspace_id: "W-one".to_owned(),
            candidate_required: false,
            candidate_disposition: crate::runtime_db::DedicatedCandidateDisposition::OwnerDecision,
            credential_profile_id: "P-one".to_owned(),
            credential_generation: 1,
            remote_thread_id: Some("upstream-thread".to_owned()),
            current_turn_id: None,
            state: "idle".to_owned(),
            send_boundary: "settled".to_owned(),
            candidate_snapshot_hash: None,
            candidate_validation_hash: None,
            candidate_evaluation_hash: None,
            candidate_evaluation: None,
            candidate_qualification: None,
            candidate_disposition_root_id: None,
            candidate_disposition_operation_id: None,
            publication_result: None,
            completion_fence: None,
            bounded_outcome: None,
            terminal_reason: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        }
    }

    fn batch_with_observation_count(count: usize) -> WorkerObservationBatch {
        WorkerObservationBatch {
            first_sequence: 1,
            count: 1,
            previous_digest: None,
            batch_digest: "a".repeat(64),
            events: vec![json!({"sequence": 1})],
            session_observations: (0..count)
                .map(|index| json!({"kind": "fixture", "index": index}))
                .collect(),
        }
    }

    #[test]
    fn command_reply_without_events_preserves_enrollment_and_raw_response_identity() {
        let result = json!({
            "response":{"device_code":"fixture-ephemeral-code"},
            "result_retention":"ephemeral",
            "session_observations":[{
                "kind":"credential_enrollment_started",
                "login_id":"login-one",
                "ttl_seconds":600,
            }],
        });
        let original = result.clone();
        let response_digest = ryeos_state::objects::canonical_value_digest(&result).unwrap();
        let batch = canonical_command_observation_batch(&result, 16).unwrap();
        assert_eq!(batch["events"], json!([]));
        assert_eq!(
            batch["session_observations"],
            result["session_observations"]
        );
        assert_eq!(batch.as_object().unwrap().len(), 2);
        assert!(!batch.to_string().contains("fixture-ephemeral-code"));
        assert_eq!(result, original);
        assert_eq!(
            ryeos_state::objects::canonical_value_digest(&result).unwrap(),
            response_digest
        );
        assert_ne!(
            ryeos_state::objects::canonical_value_digest(&batch).unwrap(),
            response_digest
        );
        let session = session_fixture();
        validate_new_state_transition_sequence_for_session(&session, 3, &batch).unwrap();
        assert!(
            approval_request_fact_events(&session, 3, &batch)
                .unwrap()
                .is_empty()
        );
        assert!(
            state_transition_fact_events(
                &session,
                3,
                &batch,
                json!({"kind":"command_response"}),
                Some((1, &"b".repeat(64))),
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn command_batch_rejects_malformed_arrays_and_requires_session_observations() {
        for invalid in [Value::Null, json!({}), json!(true), json!("[]")] {
            assert!(
                canonical_command_observation_batch(
                    &json!({"events":invalid,"session_observations":[]}),
                    16,
                )
                .is_err()
            );
            assert!(
                canonical_command_observation_batch(
                    &json!({"events":[],"session_observations":invalid}),
                    16,
                )
                .is_err()
            );
        }
        assert!(canonical_command_observation_batch(&json!({"events":[]}), 16).is_err());
        assert!(
            canonical_command_observation_batch(&json!({"session_observations":[]}), 16).is_ok()
        );
    }

    #[test]
    fn command_batch_bounds_apply_before_authoritative_append() {
        let mut result = json!({
            "events":vec![json!({"event_type":"fixture","payload":{}}); MAX_WORKER_EVENTS_PER_RESPONSE],
            "session_observations":vec![json!({"kind":"remote_thread","id":"upstream-thread"}); 17],
        });
        assert!(
            canonical_command_observation_batch(
                &result,
                command_observation_limit("route").unwrap()
            )
            .is_err()
        );
        assert!(
            canonical_command_observation_batch(
                &result,
                command_observation_limit("reattach").unwrap()
            )
            .is_ok()
        );
        result["events"]
            .as_array_mut()
            .unwrap()
            .push(json!({"event_type":"fixture","payload":{}}));
        let error = canonical_command_observation_batch(
            &result,
            command_observation_limit("reattach").unwrap(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("too many events"));
    }

    /// A worker's fixed approval replies: digests and labels per choice.
    fn fixture_approval_replies(accept_digest: &str) -> Value {
        json!({
            "accept":{
                "reply_digest":accept_digest,
                "worker_option_label":"accept",
                "worker_option_scope":"once",
            },
            "decline":{
                "reply_digest":"d".repeat(64),
                "worker_option_label":"decline",
                "worker_option_scope":"once",
            },
            "expire":{
                "reply_digest":"d".repeat(64),
                "worker_option_label":"decline",
                "worker_option_scope":"turn",
            },
        })
    }

    fn fixture_approval_payload(replies: Value) -> Value {
        json!({
            "request_id":5,
            "request_digest":"b".repeat(64),
            "operation_class":"command",
            "display":{},
            "upstream_session_id":"upstream-thread",
            "operation_id":"turn-one",
            "option_set_digest":ryeos_state::objects::canonical_value_digest(&replies).unwrap(),
            "replies":replies,
        })
    }

    #[test]
    fn the_option_set_digest_is_part_of_the_operation_id_not_the_approval_id() {
        let mut session = session_fixture();
        session.current_turn_id = Some("turn-one".to_owned());
        session.state = "turn_running".to_owned();
        let first = approval_request_authority(
            &session,
            3,
            &fixture_approval_payload(fixture_approval_replies(&"c".repeat(64))),
            true,
        )
        .unwrap();
        let other = approval_request_authority(
            &session,
            3,
            &fixture_approval_payload(fixture_approval_replies(&"e".repeat(64))),
            true,
        )
        .unwrap();
        // The same request is the same approval whatever its replies; the
        // operation that records it binds the option set.
        assert_eq!(first.fence.approval_id, other.fence.approval_id);
        assert_ne!(first.option_set_digest, other.option_set_digest);
        assert_ne!(
            first.fence.approval_operation_id,
            other.fence.approval_operation_id
        );
        assert_eq!(
            first.option_set_digest,
            ryeos_state::objects::canonical_value_digest(&first.replies).unwrap()
        );
        // The scope is part of the option set.
        let mut rescoped = fixture_approval_replies(&"c".repeat(64));
        rescoped["expire"]["worker_option_scope"] = json!("once");
        let rescoped =
            approval_request_authority(&session, 3, &fixture_approval_payload(rescoped), true)
                .unwrap();
        assert_eq!(rescoped.fence.approval_id, first.fence.approval_id);
        assert_ne!(rescoped.option_set_digest, first.option_set_digest);
        assert_ne!(
            rescoped.fence.approval_operation_id,
            first.fence.approval_operation_id
        );

        // A claimed option-set digest that is not the digest of the reported
        // replies is refused.
        let mut claimed = fixture_approval_payload(fixture_approval_replies(&"c".repeat(64)));
        claimed["option_set_digest"] = json!("f".repeat(64));
        let refusal = approval_request_authority(&session, 3, &claimed, true)
            .err()
            .unwrap();
        assert!(refusal.to_string().contains("approval_option_set_mismatch"));

        // Exactly three entries, each a canonical digest and a bounded label.
        for broken in [
            json!({"accept":{
                "reply_digest":"c".repeat(64),
                "worker_option_label":"accept",
                "worker_option_scope":"once",
            }}),
            {
                let mut replies = fixture_approval_replies(&"c".repeat(64));
                replies["always"] = replies["accept"].clone();
                replies
            },
            {
                let mut replies = fixture_approval_replies(&"c".repeat(64));
                replies["accept"]["reply_digest"] = json!("not-a-digest");
                replies
            },
            {
                let mut replies = fixture_approval_replies(&"c".repeat(64));
                replies["decline"]["worker_option_label"] = json!("");
                replies
            },
            {
                let mut replies = fixture_approval_replies(&"c".repeat(64));
                replies["expire"]["reply"] = json!({"decision":"decline"});
                replies
            },
            {
                let mut replies = fixture_approval_replies(&"c".repeat(64));
                replies["accept"]["worker_option_scope"] = json!("session");
                replies
            },
            {
                let mut replies = fixture_approval_replies(&"c".repeat(64));
                replies["decline"]
                    .as_object_mut()
                    .unwrap()
                    .remove("worker_option_scope");
                replies
            },
        ] {
            assert!(
                approval_request_authority(&session, 3, &fixture_approval_payload(broken), true)
                    .is_err()
            );
        }

        let facts = approval_request_fact_events(
            &session,
            3,
            &json!({
                "events":[{
                    "event_type":"approval.requested",
                    "payload":fixture_approval_payload(fixture_approval_replies(&"c".repeat(64))),
                }],
            }),
        )
        .unwrap();
        assert_eq!(facts[0].payload["replies"], first.replies);
        assert_eq!(
            facts[0].payload["option_set_digest"],
            first.option_set_digest
        );
        assert_eq!(
            facts[0].payload["operation_id"],
            first.fence.approval_operation_id
        );
    }

    #[test]
    fn command_batch_preserves_approval_authority() {
        let mut session = session_fixture();
        session.current_turn_id = Some("turn-one".to_owned());
        session.state = "turn_running".to_owned();
        let result = json!({
            "events":[{
                "event_type":"approval.requested",
                "payload":fixture_approval_payload(fixture_approval_replies(&"c".repeat(64))),
            }],
            "session_observations":[],
        });
        let batch = canonical_command_observation_batch(&result, 16).unwrap();
        assert_eq!(batch, result);
        let facts = approval_request_fact_events(&session, 3, &batch).unwrap();
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].payload["turn_id"], "turn-one");
        assert_eq!(facts[0].payload["chain_root_id"], session.chain_root_id);
        assert_eq!(
            facts[0].payload["admitted_capsule_hash"],
            session.admitted_capsule_hash
        );
        session.current_turn_id = Some("another-turn".to_owned());
        assert!(approval_request_fact_events(&session, 3, &batch).is_err());
    }

    #[test]
    fn command_optional_events_do_not_relax_pushed_batch_contract() {
        let result = json!({"session_observations":[]});
        let batch = canonical_command_observation_batch(&result, 16).unwrap();
        assert!(pushed_observation_limit(&result).is_err());
        assert!(pushed_observation_limit(&batch).is_err());
        assert!(
            serde_json::from_value::<WorkerObservationBatch>(json!({
                "first_sequence":1,"count":1,"previous_digest":null,"batch_digest":"a".repeat(64),
                "session_observations":[],
            }))
            .is_err()
        );
    }

    #[test]
    fn observation_shape_matches_the_admitted_per_event_cardinality() {
        let admitted = batch_with_observation_count(MAX_SESSION_OBSERVATIONS_PER_WORKER_EVENT);
        assert_eq!(
            validate_worker_observation_batch_shape(&admitted).unwrap(),
            1
        );

        let excessive = batch_with_observation_count(MAX_SESSION_OBSERVATIONS_PER_WORKER_EVENT + 1);
        assert!(validate_worker_observation_batch_shape(&excessive).is_err());

        let multi_event = json!({
            "events":[
                {"event_type":"fixture.first","payload":{}},
                {"event_type":"fixture.second","payload":{}},
            ],
            "session_observations":(0..(MAX_SESSION_OBSERVATIONS_PER_WORKER_EVENT + 1))
                .map(|index| json!({"kind":"fixture","index":index}))
                .collect::<Vec<_>>(),
        });
        assert_eq!(
            pushed_observation_limit(&multi_event).unwrap(),
            MAX_SESSION_OBSERVATIONS_PER_WORKER_EVENT * 2
        );
        assert_eq!(
            command_observation_limit("route").unwrap(),
            MAX_SESSION_OBSERVATIONS_PER_WORKER_EVENT
        );
        assert_eq!(
            command_observation_limit("reattach").unwrap(),
            MAX_SESSION_OBSERVATIONS_PER_WORKER_EVENT * 2
        );
    }

    #[test]
    fn fast_turn_gets_exact_start_and_completion_facts_from_one_command_batch() {
        let session = session_fixture();
        let request_digest = "b".repeat(64);
        let batch = canonical_command_observation_batch(
            &json!({
                "session_observations":[
                    {
                        "kind":"state",
                        "expected":"idle",
                        "next":"turn_running",
                        "turn_id":"turn-one",
                    },
                    {
                        "kind":"state",
                        "expected":"turn_running",
                        "next":"idle",
                        "completed_turn_id":"turn-one",
                    },
                ],
            }),
            command_observation_limit("route").unwrap(),
        )
        .unwrap();
        validate_new_state_transition_sequence_for_session(&session, 3, &batch).unwrap();
        assert!(
            approval_request_fact_events(&session, 3, &batch)
                .unwrap()
                .is_empty()
        );
        let facts = state_transition_fact_events(
            &session,
            3,
            &batch,
            json!({"kind":"command_response","batch_operation_id":"batch-one"}),
            Some((2, &request_digest)),
        )
        .unwrap();
        assert_eq!(facts.len(), 2);
        assert_eq!(facts[0].event_type, "hosted_session.turn_started");
        assert_eq!(facts[0].payload["command_sequence"], 2);
        assert_eq!(facts[0].payload["request_digest"], request_digest);
        assert_eq!(
            facts[0].payload["origin"],
            "daemon_accepted_worker_observation"
        );
        assert_eq!(facts[1].event_type, "hosted_session.turn_completed");
        assert_eq!(facts[1].payload["turn_id"], "turn-one");
        assert!(facts[1].payload.get("command_sequence").is_none());
    }

    #[test]
    fn command_progress_corroboration_retains_exact_original_source() {
        let session = session_fixture();
        let digest = "b".repeat(64);
        let batch = json!({"events":[],"session_observations":[{
            "kind":"state","expected":"idle","next":"turn_running","turn_id":"turn-one"
        }]});
        validate_command_progress_batch(&batch).unwrap();
        let make = |phase: &str, event_type: &str| {
            state_transition_fact_events(&session, 3, &batch, json!({
                "kind":phase,"command_sequence":2,"request_digest":digest,
                "batch_operation_id":command_fact_operation_id(&session, event_type, 2, &digest).unwrap()
            }), Some((2, &digest))).unwrap().remove(0)
        };
        let early = make("command_progress", "hosted_worker_command_progress");
        let final_fact = make(
            "command_response",
            "hosted_worker_command_observation_batch",
        );
        assert!(corroborates_command_progress(
            &session,
            &final_fact,
            &early.payload
        ));
        for (pointer, replacement) in [
            ("/source/command_sequence", json!(3)),
            ("/source/request_digest", json!("c".repeat(64))),
            ("/source/batch_operation_id", json!("d".repeat(64))),
            ("/worker_boot_epoch", json!(4)),
            ("/turn_id", json!("turn-other")),
        ] {
            let mut changed = early.payload.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                !corroborates_command_progress(&session, &final_fact, &changed),
                "{pointer}"
            );
        }
        let completion = json!({"events":[],"session_observations":[{
            "kind":"state","expected":"turn_running","next":"idle","completed_turn_id":"turn-one"
        }]});
        assert!(validate_command_progress_batch(&completion).is_err());
    }

    #[test]
    fn idle_session_rejects_an_unaccepted_completion_before_root_testimony() {
        let session = session_fixture();
        let error = validate_new_state_transition_sequence_for_session(
            &session,
            3,
            &json!({
                "events":[],
                "session_observations":[{
                    "kind":"state",
                    "expected":"turn_running",
                    "next":"idle",
                    "completed_turn_id":"turn-one",
                }],
            }),
        )
        .unwrap_err();
        assert!(error.to_string().contains("exact predecessor state"));

        validate_new_state_transition_sequence_for_session(
            &session,
            3,
            &json!({
                "events":[],
                "session_observations":[
                    {
                        "kind":"state",
                        "expected":"idle",
                        "next":"turn_running",
                        "turn_id":"turn-one",
                    },
                    {
                        "kind":"state",
                        "expected":"turn_running",
                        "next":"idle",
                        "completed_turn_id":"turn-one",
                    },
                ],
            }),
        )
        .expect("one atomically testified start/completion sequence");
    }

    #[test]
    fn one_command_cannot_claim_multiple_started_turns() {
        let session = session_fixture();
        let request_digest = "b".repeat(64);
        let error = state_transition_fact_events(
            &session,
            3,
            &json!({
                "events":[],
                "session_observations":[
                    {
                        "kind":"state",
                        "expected":"idle",
                        "next":"turn_running",
                        "turn_id":"turn-one",
                    },
                    {
                        "kind":"state",
                        "expected":"idle",
                        "next":"turn_running",
                        "turn_id":"turn-two",
                    },
                ],
            }),
            json!({"kind":"command_response","batch_operation_id":"batch-one"}),
            Some((2, &request_digest)),
        )
        .unwrap_err();
        assert!(error.to_string().contains("more than one turn"));
    }

    #[test]
    fn asynchronous_completion_fact_names_its_required_start_identity() {
        let session = session_fixture();
        let facts = state_transition_fact_events(
            &session,
            3,
            &json!({
                "events":[{"event_type":"turn.completed","payload":{"turn_id":"turn-one"}}],
                "session_observations":[{
                    "kind":"state",
                    "expected":"turn_running",
                    "next":"idle",
                    "completed_turn_id":"turn-one",
                }],
            }),
            json!({"kind":"pushed_observation_batch","batch_operation_id":"batch-one"}),
            None,
        )
        .unwrap();
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].event_type, "hosted_session.turn_completed");
        assert_eq!(facts[0].payload["turn_id"], "turn-one");
        assert_eq!(
            facts[0].payload["start_operation_id"],
            hosted_turn_start_operation_id(&session, 3, "turn-one").unwrap()
        );
    }

    #[test]
    fn superseded_publication_fact_names_the_observed_head() {
        let session = session_fixture();
        let authority = CandidatePublicationAuthority {
            source_candidate_snapshot_hash: "c".repeat(64),
            candidate_snapshot_hash: "d".repeat(64),
            candidate_validation_hash: "e".repeat(64),
            base_snapshot_hash: "b".repeat(64),
            principal_key: "owner".into(),
            project_hash: "f".repeat(64),
            candidate_evaluation_hash: "9".repeat(64),
        };
        let observed = "7".repeat(64);
        let payload = candidate_publication_superseded_payload(
            &session,
            &authority,
            "T-publish",
            "op",
            Some(&observed),
        );
        assert_eq!(payload["outcome"], "base_superseded");
        assert_eq!(payload["reason"], "head_moved");
        assert_eq!(payload["observed_head"], observed);
        assert_eq!(payload["expected_previous_hash"], "b".repeat(64));
        let mut base = candidate_publication_result_payload(
            &session,
            &authority,
            "T-publish",
            "op",
            "base_superseded",
            false,
        );
        let object = base.as_object_mut().unwrap();
        object.insert("reason".into(), json!("head_moved"));
        object.insert("observed_head".into(), json!(observed));
        assert_eq!(payload, base, "superseded extends the result payload only");
        assert_eq!(
            candidate_publication_superseded_payload(&session, &authority, "T-publish", "op", None)
                ["observed_head"],
            Value::Null
        );
    }

    #[test]
    fn settled_publication_recovery_keeps_source_c_and_exact_target_d() {
        let mut session = session_fixture();
        let source = "c".repeat(64);
        let target = "d".repeat(64);
        let base = "b".repeat(64);
        let validation = "e".repeat(64);
        let evaluation = json!({
            "candidate":{
                "candidate_snapshot_hash":target,
                "candidate_validation_hash":validation,
                "base_snapshot_hash":base,
            },
            "result":{"accepted":true},
        });
        let evaluation_hash = ryeos_state::objects::canonical_value_digest(&evaluation).unwrap();
        session.state = "terminal".into();
        session.terminal_reason = Some("completed".into());
        session.candidate_snapshot_hash = Some(source.clone());
        session.candidate_evaluation_hash = Some(evaluation_hash.clone());
        session.candidate_evaluation = Some(evaluation);
        let authority = CandidatePublicationAuthority {
            source_candidate_snapshot_hash: source.clone(),
            candidate_snapshot_hash: target.clone(),
            candidate_validation_hash: validation,
            base_snapshot_hash: base,
            principal_key: "owner".into(),
            project_hash: "f".repeat(64),
            candidate_evaluation_hash: evaluation_hash,
        };
        // Round-trip the state left by a crash after session settlement but
        // before the source worker's root finalization. C is not rewritten D.
        for (prefix, outcome) in [
            ("published", "published"),
            ("publication_unknown", "unknown"),
            ("base_superseded", "base_superseded"),
        ] {
            session.publication_result = Some(format!("{prefix}:{target}"));
            let recovered: DedicatedSessionRecord =
                serde_json::from_value(serde_json::to_value(&session).unwrap()).unwrap();
            assert_eq!(
                terminal_candidate_publication_outcome(&recovered, &source, &authority).unwrap(),
                outcome
            );
            assert_eq!(
                recovered.candidate_snapshot_hash.as_deref(),
                Some(source.as_str())
            );
            let terminal = ryeos_runtime::envelope::dedicated_session_terminal_result(
                recovered.placement_thread_id.clone(),
                serde_json::to_value(&recovered).unwrap(),
            );
            // This is the completed worker root, not the separate publication
            // service result: publication ambiguity must remain explicit.
            assert!(terminal.success);
            assert_eq!(
                terminal.result.unwrap()["session"]["publication_result"],
                format!("{prefix}:{target}")
            );
            session.publication_result = Some(format!("{prefix}:{source}"));
            assert!(terminal_candidate_publication_outcome(&session, &source, &authority).is_err());
        }
        session.publication_result = Some(format!("publication_unknown:{target}"));
        assert!(terminal_candidate_publication_outcome(&session, &target, &authority).is_err());
        session.candidate_evaluation.as_mut().unwrap()["candidate"]["candidate_snapshot_hash"] =
            json!(source);
        assert!(terminal_candidate_publication_outcome(&session, &source, &authority).is_err());
    }

    #[test]
    fn turn_fact_source_cannot_claim_another_command_batch() {
        let session = session_fixture();
        let request_digest = "b".repeat(64);
        let error = validate_hosted_transition_source(
            &session,
            3,
            &json!({
                "kind":"command_response",
                "batch_operation_id":"c".repeat(64),
                "command_sequence":2,
                "request_digest":request_digest,
            }),
        )
        .unwrap_err();
        assert!(error.to_string().contains("contradictory batch identity"));
    }

    #[test]
    fn a_new_worker_boot_ends_the_running_turn_typed_and_never_remints() {
        let held = "turn-0123456789abcdef0123456789abcdef";
        let mut session = session_fixture();
        session.state = "recovering".to_owned();
        session.worker_instance_id = None;
        session.worker_boot_epoch = None;
        session.current_turn_id = Some(held.to_owned());
        let (operation_id, payload) = worker_restart_turn_end(&session)
            .unwrap()
            .expect("the turn the ended boot left is ended");
        assert_eq!(payload["turn_id"], held);
        assert_eq!(payload["reason"], WORKER_RESTARTED_MID_TURN);
        assert_eq!(payload["placement_thread_id"], "T-placement");
        // The end is derived from the held id alone, so a retry names the same
        // operation: the turn ends once, under the id it has, never a new one.
        assert_eq!(
            worker_restart_turn_end(&session).unwrap(),
            Some((operation_id.clone(), payload))
        );
        let mut other = session.clone();
        other.current_turn_id = Some("turn-another".to_owned());
        assert_ne!(
            worker_restart_turn_end(&other).unwrap().unwrap().0,
            operation_id
        );
        // Nothing to end without a held turn, or while a boot is attached.
        let mut no_turn = session.clone();
        no_turn.current_turn_id = None;
        assert!(worker_restart_turn_end(&no_turn).unwrap().is_none());
        let mut attached = session.clone();
        attached.worker_instance_id = Some("worker-next".to_owned());
        attached.worker_boot_epoch = Some(4);
        assert!(worker_restart_turn_end(&attached).unwrap().is_none());
        // A turn id that is not canonical is refused, not ended.
        let mut malformed = session;
        malformed.current_turn_id = Some(String::new());
        assert!(worker_restart_turn_end(&malformed).is_err());
    }

    #[test]
    fn a_terminated_session_ends_its_running_turn_typed() {
        let held = "turn-0123456789abcdef0123456789abcdef";
        // Terminated while its worker is still attached: the turn ends typed
        // with `session_terminated_mid_turn`.
        let mut attached = session_fixture();
        attached.state = "recovering".to_owned();
        attached.current_turn_id = Some(held.to_owned());
        let (operation_id, payload) = termination_turn_end(&attached)
            .unwrap()
            .expect("termination ends the held turn");
        assert_eq!(payload["turn_id"], held);
        assert_eq!(payload["reason"], SESSION_TERMINATED_MID_TURN);
        // Terminated after its worker's boot ended: the same end the new-boot
        // path writes, under the same operation, so the turn ends only once
        // whichever path reaches it first.
        let mut unattached = attached.clone();
        unattached.worker_instance_id = None;
        unattached.worker_boot_epoch = None;
        let boot_end = worker_restart_turn_end(&unattached).unwrap();
        assert_eq!(termination_turn_end(&unattached).unwrap(), boot_end);
        let (boot_operation_id, boot_payload) = boot_end.unwrap();
        assert_eq!(boot_payload["reason"], WORKER_RESTARTED_MID_TURN);
        assert_eq!(boot_operation_id, operation_id);
        // Nothing to end when no turn is held.
        let mut idle = attached;
        idle.current_turn_id = None;
        assert!(termination_turn_end(&idle).unwrap().is_none());
    }
}
