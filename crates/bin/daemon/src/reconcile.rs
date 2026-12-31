use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context, Result};
use serde_json::json;

use ryeos_app::launch_metadata::{ResumeContext, RuntimeLaunchMetadata};
use ryeos_app::process::{
    IdentityLiveness, execution_group_liveness, execution_identity_is_current_boot,
    execution_liveness, kill_by_action, resolve_shutdown_action,
};
use ryeos_app::runtime_db::WorkspaceState;
use ryeos_app::runtime_db::scoped_child_attempt::ScopedChildPhase;
use ryeos_app::state::AppState;
use ryeos_app::state_store::ThreadDetail;
use ryeos_app::state_store::remove_exact_workspace_root_if_present;
use ryeos_app::thread_lifecycle::ThreadFinalizeParams;
use ryeos_state::objects::ThreadStatus;

/// A runtime owner gets a short, durable post-exit window to freeze/fold back
/// and settle. A second live sweep after this boundary may revoke a provably
/// dead exact owner; an in-memory task registration alone is not a heartbeat.
const ACTIVE_OWNER_DEAD_SETTLEMENT_GRACE_MS: i64 = 5_000;
const PROJECT_AUTHORITY_WAIT_MS: i64 = 15 * 60 * 1_000;

#[derive(Debug)]
enum LiveProjectAuthorityError {
    Transient(String),
    Permanent(String),
}

fn live_project_authority_available(
    resume: &ResumeContext,
) -> Result<(), LiveProjectAuthorityError> {
    let ryeos_state::objects::ExecutionProjectAuthority::LiveProject {
        canonical_root,
        authored_project_identity,
        live_access,
        ..
    } = &resume.project_authority
    else {
        return Ok(());
    };
    match std::fs::symlink_metadata(canonical_root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(LiveProjectAuthorityError::Transient(format!(
                "authorized live project root is unavailable: {}",
                canonical_root.display()
            )));
        }
        Err(error) => {
            return Err(LiveProjectAuthorityError::Transient(format!(
                "inspect authorized live project root: {error}"
            )));
        }
        Ok(metadata) if !metadata.file_type().is_dir() => {
            return Err(LiveProjectAuthorityError::Permanent(format!(
                "authorized live project root is not a real directory: {}",
                canonical_root.display()
            )));
        }
        Ok(_) => {}
    }
    let root = lillux::PinnedDirectory::open(canonical_root)
        .map_err(|error| {
            LiveProjectAuthorityError::Permanent(format!(
                "securely open authorized live project root: {error:#}"
            ))
        })?
        .ok_or_else(|| {
            LiveProjectAuthorityError::Transient(format!(
                "authorized live project root disappeared while opening: {}",
                canonical_root.display()
            ))
        })?;
    root.open_child_directory(std::ffi::OsStr::new(ryeos_engine::AI_DIR))
        .map_err(|error| {
            LiveProjectAuthorityError::Permanent(format!(
                "open authorized live project control directory descriptor-relative: {error:#}"
            ))
        })?
        .ok_or_else(|| {
            LiveProjectAuthorityError::Permanent(format!(
                "authorized live project root no longer contains a real {} directory: {}",
                ryeos_engine::AI_DIR,
                canonical_root.display()
            ))
        })?;
    let expected = format!("local:{}", canonical_root.display());
    if authored_project_identity != &expected {
        return Err(LiveProjectAuthorityError::Permanent(
            "authorized live project identity no longer matches its canonical root".into(),
        ));
    }
    live_access.validate().map_err(|error| {
        LiveProjectAuthorityError::Permanent(format!(
            "invalid persisted live access authority: {error:#}"
        ))
    })?;
    Ok(())
}

fn bounded_recovery_detail(detail: &str) -> String {
    let normalized = detail.split_whitespace().collect::<Vec<_>>().join(" ");
    normalized.chars().take(2048).collect()
}

/// The structural shape of a continuation successor stranded `created`: never
/// launched, links upstream, and carries a captured `ResumeContext`. Lineage wins
/// over checkpoint resume here — a `created` successor is launched as a
/// continuation even when its runtime declares `native_resume` (a graph successor
/// is both). Checkpoint resume (`decide_resume`) owns RUNNING/crashed
/// same-threads, which this `created` gate excludes — a successor is a NEW thread,
/// not a re-spawn of one that already ran. NECESSARY but not sufficient — an
/// operator follow-up successor shares this shape, so [`is_machine_successor`] /
/// [`is_operator_successor`] are the proofs applied on top.
fn continuation_shape(thread: &ThreadDetail) -> bool {
    thread.status == ThreadStatus::Created.as_str()
        && thread.upstream_thread_id.is_some()
        && thread
            .runtime
            .launch_metadata
            .as_ref()
            .is_some_and(|m| m.resume_context.is_some())
}

/// A follow CHILD row that provably NEVER launched — the pre-launch crash window.
/// Shared by `reconcile`'s skip and `reconcile_follow`'s relaunch so they agree
/// exactly. All of:
///   - status `created` (not yet running),
///   - NO attached pgid — a launch attaches the process group BEFORE flipping the
///     row to `running`, so a present pgid means a launch is in flight or ran (a
///     duplicate relaunch would spawn a second child),
///   - NO `native_resume` policy — set only once the launch runs (a launched-then-
///     crashed child carries it and is recovered by the native-resume path),
///   - complete current-format resume, sealed-root, and parent authority whose
///     identities agree with the authoritative row, and
///   - an exact sealed-authority match with its non-cleared waiter slot.
///
/// A row failing any clause is left to the normal `reconcile` / native-resume /
/// finalize paths — never skipped here and never relaunched.
fn is_pending_follow_child(state: &AppState, thread: &ThreadDetail) -> Result<bool> {
    if thread.status != ThreadStatus::Created.as_str() {
        return Ok(false);
    }
    if thread.runtime.pgid.is_some() {
        return Ok(false);
    }
    let Some(metadata) = thread.runtime.launch_metadata.as_ref() else {
        return Ok(false);
    };
    if metadata.native_resume.is_some() {
        return Ok(false);
    }
    let Some(waiter) = state
        .state_store
        .get_follow_waiter_by_child_chain(&thread.chain_root_id)?
    else {
        return Ok(false);
    };
    let Some(slot) = waiter
        .children
        .iter()
        .find(|child| child.child_thread_id == thread.thread_id)
    else {
        return Ok(false);
    };
    let (Some(resume), Some(sealed), Some(parent_context)) = (
        metadata.resume_context.as_ref(),
        metadata.sealed_root_request.as_ref(),
        metadata.follow_parent_context.as_ref(),
    ) else {
        // Current-format child birth installs all three values before the
        // authoritative root becomes visible. A partial row is not launch
        // authority and must fall through to ordinary reconciliation.
        return Ok(false);
    };
    if slot.child_chain_root_id != thread.chain_root_id
        || resume.kind != thread.kind
        || resume.item_ref != thread.item_ref
        || resume.item_ref != slot.item_ref
        || resume.launch_mode != thread.launch_mode
        || resume.launch_mode != "detached"
        || resume.executor_ref.as_deref() != Some(sealed.executor_ref())
        || resume.runtime_ref.as_deref() != Some(sealed.runtime_ref())
        || sealed.item_ref() != slot.item_ref
        || parent_context.parent_thread_id != waiter.parent_thread_id
    {
        return Ok(false);
    }
    if serde_json::to_value(sealed)? != serde_json::to_value(&slot.sealed_root_request)? {
        tracing::error!(
            thread_id = %thread.thread_id,
            follow_key = %waiter.follow_key,
            "follow child sealed launch authority differs from waiter slot; refusing recovery relaunch"
        );
        return Ok(false);
    }
    Ok(true)
}

/// Machine-only proof that `successor` is an autonomous MACHINE continuation of
/// `upstream` (not an operator follow-up): the source was settled `continued` and
/// points back at this successor. A machine handoff settles the source to
/// `continued`; an operator follow-up PRESERVES the source's completed/failed
/// status — so this never matches an operator turn, preventing reconcile from
/// relaunching one via `launch_successor` (which sets `suppress_stimulus=true`
/// and would silently drop the operator's input).
fn is_machine_successor(successor: &ThreadDetail, upstream: &ThreadDetail) -> bool {
    upstream.status == ThreadStatus::Continued.as_str()
        && upstream.successor_thread_id.as_deref() == Some(successor.thread_id.as_str())
}

/// Pure proof that `successor` is an OPERATOR follow-up of `upstream` (not a
/// machine continuation): the source is a terminal `completed`/`failed` turn
/// (operator follow-up PRESERVES the source status) that points back at this
/// successor. The caller additionally confirms the persisted request fingerprint
/// before recovering — only operator `create_or_get` records one.
fn is_operator_successor(successor: &ThreadDetail, upstream: &ThreadDetail) -> bool {
    (upstream.status == ThreadStatus::Completed.as_str()
        || upstream.status == ThreadStatus::Failed.as_str())
        && upstream.successor_thread_id.as_deref() == Some(successor.thread_id.as_str())
}

/// Decision the reconciler makes for a single interrupted thread after any
/// attached prior-daemon execution has been terminated or safely cleared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeDecision {
    /// No `native_resume` policy on the persisted spec — finalize.
    NoResumePolicy,
    /// Spec declared `native_resume` but no `ResumeContext` was
    /// captured at spawn (corruption, partial spawn, schema drift).
    /// Cannot rebuild `ExecutionParams` — finalize.
    MissingResumeContext,
    /// Thread is eligible for auto-resume; the reconciler should
    /// increment the counter and re-spawn with `RYEOS_RESUME=1`.
    Resume { next_attempt: u32, max: u32 },
    /// Spec declared `native_resume` and a `ResumeContext` is present,
    /// but the retry budget is exhausted — finalize.
    Exhausted { attempts: u32, max: u32 },
    /// The thread would resume, but its run deadline has already passed (it
    /// elapsed while the node was down). Settle it as a deadline stop; a
    /// resumed process could only be killed at once.
    DeadlineReached { end_at_ms: i64 },
}

use ryeos_app::dedicated_session_service::{
    DEDICATED_SESSION_HOLDS_CANDIDATE, SessionRootResume, session_root_resume,
};

/// What a restart does with the root of the dedicated session `thread_id`
/// names, if any, keyed by the session's state through the one policy table.
pub fn dedicated_session_root_resume(
    state: &AppState,
    thread_id: &str,
) -> Result<SessionRootResume> {
    Ok(session_root_resume(
        state
            .state_store
            .dedicated_session(thread_id)?
            .as_ref()
            .map(|session| session.state.as_str()),
    ))
}

/// Pure mapping from `(launch_metadata, current_attempts)` to a
/// reconciler action. Extracted so it can be unit-tested without
/// touching the daemon state.
pub fn decide_resume(
    metadata: Option<&RuntimeLaunchMetadata>,
    current_attempts: u32,
    run_end_at_ms: Option<i64>,
    now_ms: i64,
) -> ResumeDecision {
    let m = match metadata {
        Some(m) if m.declares_native_resume() => m,
        _ => return ResumeDecision::NoResumePolicy,
    };
    let policy = m
        .native_resume
        .as_ref()
        .expect("declares_native_resume implies native_resume.is_some()");
    // resume_context is required to actually re-spawn; without it we
    // can't reconstruct ExecutionParams.
    if metadata.and_then(|m| m.resume_context.as_ref()).is_none() {
        return ResumeDecision::MissingResumeContext;
    }
    if current_attempts >= policy.max_auto_resume_attempts {
        return ResumeDecision::Exhausted {
            attempts: current_attempts,
            max: policy.max_auto_resume_attempts,
        };
    }
    if let Some(end_at_ms) = run_end_at_ms.filter(|end| now_ms >= *end) {
        return ResumeDecision::DeadlineReached { end_at_ms };
    }
    // A resume with less time left than the thread's sealed reserve cannot
    // start a runtime and let it settle its own hard stop: the process timeout
    // would end it at the effective end before it finalized. Settle it as the
    // deadline stop instead. A thread that never sealed a reserve (its first
    // launch did not complete) keeps the rule above.
    if let (Some(end_at_ms), Some(reserve_ms)) = (run_end_at_ms, m.deadline_reserve_ms)
        && end_at_ms.saturating_sub(now_ms) < i64::try_from(reserve_ms).unwrap_or(i64::MAX)
    {
        return ResumeDecision::DeadlineReached { end_at_ms };
    }
    ResumeDecision::Resume {
        next_attempt: current_attempts + 1,
        max: policy.max_auto_resume_attempts,
    }
}

/// What re-dispatch a `ResumeIntent` represents — the two take different launch
/// paths once the daemon's listeners are bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeKind {
    /// A fresh admitted root whose signed birth committed but whose first
    /// process never attached. Launch exactly once from its sealed capsule.
    AdmittedRoot,
    /// Checkpoint resume of a `native_resume` thread: re-run the SAME thread from
    /// its checkpoint via `run_existing_detached`.
    NativeResume,
    /// MACHINE continuation successor stranded `created` by a crash between create
    /// and live launch: launch via `launch_successor` (folds the chain, no
    /// stimulus). Gated by the auto-machine-continuation flag.
    Continuation,
    /// OPERATOR follow-up successor stranded `created` by a crash between
    /// create-or-get and the spawned launch: launch via `launch_operator_successor`
    /// (injects the seeded operator input as stimulus). NOT gated — accepted
    /// operator work must be recovered, not finalized as failed and lost.
    OperatorContinuation,
}

/// A thread that the reconciler decided to auto-resume. The dispatcher
/// (in `main.rs`, AFTER the daemon's listeners are bound) consumes
/// this and calls `runner::run_existing_detached` (native resume) or
/// `launch::launch_successor` (continuation), per `kind`.
#[derive(Debug, Clone)]
pub struct ResumeIntent {
    pub thread_id: String,
    pub chain_root_id: String,
    pub resume_context: ResumeContext,
    /// Executor boundary admitted with the launch capsule. Dispatch must never
    /// infer this from item kind or ref spelling during recovery.
    pub launch_driver: ryeos_state::objects::ExecutionLaunchDriver,
    /// Status of the thread row at reconcile time. The dispatcher uses
    /// this to decide whether to call `mark_running` after attaching the new
    /// spawn: `created` rows have never made that transition, while resumed
    /// `running` rows already have.
    pub prior_status: String,
    /// Which launch path to take post-listener.
    pub kind: ResumeKind,
}

/// Complete result of one indexed active-thread reconciliation pass.
/// `active_thread_ids` is the initial `created|running` set owned by process
/// recovery, including rows classified into follow/window ownership rather
/// than a resume intent. Daemon-owned non-execution roots are deliberately
/// absent: their subsystem owns their lifecycle and process recovery has no
/// claim/process invariant to prove for them.
#[derive(Debug, Clone)]
pub struct ActiveThreadReconcileReport {
    pub active_thread_ids: BTreeSet<String>,
    pub resume_intents: Vec<ResumeIntent>,
    /// Roots left exactly as they are because their dedicated session holds
    /// or builds a candidate, keyed by thread id with the stable typed reason
    /// ([`DEDICATED_SESSION_HOLDS_CANDIDATE`]).
    pub held_roots: BTreeMap<String, &'static str>,
    /// Non-terminal threads this pass left with their process identity in
    /// place (a kill, a liveness read or a compare-and-clear did not settle).
    /// Stranded job scopes are swept only when this is empty.
    pub unsettled_thread_ids: BTreeSet<String>,
    /// Threads this pass finalized because they have no resume policy and no
    /// attached process, each with its outcome code. Only the startup pass
    /// mirrors them to `ryeos node doctor`.
    pub skipped_non_resumable: Vec<ryeos_app::restart_skipped_report::RestartSkippedThread>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveReconcileMode {
    /// No process from the prior daemon can retain callback authority. Prove
    /// its identity, stop it, then classify the row for resume/finalization.
    Startup,
    /// Processes launched by this daemon remain owned. Only rows with no live
    /// process and no active launch claim are re-driven.
    Live,
}

/// Accounting-ledger reconciliation. Runs after process-identity repair and
/// before dead-thread finalization so a launch generation that restart
/// recovery still owns is never prematurely released; the per-thread fence
/// inside `finalize_dead`/`finalize_recovered_stop` handles owned deaths.
///
/// This pass repairs the two crash gaps the live paths can leave:
/// a committed fence whose terminal thread publication never confirmed, and
/// nonterminal reservations owned by an already-terminal thread.
fn reconcile_accounting(state: &AppState) -> Result<()> {
    let Some(ledger) = state.accounting.as_ref() else {
        return Ok(());
    };
    let is_terminal = |thread_id: &str| -> Result<bool> {
        Ok(state
            .state_store
            .get_thread(thread_id)?
            .map(|thread| {
                thread.status != ThreadStatus::Created.as_str()
                    && thread.status != ThreadStatus::Running.as_str()
            })
            // A missing row with durable accounting state is an orphan; treat
            // it as terminal so its holds cannot linger forever.
            .unwrap_or(true))
    };
    for (thread_id, generation) in ledger.gates_with_publication_due()? {
        if is_terminal(&thread_id)? {
            let confirmation = ledger.confirm_terminal_publication(&thread_id, &generation);
            if let Err(error) = confirmation {
                tracing::warn!(thread_id, error = %format!("{error:#}"), "terminal publication repair failed");
            }
        }
    }
    for (attempt_id, thread_id, generation, attempt_state) in ledger.nonterminal_reservations()? {
        if is_terminal(&thread_id)? {
            tracing::warn!(
                thread_id,
                attempt_id,
                state = attempt_state.as_str(),
                "terminal thread left a nonterminal provider attempt; fencing"
            );
            let fence_result = ledger.fence_launch_gate_and_close_attempts(
                &thread_id,
                &generation,
                ryeos_accounting::ReconciliationReason::OwnerGenerationFenced,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|elapsed| elapsed.as_millis() as i64)
                    .unwrap_or(0),
            );
            if let Err(error) = fence_result {
                tracing::error!(thread_id, attempt_id, error = %format!("{error:#}"), "accounting fence failed");
            }
        }
    }
    Ok(())
}

/// Why a non-terminal thread with no attached process group is dead.
///
/// A thread is marked `running` only after its process attached, and a
/// graceful stop kills each attached group and clears its pid/pgid, leaving a
/// non-resumable thread `running` with no group. A thread that never left
/// `created` never had a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoProcessCause {
    /// Outcome code `interrupted_spawn`: the spawn never attached.
    InterruptedSpawn,
    /// Outcome code `interrupted_by_restart`: the process attached and the
    /// daemon's stop ended it.
    InterruptedByRestart,
}

impl NoProcessCause {
    fn outcome_code(self) -> &'static str {
        match self {
            Self::InterruptedSpawn => "interrupted_spawn",
            Self::InterruptedByRestart => "interrupted_by_restart",
        }
    }

    fn details(self) -> serde_json::Value {
        match self {
            Self::InterruptedSpawn => json!({"reason": "no pid/pgid attached"}),
            Self::InterruptedByRestart => {
                json!({"reason": "the daemon stopped while the process was running"})
            }
        }
    }
}

fn no_process_cause(pgid: Option<i64>, status: &str) -> Option<NoProcessCause> {
    if pgid.is_some() {
        return None;
    }
    Some(if status == "created" {
        NoProcessCause::InterruptedSpawn
    } else {
        NoProcessCause::InterruptedByRestart
    })
}

/// Finalize a dead thread as failed. Centralized so the `Finalize` /
/// `FinalizeExhausted` / orphan branches share identical bookkeeping.
/// The kernel's memory record of a reconciled execution's cgroup scope.
/// None where it held none (no scope, or a PID-namespace init).
fn reconciled_scope_memory(
    identity: &ryeos_app::process::ExecutionProcessIdentity,
) -> Option<std::result::Result<lillux::ScopeMemoryOutcome, String>> {
    let recovery = identity.process_scope.as_ref()?;
    if recovery.is_pid_namespace_init() {
        return None;
    }
    Some(
        recovery
            .recover(recovery.control_timeout())
            .and_then(|scope| scope.memory_outcome()),
    )
}

/// The scope evidence of one dead process identity: the kernel's memory
/// record and the removal of its leaf.
trait ScopeEvidence {
    fn memory_outcome(&self) -> Option<std::result::Result<lillux::ScopeMemoryOutcome, String>>;
    fn retire(&self) -> std::result::Result<(), String>;
}

struct IdentityScope<'a>(&'a ryeos_app::process::ExecutionProcessIdentity);

impl ScopeEvidence for IdentityScope<'_> {
    fn memory_outcome(&self) -> Option<std::result::Result<lillux::ScopeMemoryOutcome, String>> {
        reconciled_scope_memory(self.0)
    }

    fn retire(&self) -> std::result::Result<(), String> {
        match self.0.process_scope.as_ref() {
            Some(recovery) => recovery
                .retire_after_settlement()
                .map_err(|error| error.to_string()),
            None => Ok(()),
        }
    }
}

/// A completion-metadata key and its value.
type MemoryMarker = (&'static str, serde_json::Value);

enum DeadIdentitySettlement {
    /// The identity was cleared and the scope leaf retired (a retire failure
    /// is reported, not fatal).
    Cleared {
        killed_at_limit: Option<(u64, lillux::ScopeMemoryEvents)>,
        /// The completion-metadata marker for a memory kill that was not at
        /// the scope's own limit, in the key and shape the runner records.
        memory_marker: Option<MemoryMarker>,
        retire_error: Option<String>,
    },
    /// The scope's memory record could not be read; nothing was cleared or
    /// retired, so no kill is missed or guessed.
    MemoryUnreadable(String),
    ChangedBeforeClear,
    ClearFailed(String),
}

/// Settle a dead identity in the one safe order: read the scope's memory
/// record (the identity holds the only copy of the scope's recovery), clear
/// the identity, and only then retire the scope's leaf. An unreadable record,
/// or a changed or failed clear, clears and retires nothing.
fn settle_dead_identity(
    evidence: &dyn ScopeEvidence,
    clear: impl FnOnce() -> Result<bool>,
) -> DeadIdentitySettlement {
    let memory = match evidence.memory_outcome() {
        Some(Err(error)) => return DeadIdentitySettlement::MemoryUnreadable(error),
        Some(Ok(outcome)) => Some(outcome),
        None => None,
    };
    match clear() {
        Ok(true) => {}
        Ok(false) => return DeadIdentitySettlement::ChangedBeforeClear,
        Err(error) => return DeadIdentitySettlement::ClearFailed(format!("{error:#}")),
    }
    let mut killed_at_limit = None;
    let mut memory_marker = None;
    if let Some(outcome) = memory {
        match outcome.verdict() {
            lillux::ScopeMemoryVerdict::NotKilled => {}
            lillux::ScopeMemoryVerdict::KilledAtOwnLimit { limit_bytes } => {
                killed_at_limit = Some((limit_bytes, outcome.events));
            }
            lillux::ScopeMemoryVerdict::KilledByEnclosingOom => {
                tracing::warn!(
                    oom_kill = outcome.events.oom_kill,
                    oom_group_kill = outcome.events.oom_group_kill,
                    "dead scope was killed for memory by an enclosing limit, not its own; \
                     reconciling as an ordinary dead thread"
                );
                memory_marker = Some((
                    ryeos_app::execution_resources::MEMORY_KILLED_BY_ENCLOSING_OOM,
                    json!({
                        "oom_kill": outcome.events.oom_kill,
                        "oom_group_kill": outcome.events.oom_group_kill,
                    }),
                ));
            }
            lillux::ScopeMemoryVerdict::KilledWithoutOwnLimit => {
                tracing::warn!(
                    oom_kill = outcome.events.oom_kill,
                    oom_group_kill = outcome.events.oom_group_kill,
                    "dead scope was killed for memory but recorded no limit of its own; \
                     reconciling as an ordinary dead thread"
                );
                memory_marker = Some((
                    ryeos_app::execution_resources::MEMORY_EVENTS_UNAVAILABLE,
                    json!(ryeos_app::execution_resources::UNBOUNDED_KILL_REASON),
                ));
            }
        }
    }
    // Every process is gone and the evidence is read: remove the leaf.
    let retire_error = evidence.retire().err();
    DeadIdentitySettlement::Cleared {
        killed_at_limit,
        memory_marker,
        retire_error,
    }
}

/// The params that finalize a reconciled dead thread as failed. The memory
/// marker, when the scope's record showed a kill that was not at its own
/// limit, rides the metadata as `{ key: value }`, as the runner records it.
fn dead_thread_finalize_params(
    thread_id: &str,
    outcome_code: &str,
    error: serde_json::Value,
    memory_marker: Option<MemoryMarker>,
) -> ThreadFinalizeParams {
    ThreadFinalizeParams {
        thread_id: thread_id.to_string(),
        status: "failed".to_string(),
        outcome_code: Some(outcome_code.to_string()),
        result: None,
        error: Some(error),
        metadata: memory_marker.map(|(key, value)| json!({ key: value })),
        artifacts: Vec::new(),
        final_cost: None,
        summary_json: None,
    }
}

/// The outcome code and error body of a thread whose job the kernel killed
/// at its memory ceiling.
fn job_memory_finalize_extra(
    limit_bytes: u64,
    events: lillux::ScopeMemoryEvents,
) -> (&'static str, serde_json::Value) {
    (
        ryeos_app::execution_resources::JOB_MEMORY_LIMIT_EXCEEDED,
        json!({
            "code": ryeos_app::execution_resources::JOB_MEMORY_LIMIT_EXCEEDED,
            "limit_bytes": limit_bytes,
            "oom_kill": events.oom_kill,
            "oom_group_kill": events.oom_group_kill,
        }),
    )
}

fn finalize_dead(
    state: &AppState,
    mode: ActiveReconcileMode,
    thread_id: &str,
    pgid: Option<i64>,
    prior_status: &str,
    extra: Option<(&'static str, serde_json::Value)>,
    memory_marker: Option<MemoryMarker>,
    reconciled: &mut usize,
) -> Result<()> {
    let (outcome_code, error_extra) = match extra {
        Some((code, val)) => (code, Some(val)),
        None => ("daemon_reconciled", None),
    };
    let (message, recovery_mode) = match mode {
        ActiveReconcileMode::Startup => (
            "thread remained non-terminal across daemon restart and its process is dead",
            "startup",
        ),
        ActiveReconcileMode::Live => (
            "thread has no live process or current launch owner during periodic recovery",
            "live",
        ),
    };
    let mut error_obj = serde_json::json!({
        "message": message,
        "recovery_mode": recovery_mode,
        "reconciled_from_status": prior_status,
        "pgid": pgid,
    });
    if let Some(extra) = error_extra {
        error_obj["details"] = extra;
    }
    crate::accounting_terminal::fence_accounting_for_terminal(
        state,
        thread_id,
        None,
        ryeos_accounting::ReconciliationReason::OwnerGenerationFenced,
    )?;
    // A run interrupted after its fold-back froze and bound a generation,
    // but before it advanced HEAD, is never published by recovery: it fails
    // with the typed head-advance outcome, and the retained generation joins
    // the failed terminal so it stays reachable after the workspace closes.
    // If HEAD already names the generation, the advance applied before the
    // interruption: the thread fails `head_advanced_before_interruption`,
    // recording the publication although the run never confirmed completion.
    if let Some((outcome_code, payload, generation)) = interrupted_head_advance(state, thread_id) {
        let mut error = payload;
        error["recovery"] = error_obj;
        tracing::warn!(
            thread_id,
            outcome_code,
            snapshot_hash = %generation.snapshot_hash,
            "interrupted advance-head run settled from its recovered generation"
        );
        state.threads.finalize_thread_retaining_generation(
            &dead_thread_finalize_params(thread_id, outcome_code, error, memory_marker),
            &generation,
        )?;
        *reconciled += 1;
        return Ok(());
    }
    state.threads.finalize_thread(&dead_thread_finalize_params(
        thread_id,
        outcome_code,
        error_obj,
        memory_marker,
    ))?;
    *reconciled += 1;
    Ok(())
}

/// How a thread stopped by its run deadline settles: plainly, or keeping the
/// frozen result generation of an advance-head run that never advanced HEAD,
/// exactly as `finalize_dead` keeps it for a failed one.
#[derive(Debug, PartialEq, Eq)]
enum DeadlineSettlement {
    Plain,
    RetainGeneration(ryeos_state::objects::WorkspaceGenerationPair),
}

fn plan_deadline_settlement(
    interrupted: Option<(
        &'static str,
        serde_json::Value,
        ryeos_state::objects::WorkspaceGenerationPair,
    )>,
) -> DeadlineSettlement {
    match interrupted {
        Some((_, _, generation)) => DeadlineSettlement::RetainGeneration(generation),
        None => DeadlineSettlement::Plain,
    }
}

/// Settle a dead thread whose run deadline passed while the node was down as
/// a typed deadline stop (`timed_out`, outcome `deadline`). Accounting is
/// fenced exactly as for any dead thread, and a frozen advance-head generation
/// stays reachable from the terminal.
fn finalize_deadline_elapsed(
    state: &AppState,
    thread_id: &str,
    end_at_ms: i64,
    now_ms: i64,
) -> Result<()> {
    crate::accounting_terminal::fence_accounting_for_terminal(
        state,
        thread_id,
        None,
        ryeos_accounting::ReconciliationReason::OwnerGenerationFenced,
    )?;
    // The end itself passed while the node was down, or the end is still ahead
    // but nearer than the thread's sealed reserve: both settle the same stop.
    let reason = if now_ms >= end_at_ms {
        ryeos_app::run_deadline::REASON_ELAPSED_WHILE_DOWN
    } else {
        ryeos_app::run_deadline::REASON_RESERVE_UNMET_AFTER_RESTART
    };
    let params =
        ryeos_app::run_deadline::elapsed_finalize_params(thread_id, reason, end_at_ms, now_ms);
    match plan_deadline_settlement(interrupted_head_advance(state, thread_id)) {
        DeadlineSettlement::RetainGeneration(generation) => {
            tracing::warn!(
                thread_id,
                snapshot_hash = %generation.snapshot_hash,
                "interrupted advance-head run stopped by its deadline keeps its generation"
            );
            state
                .threads
                .finalize_thread_retaining_generation(&params, &generation)?;
        }
        DeadlineSettlement::Plain => {
            state.threads.finalize_thread(&params)?;
        }
    }
    Ok(())
}

/// The outcome code, payload and retained generation of a dead thread whose
/// admitted terminal publication advances HEAD and whose workspace froze and
/// bound a result generation. `None` for every other thread, which keeps its
/// ordinary recovery failure.
fn interrupted_head_advance(
    state: &AppState,
    thread_id: &str,
) -> Option<(
    &'static str,
    serde_json::Value,
    ryeos_state::objects::WorkspaceGenerationPair,
)> {
    let thread = state.state_store.get_thread(thread_id).ok().flatten()?;
    let resume = thread
        .runtime
        .launch_metadata
        .as_ref()?
        .resume_context
        .as_ref()?;
    let ryeos_state::objects::PinnedTerminalPublication::AdvanceHead {
        head_ref,
        expected_hash,
    } = resume.project_authority.terminal_publication()?
    else {
        return None;
    };
    let workspace = match state.state_store.execution_workspace_for_thread(thread_id) {
        Ok(workspace) => workspace?,
        Err(error) => {
            tracing::warn!(thread_id, error = %format!("{error:#}"),
                "cannot read the workspace of a dead advance-head thread; ordinary recovery failure");
            return None;
        }
    };
    let generation = ryeos_state::objects::WorkspaceGenerationPair {
        snapshot_hash: workspace.frozen_snapshot_hash?,
        output_capture_hash: workspace.frozen_output_capture_hash,
    };
    let observed = ryeos_state::project_identity::ProjectHeadKey::parse_ref_path(head_ref)
        .ok()
        .and_then(|key| {
            state
                .state_store
                .with_state_db(|db| db.read_project_head(&key))
                .ok()
                .flatten()
        });
    let (outcome_code, payload) = ryeos_executor::execution::interrupted_head_advance_outcome(
        expected_hash,
        observed.as_deref(),
        &generation,
    );
    Some((outcome_code, payload, generation))
}

fn has_in_process_handler_driver(thread: &ThreadDetail) -> bool {
    thread
        .runtime
        .launch_metadata
        .as_ref()
        .and_then(|metadata| metadata.launch_driver)
        == Some(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler)
}

fn repair_authoritative_recorded_service_terminal(
    state: &AppState,
    snapshot: &ryeos_state::objects::ThreadSnapshot,
) -> Result<()> {
    if !snapshot.status.is_terminal()
        || snapshot.result_project_snapshot_hash.is_some()
        || snapshot.budget.is_some()
        || !snapshot.artifacts.is_empty()
    {
        anyhow::bail!(
            "authoritative in-process terminal {} has an invalid recorded-service shape",
            snapshot.thread_id
        );
    }
    state
        .threads
        .repair_recorded_service_terminal_postcommit(&ThreadFinalizeParams {
            thread_id: snapshot.thread_id.clone(),
            status: snapshot.status.as_str().to_string(),
            outcome_code: snapshot.outcome_code.clone(),
            result: snapshot.result.clone(),
            error: snapshot.error.clone(),
            metadata: None,
            artifacts: Vec::new(),
            final_cost: None,
            summary_json: None,
        })
}

/// Settle and remove a terminal reservation while accepting only the benign
/// race in which another exact owner/reconciler has already removed it.
fn retire_terminal_in_process_reservation(state: &AppState, thread_id: &str) -> Result<bool> {
    match state
        .state_store
        .settle_ownerless_in_process_handler_reservation(thread_id)
    {
        Ok(true) => {}
        Ok(false) => {
            if state
                .state_store
                .in_process_handler_reservation(thread_id)?
                .is_none()
            {
                return Ok(false);
            }
            anyhow::bail!(
                "in-process reservation {thread_id} refused terminal settlement without disappearing"
            );
        }
        Err(error) => {
            if state
                .state_store
                .in_process_handler_reservation(thread_id)?
                .is_none()
            {
                return Ok(false);
            }
            return Err(error)
                .with_context(|| format!("settle terminal in-process reservation {thread_id}"));
        }
    }
    match state
        .state_store
        .delete_ownerless_terminal_in_process_handler_reservation(thread_id)
    {
        Ok(true) => Ok(true),
        Ok(false) => {
            if state
                .state_store
                .in_process_handler_reservation(thread_id)?
                .is_none()
            {
                Ok(false)
            } else {
                anyhow::bail!(
                    "terminal-confirmed in-process reservation {thread_id} refused cleanup"
                )
            }
        }
        Err(error) => {
            if state
                .state_store
                .in_process_handler_reservation(thread_id)?
                .is_none()
            {
                Ok(false)
            } else {
                Err(error)
                    .with_context(|| format!("remove terminal in-process reservation {thread_id}"))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InProcessReservationRaceState {
    Removed,
    TerminalWithoutReservation,
    Running,
    PendingBirthPublished,
    ActiveTerminal,
    OwnerlessTerminal,
    Diverged,
}

fn classify_in_process_reservation_race(
    phase: Option<ryeos_app::runtime_db::InProcessHandlerReservationPhase>,
    authoritative_status: Option<ryeos_state::objects::ThreadStatus>,
    active: bool,
) -> InProcessReservationRaceState {
    use ryeos_app::runtime_db::InProcessHandlerReservationPhase;

    match (phase, authoritative_status) {
        (None, None) => InProcessReservationRaceState::Removed,
        (None, Some(status)) if status.is_terminal() => {
            InProcessReservationRaceState::TerminalWithoutReservation
        }
        (
            Some(InProcessHandlerReservationPhase::Running),
            Some(ryeos_state::objects::ThreadStatus::Running),
        ) => InProcessReservationRaceState::Running,
        (
            Some(InProcessHandlerReservationPhase::Pending),
            Some(ryeos_state::objects::ThreadStatus::Running),
        ) => InProcessReservationRaceState::PendingBirthPublished,
        (Some(_), Some(status)) if status.is_terminal() && active => {
            InProcessReservationRaceState::ActiveTerminal
        }
        (Some(_), Some(status)) if status.is_terminal() => {
            InProcessReservationRaceState::OwnerlessTerminal
        }
        _ => InProcessReservationRaceState::Diverged,
    }
}

fn in_process_reservation_race_converged(
    state: &AppState,
    mode: ActiveReconcileMode,
    thread_id: &str,
    previously_active: bool,
    operation_error: anyhow::Error,
) -> Result<bool> {
    let active = mode == ActiveReconcileMode::Live
        && (previously_active || state.state_store.is_in_process_handler_active(thread_id)?);
    let reservation = state
        .state_store
        .in_process_handler_reservation(thread_id)?;
    let authoritative = state
        .state_store
        .get_authoritative_in_process_handler_snapshot(thread_id)?;
    let race_state = classify_in_process_reservation_race(
        reservation.as_ref().map(|reservation| reservation.phase),
        authoritative.as_ref().map(|snapshot| snapshot.status),
        active,
    );
    match race_state {
        InProcessReservationRaceState::Removed
        | InProcessReservationRaceState::TerminalWithoutReservation
        | InProcessReservationRaceState::ActiveTerminal => Ok(true),
        InProcessReservationRaceState::Running => {
            if !active {
                let snapshot = authoritative
                    .as_ref()
                    .expect("running race state requires authoritative snapshot");
                let _ = fail_ownerless_in_process_reservation(
                    state,
                    mode,
                    thread_id,
                    snapshot.status.as_str(),
                )?;
            }
            Ok(true)
        }
        InProcessReservationRaceState::PendingBirthPublished => {
            let snapshot = authoritative
                .as_ref()
                .expect("published birth race state requires authoritative snapshot");
            state
                .state_store
                .reconcile_in_process_handler_birth_running(thread_id)?;
            report_link_only_in_process_child(state, thread_id)?;
            if !active {
                let _ = fail_ownerless_in_process_reservation(
                    state,
                    mode,
                    thread_id,
                    snapshot.status.as_str(),
                )?;
            }
            Ok(true)
        }
        InProcessReservationRaceState::OwnerlessTerminal => {
            let snapshot = authoritative
                .as_ref()
                .expect("terminal race state requires authoritative snapshot");
            repair_authoritative_recorded_service_terminal(state, snapshot)?;
            let _ = retire_terminal_in_process_reservation(state, thread_id)?;
            Ok(true)
        }
        InProcessReservationRaceState::Diverged => Err(operation_error).with_context(|| {
            format!(
                "in-process reservation race for {thread_id} did not converge (reservation={reservation:?}, authoritative_status={:?})",
                authoritative.map(|snapshot| snapshot.status)
            )
        }),
    }
}

fn fail_ownerless_in_process_reservation(
    state: &AppState,
    mode: ActiveReconcileMode,
    thread_id: &str,
    prior_status: &str,
) -> Result<bool> {
    let recovery_mode = match mode {
        ActiveReconcileMode::Startup => "startup",
        ActiveReconcileMode::Live => "live",
    };
    let params = ThreadFinalizeParams {
        thread_id: thread_id.to_string(),
        status: "failed".to_string(),
        outcome_code: Some("service_interrupted".to_string()),
        result: None,
        error: Some(json!({
            "code": "service_interrupted",
            "message": "recorded in-process handler lost its daemon-owned terminal outcome",
            "recovery_mode": recovery_mode,
            "reconciled_from_status": prior_status,
        })),
        metadata: None,
        artifacts: Vec::new(),
        final_cost: None,
        summary_json: None,
    };
    match state
        .threads
        .finalize_ownerless_recorded_service_if_nonterminal(&params)
    {
        Ok(Some(ryeos_app::thread_lifecycle::FinalizeIfNonterminalOutcome::Finalized(_))) => {}
        Ok(Some(ryeos_app::thread_lifecycle::FinalizeIfNonterminalOutcome::AlreadyTerminal {
            ..
        })) => {
            let snapshot = state
                .state_store
                .get_authoritative_in_process_handler_snapshot(thread_id)?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "ownerless in-process handler {thread_id} lost its authoritative terminal"
                    )
                })?;
            repair_authoritative_recorded_service_terminal(state, &snapshot)?;
        }
        Ok(Some(
            ryeos_app::thread_lifecycle::FinalizeIfNonterminalOutcome::PreservedForShutdown,
        )) => {
            return Ok(false);
        }
        Ok(None) => return Ok(false),
        Err(error) => {
            // A failed acknowledgement may follow a committed terminal write.
            // Exact authoritative readback owns the decision; never replay the
            // handler or overwrite a committed outcome.
            let Some(snapshot) = state
                .state_store
                .get_authoritative_in_process_handler_snapshot(thread_id)?
            else {
                return Err(error);
            };
            if !snapshot.status.is_terminal() {
                return Err(error);
            }
            repair_authoritative_recorded_service_terminal(state, &snapshot)?;
        }
    }
    let _ = retire_terminal_in_process_reservation(state, thread_id)?;
    tracing::warn!(
        thread_id,
        recovery_mode,
        "failed ownerless recorded in-process handler without replay"
    );
    Ok(true)
}

/// Converge the durable birth reservation independently of replaceable thread
/// projections and arbitrary launch-metadata scans.
fn reconcile_in_process_handler_reservations(
    state: &AppState,
    mode: ActiveReconcileMode,
) -> Result<usize> {
    use ryeos_app::runtime_db::InProcessHandlerReservationPhase;

    let mut reconciled = 0usize;
    let mut after_thread_id = None;
    loop {
        let reservations = state.state_store.in_process_handler_reservations_after(
            after_thread_id.as_deref(),
            ryeos_app::runtime_db::IN_PROCESS_HANDLER_RECONCILE_PAGE_SIZE,
        )?;
        if reservations.is_empty() {
            break;
        }
        for reservation in reservations {
            after_thread_id = Some(reservation.thread_id.clone());
            let active = mode == ActiveReconcileMode::Live
                && state
                    .state_store
                    .is_in_process_handler_active(&reservation.thread_id)?;
            let authoritative = state
                .state_store
                .get_authoritative_in_process_handler_snapshot(&reservation.thread_id)?;
            match (reservation.phase, authoritative) {
                (InProcessHandlerReservationPhase::Pending, None) if active => {
                    // The registered owner is between its atomic RuntimeDb
                    // reservation and CAS publication.
                }
                (InProcessHandlerReservationPhase::Pending, None) => {
                    let discarded = state
                        .state_store
                        .discard_uncommitted_in_process_handler_birth(&reservation.thread_id);
                    match discarded {
                        Ok(true) => {}
                        Ok(false)
                            if state
                                .state_store
                                .in_process_handler_reservation(&reservation.thread_id)?
                                .is_none() => {}
                        Ok(false) => anyhow::bail!(
                            "pending in-process reservation {} refused birth cleanup",
                            reservation.thread_id
                        ),
                        Err(error) => {
                            in_process_reservation_race_converged(
                                state,
                                mode,
                                &reservation.thread_id,
                                active,
                                error,
                            )?;
                        }
                    }
                    reconciled += 1;
                    tracing::warn!(
                        thread_id = %reservation.thread_id,
                        "discarded pending in-process birth with no authoritative root"
                    );
                }
                (InProcessHandlerReservationPhase::Running, None) => {
                    anyhow::bail!(
                        "running in-process reservation {} has no authoritative thread",
                        reservation.thread_id
                    );
                }
                (InProcessHandlerReservationPhase::TerminalConfirmed, None) => {
                    anyhow::bail!(
                        "terminal-confirmed in-process reservation {} has no authoritative thread",
                        reservation.thread_id
                    );
                }
                (InProcessHandlerReservationPhase::Pending, Some(snapshot))
                    if snapshot.status == ryeos_state::objects::ThreadStatus::Running =>
                {
                    if let Err(error) = state
                        .state_store
                        .reconcile_in_process_handler_birth_running(&reservation.thread_id)
                    {
                        in_process_reservation_race_converged(
                            state,
                            mode,
                            &reservation.thread_id,
                            active,
                            error,
                        )?;
                    }
                    report_link_only_in_process_child(state, &reservation.thread_id)?;
                    reconciled += 1;
                    if !active
                        && fail_ownerless_in_process_reservation(
                            state,
                            mode,
                            &reservation.thread_id,
                            snapshot.status.as_str(),
                        )?
                    {
                        reconciled += 1;
                    }
                }
                (_, Some(snapshot)) if snapshot.status.is_terminal() && !active => {
                    repair_authoritative_recorded_service_terminal(state, &snapshot)?;
                    let _ = retire_terminal_in_process_reservation(state, &reservation.thread_id)?;
                    reconciled += 1;
                    tracing::debug!(
                        thread_id = %reservation.thread_id,
                        terminal_status = %snapshot.status.as_str(),
                        "retired terminal in-process reservation"
                    );
                }
                (_, Some(snapshot)) if snapshot.status.is_terminal() => {
                    // The live owner may still be exact-confirming its authored
                    // terminal fields. It owns reservation settlement.
                }
                (InProcessHandlerReservationPhase::Running, Some(snapshot))
                    if snapshot.status == ryeos_state::objects::ThreadStatus::Running =>
                {
                    if !active
                        && fail_ownerless_in_process_reservation(
                            state,
                            mode,
                            &reservation.thread_id,
                            snapshot.status.as_str(),
                        )?
                    {
                        reconciled += 1;
                    }
                }
                (InProcessHandlerReservationPhase::TerminalConfirmed, Some(snapshot)) => {
                    anyhow::bail!(
                        "terminal-confirmed in-process reservation {} contradicts authoritative status {}",
                        reservation.thread_id,
                        snapshot.status.as_str()
                    );
                }
                (_, Some(snapshot)) => {
                    anyhow::bail!(
                        "in-process reservation {} in phase {:?} contradicts authoritative status {}",
                        reservation.thread_id,
                        reservation.phase,
                        snapshot.status.as_str()
                    );
                }
            }
        }
    }
    Ok(reconciled)
}

/// Settle a recorded in-process invocation whose volatile daemon owner is no
/// longer available. The handler is deliberately never replayed: after owner
/// loss there is no durable authority for its bounded result or side effects.
fn reconcile_in_process_handler(
    state: &AppState,
    mode: ActiveReconcileMode,
    thread: &ThreadDetail,
    reconciled: &mut usize,
) -> Result<bool> {
    if !has_in_process_handler_driver(thread) {
        return Ok(false);
    }
    let authoritative = state
        .state_store
        .get_authoritative_in_process_handler_snapshot(&thread.thread_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "recorded in-process handler {} has no authoritative snapshot",
                thread.thread_id
            )
        })?;
    if !authoritative.status.is_terminal()
        && state
            .state_store
            .in_process_handler_reservation(&thread.thread_id)?
            .is_none()
    {
        anyhow::bail!(
            "nonterminal in-process handler {} has no durable reservation",
            thread.thread_id
        );
    }
    if mode == ActiveReconcileMode::Live
        && state
            .state_store
            .is_in_process_handler_active(&thread.thread_id)?
    {
        tracing::debug!(
            thread_id = %thread.thread_id,
            status = %thread.status,
            "recorded in-process handler remains owned by this daemon"
        );
        return Ok(true);
    }
    if ryeos_app::state_store::is_terminal_status(authoritative.status.as_str()) {
        // Refresh the pending-transition observation here rather than merely
        // assuming that a stale projection has a repair owner. This wakes the
        // background repair loop when the durable journal contains the missed
        // projection write. A mismatch with a reportedly current projection
        // is an integrity fault, not a condition to skip forever.
        let projection = state.state_store.projection_health_snapshot();
        let current_projection = state.state_store.get_thread(&thread.thread_id)?;
        if terminal_projection_integrity_fault(
            authoritative.status.as_str(),
            current_projection
                .as_ref()
                .map(|current| current.status.as_str()),
            &projection,
        ) {
            let current_status = current_projection
                .as_ref()
                .map(|current| current.status.as_str())
                .expect("mismatched current projection exists");
            anyhow::bail!(
                "recorded in-process handler {} is terminal in authoritative state ({}) but its current projection reports {} with no pending repair",
                thread.thread_id,
                authoritative.status.as_str(),
                current_status
            );
        }
        tracing::debug!(
            thread_id = %thread.thread_id,
            terminal_status = %authoritative.status.as_str(),
            "recorded in-process handler is terminal in authoritative state; projection repair remains pending"
        );
        return Ok(true);
    }

    if fail_ownerless_in_process_reservation(state, mode, &thread.thread_id, &thread.status)? {
        *reconciled += 1;
    }
    Ok(true)
}

fn terminal_projection_integrity_fault(
    authoritative_status: &str,
    current_projection_status: Option<&str>,
    projection: &ryeos_app::projection_health::ThreadProjectionHealthSnapshot,
) -> bool {
    current_projection_status.is_some_and(|current| current != authoritative_status)
        && projection.status == ryeos_app::projection_health::ThreadProjectionState::Current
        && projection.pending_transitions == 0
}

/// The kill recovery requests for a child it must not leave running: a node
/// decision, recorded with the node as requester.
fn recovery_kill_request(state: &AppState) -> ryeos_app::state_store::StopRequest {
    ryeos_app::state_store::StopRequest::new(
        ryeos_app::state_store::StopIntent::Kill,
        ryeos_app::state_store::StopRequestOrigin::NodeAction,
        ryeos_app::state_store::StopRequester::Node(state.identity.principal_id()),
    )
}

fn finalize_recovered_stop(
    state: &AppState,
    thread_id: &str,
    prior_status: &str,
    stop_intent: ryeos_app::state_store::StopIntent,
    reconciled: &mut usize,
) {
    let terminal_status = match stop_intent {
        ryeos_app::state_store::StopIntent::Cancel => "cancelled",
        ryeos_app::state_store::StopIntent::Kill => "killed",
    };
    // Terminal admission requires the financial fence to have committed;
    // proceeding to terminalization past a failed fence would leave held
    // funds admissible behind a terminal thread. Skip this pass and let the
    // next reconcile sweep retry both.
    if let Err(error) = crate::accounting_terminal::fence_accounting_for_terminal(
        state,
        thread_id,
        None,
        ryeos_accounting::ReconciliationReason::OwnerGenerationFenced,
    ) {
        tracing::error!(
            thread_id,
            %error,
            "accounting fence failed during stop recovery; deferring terminalization"
        );
        return;
    }
    match state.threads.finalize_thread(&ThreadFinalizeParams {
        thread_id: thread_id.to_string(),
        status: terminal_status.to_string(),
        outcome_code: Some(terminal_status.to_string()),
        result: None,
        error: Some(json!({
            "reason": "recovered_durable_stop_request",
            "stop_intent": stop_intent.as_str(),
            "reconciled_from_status": prior_status,
        })),
        metadata: None,
        artifacts: Vec::new(),
        final_cost: None,
        summary_json: None,
    }) {
        Err(error) => {
            tracing::warn!(thread_id, error = %format!("{error:#}"), "failed to finalize recovered stop request");
        }
        Ok(_) => {
            *reconciled += 1;
        }
    }
}

/// Whether a dead target's identity may be cleared. When it may not, the
/// identity is quarantined: it is neither cleared nor signalled, and the
/// decision is recorded on the thread's runtime row (when that row still
/// carries this exact identity) so thread status and `node doctor` show it.
fn dead_identity_safe_to_clear(
    state: &AppState,
    identity: &ryeos_app::process::ExecutionProcessIdentity,
    thread_id: &str,
) -> bool {
    let reason = match execution_identity_is_current_boot(identity) {
        Ok(false) => return true,
        Ok(true)
            if ryeos_app::process::process_group_presence(identity.pgid())
                == IdentityLiveness::DeadOrStale =>
        {
            return true;
        }
        Ok(true) => {
            tracing::warn!(
                thread_id,
                "dead same-boot group leader still has a present or unprovable process group; quarantining"
            );
            ryeos_app::state_store::ProcessQuarantineReason::SameBootGroupPresent
        }
        Err(error) => {
            tracing::warn!(
                thread_id,
                error = %format!("{error:#}"),
                "cannot compare process-identity boot; quarantining"
            );
            ryeos_app::state_store::ProcessQuarantineReason::BootComparisonUnavailable
        }
    };
    if let Err(error) = state
        .state_store
        .record_process_quarantine(thread_id, identity, reason)
    {
        tracing::warn!(
            thread_id,
            error = %format!("{error:#}"),
            "failed to record process quarantine; the identity stays retained"
        );
    }
    false
}

/// Reconcile daemon state after restart.
///
/// Two phases, against an already-current projection:
/// 1. Find threads left in non-terminal status whose processes are dead
///    (or whose spawn was interrupted before pid/pgid attach)
/// 2. For each: either finalize-as-failed, or collect a `ResumeIntent`
///    that the caller dispatches AFTER the daemon's listeners are bound
///
/// Returns the `ResumeIntent`s the caller must dispatch. The reconciler
/// itself never calls `run_existing_detached` — it would race the
/// daemon's listener startup, and a resumed subprocess making its first
/// callback before the UDS / HTTP server is bound would fail.
#[tracing::instrument(name = "state:reconcile", skip(state))]
pub async fn reconcile_active_threads(state: &AppState) -> Result<ActiveThreadReconcileReport> {
    reconcile_active_threads_inner(state, ActiveReconcileMode::Startup, None).await
}

/// Startup reconciliation that also applies the latched-drain facts of the
/// previous incarnation's stop, already bound to this start. A listed thread
/// whose row still holds exactly the identity that stop proved dead has its
/// resume budget re-armed (reset to zero) before the ordinary resume
/// decision, as the stop itself would have done had service SQL been
/// admitted. Durable rows stay authoritative; the facts only select a reset.
pub async fn reconcile_active_threads_after_latched_stop(
    state: &AppState,
    latched: Option<&ryeos_node::lifecycle_marker::LatchedDrainFacts>,
) -> Result<ActiveThreadReconcileReport> {
    let report = reconcile_active_threads_inner(state, ActiveReconcileMode::Startup, latched).await;
    if let Ok(report) = &report {
        mirror_restart_skipped_report(state, report);
    }
    mirror_process_quarantine_report(state);
    mirror_detached_birth_refusal_report(state);
    record_host_id_map_tools(state);
    report
}

/// Mid-life counterpart used by the supervised periodic recovery task. It
/// never clears claims or stops a verified live process owned by this daemon.
pub async fn reconcile_live_threads(state: &AppState) -> Result<ActiveThreadReconcileReport> {
    let report = reconcile_active_threads_inner(state, ActiveReconcileMode::Live, None).await;
    mirror_process_quarantine_report(state);
    mirror_detached_birth_refusal_report(state);
    report
}

/// Mirror the quarantined runtime rows into the report `ryeos node doctor`
/// reads offline. Best effort: the rows stay the authority, and a failed
/// mirror only leaves the doctor's view stale.
fn mirror_process_quarantine_report(state: &AppState) {
    let mirrored = state
        .state_store
        .list_process_quarantines()
        .and_then(|threads| {
            ryeos_app::process_quarantine_report::write_report(
                &state.config.runtime_root().state(),
                threads,
            )
        });
    if let Err(error) = mirrored {
        tracing::warn!(
            error = %format!("{error:#}"),
            "failed to mirror the process quarantine report for node doctor"
        );
    }
}

/// Mirror the threads the startup sweep ended as not resumable into the report
/// `ryeos node doctor` reads offline. Startup only: the periodic pass never
/// calls this, so it cannot erase the list. A start with none removes the old
/// report. Best effort: the thread rows stay the authority.
pub(crate) fn mirror_restart_skipped_report(
    state: &AppState,
    report: &ActiveThreadReconcileReport,
) {
    if let Err(error) = ryeos_app::restart_skipped_report::write_report(
        &state.config.runtime_root().state(),
        report.skipped_non_resumable.clone(),
    ) {
        tracing::warn!(
            error = %format!("{error:#}"),
            "failed to mirror the restart skipped report for node doctor"
        );
    }
}

/// Record the digests of the host's setuid id-mapping tools for `ryeos node
/// doctor`, once per start. Best effort and never a launch condition: the
/// tools are the host's, and a change is only shown.
pub(crate) fn record_host_id_map_tools(state: &AppState) {
    let paths: Vec<&std::path::Path> = lillux::host_id_map_tools::ID_MAP_TOOL_PATHS
        .iter()
        .map(std::path::Path::new)
        .collect();
    if let Err(error) = ryeos_app::host_id_map_tool_record::write_record(
        &state.config.runtime_root().state(),
        &paths,
    ) {
        tracing::warn!(
            error = %format!("{error:#}"),
            "failed to record the host id-map tool digests for node doctor"
        );
    }
}

/// Mirror the detached reservations kept with a birth refusal into the report
/// `ryeos node doctor` reads offline. Best effort: the rows stay the
/// authority, and a failed mirror only leaves the doctor's view stale.
pub(crate) fn mirror_detached_birth_refusal_report(state: &AppState) {
    let mirrored = state
        .state_store
        .runtime_action_intents()
        .and_then(|intents| {
            ryeos_app::detached_birth_refusal_report::write_report(
                &state.config.runtime_root().state(),
                ryeos_app::detached_birth_refusal_report::refusals_of(&intents),
            )
        });
    if let Err(error) = mirrored {
        tracing::warn!(
            error = %format!("{error:#}"),
            "failed to mirror the detached birth refusal report for node doctor"
        );
    }
}

/// Retire every predecessor qualification child before root recovery can
/// select a new launch. No phase here authorizes another allocation, process
/// attachment, release, natural-exit claim, or provider contact.
/// Retire the detached intents that never got a child, so the workspace input
/// they captured stops being a garbage-collection root. Runs at startup and on
/// every periodic recovery pass. Only an unsealed intent older than the
/// bounded age (see `abandoned_detached_intent_age`) is retired; a sealed one
/// is rebuilt into its child by `repair_root_runtime_action_links`. A failure
/// is logged and retried by the next pass: it never fails the recovery pass.
fn reconcile_abandoned_detached_intents(state: &AppState) {
    let age = ryeos_app::state_store::abandoned_detached_intent_age(None);
    match state
        .state_store
        .retire_abandoned_detached_intents(lillux::time::timestamp_millis(), age)
    {
        Ok(report) => {
            if !report.retired.is_empty() {
                tracing::warn!(
                    retired = report.retired.len(),
                    operations = ?report.retired,
                    "retired detached intents that never got a child"
                );
            }
        }
        Err(error) => tracing::warn!(
            error = %format!("{error:#}"),
            "failed to retire abandoned detached intents; the next pass retries"
        ),
    }
}

/// Links read per page when settling the links of children that ended without
/// settling theirs.
const CHILD_LINK_RECONCILE_BATCH: usize = 256;

/// Stop the flagged detached children of sessions that ended, left live by a
/// crash between the session's terminal commit and its own stop (or linked
/// after it ended). The session's end is long past by the time this runs, so
/// the children are forced at once instead of waiting out a grace. Idempotent:
/// a child that is already terminal is skipped, and a child that cannot be
/// stopped is reported and retried by the periodic sweep.
fn reconcile_flagged_children_of_ended_parents(
    state: &AppState,
) -> Result<ryeos_app::cascade::ParentEndStopReport> {
    ryeos_app::cascade::stop_flagged_children_of_ended_parents(state, std::time::Duration::ZERO)
}

/// What [`reconcile_terminal_child_links`] found.
#[derive(Debug, Default, PartialEq, Eq)]
struct ChildLinkReconcileReport {
    /// Links settled by this pass.
    settled: usize,
}

/// Settle the links of children that reached a terminal state without their
/// terminal path settling the link (a crash between the terminal commit and
/// the link write). Pages through the unsettled links in bounded batches;
/// idempotent.
fn reconcile_terminal_child_links(state: &AppState) -> Result<ChildLinkReconcileReport> {
    let mut report = ChildLinkReconcileReport::default();
    let mut after = String::new();
    loop {
        let page = state
            .state_store
            .unsettled_child_links(&after, CHILD_LINK_RECONCILE_BATCH)?;
        let Some(last) = page.last() else {
            break;
        };
        after.clone_from(last);
        let full_page = page.len() == CHILD_LINK_RECONCILE_BATCH;
        for child in &page {
            let Some(thread) = state.state_store.get_thread(child)? else {
                continue;
            };
            if !ryeos_app::state_store::is_terminal_status(&thread.status) {
                continue;
            }
            if state
                .state_store
                .settle_child_link(child, lillux::time::timestamp_millis())?
            {
                report.settled += 1;
            }
        }
        if !full_page {
            break;
        }
    }
    Ok(report)
}

fn reconcile_predecessor_scoped_children(state: &AppState) -> Result<usize> {
    let ids = state.state_store.unsettled_scoped_child_attempt_ids()?;
    for attempt_id in &ids {
        let record = state
            .state_store
            .scoped_child_attempt(attempt_id)?
            .ok_or_else(|| anyhow::anyhow!("unsettled scoped child disappeared during recovery"))?;
        if record.initial.owner.daemon_generation_id
            == ryeos_app::runtime_db::daemon_generation_id()
        {
            anyhow::bail!("startup scoped child recovery found a current-generation launch owner");
        }
        match record.phase {
            ScopedChildPhase::Reserved => {
                state
                    .state_store
                    .claim_unbound_scoped_child_discard(attempt_id)?;
                state
                    .state_store
                    .complete_unbound_scoped_child_discard(attempt_id)?;
            }
            ScopedChildPhase::UnboundDiscardPending => {
                state
                    .state_store
                    .complete_unbound_scoped_child_discard(attempt_id)?;
            }
            ScopedChildPhase::ScopeBound
            | ScopedChildPhase::ProcessAttached
            | ScopedChildPhase::ReleasePermitted
            | ScopedChildPhase::NaturalScopeEmpty => {
                let recovery = record.scope_recovery.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("bound scoped child recovery lacks exact scope")
                })?;
                state
                    .state_store
                    .claim_bound_scoped_child_retirement(attempt_id, recovery)?;
                state
                    .state_store
                    .prove_bound_scoped_child_death(attempt_id, recovery)?;
                state
                    .state_store
                    .complete_bound_scoped_child_retirement(attempt_id)?;
            }
            ScopedChildPhase::BoundRetirementPending => {
                let recovery = record.scope_recovery.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("pending scoped child death proof lacks exact scope")
                })?;
                state
                    .state_store
                    .prove_bound_scoped_child_death(attempt_id, recovery)?;
                state
                    .state_store
                    .complete_bound_scoped_child_retirement(attempt_id)?;
            }
            ScopedChildPhase::BoundDeathProven => {
                state
                    .state_store
                    .complete_bound_scoped_child_retirement(attempt_id)?;
            }
            ScopedChildPhase::Retired => {
                anyhow::bail!("retired scoped child appeared in unsettled recovery enumeration");
            }
        }
    }
    if !state
        .state_store
        .unsettled_scoped_child_attempt_ids()?
        .is_empty()
    {
        anyhow::bail!("startup scoped child recovery left unsettled attempts");
    }
    Ok(ids.len())
}

async fn reconcile_active_threads_inner(
    state: &AppState,
    mode: ActiveReconcileMode,
    latched: Option<&ryeos_node::lifecycle_marker::LatchedDrainFacts>,
) -> Result<ActiveThreadReconcileReport> {
    // The startup half of the launch-claim contract: claims never expire by
    // wall clock, so every claim surviving from a previous daemon generation
    // must be cleared here — before any recovery launch runs — or its thread
    // is skipped `AlreadyClaimed` on every restart, forever, while sitting
    // `created`. Live mode never clears: this daemon's claims are held by
    // live launch tasks.
    if mode == ActiveReconcileMode::Startup {
        let cleared = state
            .state_store
            .clear_stale_launch_claims(ryeos_app::runtime_db::daemon_generation_id())?;
        for claim in &cleared {
            tracing::warn!(
                thread_id = %claim.thread_id,
                dead_generation = %claim.dead_generation,
                resume_budget_rearmed = claim.resume_budget_rearmed,
                "cleared launch claim left by a dead daemon generation — thread is \
                 recoverable again"
            );
        }
        if !cleared.is_empty() {
            tracing::warn!(
                count = cleared.len(),
                "dead-generation launch claims cleared at startup"
            );
        }
        let retired_children = reconcile_predecessor_scoped_children(state)
            .context("reconcile predecessor scoped qualification children")?;
        if retired_children != 0 {
            tracing::warn!(
                retired = retired_children,
                "retired predecessor scoped qualification children before root recovery"
            );
        }
        reconcile_dedicated_worker_startup(state).await?;
        let ended_sessions = reconcile_flagged_children_of_ended_parents(state)
            .context("stop the flagged children of ended sessions")?;
        if ended_sessions.parents != 0 {
            tracing::warn!(
                parents = ended_sessions.parents,
                stopped = ended_sessions.stopped.len(),
                failed = ended_sessions.failed.len(),
                "stopped flagged children left running by sessions that already ended"
            );
        }
        let child_links = reconcile_terminal_child_links(state)
            .context("settle the links of terminal children")?;
        if child_links.settled != 0 {
            tracing::warn!(
                settled = child_links.settled,
                "settled child links left unsettled by terminal children"
            );
        }
    }
    reconcile_abandoned_workspace_members(state)?;
    let blocked_workspace_operations =
        reconcile_runtime_workspace_operations_before_thread_recovery(state, mode)?;
    repair_root_runtime_action_links(state)?;
    reconcile_abandoned_detached_intents(state);
    reconcile_accounting(state)?;
    let blocked_freezes = reconcile_execution_workspaces(state, mode)?;
    if mode == ActiveReconcileMode::Startup {
        let repaired_candidates = reconcile_dedicated_candidate_bindings(state)?;
        if repaired_candidates != 0 {
            tracing::warn!(
                repaired = repaired_candidates,
                "repaired completed dedicated-session candidate bindings"
            );
        }
    }
    let mut reconciled = reconcile_in_process_handler_reservations(state, mode)?;
    let mut unsettled_thread_ids = BTreeSet::new();
    let mut skipped_non_resumable = Vec::new();
    // Orphan thread cleanup.
    let mut running_threads = state
        .state_store
        .list_threads_by_status(&["created", "running"])?;
    if mode == ActiveReconcileMode::Startup {
        // The staging of queued acts is in memory, so an act queued on a thread
        // that was running when the node stopped has none left: each gets its
        // one `act_queue_lost` outcome now, and none is delivered.
        for thread in &running_threads {
            if let Err(error) = ryeos_app::queued_acts::close_unjudged(
                &state.state_store,
                &thread.chain_root_id,
                &thread.thread_id,
            ) {
                tracing::warn!(thread_id = %thread.thread_id, %error, "could not close the queued acts of a thread left running");
            }
        }
    }
    let active_thread_ids = running_threads
        .iter()
        .filter(|thread| {
            let kind_profile = state.threads.kind_profiles().get(&thread.kind);
            !is_daemon_owned_non_execution_thread(thread, kind_profile)
        })
        .map(|thread| thread.thread_id.clone())
        .collect::<BTreeSet<_>>();
    let attached_thread_ids = state
        .state_store
        .list_attached_thread_ids()?
        .into_iter()
        .collect::<BTreeSet<_>>();
    for thread_id in &attached_thread_ids {
        if running_threads
            .iter()
            .any(|thread| thread.thread_id == *thread_id)
        {
            continue;
        }
        if let Some(thread) = state.state_store.get_thread(thread_id)? {
            running_threads.push(thread);
        }
    }
    // A crash can occur after terminal publication and process compare-clear
    // but before the request-owned TempDirGuard drops. Such a thread is absent
    // from both nonterminal and attachment queries, so inventory the reserved
    // mechanical namespace and bring its authoritative thread row into this
    // same reconciliation pass. Missing rows are removable only when neither
    // an attachment nor an exact launch claim still owns the coordinate.
    for thread_id in ryeos_app::temp_dir_guard::admitted_input_workspace_thread_ids(
        &state.config.runtime_root().cache(),
    )? {
        if running_threads
            .iter()
            .any(|thread| thread.thread_id == thread_id)
        {
            continue;
        }
        match state.state_store.get_thread(&thread_id)? {
            Some(thread) => running_threads.push(thread),
            None if !attached_thread_ids.contains(&thread_id)
                && state.state_store.get_launch_claim(&thread_id)?.is_none() =>
            {
                ryeos_app::temp_dir_guard::remove_abandoned_admitted_input_workspace(
                    &state.config.runtime_root().cache(),
                    &thread_id,
                )?;
            }
            None => {
                tracing::warn!(
                    thread_id,
                    "admitted-input residue has unresolved runtime ownership; preserving it"
                );
            }
        }
    }

    if running_threads.is_empty() {
        tracing::debug!("no orphaned threads");
        return Ok(ActiveThreadReconcileReport {
            active_thread_ids,
            resume_intents: Vec::new(),
            held_roots: BTreeMap::new(),
            unsettled_thread_ids: BTreeSet::new(),
            skipped_non_resumable: Vec::new(),
        });
    }

    tracing::info!(
        count = running_threads.len(),
        "checking non-terminal threads"
    );

    let mut intents: Vec<ResumeIntent> = Vec::new();
    let mut held_roots: BTreeMap<String, &'static str> = BTreeMap::new();

    for thread in &running_threads {
        if let Some((job, operation)) = state
            .state_store
            .active_source_worker_handoff_for_placement(&thread.thread_id)?
        {
            if operation.chain_root_id != thread.chain_root_id {
                anyhow::bail!(
                    "active source handoff {} contradicts placement {} chain authority",
                    operation.operation_id,
                    thread.thread_id
                );
            }
            tracing::info!(
                thread_id = %thread.thread_id,
                job_id = %job.job_id,
                operation_id = %operation.operation_id,
                "active source handoff owns placement recovery; skipping generic thread reconciliation"
            );
            continue;
        }
        if reconcile_in_process_handler(state, mode, thread, &mut reconciled)? {
            continue;
        }
        if blocked_freezes.contains(&thread.thread_id) {
            tracing::error!(
                thread_id = %thread.thread_id,
                "thread remains quarantined until its journaled workspace freeze can be recovered"
            );
            continue;
        }
        if blocked_workspace_operations.contains(&thread.thread_id) {
            tracing::error!(
                thread_id = %thread.thread_id,
                chain_root_id = %thread.chain_root_id,
                "hosted root remains fenced until its durable workspace operation and exact child process settle"
            );
            continue;
        }
        let kind_profile = state.threads.kind_profiles().get(&thread.kind);
        if is_daemon_owned_non_execution_thread(thread, kind_profile) {
            tracing::debug!(
                thread_id = %thread.thread_id,
                kind = %thread.kind,
                status = %thread.status,
                "daemon-owned non-execution thread — leaving to its lifecycle owner"
            );
            continue;
        }

        // A remotely adopted successor is born authoritatively `created`
        // before its target-owned handoff job installs portable state and
        // attaches the worker. That ownership does not depend on a runtime
        // row: a crash may happen before launch metadata is projected at all.
        // Classify the signed continuation edge before inspecting or clearing
        // volatile launch/process state. A durable stop tombstone is the one
        // exception: generic stop recovery must terminalize it before target
        // handoff recovery can release the reservation and settle the job.
        // Once attachment publishes `running`, ordinary execution recovery
        // owns the placement again.
        if thread.status == ryeos_state::objects::ThreadStatus::Created.as_str()
            && thread.runtime.stop_requested_at_ms.is_none()
            && thread.upstream_thread_id.is_some()
            && state
                .state_store
                .remote_continuation_authority(&thread.chain_root_id, &thread.thread_id)?
                .is_some()
        {
            tracing::info!(
                thread_id = %thread.thread_id,
                "created remote-adoption successor — leaving pre-attachment state to target handoff recovery"
            );
            continue;
        }

        let pgid = thread.runtime.pgid;
        let identity = thread.runtime.process_identity.as_ref();
        let target_liveness = identity
            .map(execution_liveness)
            .unwrap_or(IdentityLiveness::DeadOrStale);
        let group_liveness = identity
            .map(execution_group_liveness)
            .unwrap_or(IdentityLiveness::DeadOrStale);
        let launch_claim = state.state_store.get_launch_claim(&thread.thread_id)?;

        if mode == ActiveReconcileMode::Live && thread.runtime.stop_requested_at_ms.is_none() {
            if let Some(claim) = launch_claim
                .as_ref()
                .filter(|claim| state.state_store.is_launch_owner_active(&claim.claimed_by))
            {
                let Some(identity) = identity else {
                    // Resolution and materialization before attach are
                    // deliberately unbounded; absence of a process is not a
                    // timeout authority.
                    continue;
                };
                if target_liveness == IdentityLiveness::Alive
                    || target_liveness == IdentityLiveness::Unavailable
                    || group_liveness == IdentityLiveness::Unavailable
                {
                    continue;
                }
                let now_ms = lillux::time::timestamp_millis();
                let Some(observed_at_ms) = state.state_store.observe_active_owner_dead_process(
                    &thread.thread_id,
                    &claim.claim_id,
                    &claim.claimed_by,
                    identity,
                    now_ms,
                )?
                else {
                    continue;
                };
                if now_ms.saturating_sub(observed_at_ms) < ACTIVE_OWNER_DEAD_SETTLEMENT_GRACE_MS {
                    continue;
                }
                if group_liveness == IdentityLiveness::Alive {
                    let killed = ryeos_app::process::kill_by_action(
                        identity,
                        ryeos_app::process::ShutdownAction::Hard,
                    );
                    if !killed.success
                        || execution_group_liveness(identity) != IdentityLiveness::DeadOrStale
                    {
                        tracing::error!(
                            thread_id = %thread.thread_id,
                            launch_owner = %claim.claimed_by,
                            method = killed.method,
                            "dead runtime target retained a live execution group that could not be terminated; preserving ownership"
                        );
                        continue;
                    }
                }
                if !state.state_store.release_active_thread_launch_claim(
                    &thread.thread_id,
                    &claim.claim_id,
                    &claim.claimed_by,
                )? {
                    continue;
                }
                tracing::warn!(
                    thread_id = %thread.thread_id,
                    launch_owner = %claim.claimed_by,
                    observed_at_ms,
                    "revoked a current-daemon owner whose exact runtime remained dead past the settlement grace"
                );
            }

            // A follow-resume successor is born `created` and deliberately
            // remains unattached while the followed child runs. Its signed
            // continuation edge is the durable ownership proof during that
            // interval, including the narrow window before the operational
            // waiter records `parent_successor_thread_id`. Startup recovery may
            // classify it after the previous daemon generation is gone; a live
            // sweep must leave it to the follow coordinator.
            if thread.status == ryeos_state::objects::ThreadStatus::Created.as_str()
                && identity.is_none()
                && let Some(upstream_id) = thread.upstream_thread_id.as_deref()
            {
                let follow_status = state
                    .state_store
                    .is_follow_resume_successor(upstream_id, &thread.thread_id);
                match follow_status {
                    Ok(true) => {
                        tracing::debug!(
                            thread_id = %thread.thread_id,
                            upstream_thread_id = %upstream_id,
                            "live follow-resume successor remains owned by the follow coordinator"
                        );
                        continue;
                    }
                    Ok(false) => {}
                    Err(error) => return Err(error),
                }
            }
        }

        // Explicit cancellation/kill intent survives a daemon crash. Recover it
        // before any normal resume decision so a stop-requested row can never
        // launch a replacement. Exact pidfd group signalling fails closed.
        if thread.runtime.stop_requested_at_ms.is_some() {
            let stop_intent = thread
                .runtime
                .stop_intent
                .expect("runtime decode enforces complete stop tombstones");
            if let Some(identity) = identity {
                if group_liveness == IdentityLiveness::Alive {
                    let action = match stop_intent {
                        ryeos_app::state_store::StopIntent::Kill => {
                            ryeos_app::process::ShutdownAction::Hard
                        }
                        ryeos_app::state_store::StopIntent::Cancel => resolve_shutdown_action(
                            thread
                                .runtime
                                .launch_metadata
                                .as_ref()
                                .and_then(|metadata| metadata.cancellation_mode),
                        ),
                    };
                    let result = kill_by_action(identity, action);
                    if !result.success {
                        tracing::warn!(
                            thread_id = %thread.thread_id,
                            method = result.method,
                            "durable stop recovery could not prove process-group termination"
                        );
                        continue;
                    }
                } else if group_liveness == IdentityLiveness::Unavailable
                    || target_liveness != IdentityLiveness::DeadOrStale
                {
                    tracing::warn!(
                        thread_id = %thread.thread_id,
                        target_liveness = ?target_liveness,
                        group_liveness = ?group_liveness,
                        "durable stop process liveness is unavailable; failing closed"
                    );
                    continue;
                } else if !dead_identity_safe_to_clear(state, identity, &thread.thread_id) {
                    continue;
                }
                let cleared = settle_reconciled_process(state, &thread.thread_id, identity);
                match cleared {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::warn!(
                            thread_id = %thread.thread_id,
                            "durable stop identity changed before compare-and-clear"
                        );
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(
                            thread_id = %thread.thread_id,
                            error = %format!("{error:#}"),
                            "failed to clear durable stop identity"
                        );
                        continue;
                    }
                }
            }
            ryeos_app::temp_dir_guard::remove_abandoned_admitted_input_workspace(
                &state.config.runtime_root().cache(),
                &thread.thread_id,
            )?;
            if let Some(claim) = launch_claim.as_ref() {
                state
                    .state_store
                    .release_thread_launch_claim(&thread.thread_id, &claim.claim_id)?;
            }
            if !ryeos_app::state_store::is_terminal_status(&thread.status) {
                finalize_recovered_stop(
                    state,
                    &thread.thread_id,
                    &thread.status,
                    stop_intent,
                    &mut reconciled,
                );
            }
            continue;
        }

        if ryeos_app::state_store::is_terminal_status(&thread.status) {
            if let Some(identity) = identity {
                if group_liveness == IdentityLiveness::Alive {
                    let result = kill_by_action(identity, ryeos_app::process::ShutdownAction::Hard);
                    if !result.success {
                        tracing::warn!(
                            thread_id = %thread.thread_id,
                            method = result.method,
                            "failed to drain terminal attached process during reconcile"
                        );
                        continue;
                    }
                } else if group_liveness == IdentityLiveness::Unavailable
                    || target_liveness != IdentityLiveness::DeadOrStale
                {
                    tracing::warn!(
                        thread_id = %thread.thread_id,
                        target_liveness = ?target_liveness,
                        group_liveness = ?group_liveness,
                        "terminal process liveness is unavailable; failing closed"
                    );
                    continue;
                } else if !dead_identity_safe_to_clear(state, identity, &thread.thread_id) {
                    continue;
                }
                if !settle_reconciled_process(state, &thread.thread_id, identity)? {
                    tracing::warn!(
                        thread_id = %thread.thread_id,
                        "terminal identity changed before reconcile compare-and-clear"
                    );
                    continue;
                }
            }
            ryeos_app::temp_dir_guard::remove_abandoned_admitted_input_workspace(
                &state.config.runtime_root().cache(),
                &thread.thread_id,
            )?;
            if let Some(claim) = launch_claim.as_ref() {
                state
                    .state_store
                    .release_thread_launch_claim(&thread.thread_id, &claim.claim_id)?;
            }
            continue;
        }

        // The single-daemon state lock proves an exact still-live attached group
        // belongs to the interrupted prior daemon instance. Tear that group down
        // through its verified pidfd before relaunching; never adopt an orphan
        // whose stdout/wait ownership was lost in the crash. If the same-boot
        // leader is already gone, descendants cannot be proven absent and the
        // conservative quarantine below remains mandatory.
        // The scope's memory record, read before the identity (the only
        // retained copy of its recovery) is cleared: a job the kernel killed
        // at its ceiling while the daemon was down is finalized as such.
        let mut killed_at_limit: Option<(u64, lillux::ScopeMemoryEvents)> = None;
        // A kill that was not at the scope's own limit. A thread finalized
        // below carries it in its metadata; a thread resumed instead has no
        // terminal record yet, so the marker is only logged for it.
        let mut memory_marker: Option<MemoryMarker> = None;
        if let Some(identity) = identity {
            if mode == ActiveReconcileMode::Live && group_liveness == IdentityLiveness::Alive {
                continue;
            }
            match group_liveness {
                IdentityLiveness::Alive => {
                    let result = kill_by_action(identity, ryeos_app::process::ShutdownAction::Hard);
                    if !result.success {
                        tracing::warn!(
                            thread_id = %thread.thread_id,
                            method = result.method,
                            "startup could not terminate exact orphan process group"
                        );
                        unsettled_thread_ids.insert(thread.thread_id.clone());
                        continue;
                    }
                }
                IdentityLiveness::DeadOrStale => {
                    if target_liveness != IdentityLiveness::DeadOrStale
                        || !dead_identity_safe_to_clear(state, identity, &thread.thread_id)
                    {
                        unsettled_thread_ids.insert(thread.thread_id.clone());
                        continue;
                    }
                }
                IdentityLiveness::Unavailable => {
                    tracing::warn!(
                        thread_id = %thread.thread_id,
                        target_liveness = ?target_liveness,
                        group_liveness = ?group_liveness,
                        "process liveness is unavailable; refusing reconcile resume"
                    );
                    unsettled_thread_ids.insert(thread.thread_id.clone());
                    continue;
                }
            }
            match settle_dead_identity(&IdentityScope(identity), || {
                settle_reconciled_process(state, &thread.thread_id, identity)
            }) {
                DeadIdentitySettlement::Cleared {
                    killed_at_limit: killed,
                    memory_marker: marker,
                    retire_error,
                } => {
                    killed_at_limit = killed;
                    memory_marker = marker;
                    if let Some(error) = retire_error {
                        tracing::warn!(
                            thread_id = %thread.thread_id,
                            %error,
                            "reconciled job scope was not removed; it stays stranded"
                        );
                    }
                }
                DeadIdentitySettlement::MemoryUnreadable(error) => {
                    // Nothing was cleared or retired: the thread stays
                    // non-terminal and its leaf stays for the sweep, which
                    // removes nothing while unsettled threads exist.
                    tracing::warn!(
                        thread_id = %thread.thread_id,
                        %error,
                        "memory_events_unavailable: the reconciled scope's memory record could not \
                         be read; the thread stays unsettled"
                    );
                    unsettled_thread_ids.insert(thread.thread_id.clone());
                    continue;
                }
                DeadIdentitySettlement::ChangedBeforeClear => {
                    tracing::warn!(
                        thread_id = %thread.thread_id,
                        "attached identity changed before reconcile compare-and-clear"
                    );
                    unsettled_thread_ids.insert(thread.thread_id.clone());
                    continue;
                }
                DeadIdentitySettlement::ClearFailed(error) => {
                    tracing::warn!(
                        thread_id = %thread.thread_id,
                        error = %error,
                        "failed to clear terminated process identity before reconcile"
                    );
                    unsettled_thread_ids.insert(thread.thread_id.clone());
                    continue;
                }
            }
        }

        // Reaching this boundary proves there is no live attached owner. A
        // surviving exact claim is an abandoned pre-attach/attach owner from a
        // cancelled task or prior daemon generation. Revoke only that claim;
        // never delete another epoch wholesale.
        if let Some(claim) = launch_claim.as_ref()
            && state
                .state_store
                .release_thread_launch_claim(&thread.thread_id, &claim.claim_id)?
        {
            tracing::info!(
                thread_id = %thread.thread_id,
                claim_id = %claim.claim_id,
                "revoked abandoned exact launch claim during reconciliation"
            );
        }
        ryeos_app::temp_dir_guard::remove_abandoned_admitted_input_workspace(
            &state.config.runtime_root().cache(),
            &thread.thread_id,
        )?;

        if let Some((limit_bytes, events)) = killed_at_limit {
            // A job killed at its own ceiling is never resumed.
            state.state_store.clear_recovery_wait(&thread.thread_id)?;
            finalize_dead(
                state,
                mode,
                &thread.thread_id,
                pgid,
                &thread.status,
                Some(job_memory_finalize_extra(limit_bytes, events)),
                memory_marker.clone(),
                &mut reconciled,
            )?;
            continue;
        }

        let no_process_cause = no_process_cause(pgid, &thread.status);

        if let Some(resume) = thread
            .runtime
            .launch_metadata
            .as_ref()
            .and_then(|metadata| metadata.resume_context.as_ref())
        {
            if resume.lifecycle_authority.recovery
                == ryeos_state::objects::ExecutionRecoveryAuthority::None
            {
                state.state_store.clear_recovery_wait(&thread.thread_id)?;
                finalize_dead(
                    state,
                    mode,
                    &thread.thread_id,
                    pgid,
                    &thread.status,
                    Some((
                        "execution_not_restart_recoverable",
                        json!({
                            "reason": "the admitted execution lifecycle authority forbids restart recovery"
                        }),
                    )),
                    memory_marker.clone(),
                    &mut reconciled,
                )?;
                continue;
            }
            match live_project_authority_available(resume) {
                Ok(()) => {
                    if thread.runtime.recovery_wait.is_some() {
                        state.state_store.clear_recovery_wait(&thread.thread_id)?;
                    }
                }
                Err(LiveProjectAuthorityError::Permanent(detail)) => {
                    state.state_store.clear_recovery_wait(&thread.thread_id)?;
                    tracing::error!(
                        thread_id = %thread.thread_id,
                        detail = %bounded_recovery_detail(&detail),
                        "persisted live project authority is permanently invalid"
                    );
                    let outcome =
                        ryeos_executor::execution::launch::settle_recovery_preparation_refusal(
                            state,
                            &thread.thread_id,
                            "project_authority_invalid",
                            "live_project_authority",
                            "the persisted live project authority is no longer valid",
                        )?;
                    if matches!(
                        outcome,
                        ryeos_executor::execution::launch::RecoveryRefusalOutcome::Finalized
                    ) {
                        reconciled += 1;
                    }
                    tracing::warn!(
                        thread_id = %thread.thread_id,
                        ?outcome,
                        "permanent live project authority refusal classified"
                    );
                    continue;
                }
                Err(LiveProjectAuthorityError::Transient(detail)) => {
                    let now_ms = lillux::time::timestamp_millis();
                    let wait = state.state_store.wait_for_project_authority(
                        &thread.thread_id,
                        "waiting_for_project_authority",
                        &bounded_recovery_detail(&detail),
                        now_ms,
                        now_ms.saturating_add(PROJECT_AUTHORITY_WAIT_MS),
                    )?;
                    if now_ms >= wait.deadline_at_ms {
                        let outcome =
                            ryeos_executor::execution::launch::settle_recovery_preparation_refusal(
                                state,
                                &thread.thread_id,
                                "project_authority_unavailable",
                                "live_project_authority_wait",
                                "the admitted live project authority did not become available before its recovery deadline",
                            )?;
                        if matches!(
                            outcome,
                            ryeos_executor::execution::launch::RecoveryRefusalOutcome::Finalized
                        ) {
                            reconciled += 1;
                        }
                        if !matches!(
                            outcome,
                            ryeos_executor::execution::launch::RecoveryRefusalOutcome::AlreadyClaimed
                        ) {
                            state.state_store.clear_recovery_wait(&thread.thread_id)?;
                        }
                        tracing::warn!(
                            thread_id = %thread.thread_id,
                            ?outcome,
                            started_at_ms = wait.started_at_ms,
                            deadline_at_ms = wait.deadline_at_ms,
                            detail = %wait.detail,
                            "live project authority recovery wait expired"
                        );
                    } else {
                        tracing::warn!(
                            thread_id = %thread.thread_id,
                            deadline_at_ms = wait.deadline_at_ms,
                            detail = %wait.detail,
                            "thread is waiting for its admitted live project authority"
                        );
                    }
                    continue;
                }
            }
        }

        // Continuation successor safety net: a `created` thread that links upstream
        // and carries a captured `ResumeContext`. A crash between create and the
        // spawned launch strands it here. Lineage is classified BEFORE
        // `decide_resume`: both MACHINE (source settled `continued`) and OPERATOR
        // (source preserved completed/failed) successors are launched as
        // continuations here — even when the runtime declares `native_resume` (a
        // graph successor is both), so a NEW successor is never mistaken for a
        // checkpoint-resume of the same thread. A `created` successor that matches
        // neither proof falls through to `decide_resume`.
        {
            let lm = thread.runtime.launch_metadata.as_ref();
            if continuation_shape(thread) {
                let launch_driver =
                    lm.and_then(|metadata| metadata.launch_driver)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "continuation successor {} has no admitted launch driver",
                                thread.thread_id
                            )
                        })?;
                let upstream_id = thread
                    .upstream_thread_id
                    .as_deref()
                    .expect("continuation_shape implies upstream is Some");
                let src = state.threads.get_thread(upstream_id)?.ok_or_else(|| {
                    anyhow::anyhow!(
                        "continuation successor {} references missing upstream {upstream_id}",
                        thread.thread_id
                    )
                })?;
                // A follow-resume successor has the same shape as a stranded
                // machine continuation (source `continued`, points back), but it
                // must NOT be auto-launched here — it waits for the followed
                // child's result and is driven by the follow-resume path. Leave
                // it pending. Fail closed: a marker-read error must not let a
                // follow-resume successor slip into machine launch.
                match state
                    .state_store
                    .is_follow_resume_successor(upstream_id, &thread.thread_id)
                {
                    Ok(true) => {
                        tracing::info!(
                            thread_id = %thread.thread_id,
                            "follow-resume successor — leaving pending, not a machine continuation"
                        );
                        continue;
                    }
                    Ok(false) => {}
                    Err(err) => return Err(err),
                }
                if is_machine_successor(thread, &src) {
                    // A run parked before a step its owner's grant no longer
                    // holds is launched by the resume sweep alone, once the
                    // step is judged again.
                    if ryeos_app::run_stop::successor_is_parked(
                        state,
                        upstream_id,
                        &thread.thread_id,
                    )? {
                        tracing::info!(
                            thread_id = %thread.thread_id,
                            "parked run successor — leaving it to the resume sweep"
                        );
                        continue;
                    }
                    // Autonomous continuation is always-on, bounded by the
                    // chain-depth cap enforced at create time (an unbounded
                    // chain can no longer form), so reconcile recovers a
                    // stranded machine successor unconditionally. Collect the
                    // intent only — `launch_successor` (post-listener) owns the
                    // lease claim AND the attempt budget.
                    let resume_context = lm
                        .and_then(|m| m.resume_context.clone())
                        .expect("continuation_shape implies resume_context is Some");
                    tracing::info!(
                        thread_id = %thread.thread_id,
                        "machine continuation successor stranded by crash — collecting launch intent"
                    );
                    intents.push(ResumeIntent {
                        thread_id: thread.thread_id.clone(),
                        chain_root_id: thread.chain_root_id.clone(),
                        resume_context,
                        launch_driver,
                        prior_status: thread.status.clone(),
                        kind: ResumeKind::Continuation,
                    });
                    reconciled += 1;
                    continue;
                }
                // OPERATOR follow-up stranded by a crash before its launch task
                // ran. NOT gated — accepted operator work must be recovered, not
                // lost. Confirm via the persisted request fingerprint (only
                // operator `create_or_get` records one) so we never mistake some
                // other completed→created lineage for a follow-up.
                if is_operator_successor(thread, &src)
                    && state
                        .state_store
                        .get_continuation_fingerprint(upstream_id)?
                        .is_some()
                {
                    let resume_context = lm
                        .and_then(|m| m.resume_context.clone())
                        .expect("continuation_shape implies resume_context is Some");
                    tracing::info!(
                        thread_id = %thread.thread_id,
                        "operator follow-up successor stranded by crash — collecting launch intent"
                    );
                    intents.push(ResumeIntent {
                        thread_id: thread.thread_id.clone(),
                        chain_root_id: thread.chain_root_id.clone(),
                        resume_context,
                        launch_driver,
                        prior_status: thread.status.clone(),
                        kind: ResumeKind::OperatorContinuation,
                    });
                    reconciled += 1;
                    continue;
                }
            }
        }

        // A follow CHILD row created but never launched (crash in the pre-launch
        // window) has no native_resume policy yet, so `decide_resume` below would
        // finalize it failed. Leave it to `reconcile_follow`, which relaunches it
        // fresh via `launch_follow_child`.
        if is_pending_follow_child(state, thread)? {
            tracing::info!(
                thread_id = %thread.thread_id,
                "follow child stranded pre-launch — leaving for reconcile_follow relaunch"
            );
            continue;
        }

        // A fresh root can crash after its atomic admitted birth but before a
        // process attaches. That is not a checkpoint resume and does not need
        // a native-resume declaration: it has never begun executing. Relaunch
        // only when the complete current capsule authority is present.
        if thread.status == ThreadStatus::Created.as_str()
            && thread.upstream_thread_id.is_none()
            && thread.runtime.pgid.is_none()
            && state
                .state_store
                .get_follow_waiter_by_child_chain(&thread.chain_root_id)?
                .is_none()
            && thread.admitted_launch_capsule_hash.is_some()
            && thread
                .runtime
                .launch_metadata
                .as_ref()
                .is_some_and(|metadata| {
                    metadata.resume_context.is_some()
                        && metadata.sealed_root_request.is_some()
                        && metadata.launch_driver.is_some()
                })
        {
            // The same predicate as the native-resume path: a root whose
            // dedicated session is not running is never relaunched.
            match dedicated_session_root_resume(state, &thread.thread_id)? {
                SessionRootResume::Resume => {}
                SessionRootResume::Hold => {
                    tracing::warn!(
                        thread_id = %thread.thread_id,
                        reason = DEDICATED_SESSION_HOLDS_CANDIDATE,
                        "dedicated session is not running — holding its unlaunched root on restart"
                    );
                    held_roots.insert(thread.thread_id.clone(), DEDICATED_SESSION_HOLDS_CANDIDATE);
                    continue;
                }
                SessionRootResume::Finalise => {
                    tracing::warn!(
                        thread_id = %thread.thread_id,
                        "dedicated session already settled terminal — not launching its root; finalizing failed"
                    );
                    finalize_dead(
                        state,
                        mode,
                        &thread.thread_id,
                        thread.runtime.pgid,
                        &thread.status,
                        Some((
                            "dedicated_session_settled",
                            json!({"reason": "the dedicated session is already terminal"}),
                        )),
                        memory_marker.clone(),
                        &mut reconciled,
                    )?;
                    settle_session_of_finalized_root(state, &thread.thread_id);
                    continue;
                }
            }
            let launch_metadata = thread
                .runtime
                .launch_metadata
                .as_ref()
                .expect("pending admitted root requires launch metadata");
            let resume_context = launch_metadata
                .resume_context
                .clone()
                .expect("pending admitted root requires resume context");
            let launch_driver = launch_metadata
                .launch_driver
                .expect("pending admitted root requires launch driver");
            tracing::info!(
                thread_id = %thread.thread_id,
                "fresh admitted root stranded before first launch — collecting exact capsule intent"
            );
            intents.push(ResumeIntent {
                thread_id: thread.thread_id.clone(),
                chain_root_id: thread.chain_root_id.clone(),
                resume_context,
                launch_driver,
                prior_status: thread.status.clone(),
                kind: ResumeKind::AdmittedRoot,
            });
            reconciled += 1;
            continue;
        }

        // A launch-window QUEUED detached child is deliberately unlaunched —
        // its admission comes from the window kick/sweep, so it must not be
        // finalized as an interrupted spawn. (A launched-then-dead window
        // member falls through and finalizes; that terminal releases its
        // slot via the post-reconcile sweep.)
        if thread.status == ThreadStatus::Created.as_str()
            && state
                .state_store
                .launch_window_is_queued(&thread.chain_root_id)?
        {
            tracing::info!(
                thread_id = %thread.thread_id,
                "launch-window queued child — leaving for window admission"
            );
            continue;
        }

        // A previous latched stop proved this exact group dead but could not
        // re-arm its resume budget. Re-arm it only while the row still holds
        // exactly the identity that stop proved, which this pass has just
        // cleared; any other identity means a later attachment, and the
        // ordinary crash accounting applies.
        if let Some(proved) =
            latched.and_then(|facts| facts.resume_attempts_reset_deferred.get(&thread.thread_id))
        {
            if identity == Some(proved) {
                state
                    .state_store
                    .reset_resume_attempts(&thread.thread_id)
                    .with_context(|| {
                        format!(
                            "re-arm resume budget after latched stop for {}",
                            thread.thread_id
                        )
                    })?;
            } else {
                tracing::warn!(
                    thread_id = %thread.thread_id,
                    "latched-stop resume re-arm ignored: attachment identity changed"
                );
            }
        }
        let attempts = match state.state_store.get_resume_attempts(&thread.thread_id) {
            Ok(n) => n,
            Err(err) => {
                tracing::error!(
                    thread_id = %thread.thread_id,
                    error = %format!("{err:#}"),
                    "failed to read resume_attempts; finalizing as failed instead of resuming"
                );
                finalize_dead(
                    state,
                    mode,
                    &thread.thread_id,
                    pgid,
                    &thread.status,
                    Some((
                        "resume_counter_io_error",
                        json!({"error": format!("{err:#}")}),
                    )),
                    memory_marker.clone(),
                    &mut reconciled,
                )?;
                continue;
            }
        };
        let now_ms = lillux::time::timestamp_millis();
        let run_end_at_ms = match ryeos_app::run_deadline::thread_end_at_ms(
            state.accounting.as_deref(),
            thread.runtime.launch_metadata.as_ref(),
        ) {
            Ok(end) => end,
            Err(err) => {
                tracing::error!(
                    thread_id = %thread.thread_id,
                    error = %format!("{err:#}"),
                    "failed to read the run deadline; recovering without it"
                );
                None
            }
        };
        let decision = decide_resume(
            thread.runtime.launch_metadata.as_ref(),
            attempts,
            run_end_at_ms,
            now_ms,
        );

        match decision {
            ResumeDecision::NoResumePolicy => {
                let extra = no_process_cause.map(|cause| (cause.outcome_code(), cause.details()));
                tracing::info!(
                    thread_id = %thread.thread_id,
                    kind = %thread.kind,
                    status = %thread.status,
                    pgid = ?pgid,
                    no_process_cause = ?no_process_cause,
                    "dead process, no native_resume policy — finalizing failed"
                );
                if let Some(cause) = no_process_cause {
                    skipped_non_resumable.push(
                        ryeos_app::restart_skipped_report::RestartSkippedThread {
                            thread_id: thread.thread_id.clone(),
                            outcome_code: cause.outcome_code().to_owned(),
                            prior_status: thread.status.clone(),
                        },
                    );
                }
                finalize_dead(
                    state,
                    mode,
                    &thread.thread_id,
                    pgid,
                    &thread.status,
                    extra,
                    memory_marker.clone(),
                    &mut reconciled,
                )?;
            }
            ResumeDecision::MissingResumeContext => {
                tracing::warn!(
                    thread_id = %thread.thread_id,
                    kind = %thread.kind,
                    status = %thread.status,
                    pgid = ?pgid,
                    "native_resume declared but no ResumeContext captured — \
                     cannot rebuild ExecutionParams; finalizing failed"
                );
                finalize_dead(
                    state,
                    mode,
                    &thread.thread_id,
                    pgid,
                    &thread.status,
                    Some((
                        "missing_resume_context",
                        json!({"reason": "no resume_context in launch_metadata"}),
                    )),
                    memory_marker.clone(),
                    &mut reconciled,
                )?;
                settle_session_of_finalized_root(state, &thread.thread_id);
            }
            ResumeDecision::DeadlineReached { end_at_ms } => {
                tracing::warn!(
                    thread_id = %thread.thread_id,
                    end_at_ms,
                    now_ms,
                    "run deadline elapsed while the node was down — settling as a deadline stop"
                );
                finalize_deadline_elapsed(state, &thread.thread_id, end_at_ms, now_ms)?;
                reconciled += 1;
            }
            ResumeDecision::Exhausted { attempts, max } => {
                tracing::warn!(
                    thread_id = %thread.thread_id,
                    attempts,
                    max,
                    "native_resume retry budget exhausted — finalizing failed"
                );
                finalize_dead(
                    state,
                    mode,
                    &thread.thread_id,
                    pgid,
                    &thread.status,
                    Some((
                        "resume_exhausted",
                        json!({"attempts": attempts, "max": max}),
                    )),
                    memory_marker.clone(),
                    &mut reconciled,
                )?;
                settle_session_of_finalized_root(state, &thread.thread_id);
            }
            ResumeDecision::Resume { .. }
                if dedicated_session_root_resume(state, &thread.thread_id)?
                    == SessionRootResume::Hold =>
            {
                // The session holds or builds a candidate: its root is left
                // exactly as it is. No resume budget is spent and the chain
                // head does not move.
                tracing::warn!(
                    thread_id = %thread.thread_id,
                    reason = DEDICATED_SESSION_HOLDS_CANDIDATE,
                    "dedicated session is not running — holding its root on restart"
                );
                held_roots.insert(thread.thread_id.clone(), DEDICATED_SESSION_HOLDS_CANDIDATE);
            }
            ResumeDecision::Resume { .. }
                if dedicated_session_root_resume(state, &thread.thread_id)?
                    == SessionRootResume::Finalise =>
            {
                // The root of a dedicated session whose session already
                // settled terminal has nothing to resume: the resume would
                // only fail in launch preparation and spend the one attempt.
                tracing::warn!(
                    thread_id = %thread.thread_id,
                    "dedicated session already settled terminal — not resuming its root; finalizing failed"
                );
                finalize_dead(
                    state,
                    mode,
                    &thread.thread_id,
                    pgid,
                    &thread.status,
                    Some((
                        "dedicated_session_settled",
                        json!({"reason": "the dedicated session is already terminal"}),
                    )),
                    memory_marker.clone(),
                    &mut reconciled,
                )?;
                settle_session_of_finalized_root(state, &thread.thread_id);
            }
            ResumeDecision::Resume { next_attempt, max } => {
                // Persist the bumped counter BEFORE scheduling the
                // re-spawn so a crash mid-resume does not grant an
                // infinite retry loop. Source of truth lives in
                // runtime_db.thread_runtime.resume_attempts.
                if let Err(err) = state.state_store.bump_resume_attempts(&thread.thread_id) {
                    tracing::warn!(
                        thread_id = %thread.thread_id,
                        error = %format!("{err:#}"),
                        "failed to persist resume_attempts; finalizing instead of resuming"
                    );
                    finalize_dead(
                        state,
                        mode,
                        &thread.thread_id,
                        pgid,
                        &thread.status,
                        Some((
                            "resume_counter_io_error",
                            json!({"error": format!("{err:#}")}),
                        )),
                        memory_marker.clone(),
                        &mut reconciled,
                    )?;
                    continue;
                }
                // Pull the resume_context for the dispatcher.
                let resume_context = thread
                    .runtime
                    .launch_metadata
                    .as_ref()
                    .and_then(|m| m.resume_context.clone())
                    .expect("decide_resume==Resume implies resume_context is Some");
                let launch_driver = thread
                    .runtime
                    .launch_metadata
                    .as_ref()
                    .and_then(|metadata| metadata.launch_driver)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "native-resume thread {} has no admitted launch driver",
                            thread.thread_id
                        )
                    })?;
                tracing::info!(
                    thread_id = %thread.thread_id,
                    attempt = next_attempt,
                    max,
                    "native_resume eligible — collecting ResumeIntent for post-listener dispatch"
                );
                intents.push(ResumeIntent {
                    thread_id: thread.thread_id.clone(),
                    chain_root_id: thread.chain_root_id.clone(),
                    resume_context,
                    launch_driver,
                    prior_status: thread.status.clone(),
                    kind: ResumeKind::NativeResume,
                });
                reconciled += 1;
            }
        }
    }

    tracing::info!(
        count = reconciled,
        resume_intents = intents.len(),
        "reconciled orphaned threads"
    );
    if mode == ActiveReconcileMode::Startup {
        // Generic child reconciliation above owns thread/process settlement.
        // Only dead-generation startup recovery may release an operation here:
        // a live pass cannot distinguish a short pre-child/quiesced interval
        // from an abandoned async handler and must not steal its process-group
        // authority. A later startup pass may then resume the root without
        // racing a current-daemon callback task.
        for intent in state.state_store.runtime_action_intents()? {
            if intent
                .workspace_operation
                .as_ref()
                .is_some_and(|operation| {
                    operation.phase
                        != ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Released
                })
                && state
                    .state_store
                    .settle_runtime_workspace_operation(&intent.operation_id)?
            {
                tracing::warn!(
                    operation_id = %intent.operation_id,
                    chain_root_id = %intent.chain_root_id,
                    "released recovered shared-workspace operation after exact child settlement"
                );
            }
        }
    }
    Ok(ActiveThreadReconcileReport {
        active_thread_ids,
        resume_intents: intents,
        held_roots,
        unsettled_thread_ids,
        skipped_non_resumable,
    })
}

/// Fence every non-released shared-workspace operation before ordinary root
/// recovery. Old hosted workers have already been killed by
/// `reconcile_dedicated_worker_startup`; existing child links/process rows own
/// descendant cleanup. Never add a parallel lease/child recovery table here.
fn reconcile_runtime_workspace_operations_before_thread_recovery(
    state: &AppState,
    mode: ActiveReconcileMode,
) -> Result<BTreeSet<String>> {
    let mut blocked_roots = BTreeSet::new();
    for intent in state.state_store.runtime_action_intents()? {
        let Some(operation) = intent.workspace_operation.as_ref() else {
            continue;
        };
        if operation.phase == ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Released {
            continue;
        }
        blocked_roots.insert(intent.first_caller_thread_id.clone());
        if mode == ActiveReconcileMode::Live {
            // The current-daemon callback task owns any exact stopped-process
            // handle. Even an absent child is legal between reservation and
            // launch, so a periodic pass has no authority to release this row.
            continue;
        }
        if mode == ActiveReconcileMode::Startup
            && let Some(child) = state.state_store.get_thread(&intent.child_thread_id)?
            && !ryeos_app::state_store::is_terminal_status(&child.status)
        {
            let _ = ryeos_app::cascade::stop_thread_and_descendants(
                state,
                &intent.child_thread_id,
                ryeos_app::cascade::CascadeMode::Hard,
                &recovery_kill_request(state),
            )?;
        }
        if state
            .state_store
            .settle_runtime_workspace_operation(&intent.operation_id)?
        {
            blocked_roots.remove(&intent.first_caller_thread_id);
        }
    }
    Ok(blocked_roots)
}

/// Staged hosted-worker startup recovery. Old workers stop before root replay
/// can conclude absence, but the exact durable epoch/profile fence is retained
/// through every root-backed projection repair and detached only afterward.
#[doc(hidden)]
/// Settle every local qualification Worker row a previous daemon generation
/// left `Attached`, for example when its stop could not write service SQL.
/// Each exact group is proved absent first, killing it when still alive; a
/// group whose death cannot be proved keeps its row attached and quarantined.
/// Only the exact listed rows are settled.
fn reconcile_qualification_worker_processes(state: &AppState) -> Result<usize> {
    let mut settled = 0usize;
    for (placement, identity) in state
        .state_store
        .prior_generation_attached_qualification_workers()?
    {
        let dead = match execution_group_liveness(&identity) {
            IdentityLiveness::DeadOrStale => true,
            IdentityLiveness::Alive => {
                let killed = kill_by_action(&identity, ryeos_app::process::ShutdownAction::Hard);
                killed.success
                    && execution_group_liveness(&identity) == IdentityLiveness::DeadOrStale
            }
            IdentityLiveness::Unavailable => false,
        };
        if !dead {
            tracing::error!(
                placement_thread_id = %placement,
                "local qualification Worker remains quarantined: process-group death is unproved"
            );
            continue;
        }
        if let Err(error) = ryeos_app::process::assert_reaped_process_group_absent(&identity) {
            tracing::error!(
                placement_thread_id = %placement,
                error = %format!("{error:#}"),
                "local qualification Worker remains quarantined: group absence is unproved"
            );
            continue;
        }
        ryeos_app::external_qualification_local::settle_qualification_worker_process(
            state, &placement,
        )
        .with_context(|| format!("settle local qualification Worker row for {placement}"))?;
        settled = settled.saturating_add(1);
    }
    Ok(settled)
}

pub async fn reconcile_dedicated_worker_startup(state: &AppState) -> Result<()> {
    reconcile_process_resource_reservations(state)?;
    let settled_qualification_workers = reconcile_qualification_worker_processes(state)?;
    if settled_qualification_workers != 0 {
        tracing::info!(
            settled_qualification_workers,
            "settled local qualification Worker rows left attached by a previous daemon"
        );
    }
    // The Worker groups above were the connector peers; with them settled, a
    // connector row the old daemon could not close can be proved peerless and
    // closed, which is what lets the allocation settle and the credential go.
    let closed_connectors =
        ryeos_app::external_connector::close_connectors_left_by_prior_generations(state)?;
    if closed_connectors != 0 {
        tracing::warn!(
            closed_connectors,
            "closed external connectors a previous daemon left open"
        );
    }
    // A Q connector's configuration mount target lives in the shared
    // credential home; a daemon that died holding the connector left it
    // reserved there, and every later Q start on that credential is refused
    // until it is released.
    let released_mount_targets =
        ryeos_app::external_connector::release_mount_targets_left_by_prior_generations(state)?;
    if released_mount_targets != 0 {
        tracing::warn!(
            released_mount_targets,
            "released connector mount targets a previous daemon left reserved"
        );
    }
    let released_qualification_credentials =
        ryeos_app::external_qualification_local::release_settled_qualification_credential_custody(
            state,
        )?;
    if released_qualification_credentials != 0 {
        tracing::info!(
            released_qualification_credentials,
            "released Q credential custody a previous daemon left held"
        );
    }
    reconcile_process_resource_owners(state)?;
    // The old workers are stopped (no durable change) and the remote
    // execution of every predecessor session is driven to its observed
    // provider terminal BEFORE any local settlement of a session: the runtime
    // database refuses to complete or re-identify a session whose external
    // allocation is unsettled. A provider that has not yet resolved leaves the
    // allocation quarantined and charged; every local settlement below then
    // skips that session, and the periodic pass settles it once the allocation
    // does. Pending never fails startup nor holds readiness.
    quiesce_dedicated_workers(state)?;
    terminate_predecessor_external_leases(state).await?;
    quiesce_unattached_worker_scopes(state)?;
    ryeos_app::dedicated_session_service::reconcile_command_outboxes(state)
        .context("reconcile hosted command testimony before worker detachment")?;
    ryeos_app::dedicated_session_service::reconcile_observation_outboxes(state)
        .context("reconcile hosted pushed observations before worker detachment")?;
    ryeos_api::handlers::dedicated_sessions::reconcile_approval_outboxes(Arc::new(state.clone()))
        .await
        .context("reconcile hosted approvals before worker detachment")?;
    let preserved_approval_outcomes =
        ryeos_app::dedicated_session_service::reserve_restart_pending_approval_outcomes(state)
            .context("reserve exact bounded approval outcomes before worker detachment")?;
    if preserved_approval_outcomes != 0 {
        tracing::warn!(
            preserved_approval_outcomes,
            "preserved exact bounded approval-required outcomes across daemon restart"
        );
    }
    let repaired_target_attachments = ryeos_api::handlers::worker_placements::reconcile_observed_target_handoff_attachments_before_detachment(state)
        .await
        .context("reconcile target handoff attachments before worker detachment")?;
    if repaired_target_attachments != 0 {
        tracing::warn!(
            repaired_target_attachments,
            "projected target handoff attachments retained across daemon restart"
        );
    }
    reconcile_dedicated_workers(state)?;
    // The first pass must run while the old epoch is still attached so root
    // observation testimony can be projected before detachment. Fencing then
    // classifies the one remaining pre-contact state (`committed`) as exact
    // retryable-uncontacted. Complete that derived command testimony now,
    // before any recovered session can issue another command; otherwise the
    // failed row has no authoritative root fact until a second daemon restart.
    ryeos_app::dedicated_session_service::reconcile_command_outboxes(state)
        .context("reconcile hosted commands classified by worker detachment")?;
    let (sessions_quarantined, locks_released) = state
        .state_store
        .reconcile_unattached_credential_profile_locks()
        .context("reconcile hosted pending attempts and unadmitted credential reservations")?;
    if sessions_quarantined != 0 || locks_released != 0 {
        tracing::warn!(
            sessions_quarantined,
            locks_released,
            "quarantined unattached hosted attempts and released unadmitted credential reservations"
        );
    }
    state
        .state_store
        .resume_closed_worker_scope_retirements()
        .context("resume exactly journaled closed-worker scope retirement")?;
    Ok(())
}

/// Terminate, by occurrence id, every remote lease held for a worker of a
/// previous daemon incarnation; none is reattached. The workers were fenced
/// above, so each session bound to such a lease is interrupted and imports
/// nothing from its interrupted turn. A lease whose terminal is not yet
/// observed stays quarantined and charged, and the periodic cleanup pass
/// keeps observing it; the node lease budget is released only by the
/// settlement that records the observed terminal. Provider operations run on
/// a Lillux host task so they do not hold an async worker. This runs only
/// here, before the node is ready: a lease is judged a predecessor's by its
/// worker row alone, which is sound only while no worker of this incarnation
/// can have started.
async fn terminate_predecessor_external_leases(state: &AppState) -> Result<()> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let owner = state.clone();
    let task = lillux::task::spawn_host_task("external-lease-restart", move || {
        let _ = sender
            .send(ryeos_app::external_placement::terminate_predecessor_external_leases(&owner));
    })
    .context("start Lillux predecessor lease termination owner")?;
    task.detach();
    let report = receiver
        .await
        .context("predecessor lease termination owner stopped without a result")?
        .context("discover remote leases of previous daemon incarnations")?;
    tracing::info!(
        discovered = report.discovered,
        terminated = report.terminated.len(),
        pending = report.pending.len(),
        failed = report.failures.len(),
        "predecessor external leases and session allocations driven toward their observed \
         provider terminal at startup; none is reattached"
    );
    for placement in report.terminated.iter().chain(&report.pending) {
        tracing::warn!(
            placement = %placement,
            reason = ryeos_app::external_placement::PREDECESSOR_LEASE_INTERRUPTION,
            "session interrupted by a controller restart"
        );
    }
    for (placement, error) in &report.failures {
        tracing::error!(
            placement = %placement,
            error = %error,
            reason = ryeos_app::external_placement::PREDECESSOR_LEASE_INTERRUPTION,
            "remote lease of a previous daemon incarnation remains quarantined after a failed \
             termination attempt"
        );
    }
    Ok(())
}

/// Retained pre-contact rows can only be retired.  They are never authority
/// to allocate or relaunch after restart.  A bound scope may contain a child
/// from the crash gap before attachment, so Lillux must prove termination
/// before exclusive capacity is released.
#[cfg_attr(test, doc(hidden))]
pub fn reconcile_process_resource_reservations(state: &AppState) -> Result<()> {
    for reservation in state.state_store.thread_process_scope_reservations()? {
        // An allocated scope may have admitted a held process before the
        // predecessor died. Tombstone the root before retiring the scope so
        // later `created` recovery cannot mistake it for never-contacted work.
        state
            .state_store
            .fence_thread_scope_recovery(&reservation)
            .with_context(|| {
                format!("fence uncertain scoped launch `{}`", reservation.thread_id)
            })?;
        ryeos_app::execution_resources::cleanup_thread_scope_only(state, &reservation)
            .with_context(|| {
                format!(
                    "retire retained scope-only thread `{}`",
                    reservation.thread_id
                )
            })?;
    }
    for reservation in state.state_store.process_resource_reservations()? {
        ryeos_app::execution_resources::cleanup_process_resource_reservation(state, &reservation)
            .with_context(|| {
            format!(
                "retire retained {} resource reservation `{}`",
                reservation.owner_kind, reservation.owner_coordinate
            )
        })?;
    }
    Ok(())
}

#[cfg_attr(test, doc(hidden))]
pub fn reconcile_process_resource_owners(state: &AppState) -> Result<()> {
    let owners = state.state_store.process_resource_owners()?;
    let attached = owners
        .iter()
        .map(|owner| owner.owner_incarnation.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    if let Some(accounting) = state.accounting.as_ref() {
        for recovery in accounting.open_resource_owner_recoveries()? {
            if attached.contains(recovery.owner_incarnation.as_str()) {
                continue;
            }
            // Financial reservation precedes resource binding. Its retained
            // recovery identity therefore has an empty resource set and no
            // settlement tag. An absent local scope cannot prove either the
            // selected authority or driver retirement after a lost attach ACK.
            if recovery.process_identity.process_scope.is_none() {
                anyhow::bail!(
                    "unattached resource owner `{}` remains quarantined: settlement and driver retirement are unproved",
                    recovery.owner_incarnation
                );
            }
            let dead = match execution_group_liveness(&recovery.process_identity) {
                IdentityLiveness::DeadOrStale => true,
                IdentityLiveness::Alive => {
                    let killed = kill_by_action(
                        &recovery.process_identity,
                        ryeos_app::process::ShutdownAction::Hard,
                    );
                    killed.success
                        && execution_group_liveness(&recovery.process_identity)
                            == IdentityLiveness::DeadOrStale
                }
                IdentityLiveness::Unavailable => false,
            };
            if !dead {
                anyhow::bail!(
                    "cannot prove cleanup of unattached resource owner `{}`",
                    recovery.owner_incarnation
                );
            }
            accounting.release_unattached_resource_owner_gate(
                &recovery.owner_gate_id,
                &recovery.owner_incarnation,
                lillux::time::timestamp_millis(),
            )?;
        }
    }
    for owner in owners {
        if !owner.cleanup_proved
            && matches!(
                owner.process_identity.resource_settlement_authority,
                Some(
                    ryeos_app::process::ProcessResourceSettlementAuthority::TrustedProcessGroup { .. }
                )
            )
        {
            anyhow::bail!(
                "trusted resource owner `{}` remains quarantined: driver retirement is unproved",
                owner.owner_coordinate
            );
        }
        let evidence = if owner.cleanup_proved {
            owner
                .cleanup_evidence
                .clone()
                .context("cleanup-proved resource owner lacks terminal meter evidence")?
        } else {
            let (dead, terminal_was_observed) =
                match execution_group_liveness(&owner.process_identity) {
                    IdentityLiveness::DeadOrStale => (true, false),
                    IdentityLiveness::Alive => {
                        let killed = kill_by_action(
                            &owner.process_identity,
                            ryeos_app::process::ShutdownAction::Hard,
                        );
                        let dead = killed.success
                            && execution_group_liveness(&owner.process_identity)
                                == IdentityLiveness::DeadOrStale;
                        (dead, dead)
                    }
                    IdentityLiveness::Unavailable => (false, false),
                };
            if !dead {
                anyhow::bail!(
                    "cannot prove cleanup of retained pooled resource owner `{}`",
                    owner.owner_coordinate
                );
            }
            let proposed = if terminal_was_observed {
                ryeos_app::runtime_db::ProcessResourceCleanupEvidence::capture(
                    &owner.process_identity,
                )?
            } else {
                ryeos_app::runtime_db::ProcessResourceCleanupEvidence::capture_unobserved_terminal(
                    &owner.process_identity,
                )?
            };
            match owner.owner_kind.as_str() {
                "thread" => state.state_store.prove_thread_resource_owner_cleanup(
                    &owner.owner_coordinate,
                    &owner.process_identity,
                    &proposed,
                )?,
                "pooled_session" => state.state_store.prove_pooled_resource_owner_cleanup(
                    &owner.owner_coordinate,
                    &owner.process_identity,
                    &proposed,
                )?,
                "dedicated_worker" => state.state_store.prove_dedicated_resource_owner_cleanup(
                    &owner.owner_coordinate,
                    &owner.process_identity,
                    &proposed,
                )?,
                other => anyhow::bail!("unsupported durable resource owner kind `{other}`"),
            }
        };
        let settlement =
            ryeos_app::execution_resources::settle_process_resource_operations_after_cleanup(
                state,
                &owner.process_identity,
                &evidence,
            );
        if let Err(error) = settlement {
            tracing::warn!(
                owner_kind = %owner.owner_kind,
                owner_coordinate = %owner.owner_coordinate,
                error = %format!("{error:#}"),
                "retained resource owner cleanup is proved; financial settlement remains pending"
            );
            continue;
        }
        if owner.owner_kind == "pooled_session" {
            state
                .state_store
                .clear_pooled_resource_owner(&owner.owner_coordinate, &owner.process_identity)
                .with_context(|| {
                    format!(
                        "clear retained pooled resource owner `{}`",
                        owner.owner_coordinate
                    )
                })?;
        }
    }
    Ok(())
}

/// Repair the crash boundary after a running hosted root's workspace durably
/// captured a frozen generation but before its operational session projection
/// was moved from `freezing` to `frozen`.
///
/// The complete CAS closure and exact workspace journal are verified first;
/// the authoritative root fact is then appended before the mutable projection
/// CAS. Incomplete sagas are left for native runtime recovery.
fn reconcile_dedicated_candidate_bindings(state: &AppState) -> Result<usize> {
    let mut repaired = 0usize;
    for session in state.state_store.dedicated_sessions_in_state("freezing")? {
        if !session.candidate_required
            || session.terminal_reason.as_deref() != Some("completed")
            || session.candidate_snapshot_hash.is_some()
            || session.candidate_validation_hash.is_some()
        {
            continue;
        }
        let Some(thread) = state.state_store.get_thread(&session.placement_thread_id)? else {
            anyhow::bail!(
                "freezing dedicated session {} has no authoritative root thread {}",
                session.placement_thread_id,
                session.placement_thread_id
            );
        };
        if thread.status != "running" {
            continue;
        }
        let candidate_root_operation = ryeos_app::hosted_operation::begin_hosted_root_operation(
            &state.state_store,
            &session.placement_thread_id,
        )?;
        let mut workspace = state
            .state_store
            .execution_workspace(&session.workspace_id)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "freezing dedicated session {} lost workspace {}",
                    session.placement_thread_id,
                    session.workspace_id
                )
            })?;
        if workspace.thread_id.as_deref() != Some(session.placement_thread_id.as_str()) {
            anyhow::bail!(
                "dedicated session {} workspace {} is bound to a different root thread",
                session.placement_thread_id,
                session.workspace_id
            );
        }
        if !matches!(
            workspace.state,
            WorkspaceState::Freezing | WorkspaceState::Closed
        ) {
            // The replayed controller owns capture when the workspace has not
            // crossed its freeze barrier yet.
            continue;
        }
        let Some(snapshot_hash) = workspace.frozen_snapshot_hash.clone() else {
            continue;
        };
        state
            .state_store
            .verify_project_snapshot_closure(&snapshot_hash)
            .with_context(|| {
                format!(
                    "verify retained candidate closure for dedicated session {}",
                    session.placement_thread_id
                )
            })?;
        if workspace.state == WorkspaceState::Freezing {
            let workspace_identity = workspace
                .process_identity
                .as_deref()
                .map(serde_json::from_str::<ryeos_app::process::ExecutionProcessIdentity>)
                .transpose()
                .context("decode freezing candidate workspace process identity")?;
            for identity in thread
                .runtime
                .process_identity
                .iter()
                .chain(workspace_identity.iter())
            {
                if execution_group_liveness(identity) != IdentityLiveness::DeadOrStale
                    || execution_liveness(identity) != IdentityLiveness::DeadOrStale
                {
                    anyhow::bail!(
                        "dedicated session {} candidate workspace owner is not proved dead",
                        session.placement_thread_id
                    );
                }
            }
            let launch_owner = workspace.launch_owner.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "dedicated session {} candidate workspace has no launch owner",
                    session.placement_thread_id
                )
            })?;
            state
                .state_store
                .transition_abandoned_execution_workspace_owned(
                    &workspace.workspace_id,
                    &session.placement_thread_id,
                    launch_owner,
                    &[WorkspaceState::Freezing],
                    WorkspaceState::Orphaned,
                )?;
            workspace = state
                .state_store
                .execution_workspace(&session.workspace_id)?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "dedicated session {} candidate workspace disappeared before close",
                        session.placement_thread_id
                    )
                })?;
            cleanup_dead_execution_workspace(state, &workspace).with_context(|| {
                format!(
                    "close retained candidate workspace for dedicated session {}",
                    session.placement_thread_id
                )
            })?;
            workspace = state
                .state_store
                .execution_workspace(&session.workspace_id)?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "dedicated session {} candidate workspace disappeared after close",
                        session.placement_thread_id
                    )
                })?;
        }
        if workspace.state != WorkspaceState::Closed {
            anyhow::bail!(
                "dedicated session {} candidate workspace did not reach closed state",
                session.placement_thread_id
            );
        }
        ryeos_app::dedicated_session_service::append_candidate_capture_fact_under_lease(
            state,
            &session.placement_thread_id,
            &snapshot_hash,
            &candidate_root_operation,
        )
        .with_context(|| {
            format!(
                "repair retained candidate root fact for dedicated session {}",
                session.placement_thread_id
            )
        })?;
        if !state
            .state_store
            .bind_dedicated_session_candidate(&session.placement_thread_id, &snapshot_hash)?
        {
            anyhow::bail!(
                "dedicated session {} candidate repair lost its exact freezing-state CAS",
                session.placement_thread_id
            );
        }
        drop(candidate_root_operation);
        repaired += 1;
    }
    Ok(repaired)
}

/// Startup runs before opening new launch admission. A pre-contact reservation
/// can outlive its daemon without ever reaching WorkerProcessRecord. Stop its
/// exact scope before root replay, but do not infer wrapper reap from scope
/// emptiness: the existing unattached-attempt quarantine retains that separate
/// obligation and the credential/workspace fences.
fn quiesce_unattached_worker_scopes(state: &AppState) -> Result<()> {
    for phase in ["admitted", "outcome_unknown"] {
        for session in state.state_store.dedicated_sessions_in_state(phase)? {
            let (Some(worker_id), Some(epoch)) = (
                session.worker_instance_id.as_deref(),
                session.worker_boot_epoch,
            ) else {
                // No worker was ever recorded for this session, so no scope
                // or holding exists to prove absent. Once its external
                // allocation has settled nothing else can keep it alive.
                settle_session_after_allocation(state, &session.placement_thread_id)?;
                continue;
            };
            if state.state_store.worker_process(worker_id)?.is_some() {
                continue;
            }
            let allocation_unsettled =
                ryeos_app::external_placement::session_has_unsettled_external_allocation(
                    state,
                    &session.placement_thread_id,
                )?;
            let Some(reservation) = state.state_store.dedicated_worker_scope(
                &session.placement_thread_id,
                worker_id,
                epoch,
            )?
            else {
                if allocation_unsettled {
                    warn_session_awaits_external_terminal(&session.placement_thread_id);
                    continue;
                }
                settle_unattached_trusted_holding(
                    state,
                    &session.placement_thread_id,
                    worker_id,
                    epoch,
                )?;
                continue;
            };
            if reservation.daemon_generation_id == ryeos_app::runtime_db::daemon_generation_id() {
                continue;
            }
            if allocation_unsettled {
                warn_session_awaits_external_terminal(&session.placement_thread_id);
                continue;
            }
            if reservation
                .allocation
                .host_lifetime()
                .and_then(|lifetime| lifetime.has_ended())
                .map_err(anyhow::Error::msg)?
            {
                // An ended host lifetime proves absence of BOTH a possible
                // pre-attachment wrapper and its descendants. An empty scope
                // or daemon restart alone cannot settle that independent
                // wrapper obligation. Do not reopen a replacement host scope.
                state.state_store.fail_dedicated_session_start(
                    &session.placement_thread_id,
                    worker_id,
                    epoch,
                    "unattached process scope and launcher belonged to an ended host lifetime",
                    true,
                )?;
                log_predecessor_session_settled(
                    &session.placement_thread_id,
                    "unattached process scope and launcher belonged to an ended host lifetime",
                );
                continue;
            }
            let Some(recovery) = reservation.recovery else {
                // The former daemon cannot bind this planned record, and no
                // spawn is permitted before binding. Unlike a bound scope,
                // this journal phase proves there is no wrapper/reap owner.
                match reservation.allocation.discard_unlaunched() {
                    Ok(()) => {
                        state.state_store.fail_dedicated_session_start(
                            &session.placement_thread_id,
                            worker_id,
                            epoch,
                            "discarded unbound process-scope allocation before worker contact",
                            true,
                        )?;
                        log_predecessor_session_settled(
                            &session.placement_thread_id,
                            "discarded unbound process-scope allocation before worker contact",
                        );
                    }
                    Err(error) => tracing::warn!(
                        placement_thread_id = %session.placement_thread_id,
                        worker_instance_id = worker_id, error,
                        "unbound allocation cleanup remains unproved"
                    ),
                }
                continue;
            };
            let result = recovery.terminate_and_wait(recovery.control_timeout());
            tracing::warn!(
                placement_thread_id = %session.placement_thread_id,
                worker_instance_id = worker_id,
                boot_epoch = epoch,
                scope_empty = result.is_ok(),
                error = ?result.err(),
                "retained unattached worker scope; independent launch/reap obligation remains quarantined"
            );
        }
    }
    Ok(())
}

/// Settle a predecessor session whose external allocation has settled and
/// which recorded no local holding: terminal with a typed reason, credential
/// lock released in the same transaction, no provider I/O.
fn settle_session_after_allocation(state: &AppState, placement_thread_id: &str) -> Result<()> {
    use ryeos_app::dedicated_session_service::{
        SESSION_SETTLED_ALLOCATION_REASON, SessionLocalSettle, SessionSettleGround,
        settle_session_without_worker,
    };
    match settle_session_without_worker(
        state,
        placement_thread_id,
        SessionSettleGround::AllocationSettled,
    )? {
        SessionLocalSettle::Settled => {
            log_predecessor_session_settled(placement_thread_id, SESSION_SETTLED_ALLOCATION_REASON)
        }
        SessionLocalSettle::Skipped("allocation_unsettled") => {
            warn_session_awaits_external_terminal(placement_thread_id)
        }
        SessionLocalSettle::Skipped(_) | SessionLocalSettle::WorkerFenced => {}
    }
    Ok(())
}

/// A root finalised by reconcile will never run its dedicated session again:
/// settle the session from local rows too, so its credential lock does not
/// outlive the root. A skipped settlement is retried by the passes that own
/// the skipped condition; it never fails the root's finalisation.
fn settle_session_of_finalized_root(state: &AppState, thread_id: &str) {
    use ryeos_app::dedicated_session_service::{
        SessionLocalSettle, SessionSettleGround, settle_session_without_worker,
    };
    match settle_session_without_worker(state, thread_id, SessionSettleGround::RootFinalized) {
        Ok(SessionLocalSettle::Settled) => log_predecessor_session_settled(
            thread_id,
            "dedicated session settled with its finalised root",
        ),
        Ok(SessionLocalSettle::WorkerFenced) => tracing::warn!(
            thread_id,
            "the worker of a finalised root's dedicated session could not be proved reaped; \
             it is fenced as unproved and the session keeps its credential lock"
        ),
        Ok(SessionLocalSettle::Skipped(_)) => {}
        Err(error) => tracing::warn!(
            thread_id,
            error = %format!("{error:#}"),
            "settling the dedicated session of a finalised root failed"
        ),
    }
}

fn log_predecessor_session_settled(placement_thread_id: &str, reason: &str) {
    tracing::info!(
        placement_thread_id,
        reason,
        "predecessor session settled locally after its external allocation was settled"
    );
}

fn warn_session_awaits_external_terminal(placement_thread_id: &str) {
    tracing::warn!(
        placement_thread_id,
        "session's external allocation has no observed provider terminal yet; the session stays \
         quarantined with its credential lock held until the periodic cleanup settles it"
    );
}

/// The trusted-process-group form of the pre-contact holding. There is no
/// scope to terminate, so the only thing that can settle it is the recorded
/// host lifetime having ended; otherwise, or when Lillux cannot decide, or
/// when no holding was recorded, nothing is claimed and the session stays
/// quarantined with its credential lock held. An undecidable lifetime must
/// not abort daemon startup.
fn settle_unattached_trusted_holding(
    state: &AppState,
    placement_thread_id: &str,
    worker_id: &str,
    epoch: u64,
) -> Result<()> {
    use ryeos_app::runtime_db::UnattachedTrustedHoldingProof as Proof;
    let Some(holding) = state.state_store.dedicated_worker_trusted_holding(
        placement_thread_id,
        worker_id,
        epoch,
    )?
    else {
        // No holding was recorded, so no local process was ever launched for
        // this attempt: with its external allocation settled there is nothing
        // left to prove absent.
        settle_session_after_allocation(state, placement_thread_id)?;
        return Ok(());
    };
    if holding.daemon_generation_id == ryeos_app::runtime_db::daemon_generation_id() {
        return Ok(());
    }
    match state.state_store.unattached_trusted_holding_proof(
        placement_thread_id,
        worker_id,
        epoch,
    )? {
        Proof::Ended => {
            state.state_store.fail_dedicated_session_start(
                placement_thread_id,
                worker_id,
                epoch,
                "unattached trusted process group and launcher belonged to an ended host lifetime",
                true,
            )?;
            log_predecessor_session_settled(
                placement_thread_id,
                "unattached trusted process group and launcher belonged to an ended host lifetime",
            );
            Ok(())
        }
        Proof::Absent | Proof::NotEnded => {
            tracing::warn!(
                placement_thread_id,
                worker_instance_id = worker_id,
                boot_epoch = epoch,
                "unattached trusted worker launcher is not proved gone; session stays quarantined"
            );
            Ok(())
        }
        Proof::Undecided(reason) => {
            tracing::warn!(
                placement_thread_id,
                worker_instance_id = worker_id,
                boot_epoch = epoch,
                reason,
                "unattached trusted worker host lifetime cannot be decided; session stays quarantined"
            );
            Ok(())
        }
    }
}

fn reconcile_dedicated_workers(state: &AppState) -> Result<()> {
    let current_generation = ryeos_app::runtime_db::daemon_generation_id();
    for worker in state.state_store.live_worker_processes()? {
        let retained_unproved = worker.state == ryeos_app::runtime_db::WorkerProcessState::Dead
            && worker.cleanup_state == "unproved";
        if worker.daemon_generation_id == current_generation && !retained_unproved {
            continue;
        }
        fence_retained_dedicated_worker(state, &worker, retained_unproved)?;
    }
    Ok(())
}

/// Fence one worker retained from a previous daemon generation. A worker whose
/// session's external allocation is unsettled is left exactly as it is: the
/// fence would re-identify the session, which the runtime database refuses
/// until the provider terminal is observed. Returns whether it was fenced.
fn fence_retained_dedicated_worker(
    state: &AppState,
    worker: &ryeos_app::runtime_db::WorkerProcessRecord,
    retained_unproved: bool,
) -> Result<bool> {
    if ryeos_app::external_placement::session_has_unsettled_external_allocation(
        state,
        &worker.placement_thread_id,
    )? {
        warn_session_awaits_external_terminal(&worker.placement_thread_id);
        return Ok(false);
    }
    let initial_liveness = execution_group_liveness(&worker.process_identity);
    let cleanup_state = match initial_liveness {
        IdentityLiveness::DeadOrStale => "reaped",
        IdentityLiveness::Alive => {
            let killed = kill_by_action(
                &worker.process_identity,
                ryeos_app::process::ShutdownAction::Hard,
            );
            if killed.success
                && execution_group_liveness(&worker.process_identity)
                    == IdentityLiveness::DeadOrStale
            {
                "reaped"
            } else {
                "unproved"
            }
        }
        IdentityLiveness::Unavailable => "unproved",
    };
    if retained_unproved {
        if cleanup_state == "reaped" {
            state.state_store.settle_worker_process(
                &worker.worker_instance_id,
                &worker.placement_thread_id,
                worker.boot_epoch,
                "reaped",
                "abandoned worker cleanup proved during startup",
            )?;
        }
    } else {
        state.state_store.fence_abandoned_worker_process(
            &worker.worker_instance_id,
            &worker.placement_thread_id,
            worker.boot_epoch,
            cleanup_state,
        )?;
    }
    tracing::warn!(
        worker_instance_id = %worker.worker_instance_id,
        placement_thread_id = %worker.placement_thread_id,
        dead_daemon_generation = %worker.daemon_generation_id,
        cleanup_state,
        "fenced a dedicated worker retained from a previous daemon generation"
    );
    log_predecessor_session_settled(
        &worker.placement_thread_id,
        "worker of a previous daemon generation fenced",
    );
    Ok(true)
}

/// The periodic half of the startup settlement. A session whose external
/// allocation was still unsettled at startup was left quarantined; once the
/// periodic cleanup observes the provider terminal, this settles what startup
/// skipped, by the same generation-gated rules and in the same order. It acts
/// only on rows of an earlier daemon generation, so it never touches a live
/// session of this one. Returns whether any session was settled.
pub fn settle_predecessor_sessions_after_external_settlement(state: &AppState) -> Result<bool> {
    let current_generation = ryeos_app::runtime_db::daemon_generation_id();
    let mut settled = false;
    for worker in state.state_store.live_worker_processes()? {
        if worker.daemon_generation_id == current_generation {
            continue;
        }
        let retained_unproved = worker.state == ryeos_app::runtime_db::WorkerProcessState::Dead
            && worker.cleanup_state == "unproved";
        settled |= fence_retained_dedicated_worker(state, &worker, retained_unproved)?;
    }
    let before = state
        .state_store
        .dedicated_sessions_in_state("admitted")?
        .len()
        + state
            .state_store
            .dedicated_sessions_in_state("outcome_unknown")?
            .len();
    quiesce_unattached_worker_scopes(state)?;
    let after = state
        .state_store
        .dedicated_sessions_in_state("admitted")?
        .len()
        + state
            .state_store
            .dedicated_sessions_in_state("outcome_unknown")?
            .len();
    settled |= after < before;
    if settled {
        ryeos_app::dedicated_session_service::reconcile_command_outboxes(state)
            .context("reconcile hosted commands classified by a deferred worker detachment")?;
    }
    Ok(settled)
}

/// Stop every worker retained from a previous daemon generation without
/// changing its durable attachment. Root-derived projection recovery runs
/// between this process barrier and `reconcile_dedicated_workers`, which then
/// records the same exact death proof and releases the epoch/profile fence.
fn quiesce_dedicated_workers(state: &AppState) -> Result<()> {
    let current_generation = ryeos_app::runtime_db::daemon_generation_id();
    for worker in state.state_store.live_worker_processes()? {
        let retained_unproved = worker.state == ryeos_app::runtime_db::WorkerProcessState::Dead
            && worker.cleanup_state == "unproved";
        if worker.daemon_generation_id == current_generation && !retained_unproved {
            continue;
        }
        if execution_group_liveness(&worker.process_identity) == IdentityLiveness::Alive {
            let killed = kill_by_action(
                &worker.process_identity,
                ryeos_app::process::ShutdownAction::Hard,
            );
            if !killed.success {
                tracing::warn!(
                    worker_instance_id = %worker.worker_instance_id,
                    placement_thread_id = %worker.placement_thread_id,
                    "old dedicated worker could not be proved quiescent before root replay"
                );
            }
        }
    }
    Ok(())
}

fn awaited_action_parent_is_open(
    state: &AppState,
    intent: &ryeos_app::runtime_db::RuntimeActionIntent,
) -> Result<bool> {
    let caller = state
        .state_store
        .get_thread(&intent.first_caller_thread_id)?
        .ok_or_else(|| anyhow::anyhow!("awaited action caller disappeared"))?;
    if caller.chain_root_id != intent.chain_root_id {
        anyhow::bail!("awaited action caller escaped its admitted chain");
    }
    if caller.runtime.stop_intent.is_some()
        || !matches!(caller.status.as_str(), "created" | "running" | "continued")
    {
        return Ok(false);
    }
    let placement = state
        .state_store
        .current_chain_placement_thread_id(&intent.chain_root_id)?
        .ok_or_else(|| anyhow::anyhow!("awaited action parent chain disappeared"))?;
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    match state
        .state_store
        .get_authoritative_machine_continuation_segment(
            &intent.chain_root_id,
            &intent.first_caller_thread_id,
            &placement,
            &guard,
        ) {
        Ok(Some(_)) => {}
        Ok(None) => anyhow::bail!("awaited action parent segment disappeared"),
        Err(error)
            if error
                .downcast_ref::<ryeos_state::state_db::MachineContinuationBoundary>()
                .is_some() =>
        {
            return Ok(false);
        }
        Err(error) => return Err(error),
    }
    let current = state
        .state_store
        .get_thread(&placement)?
        .ok_or_else(|| anyhow::anyhow!("awaited action current parent disappeared"))?;
    Ok(current.runtime.stop_intent.is_none()
        && matches!(current.status.as_str(), "created" | "running"))
}

/// Whether a child has a link to its first caller and no
/// `child_thread_spawned` event, as an older node, or a crash between the two
/// commits of a birth, left it.
fn is_link_only_child(
    state: &AppState,
    parent_thread_id: &str,
    child_thread_id: &str,
) -> Result<bool> {
    Ok(state
        .state_store
        .child_link_relation(child_thread_id)?
        .is_some()
        && !state
            .state_store
            .child_lineage_event_recorded(parent_thread_id, child_thread_id)?)
}

/// The same report for an in-process service child, whose first caller is
/// named by its retained action intent.
fn report_link_only_in_process_child(state: &AppState, child_thread_id: &str) -> Result<()> {
    if let Some(intent) = state
        .state_store
        .get_runtime_action_intent_by_child(child_thread_id)?
    {
        report_link_only_child(state, &intent.first_caller_thread_id, child_thread_id)?;
    }
    Ok(())
}

/// Report a dispatched child that has a link to its first caller and no
/// `child_thread_spawned` event. Nothing is written: a child born now has
/// both or neither.
fn report_link_only_child(
    state: &AppState,
    parent_thread_id: &str,
    child_thread_id: &str,
) -> Result<()> {
    if is_link_only_child(state, parent_thread_id, child_thread_id)? {
        tracing::warn!(
            parent_thread_id,
            child_thread_id,
            "dispatched child has a link and no lineage event; left as an older node wrote it"
        );
    }
    Ok(())
}

fn repair_root_runtime_action_links(state: &AppState) -> Result<()> {
    for intent in state.state_store.runtime_action_intents()? {
        if !matches!(
            intent.mode,
            ryeos_app::runtime_db::RuntimeActionMode::Detached
                | ryeos_app::runtime_db::RuntimeActionMode::AwaitedRoot
        ) {
            continue;
        }
        // Detached execution has independent lifetime. An awaited producer
        // does not: recovery may never create it after its owning action's
        // parent has settled or been stopped. Preserve the intent for exact
        // history, and stop an already-born child through ordinary cascade.
        if intent.mode == ryeos_app::runtime_db::RuntimeActionMode::AwaitedRoot
            && !awaited_action_parent_is_open(state, &intent)?
        {
            if let Some(child) = state.state_store.get_thread(&intent.child_thread_id)?
                && (child.status == "continued"
                    || !ryeos_app::state_store::is_terminal_status(&child.status))
            {
                ryeos_app::cascade::stop_thread_and_descendants(
                    state,
                    &intent.child_thread_id,
                    ryeos_app::cascade::CascadeMode::Hard,
                    &recovery_kill_request(state),
                )?;
            }
            continue;
        }
        if intent
            .workspace_operation
            .as_ref()
            .is_some_and(|operation| {
                operation.phase != ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Released
            })
        {
            // Workspace-operation recovery owns cancellation/settlement. The
            // generic detached replay path must never relaunch a child while
            // its parent root remains fenced by the same durable intent.
            continue;
        }
        let mut born_inherited_stop = None;
        let child = match state.state_store.get_thread(&intent.child_thread_id)? {
            Some(child) => child,
            None if intent.mode == ryeos_app::runtime_db::RuntimeActionMode::AwaitedRoot => {
                // Only the recovered Graph callback may re-drive this exact
                // pending action with its current authenticated capability.
                // A sealed intent is one-child ownership, not permission for
                // reconciliation to restart an obsolete parent action.
                continue;
            }
            None if intent.birth_refusal.is_some() => {
                // A stored refusal stands, as it does for an authenticated
                // replay: the reservation is kept, its child never born. A
                // parent that could not admit the child wrote nothing, and
                // birthing it here would leave it without its lineage event.
                continue;
            }
            None => {
                let (Some(authority), Some(capsule_hash), Some(metadata), Some(initial_events)) = (
                    intent.child_project_authority.as_ref(),
                    intent.admitted_launch_capsule_hash.as_ref(),
                    intent.launch_metadata.as_ref(),
                    intent.initial_events.as_ref(),
                ) else {
                    // Reservation is already the one-child authority for this
                    // logical operation. Preserve it across restart so an
                    // authenticated retry re-drives the safe pre-contact
                    // phases with the same child identity (and reuses any
                    // project authority already bound). Deleting this row
                    // would permit a different child and a later project
                    // generation to be minted for the same operation.
                    tracing::warn!(
                        operation_id = %intent.operation_id,
                        child_thread_id = %intent.child_thread_id,
                        project_authority_bound = intent.child_project_authority.is_some(),
                        "preserving incomplete detached reservation for exact-operation replay"
                    );
                    continue;
                };
                let resume = metadata.resume_context.as_ref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "sealed detached operation {} has no resume context",
                        intent.operation_id
                    )
                })?;
                let sealed = metadata.sealed_root_request.as_ref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "sealed detached operation {} has no sealed root request",
                        intent.operation_id
                    )
                })?;
                let expected_capsule_hash = metadata
                    .admitted_launch_capsule()?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "sealed detached operation {} has no admitted launch capsule",
                            intent.operation_id
                        )
                    })?
                    .content_hash()?;
                if capsule_hash != &expected_capsule_hash {
                    anyhow::bail!(
                        "sealed detached operation {} capsule drift: intent={}, metadata={}",
                        intent.operation_id,
                        capsule_hash,
                        expected_capsule_hash
                    );
                }
                let execution =
                    match ryeos_executor::execution::runner::execution_params_from_sealed_root_request(
                        state,
                        &intent.child_thread_id,
                        resume,
                        sealed,
                        None,
                    ) {
                        Ok(execution) => execution,
                        Err(error)
                            if error
                                .downcast_ref::<ryeos_executor::execution::runner::ResumeProjectNotAdmitted>()
                                .is_some() =>
                        {
                            // The child has no row yet, so there is no thread
                            // to settle. The project root is no longer
                            // admitted to the key that sealed the intent:
                            // keep the reservation for an authenticated
                            // replay, which meets the same typed refusal,
                            // and let the rest of reconciliation proceed.
                            tracing::error!(
                                operation_id = %intent.operation_id,
                                child_thread_id = %intent.child_thread_id,
                                code = ryeos_executor::execution::runner::RESUME_PROJECT_NOT_ADMITTED,
                                error = %error,
                                "detached child not born: its project root is no longer admitted"
                            );
                            if let Err(error) = state.state_store.set_runtime_action_birth_refusal(
                                &intent.operation_id,
                                &intent.child_thread_id,
                                ryeos_executor::execution::runner::RESUME_PROJECT_NOT_ADMITTED,
                            ) {
                                tracing::error!(
                                    operation_id = %intent.operation_id,
                                    error = %error,
                                    "could not store the detached birth refusal"
                                );
                            }
                            continue;
                        }
                        Err(error) => return Err(error),
                    };
                // The row, its link and the first caller's lineage event are
                // one admission. A caller that cannot admit a child writes
                // nothing and the same hold stores the refusal on the
                // reservation, so no later pass births it.
                let Some(admitted) = state.threads.admit_dispatch_child(
                    &intent.child_thread_id,
                    ryeos_app::thread_lifecycle::ManagedChildBirth {
                        request: &execution.resolved,
                        project_authority: authority.clone(),
                        initial_events: initial_events.clone(),
                        launch_metadata: Some(metadata),
                    },
                    false,
                )?
                else {
                    continue;
                };
                born_inherited_stop = admitted.inherited_stop;
                state
                    .state_store
                    .get_thread(&intent.child_thread_id)?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "admitted detached child {} is missing after its birth",
                            intent.child_thread_id
                        )
                    })?
            }
        };
        if child.project_authority.as_ref() != intent.child_project_authority.as_ref() {
            anyhow::bail!(
                "detached child {} project authority differs from its sealed intent",
                child.thread_id
            );
        }
        if state
            .state_store
            .admitted_launch_capsule_hash(&child.thread_id)?
            .as_deref()
            != intent.admitted_launch_capsule_hash.as_deref()
        {
            anyhow::bail!(
                "detached child {} admitted capsule differs from its sealed intent",
                child.thread_id
            );
        }
        // A child born here or by a running node has its link and its
        // lineage event. One written by an older node may have only the
        // link; it is reported and left as it is.
        if born_inherited_stop.is_none() {
            report_link_only_child(
                state,
                &intent.first_caller_thread_id,
                &intent.child_thread_id,
            )?;
        }
        if born_inherited_stop.is_some() {
            continue;
        }
        let unlaunched = child.status == ryeos_state::objects::ThreadStatus::Created.as_str()
            && child.runtime.process_identity.is_none()
            && state
                .state_store
                .get_launch_claim(&intent.child_thread_id)?
                .is_none();
        if unlaunched
            && state
                .state_store
                .launch_window_is_cancelled(&intent.child_thread_id)?
        {
            // A tombstoned, never-launched child is settled with the cause
            // the durable facts give, never relaunched and never left
            // `created`.
            ryeos_app::cascade::settle_tombstoned_member(state, &intent.child_thread_id)?;
            continue;
        }
        if unlaunched {
            let window = state
                .state_store
                .get_launch_metadata(&intent.child_thread_id)?
                .and_then(|metadata| metadata.follow_launch_window);
            if let Some(window) = window {
                state.state_store.launch_window_insert_only(
                    &intent.child_thread_id,
                    &window.key,
                    window.width,
                    lillux::time::timestamp_millis(),
                )?;
            } else {
                let _ = ryeos_executor::execution::launch::prepare_and_spawn_follow_child_recovery(
                    state.clone(),
                    &intent.child_thread_id,
                )?;
            }
        }
    }
    Ok(())
}

/// Settle retained membership from the existing runtime owner, including rows
/// whose lifecycle is already terminal. A missing PID is deliberately not a
/// proof. Repeated passes only follow successful removals so children settle
/// before their ancestors without inventing another borrower registry.
fn reconcile_abandoned_workspace_members(state: &AppState) -> Result<()> {
    for workspace in state.state_store.open_execution_workspaces()? {
        loop {
            let mut after = None;
            let mut progressed = false;
            loop {
                let members = state.state_store.workspace_members_for_recovery_after(
                    &workspace.workspace_id,
                    after.as_deref(),
                    ryeos_app::runtime_db::WORKSPACE_MEMBER_PAGE_SIZE,
                )?;
                if members.is_empty() {
                    break;
                }
                for member in &members {
                    let member_owner = lillux::canonical_json(&serde_json::to_value(
                        &member.binding.borrower_launch_owner,
                    )?)?;
                    if state.state_store.is_launch_owner_active(&member_owner) {
                        continue;
                    }
                    let claim = state.state_store.get_launch_claim(&member.thread_id)?;
                    if claim.as_ref().is_some_and(|claim| {
                        claim.owner != member.binding.borrower_launch_owner
                            || state.state_store.is_launch_owner_active(&claim.claimed_by)
                    }) {
                        continue;
                    }
                    let Some(identity) = state
                        .state_store
                        .get_thread(&member.thread_id)?
                        .and_then(|thread| thread.runtime.process_identity)
                    else {
                        continue;
                    };
                    match execution_group_liveness(&identity) {
                        IdentityLiveness::Alive => {
                            let result =
                                kill_by_action(&identity, ryeos_app::process::ShutdownAction::Hard);
                            if !result.success {
                                continue;
                            }
                        }
                        IdentityLiveness::Unavailable => continue,
                        IdentityLiveness::DeadOrStale => {}
                    }
                    if execution_liveness(&identity) != IdentityLiveness::DeadOrStale
                        || !dead_identity_safe_to_clear(state, &identity, &member.thread_id)
                    {
                        continue;
                    }
                    progressed |= state.state_store.settle_dead_thread_workspace_if_matches(
                        &member.thread_id,
                        &member.binding,
                        &identity,
                    )?;
                }
                after = members.last().map(|member| member.thread_id.clone());
            }
            if !progressed {
                break;
            }
        }
    }
    Ok(())
}

/// Used only after an existing reconcile branch has proved exact group death.
/// Workspace membership and process identity must clear atomically; otherwise
/// a later sweep would misread the retained NULL-PID member as pre-contact.
fn settle_reconciled_process(
    state: &AppState,
    thread_id: &str,
    identity: &ryeos_app::process::ExecutionProcessIdentity,
) -> Result<bool> {
    if let Some(binding) = state.state_store.thread_workspace_binding(thread_id)? {
        state
            .state_store
            .settle_dead_thread_workspace_if_matches(thread_id, &binding, identity)
    } else {
        state
            .state_store
            .clear_thread_process_if_matches(thread_id, identity)
    }
}

fn assert_abandoned_workspace_contacts_settled(
    state: &AppState,
    workspace: &ryeos_app::runtime_db::WorkspaceRecord,
) -> Result<()> {
    if let Some(raw_owner) = workspace.launch_owner.as_deref() {
        let owner: ryeos_app::runtime_db::LaunchOwner = serde_json::from_str(raw_owner)?;
        if owner.daemon_generation_id == ryeos_app::runtime_db::daemon_generation_id() {
            anyhow::bail!(
                "same-daemon workspace cleanup requires its original retained view owner"
            );
        }
    }
    if state
        .state_store
        .execution_workspace_has_members(&workspace.workspace_id)?
    {
        anyhow::bail!("workspace retains exact borrower contact from an unsettled incarnation");
    }
    if let Some(thread_id) = workspace.thread_id.as_deref() {
        // A failed exclusive start can retain durable uncertainty without
        // ever installing workspace.process_identity. Reuse that owner before
        // cold recreation or deletion; the root group alone is not its proof.
        if let Some(identity) =
            ryeos_app::dedicated_session_service::workspace_worker_capture_identity(
                state, workspace,
            )?
        {
            ryeos_app::process::assert_reaped_process_group_absent(&identity)?;
        }
        if let Some(claim) = state.state_store.get_launch_claim(thread_id)?
            && (workspace.launch_owner.as_deref() != Some(claim.claimed_by.as_str())
                || state.state_store.is_launch_owner_active(&claim.claimed_by))
        {
            anyhow::bail!("workspace has an active or replacement launch owner");
        }
        if let Some(identity) = state
            .state_store
            .get_thread(thread_id)?
            .and_then(|thread| thread.runtime.process_identity)
            && (execution_liveness(&identity) != IdentityLiveness::DeadOrStale
                || !dead_identity_safe_to_clear(state, &identity, thread_id))
        {
            anyhow::bail!("workspace root process death is unproved");
        }
    }
    // During Constructing this is the held creator, not the root target. Once
    // dedicated attachment hands off the view it is the separately owned
    // worker. Neither can be replaced by the root runtime identity's proof.
    if let Some(raw) = workspace.process_identity.as_deref() {
        let identity: ryeos_app::process::ExecutionProcessIdentity = serde_json::from_str(raw)?;
        if execution_liveness(&identity) != IdentityLiveness::DeadOrStale
            || !dead_identity_safe_to_clear(
                state,
                &identity,
                workspace
                    .thread_id
                    .as_deref()
                    .unwrap_or("unbound-workspace"),
            )
        {
            anyhow::bail!("workspace creator/worker process death is unproved");
        }
    }
    Ok(())
}

fn reconcile_execution_workspaces(
    state: &AppState,
    mode: ActiveReconcileMode,
) -> Result<BTreeSet<String>> {
    let mut blocked_freezes = BTreeSet::new();
    for workspace in state.state_store.open_execution_workspaces()? {
        let recorded_identity = workspace
            .process_identity
            .as_deref()
            .map(serde_json::from_str::<ryeos_app::process::ExecutionProcessIdentity>)
            .transpose()?;
        let workspace_claim = workspace
            .thread_id
            .as_deref()
            .map(|thread_id| state.state_store.get_launch_claim(thread_id))
            .transpose()?
            .flatten();
        let current_owner_active = workspace_claim.as_ref().is_some_and(|claim| {
            workspace.launch_owner.as_deref() == Some(claim.claimed_by.as_str())
                && state.state_store.is_launch_owner_active(&claim.claimed_by)
        });
        let owner_was_replaced = workspace_claim.as_ref().is_some_and(|claim| {
            workspace.launch_owner.as_deref() != Some(claim.claimed_by.as_str())
        });
        if mode == ActiveReconcileMode::Live && current_owner_active {
            // The live owner may be between journaling `freezing`, stopping its
            // process group, publishing the frozen generation, and resuming.
            // A periodic sweep must never steal that in-process saga.
            continue;
        }
        if let Err(error) = assert_abandoned_workspace_contacts_settled(state, &workspace) {
            if let Some(thread_id) = workspace.thread_id.as_ref() {
                blocked_freezes.insert(thread_id.clone());
            }
            tracing::warn!(workspace_id = %workspace.workspace_id, error = %format!("{error:#}"),
                "workspace contact remains unresolved; preserving its exact journal");
            continue;
        }
        if workspace.state == WorkspaceState::Closing {
            if let Err(error) = cleanup_dead_execution_workspace(state, &workspace) {
                tracing::warn!(
                    workspace_id = %workspace.workspace_id,
                    error = %format!("{error:#}"),
                    "verified workspace destroy could not finish idempotent root/row cleanup"
                );
            }
            continue;
        }
        let runtime_identity = if workspace_claim.as_ref().is_some_and(|claim| {
            workspace.launch_owner.as_deref() == Some(claim.claimed_by.as_str())
        }) {
            workspace
                .thread_id
                .as_deref()
                .map(|thread_id| state.state_store.get_thread(thread_id))
                .transpose()?
                .flatten()
                .and_then(|thread| thread.runtime.process_identity)
        } else {
            None
        };
        let liveness = runtime_identity
            .as_ref()
            .or(recorded_identity.as_ref())
            .map(execution_group_liveness)
            .unwrap_or(IdentityLiveness::DeadOrStale);
        if workspace.state == WorkspaceState::Freezing {
            let nonterminal_owner = workspace
                .thread_id
                .as_deref()
                .map(|thread_id| state.state_store.get_thread(thread_id))
                .transpose()?
                .flatten()
                .is_some_and(|thread| matches!(thread.status.as_str(), "created" | "running"));
            let recoverable = match should_recover_interrupted_freeze(
                &workspace,
                nonterminal_owner,
                owner_was_replaced,
            ) {
                Ok(recoverable) => recoverable,
                Err(error) => {
                    if let Some(thread_id) = workspace.thread_id.as_ref() {
                        blocked_freezes.insert(thread_id.clone());
                    }
                    tracing::error!(workspace_id = %workspace.workspace_id, error = %format!("{error:#}"),
                        "interrupted workspace freeze has contradictory generation authority; preserving quarantine");
                    continue;
                }
            };
            if recoverable {
                let identity = runtime_identity.as_ref().or(recorded_identity.as_ref());
                let mut quiesced_group = None;
                if liveness == IdentityLiveness::Alive {
                    let identity = identity.expect("alive liveness implies process identity");
                    let Ok(authority) = ryeos_app::process::recover_quiesced_execution(
                        identity,
                        lillux::time::Duration::from_secs(2),
                    ) else {
                        if let Some(thread_id) = workspace.thread_id.as_ref() {
                            blocked_freezes.insert(thread_id.clone());
                        }
                        tracing::error!(
                            workspace_id = %workspace.workspace_id,
                            "interrupted callback freeze owner could not be quiesced; preserving backend mutation state"
                        );
                        continue;
                    };
                    quiesced_group = Some(authority);
                } else if liveness == IdentityLiveness::Unavailable {
                    if let Some(thread_id) = workspace.thread_id.as_ref() {
                        blocked_freezes.insert(thread_id.clone());
                    }
                    tracing::error!(
                        workspace_id = %workspace.workspace_id,
                        "interrupted callback freeze liveness is unavailable; preserving backend mutation state"
                    );
                    continue;
                }
                let recovered = if workspace_claim.is_none() {
                    // Contact settlement above proves the old generation,
                    // all exact writers, and absence of a replacement owner.
                    // A startup-cleared claim stays absent on a later sweep;
                    // it does not become a live-claim operation with time.
                    // Freezing is the write-ahead boundary, so a missing pair
                    // is precisely the capture this existing owner must finish.
                    ryeos_executor::execution::recover_abandoned_interrupted_workspace_freeze(
                        state, &workspace,
                    )
                } else {
                    ryeos_executor::execution::recover_interrupted_workspace_freeze(
                        state, &workspace,
                    )
                };
                match recovered {
                    Ok(generation) => {
                        if let Some(authority) = quiesced_group.take() {
                            authority
                                .terminate(lillux::time::Duration::from_secs(2))
                                .map_err(anyhow::Error::msg)?;
                        }
                        tracing::warn!(
                            workspace_id = %workspace.workspace_id,
                            snapshot_hash = %generation.snapshot_hash,
                            output_capture_hash = ?generation.output_capture_hash,
                            "recovered interrupted callback freeze and terminated its exact orphan process set"
                        );
                    }
                    Err(error) => {
                        if let Some(thread_id) = workspace.thread_id.as_ref() {
                            blocked_freezes.insert(thread_id.clone());
                        }
                        tracing::error!(
                            workspace_id = %workspace.workspace_id,
                            error = %format!("{error:#}"),
                            "interrupted callback freeze could not be recovered; preserving backend mutation state"
                        );
                    }
                }
                continue;
            }
            if workspace.frozen_snapshot_hash.is_none() {
                if let Some(thread_id) = workspace.thread_id.as_ref() {
                    blocked_freezes.insert(thread_id.clone());
                }
                tracing::warn!(workspace_id = %workspace.workspace_id,
                    "uncommitted workspace freeze has no eligible exact source owner; preserving quarantine");
                continue;
            }
        }
        if liveness == IdentityLiveness::Alive {
            continue;
        }
        if liveness == IdentityLiveness::Unavailable {
            tracing::warn!(
                workspace_id = %workspace.workspace_id,
                "workspace process-group liveness is unavailable; leaving it quarantined in place"
            );
            continue;
        }
        if mode == ActiveReconcileMode::Live
            && workspace.thread_id.is_none()
            && workspace.launch_owner.is_none()
        {
            // Materialization is deliberately unbounded. An unbound reservation
            // may still be owned by the request that is constructing its lower,
            // and elapsed wall time is never sufficient proof of abandonment.
            // Startup runs only after the previous daemon generation is gone and
            // may safely reconcile these pre-bind rows.
            continue;
        }
        if should_retain_workspace_for_native_resume(state, &workspace)? {
            tracing::warn!(
                workspace_id = %workspace.workspace_id,
                thread_id = workspace.thread_id.as_deref().unwrap_or(""),
                root_path = %workspace.root_path,
                "proved-dead execution owner left a resume-eligible unpublished workspace; preserving it for claim-fenced reattachment"
            );
            continue;
        }
        if workspace.state != WorkspaceState::Orphaned {
            if let (Some(thread_id), Some(launch_owner)) = (
                workspace.thread_id.as_deref(),
                workspace.launch_owner.as_deref(),
            ) {
                state
                    .state_store
                    .transition_abandoned_execution_workspace_owned(
                        &workspace.workspace_id,
                        thread_id,
                        launch_owner,
                        &[workspace.state],
                        WorkspaceState::Orphaned,
                    )?;
            } else {
                state.state_store.transition_execution_workspace(
                    &workspace.workspace_id,
                    &[workspace.state],
                    WorkspaceState::Orphaned,
                    None,
                )?;
            }
            tracing::warn!(
                workspace_id = %workspace.workspace_id,
                thread_id = workspace.thread_id.as_deref().unwrap_or(""),
                root_path = %workspace.root_path,
                "execution workspace owner is dead; quarantined for verified cleanup"
            );
        }
        if let Err(error) = cleanup_dead_execution_workspace(state, &workspace) {
            tracing::warn!(
                workspace_id = %workspace.workspace_id,
                error = %format!("{error:#}"),
                "dead execution workspace could not be owner-verified and removed; retaining quarantine"
            );
        }
    }
    Ok(blocked_freezes)
}

/// Called only after abandoned-owner and exact writer settlement. A missing
/// pair is an interrupted publication, not missing ownership; a partial pair
/// is contradictory authority and must never be repaired by guessing.
fn should_recover_interrupted_freeze(
    workspace: &ryeos_app::runtime_db::WorkspaceRecord,
    nonterminal_owner: bool,
    owner_was_replaced: bool,
) -> Result<bool> {
    workspace.frozen_generation()?;
    Ok(workspace.state == WorkspaceState::Freezing && nonterminal_owner && !owner_was_replaced)
}

fn should_retain_workspace_for_native_resume(
    state: &AppState,
    workspace: &ryeos_app::runtime_db::WorkspaceRecord,
) -> Result<bool> {
    if !matches!(
        workspace.state,
        WorkspaceState::Ready | WorkspaceState::Active
    ) {
        return Ok(false);
    }
    let Some(thread_id) = workspace.thread_id.as_deref() else {
        return Ok(false);
    };
    let Some(thread) = state.state_store.get_thread(thread_id)? else {
        return Ok(false);
    };
    if thread.status != ryeos_state::objects::ThreadStatus::Running.as_str() {
        return Ok(false);
    }
    let Some(metadata) = thread.runtime.launch_metadata.as_ref() else {
        return Ok(false);
    };
    let attempts = state.state_store.get_resume_attempts(thread_id)?;
    if !matches!(
        decide_resume(Some(metadata), attempts, None, 0),
        ResumeDecision::Resume { .. }
    ) || metadata.sealed_root_request.is_none()
    {
        return Ok(false);
    }
    let Some(resume) = metadata.resume_context.as_ref() else {
        return Ok(false);
    };
    let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
        snapshot_hash,
        realization: ryeos_state::objects::PinnedProjectRealization::Cow { .. },
        ..
    } = &resume.project_authority
    else {
        return Ok(false);
    };
    Ok(workspace.base_snapshot == *snapshot_hash
        && workspace.launch_owner.is_some()
        && workspace.backend_id.is_some()
        && workspace.backend_version.is_some()
        && workspace.pinned_root_identities.is_some()
        && workspace.mount_identity.is_some())
}

fn cleanup_dead_execution_workspace(
    state: &AppState,
    workspace: &ryeos_app::runtime_db::WorkspaceRecord,
) -> Result<()> {
    assert_abandoned_workspace_contacts_settled(state, workspace)?;
    if workspace.state == WorkspaceState::Closing {
        remove_exact_workspace_root_if_present(std::path::Path::new(&workspace.root_path))?;
        if let (Some(thread_id), Some(launch_owner)) = (
            workspace.thread_id.as_deref(),
            workspace.launch_owner.as_deref(),
        ) {
            state
                .state_store
                .transition_abandoned_execution_workspace_owned(
                    &workspace.workspace_id,
                    thread_id,
                    launch_owner,
                    &[WorkspaceState::Closing],
                    WorkspaceState::Closed,
                )?;
        } else {
            state.state_store.transition_execution_workspace(
                &workspace.workspace_id,
                &[WorkspaceState::Closing],
                WorkspaceState::Closed,
                None,
            )?;
        }
        return Ok(());
    }
    if workspace.thread_id.is_none() && workspace.launch_owner.is_none() {
        state.state_store.retire_orphaned_unclaimed_workspace(
            &workspace.workspace_id,
            std::path::Path::new(&workspace.root_path),
        )?;
        return Ok(());
    }
    let thread_id = workspace
        .thread_id
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("workspace has no bound thread owner"))?;
    let launch_owner = workspace
        .launch_owner
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("workspace has no launch owner"))?;
    if let Some(claim) = state.state_store.get_launch_claim(thread_id)?
        && claim.claimed_by == launch_owner
        && state.state_store.is_launch_owner_active(&claim.claimed_by)
    {
        anyhow::bail!("workspace launch owner is still active in this daemon");
    }
    let root = std::path::PathBuf::from(&workspace.root_path);
    let layout = ryeos_executor::execution::workspace::WorkspaceLayout::from_root(root.clone());
    let (captured_backend_id, captured_backend_version) = state
        .isolation
        .workspace_backend_identity()
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    if workspace.backend_id.as_deref() != Some(captured_backend_id)
        || workspace.backend_version.as_deref() != Some(captured_backend_version)
    {
        anyhow::bail!(
            "workspace selected backend differs from the daemon's exact captured adapter build"
        );
    }
    // Never replay Create merely to obtain a convenient identity for deletion.
    // A never-bound construction has no mount identity; exact creator death
    // and the old daemon boundary above permit the protocol's bounded Destroy
    // of that construction without fabricating a retained template.
    if workspace.mount_identity.is_none()
        && !matches!(
            workspace.state,
            WorkspaceState::Constructing | WorkspaceState::Orphaned
        )
    {
        anyhow::bail!("bound workspace is missing durable backend creation evidence");
    }
    let response = state
        .isolation
        .workspace_lifecycle(ryeos_engine::isolation::WorkspaceLifecycleInvocation {
            operation: ryeos_isolation_protocol::WorkspaceLifecycleOperation::Destroy,
            workspace_id: &workspace.workspace_id,
            launch_owner,
            base_snapshot: &workspace.base_snapshot,
            project_path: &layout.project,
            mount_identity: workspace.mount_identity.as_deref(),
            declared_placeholders: &[],
        })
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let pinned = lillux::canonical_json(&serde_json::to_value(&response.pinned_root_identities)?)?;
    if workspace.backend_id.as_deref() != Some(response.backend_id.as_str())
        || workspace.backend_version.as_deref() != Some(response.backend_version.as_str())
        || workspace
            .pinned_root_identities
            .as_ref()
            .is_some_and(|expected| expected != &pinned)
        || workspace.mount_identity != response.mount_identity
    {
        anyhow::bail!("workspace destroy evidence differs from its durable journal");
    }
    state
        .state_store
        .transition_abandoned_execution_workspace_owned(
            &workspace.workspace_id,
            thread_id,
            launch_owner,
            &[WorkspaceState::Orphaned],
            WorkspaceState::Closing,
        )?;
    remove_exact_workspace_root_if_present(&root)?;
    state
        .state_store
        .transition_abandoned_execution_workspace_owned(
            &workspace.workspace_id,
            thread_id,
            launch_owner,
            &[WorkspaceState::Closing],
            WorkspaceState::Closed,
        )?;
    Ok(())
}

/// Process reconciliation owns executable threads and any row that carries
/// process/launch state. A daemon-owned non-execution root (for example an
/// operator seat) deliberately has neither: its subsystem owns liveness and
/// terminal settlement, so treating the absent pid as an interrupted spawn
/// would corrupt a healthy thread on every daemon restart.
fn is_daemon_owned_non_execution_thread(
    thread: &ThreadDetail,
    profile: Option<&ryeos_app::kind_profiles::ThreadKindProfile>,
) -> bool {
    profile.is_some_and(|profile| !profile.root_executable)
        && thread.runtime.pid.is_none()
        && thread.runtime.pgid.is_none()
        && thread.runtime.process_identity.is_none()
        && thread.runtime.launch_metadata.is_none()
}

/// A follow-recovery action collected at startup and driven post-listener (the
/// launch itself owns the claim, so a race with the live path is a benign skip).
#[derive(Debug, Clone)]
pub enum FollowReconcileAction {
    /// A waiter whose parent-resume successor is ready to launch (child terminal
    /// stored): `ready`/`resuming`. Driven by `launch_follow_resume_successor`.
    Resume { follow_key: String },
    /// A `waiting` waiter whose CHILD row was created but never launched (crash in
    /// the pre-launch window). Driven by `prepare_and_spawn_follow_child_recovery`
    /// at startup and `launch_follow_child(.., None, None)` in periodic recovery:
    /// a detached launch under the persisted parent context (hard limits, depth,
    /// accounting scope) and `FollowChildHybrid` parent caps, the same clamp as
    /// the hot path.
    RelaunchChild { child_thread_id: String },
}

/// Startup crash-recovery for daemon-managed follow.
///
/// - `ready`/`resuming`: the child terminal is stored but the parent resume never
///   ran (or was interrupted) → drive `launch_follow_resume_successor`.
/// - `waiting` + child row still `created`: the detached child launch never ran
///   (crash after `mark_follow_waiting`, before/into the spawn). `reconcile` proper
///   deliberately skips such a row (it has no native_resume policy, so it would
///   else be finalized failed) — relaunch it here via `launch_follow_child`. A
///   launched-then-crashed child (native_resume set) is recovered by `reconcile`'s
///   native resume instead, so it is left alone.
/// - `waiting` + child chain already terminal-but-unrecorded: the crash window
///   between finalize-persist and `record_follow_child_terminal`. Recovered via
///   `recover_terminal_follow_child` (the persisted canonical envelope, degraded
///   only when the terminal has none) → `ready` → resume.
/// - `reserved`: a partial spawn (crash between `reserve_follow` and
///   `mark_follow_waiting`). Converged by `converge_reserved_follow` — left to the
///   parent's own native resume when the parent hasn't continued, converged to
///   `waiting` (+ successor adoption) when it has, or cleared if orphaned.
pub fn reconcile_follow(state: &AppState) -> Result<Vec<FollowReconcileAction>> {
    use ryeos_app::runtime_db::follow_phase;

    let now_ms = lillux::time::timestamp_millis();
    let mut actions: Vec<FollowReconcileAction> = Vec::new();
    for w in state.state_store.list_follow_waiters()? {
        let waiter_actions = match w.phase.as_str() {
            follow_phase::READY | follow_phase::RESUMING => {
                // A `resuming` waiter re-drives its idempotent parent resume every
                // pass; one that stays `resuming` across the staleness window is
                // stuck, not in flight — escalate to a loud log while still
                // re-driving (the resume is idempotent by design).
                if w.phase == follow_phase::RESUMING && follow_waiter_is_stale(&w, now_ms) {
                    tracing::warn!(
                        follow_key = %w.follow_key,
                        age_ms = now_ms.saturating_sub(w.updated_at_ms),
                        "follow waiter stuck in 'resuming' past the staleness window — \
                         re-driving parent resume (idempotent)"
                    );
                } else {
                    tracing::info!(
                        follow_key = %w.follow_key,
                        phase = %w.phase,
                        "follow waiter carries a stored child result — collecting parent-resume"
                    );
                }
                vec![FollowReconcileAction::Resume {
                    follow_key: w.follow_key.clone(),
                }]
            }
            follow_phase::WAITING => waiting_follow_action(state, &w)?,
            follow_phase::RESERVED => converge_reserved_follow(state, &w)?,
            other => anyhow::bail!(
                "follow waiter {} has unrecognized phase {other}",
                w.follow_key
            ),
        };
        match waiter_actions.is_empty() {
            false => actions.extend(waiter_actions),
            // Age-based escalation: a waiter that yields NO recovery action AND
            // whose issuing parent row is gone is an orphan whose lineage can
            // never be reconstructed. Clear it loudly once stale rather than
            // warn-skipping it forever (the table must converge to empty on an
            // idle daemon). A parent-present skip is left alone — it may still be
            // recoverable on a later pass.
            true => {
                if follow_waiter_is_stale(&w, now_ms)
                    && state.state_store.get_thread(&w.parent_thread_id)?.is_none()
                {
                    tracing::error!(
                        follow_key = %w.follow_key,
                        phase = %w.phase,
                        age_ms = now_ms.saturating_sub(w.updated_at_ms),
                        "stale follow waiter with a missing parent row and no recovery \
                         action — clearing orphan"
                    );
                    state.state_store.clear_follow_waiter(&w.follow_key)?;
                }
            }
        }
    }
    if !actions.is_empty() {
        tracing::info!(count = actions.len(), "collected follow reconcile actions");
    }
    Ok(actions)
}

/// A follow waiter older than this since its last update is a candidate for
/// age-based escalation. A live follow converges in seconds (child terminal →
/// parent resume); a waiter untouched for this long across reconcile passes is
/// stuck, not in flight.
const FOLLOW_WAITER_STALE_MS: i64 = 15 * 60 * 1000; // 15 minutes

fn follow_waiter_is_stale(w: &ryeos_app::runtime_db::FollowWaiter, now_ms: i64) -> bool {
    now_ms.saturating_sub(w.updated_at_ms) >= FOLLOW_WAITER_STALE_MS
}

/// The recovery action for a `waiting` follow waiter, shared by the `waiting` arm and
/// reserved-convergence: relaunch a child stranded pre-launch, or recover a child
/// chain that reached a terminal never recorded.
fn waiting_follow_action(
    state: &AppState,
    w: &ryeos_app::runtime_db::FollowWaiter,
) -> Result<Vec<FollowReconcileAction>> {
    if w.children.is_empty() {
        anyhow::bail!(
            "waiting follow waiter {} has no child thread recorded",
            w.follow_key
        );
    }
    let mut actions = Vec::new();
    let mut resume = false;
    for slot in &w.children {
        if slot.terminal_status.is_some() {
            continue;
        }
        let child_id = &slot.child_thread_id;
        match state.state_store.get_thread(child_id)? {
            // Pre-launch window: the child provably never launched.
            Some(child)
                if is_pending_follow_child(state, &child)?
                    && state
                        .state_store
                        .launch_window_is_queued(&slot.child_chain_root_id)? => {}
            Some(child) if is_pending_follow_child(state, &child)? => {
                if state
                    .state_store
                    .launch_window_is_cancelled(&slot.child_chain_root_id)?
                {
                    // Tombstoned before launch: settle it with the cause the
                    // durable facts give (a halt of its cohort by the shared
                    // spend budget, or an ancestor cancel). Settlement skips
                    // a row with a live launch claim, which its launcher
                    // finalizes. A settled member may complete its cohort.
                    if ryeos_app::cascade::settle_tombstoned_member(
                        state,
                        &slot.child_chain_root_id,
                    )?
                    .is_some()
                    {
                        resume = true;
                    }
                    continue;
                }
                if state
                    .state_store
                    .launch_window_is_member(&slot.child_chain_root_id)?
                {
                    // A row that is not queued has already been admitted, but no
                    // process attached: re-drive its claim-guarded launch.
                    actions.push(FollowReconcileAction::RelaunchChild {
                        child_thread_id: child_id.clone(),
                    });
                    continue;
                }
                if let Some(window) = state
                    .state_store
                    .get_launch_metadata(child_id)?
                    .and_then(|m| m.follow_launch_window)
                {
                    let inserted = state.state_store.launch_window_insert_only(
                        &slot.child_chain_root_id,
                        &window.key,
                        window.width,
                        lillux::time::timestamp_millis(),
                    )?;
                    if inserted {
                        tracing::warn!(follow_key = %w.follow_key, child_thread_id = %child_id,
                        "repaired missing follow launch-window membership");
                    }
                    continue;
                }
                tracing::info!(
                    follow_key = %w.follow_key,
                    child_thread_id = %child_id,
                    "follow child stranded pre-launch — collecting relaunch"
                );
                actions.push(FollowReconcileAction::RelaunchChild {
                    child_thread_id: child_id.to_string(),
                });
            }
            // Launching / running are owned by native resume + the finalize kick. But a
            // NON-continued terminal never recorded (the crash window between finalize-
            // persist and record_follow_child_terminal, which reconcile skips) would hang
            // the parent forever — recover it.
            Some(_) => {
                if let Some(follow_key) = state
                    .threads
                    .recover_terminal_follow_child(&slot.child_chain_root_id)?
                {
                    tracing::info!(
                        follow_key = %follow_key,
                        "follow child chain terminal but unrecorded — recovered, collecting parent-resume"
                    );
                    resume = true;
                }
            }
            None => anyhow::bail!(
                "waiting follow waiter {} references missing child {child_id}",
                w.follow_key
            ),
        }
    }
    if resume
        && let Some(reloaded) = state.state_store.get_follow_waiter_by_key(&w.follow_key)?
        && matches!(
            reloaded.phase.as_str(),
            ryeos_app::runtime_db::follow_phase::READY
                | ryeos_app::runtime_db::follow_phase::RESUMING
        )
    {
        actions.push(FollowReconcileAction::Resume {
            follow_key: w.follow_key.clone(),
        });
    }
    Ok(actions)
}

/// Converge a `reserved` follow waiter left by a partial spawn (crash between
/// `reserve_follow` and `mark_follow_waiting`). If the parent has NOT settled
/// `continued`, reconcile's native resume of the parent re-drives the idempotent
/// `spawn_follow_child` and converges it — leave it. If the parent HAS continued
/// (suspended past its follow node, so it will never re-drive), converge here: adopt
/// its follow-resume successor if unrecorded, commit the durable `waiting`/`ready`
/// phase, then immediately emit the matching recovery action. A continued parent
/// with no child row is unreconstructable corruption — clear the orphan.
fn converge_reserved_follow(
    state: &AppState,
    w: &ryeos_app::runtime_db::FollowWaiter,
) -> Result<Vec<FollowReconcileAction>> {
    let parent = state
        .state_store
        .get_thread(&w.parent_thread_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "reserved follow waiter {} references missing parent {}",
                w.follow_key,
                w.parent_thread_id
            )
        })?;
    let parent_continued =
        w.parent_successor_thread_id.is_some() || parent.status == ThreadStatus::Continued.as_str();
    if !parent_continued {
        tracing::debug!(follow_key = %w.follow_key, "reserved follow waiter, parent not yet continued — parent resume re-drives");
        return Ok(Vec::new());
    }
    if w.children.len() != w.expected_children as usize
        || w.children
            .iter()
            .enumerate()
            .any(|(i, c)| c.item_index != i as u32)
    {
        tracing::warn!(follow_key = %w.follow_key, "reserved waiter: parent continued but no child recorded — clearing orphan");
        state.state_store.clear_follow_waiter(&w.follow_key)?;
        return Ok(Vec::new());
    }
    // Adopt the parent's follow-resume successor if step 3 created it but did not
    // record it on the waiter.
    if w.parent_successor_thread_id.is_none()
        && let Some(successor_id) = parent.successor_thread_id
        && state
            .state_store
            .is_follow_resume_successor(&w.parent_thread_id, &successor_id)?
    {
        state
            .state_store
            .set_follow_parent_successor(&w.follow_key, &successor_id)?;
    }
    let phase = state.state_store.mark_follow_waiting(&w.follow_key)?;
    if phase == ryeos_app::runtime_db::follow_phase::READY {
        tracing::info!(follow_key = %w.follow_key, "converged a stuck reserved follow waiter directly to ready");
        return Ok(vec![FollowReconcileAction::Resume {
            follow_key: w.follow_key.clone(),
        }]);
    }
    tracing::info!(follow_key = %w.follow_key, "converged a stuck reserved follow waiter to waiting");
    match state.state_store.get_follow_waiter_by_key(&w.follow_key)? {
        Some(updated) => waiting_follow_action(state, &updated),
        None => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    struct FakeScope<'a> {
        log: &'a RefCell<Vec<&'static str>>,
        memory: Option<std::result::Result<lillux::ScopeMemoryOutcome, String>>,
    }

    impl ScopeEvidence for FakeScope<'_> {
        fn memory_outcome(
            &self,
        ) -> Option<std::result::Result<lillux::ScopeMemoryOutcome, String>> {
            self.log.borrow_mut().push("read");
            self.memory.clone()
        }
        fn retire(&self) -> std::result::Result<(), String> {
            self.log.borrow_mut().push("retire");
            Ok(())
        }
    }

    fn outcome(oom_kill: u64) -> lillux::ScopeMemoryOutcome {
        lillux::ScopeMemoryOutcome {
            events: lillux::ScopeMemoryEvents {
                max: 3,
                oom: 1,
                oom_kill,
                oom_group_kill: 0,
            },
            limit_bytes: Some(1 << 30),
        }
    }

    fn settle(
        memory: Option<std::result::Result<lillux::ScopeMemoryOutcome, String>>,
        cleared: Result<bool>,
    ) -> (DeadIdentitySettlement, Vec<&'static str>) {
        let log = RefCell::new(Vec::new());
        let fake = FakeScope { log: &log, memory };
        let result = settle_dead_identity(&fake, || {
            log.borrow_mut().push("clear");
            cleared
        });
        (result, log.into_inner())
    }

    #[test]
    fn an_oom_killed_scope_is_read_before_clear_and_retired_after() {
        let (result, log) = settle(Some(Ok(outcome(1))), Ok(true));
        assert_eq!(log, ["read", "clear", "retire"]);
        let DeadIdentitySettlement::Cleared {
            killed_at_limit,
            retire_error,
            ..
        } = result
        else {
            panic!("expected a cleared settlement");
        };
        assert!(retire_error.is_none());
        let (limit, events) = killed_at_limit.expect("killed at limit");
        assert_eq!(limit, 1 << 30);
        let (code, body) = job_memory_finalize_extra(limit, events);
        assert_eq!(code, "job_memory_limit_exceeded");
        assert_eq!(
            body,
            serde_json::json!({
                "code": "job_memory_limit_exceeded",
                "limit_bytes": 1u64 << 30,
                "oom_kill": 1,
                "oom_group_kill": 0,
            })
        );
    }

    #[test]
    fn a_kill_raised_by_an_enclosing_limit_is_not_killed_at_limit() {
        let mut record = outcome(1);
        record.events.oom = 0;
        let (result, log) = settle(Some(Ok(record)), Ok(true));
        assert_eq!(log, ["read", "clear", "retire"]);
        assert!(matches!(
            result,
            DeadIdentitySettlement::Cleared {
                killed_at_limit: None,
                ..
            }
        ));
    }

    #[test]
    fn an_enclosing_kill_carries_the_enclosing_oom_marker() {
        let mut record = outcome(2);
        record.events.oom = 0;
        record.events.oom_group_kill = 1;
        let (result, _) = settle(Some(Ok(record)), Ok(true));
        let DeadIdentitySettlement::Cleared { memory_marker, .. } = result else {
            panic!("expected a cleared settlement");
        };
        assert_eq!(
            memory_marker,
            Some((
                "memory_killed_by_enclosing_oom",
                serde_json::json!({"oom_kill": 2, "oom_group_kill": 1}),
            ))
        );
    }

    #[test]
    fn an_unbounded_kill_carries_the_unavailable_marker() {
        let mut record = outcome(1);
        record.limit_bytes = None;
        let (result, _) = settle(Some(Ok(record)), Ok(true));
        let DeadIdentitySettlement::Cleared {
            killed_at_limit,
            memory_marker,
            ..
        } = result
        else {
            panic!("expected a cleared settlement");
        };
        assert!(killed_at_limit.is_none());
        assert_eq!(
            memory_marker,
            Some((
                "memory_events_unavailable",
                serde_json::json!(
                    "the scope was killed for memory but recorded no limit of its own"
                ),
            ))
        );
    }

    #[test]
    fn a_kill_at_the_own_limit_or_none_carries_no_marker() {
        for record in [outcome(1), outcome(0)] {
            let (result, _) = settle(Some(Ok(record)), Ok(true));
            assert!(matches!(
                result,
                DeadIdentitySettlement::Cleared {
                    memory_marker: None,
                    ..
                }
            ));
        }
    }

    #[test]
    fn dead_thread_finalize_params_carry_the_marker_in_metadata() {
        let marker = (
            "memory_killed_by_enclosing_oom",
            serde_json::json!({"oom_kill": 1, "oom_group_kill": 0}),
        );
        let with = dead_thread_finalize_params(
            "T-1",
            "daemon_reconciled",
            serde_json::json!({}),
            Some(marker),
        );
        assert_eq!(
            with.metadata,
            Some(serde_json::json!({
                "memory_killed_by_enclosing_oom": {"oom_kill": 1, "oom_group_kill": 0}
            }))
        );
        assert_eq!(with.status, "failed");
        let without =
            dead_thread_finalize_params("T-1", "daemon_reconciled", serde_json::json!({}), None);
        assert!(without.metadata.is_none());
    }

    #[test]
    fn a_scope_without_a_kill_is_not_a_memory_outcome() {
        let (result, log) = settle(Some(Ok(outcome(0))), Ok(true));
        assert_eq!(log, ["read", "clear", "retire"]);
        assert!(matches!(
            result,
            DeadIdentitySettlement::Cleared {
                killed_at_limit: None,
                ..
            }
        ));
    }

    #[test]
    fn an_unreadable_record_clears_and_retires_nothing() {
        let (result, log) = settle(Some(Err("unreadable".into())), Ok(true));
        assert_eq!(log, ["read"]);
        // The caller maps this to unsettled_thread_ids and `continue`.
        assert!(matches!(
            result,
            DeadIdentitySettlement::MemoryUnreadable(ref reason) if reason == "unreadable"
        ));
    }

    #[test]
    fn an_identity_changed_before_clear_retires_nothing() {
        let (result, log) = settle(Some(Ok(outcome(1))), Ok(false));
        assert_eq!(log, ["read", "clear"]);
        assert!(matches!(result, DeadIdentitySettlement::ChangedBeforeClear));
    }

    #[test]
    fn a_failed_clear_retires_nothing() {
        let (result, log) = settle(Some(Ok(outcome(1))), Err(anyhow::anyhow!("db down")));
        assert_eq!(log, ["read", "clear"]);
        assert!(matches!(result, DeadIdentitySettlement::ClearFailed(_)));
    }

    #[test]
    fn a_scope_with_no_record_has_no_memory_outcome() {
        let (result, log) = settle(None, Ok(true));
        assert_eq!(log, ["read", "clear", "retire"]);
        assert!(matches!(
            result,
            DeadIdentitySettlement::Cleared {
                killed_at_limit: None,
                ..
            }
        ));
    }

    #[test]
    fn the_resume_predicate_covers_every_dedicated_session_state() {
        use ryeos_app::dedicated_session_service::{
            SESSION_STATE_POLICY,
            SessionRootResume::{Finalise, Hold, Resume},
            session_root_resume,
        };
        assert_eq!(SESSION_STATE_POLICY.len(), 16);
        for state in [
            "admitted",
            "binding",
            "idle",
            "turn_running",
            "awaiting_approval",
            "recovering",
            "outcome_unknown",
            "draining",
        ] {
            assert_eq!(session_root_resume(Some(state)), Resume, "{state}");
        }
        for state in [
            "freezing",
            "frozen",
            "verifying",
            "qualifying",
            "publish_ready",
            "publishing",
            "discarding",
        ] {
            assert_eq!(session_root_resume(Some(state)), Hold, "{state}");
        }
        assert_eq!(session_root_resume(Some("terminal")), Finalise);
        // A thread with no dedicated session resumes as before; a state the
        // table does not know is held rather than resumed.
        assert_eq!(session_root_resume(None), Resume);
        assert_eq!(session_root_resume(Some("novel")), Hold);
        for policy in SESSION_STATE_POLICY {
            assert_eq!(session_root_resume(Some(policy.state)), policy.root_resume);
        }
    }

    #[test]
    fn a_drained_running_thread_is_interrupted_by_restart_not_spawn() {
        use super::{NoProcessCause, no_process_cause};
        assert_eq!(no_process_cause(Some(7), "running"), None);
        assert_eq!(
            no_process_cause(None, "created"),
            Some(NoProcessCause::InterruptedSpawn)
        );
        let drained = no_process_cause(None, "running").unwrap();
        assert_eq!(drained, NoProcessCause::InterruptedByRestart);
        assert_eq!(drained.outcome_code(), "interrupted_by_restart");
        assert_eq!(
            NoProcessCause::InterruptedSpawn.outcome_code(),
            "interrupted_spawn"
        );
    }

    use super::*;

    fn lineage_thread(thread_id: &str) -> ryeos_app::state_store::NewThreadRecord {
        let hash = "a".repeat(64);
        ryeos_app::state_store::NewThreadRecord {
            thread_id: thread_id.to_string(),
            chain_root_id: thread_id.to_string(),
            kind: "directive".to_string(),
            item_ref: format!("directive:test/{thread_id}"),
            executor_ref: "native:test".to_string(),
            launch_mode: "wait".to_string(),
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            upstream_thread_id: None,
            requested_by: Some("fp:test".to_string()),
            backend_kind: None,
            project_root: None,
            project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            base_project_snapshot_hash: None,
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: Some(ryeos_state::objects::CapturedThreadHistoryPolicy {
                retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
                canonical_item_ref: format!("directive:test/{thread_id}"),
                item_content_hash: hash.clone(),
                item_signer_fingerprint: Some(hash.clone()),
                item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: hash,
                resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                    node_policy:
                        ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }),
            owner: Some(ryeos_app::state_store::fixture_owner()),
        }
    }

    #[test]
    fn a_child_an_older_node_linked_without_its_event_is_reported_and_not_upgraded() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        let store = &state.state_store;
        store
            .create_thread_for_test(&lineage_thread("T-p"))
            .unwrap();
        store.mark_thread_running("T-p", None).unwrap();
        store
            .reserve_runtime_action_intent(
                &"0".repeat(64),
                "T-p",
                ryeos_app::runtime_db::RuntimeActionMode::Detached,
                &"b".repeat(64),
                "T-c",
                None,
            )
            .unwrap();
        store
            .create_thread_for_test(&lineage_thread("T-c"))
            .unwrap();
        store.record_child_link("T-p", "T-c", "dispatch").unwrap();
        assert!(!store.child_lineage_event_recorded("T-p", "T-c").unwrap());
        assert!(
            is_link_only_child(&state, "T-p", "T-c").unwrap(),
            "the child is the one the report is made for"
        );

        report_link_only_child(&state, "T-p", "T-c").expect("a report never fails the pass");

        assert!(
            !store.child_lineage_event_recorded("T-p", "T-c").unwrap(),
            "the report does not write the event an older node left out"
        );
        assert_eq!(
            store.child_link_relation("T-c").unwrap().as_deref(),
            Some("dispatch"),
            "the link stays as it was"
        );
    }

    #[test]
    fn an_in_process_child_linked_without_its_event_is_reported_through_its_intent() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        let store = &state.state_store;
        store
            .create_thread_for_test(&lineage_thread("T-p"))
            .unwrap();
        store.mark_thread_running("T-p", None).unwrap();
        store
            .reserve_runtime_action_intent(
                &"0".repeat(64),
                "T-p",
                ryeos_app::runtime_db::RuntimeActionMode::Inline,
                &"b".repeat(64),
                "T-c",
                None,
            )
            .unwrap();
        store
            .create_thread_for_test(&lineage_thread("T-c"))
            .unwrap();
        // Before its link there is nothing to report.
        assert!(!is_link_only_child(&state, "T-p", "T-c").unwrap());
        store.record_child_link("T-p", "T-c", "dispatch").unwrap();
        let intent = store
            .get_runtime_action_intent_by_child("T-c")
            .unwrap()
            .expect("the child's intent names its first caller");
        assert!(
            is_link_only_child(&state, &intent.first_caller_thread_id, "T-c").unwrap(),
            "the crash-window state is the one the report is made for"
        );

        report_link_only_in_process_child(&state, "T-c").expect("a report never fails the pass");
        assert!(!store.child_lineage_event_recorded("T-p", "T-c").unwrap());
        // A child with no intent has no first caller to name and is left alone.
        report_link_only_in_process_child(&state, "T-unreserved").expect("no intent, no report");
    }

    #[test]
    fn terminal_child_links_settle_and_live_ones_do_not() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        let store = &state.state_store;
        for thread in ["T-lp", "T-ended", "T-live"] {
            store
                .create_thread_for_test(&lineage_thread(thread))
                .unwrap();
            store.mark_thread_running(thread, None).unwrap();
        }
        for child in ["T-ended", "T-live"] {
            store.record_child_link("T-lp", child, "dispatch").unwrap();
        }
        store
            .finalize_thread(
                "T-ended",
                &ryeos_app::state_store::FinalizeThreadRecord {
                    status: "completed".to_string(),
                    outcome_code: Some("completed".to_string()),
                    result_json: None,
                    error_json: None,
                    artifacts: Vec::new(),
                    final_cost: None,
                    managed_envelope: None,
                    result_project_snapshot_hash: None,
                    result_workspace_output_capture_hash: None,
                },
            )
            .unwrap();
        // The child ended without its link settled: undo the terminal path's
        // own settle to model a crash between the terminal commit and it.
        store
            .with_runtime_sql_for_test(|conn| {
                Ok(conn.execute(
                    "UPDATE thread_child_link SET settled_at_ms = NULL
                      WHERE child_thread_id = 'T-ended'",
                    [],
                )?)
            })
            .unwrap();

        let report = reconcile_terminal_child_links(&state).unwrap();
        assert_eq!(report.settled, 1);
        assert_eq!(
            store.unsettled_child_links("", 10).unwrap(),
            vec!["T-live".to_string()],
            "the live child's link stays unsettled"
        );
        // Idempotent: nothing more to settle.
        let again = reconcile_terminal_child_links(&state).unwrap();
        assert_eq!(again.settled, 0);
    }

    // ── End-of-session stop of flagged detached children ────────────────────
    //
    // Real: the StateStore, runtime and state databases, the lifecycle service
    // and its dominance rule, and the stop/cascade functions. Substituted: a
    // child has no OS process, so the stop signals nothing (`no_pgid`) and the
    // launcher that would observe the process exit and finalize the row is a
    // test thread that finalizes the child as failed once its stop intent is
    // durable, as the launcher does.

    fn running_thread(state: &AppState, id: &str) {
        state
            .state_store
            .create_thread_for_test(&lineage_thread(id))
            .unwrap();
        state.state_store.mark_thread_running(id, None).unwrap();
    }

    fn finalize_record(status: &str) -> ryeos_app::state_store::FinalizeThreadRecord {
        ryeos_app::state_store::FinalizeThreadRecord {
            status: status.to_string(),
            outcome_code: Some(status.to_string()),
            result_json: None,
            error_json: None,
            artifacts: Vec::new(),
            final_cost: None,
            managed_envelope: None,
            result_project_snapshot_hash: None,
            result_workspace_output_capture_hash: None,
        }
    }

    /// A parent and its children: one flagged dispatch child, one unflagged
    /// dispatch child, flagged and unflagged children of other relations, and
    /// a flagged dispatch child that already finished.
    fn session_with_children(state: &AppState, parent: &str) -> Vec<(String, &'static str)> {
        running_thread(state, parent);
        let mut children = Vec::new();
        for (suffix, relation, flagged) in [
            ("flagged", "dispatch", true),
            ("plain", "dispatch", false),
            ("follow", "follow", true),
            ("inline", "inline", false),
            ("continuation", "continuation", true),
        ] {
            let child = format!("{parent}-{suffix}");
            running_thread(state, &child);
            assert_eq!(
                state
                    .state_store
                    .record_child_link_with_cancel_flag(parent, &child, relation, flagged)
                    .unwrap(),
                None
            );
            children.push((child, suffix));
        }
        let done = format!("{parent}-done");
        running_thread(state, &done);
        state
            .state_store
            .record_child_link_with_cancel_flag(parent, &done, "dispatch", true)
            .unwrap();
        state
            .state_store
            .finalize_thread(&done, &finalize_record("completed"))
            .unwrap();
        children.push((done, "done"));
        children
    }

    fn terminal_event(state: &AppState, thread: &str) -> (String, serde_json::Value) {
        state
            .state_store
            .replay_events(thread, Some(thread), None, 64, 1024 * 1024)
            .unwrap()
            .events
            .into_iter()
            .rev()
            .find(|event| {
                matches!(
                    event.event_type.as_str(),
                    "thread_completed"
                        | "thread_failed"
                        | "thread_cancelled"
                        | "thread_killed"
                        | "thread_timed_out"
                )
            })
            .map(|event| (event.event_type, event.payload))
            .expect("terminal event")
    }

    fn assert_stopped_by_parent_end(state: &AppState, child: &str, status: &str) {
        let thread = state.state_store.get_thread(child).unwrap().unwrap();
        assert_eq!(thread.status, status, "{child} status");
        let (event_type, payload) = terminal_event(state, child);
        assert_eq!(event_type, format!("thread_{status}"));
        assert_eq!(
            state.state_store.thread_stop_origin(child).unwrap(),
            Some(ryeos_app::state_store::StopOrigin::ParentEnd),
            "{child} stop origin"
        );
        assert_eq!(
            payload["outcome_code"],
            ryeos_app::cascade::PARENT_END_OUTCOME_CODE
        );
        assert_eq!(
            payload["error"]["reason"],
            ryeos_app::cascade::PARENT_END_REASON
        );
        assert!(!ryeos_state::event_types::outcome_code_is_failure(
            payload["outcome_code"].as_str().unwrap()
        ));
    }

    fn assert_untouched(state: &AppState, child: &str) {
        let thread = state.state_store.get_thread(child).unwrap().unwrap();
        assert_eq!(thread.status, "running", "{child} was touched");
        assert_eq!(
            thread.runtime.stop_intent, None,
            "{child} was stop-requested"
        );
    }

    /// Stand-in for the child's launcher: once the child's stop intent is
    /// durable, finalize it as a failed run, as a launcher observing the
    /// signal-killed process would. The stop intent overrides the reported
    /// outcome.
    fn simulate_launcher(state: &AppState, child: &str) -> std::thread::JoinHandle<()> {
        let state = state.clone();
        let child = child.to_string();
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while std::time::Instant::now() < deadline {
                let thread = state.state_store.get_thread(&child).unwrap().unwrap();
                if thread.runtime.stop_intent.is_some() {
                    state
                        .threads
                        .finalize_thread(&ThreadFinalizeParams {
                            thread_id: child.clone(),
                            status: "failed".to_string(),
                            outcome_code: Some("exit:143".to_string()),
                            result: None,
                            error: Some(json!({ "reason": "process killed" })),
                            metadata: None,
                            artifacts: Vec::new(),
                            final_cost: None,
                            summary_json: None,
                        })
                        .unwrap();
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!("the stop intent never became durable for {child}");
        })
    }

    #[test]
    fn each_terminal_status_stops_only_the_flagged_dispatch_children() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        for status in ["completed", "failed", "timed_out"] {
            let parent = format!("T-end-{status}");
            let children = session_with_children(&state, &parent);
            state
                .state_store
                .finalize_thread(&parent, &finalize_record(status))
                .unwrap();
            let launcher = simulate_launcher(&state, &format!("{parent}-flagged"));
            let report = ryeos_app::cascade::stop_flagged_children_on_parent_end(
                &state,
                &parent,
                std::time::Duration::from_secs(10),
            )
            .unwrap();
            launcher.join().unwrap();
            assert_eq!(
                report.stopped,
                vec![format!("{parent}-flagged")],
                "{status}"
            );
            assert_eq!(report.already_terminal, vec![format!("{parent}-done")]);
            assert!(report.failed.is_empty(), "{status}: {:?}", report.failed);
            // Graceful: cancelled, with the parent-end outcome, never failed.
            assert_stopped_by_parent_end(&state, &format!("{parent}-flagged"), "cancelled");
            for (child, suffix) in &children {
                match *suffix {
                    "flagged" => {}
                    "done" => assert_eq!(
                        state.state_store.get_thread(child).unwrap().unwrap().status,
                        "completed"
                    ),
                    // Unflagged dispatch, and every non-dispatch relation even
                    // when flagged, are untouched.
                    _ => assert_untouched(&state, child),
                }
            }
        }
    }

    #[test]
    fn a_zero_grace_forces_the_stop_with_the_same_outcome_code() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        let children = session_with_children(&state, "T-force");
        state
            .state_store
            .finalize_thread("T-force", &finalize_record("completed"))
            .unwrap();
        let report = ryeos_app::cascade::stop_flagged_children_on_parent_end(
            &state,
            "T-force",
            std::time::Duration::ZERO,
        )
        .unwrap();
        assert_eq!(report.stopped, vec!["T-force-flagged".to_string()]);
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        // Forced: killed, with the same outcome code as the graceful stop.
        assert_stopped_by_parent_end(&state, "T-force-flagged", "killed");
        for (child, suffix) in &children {
            if !matches!(*suffix, "flagged" | "done") {
                assert_untouched(&state, child);
            }
        }
        // Idempotent: a second call finds nothing live.
        let again = ryeos_app::cascade::stop_flagged_children_on_parent_end(
            &state,
            "T-force",
            std::time::Duration::ZERO,
        )
        .unwrap();
        assert!(again.stopped.is_empty());
        let mut seen = again.already_terminal;
        seen.sort();
        assert_eq!(
            seen,
            vec!["T-force-done".to_string(), "T-force-flagged".to_string()]
        );
    }

    #[test]
    fn a_grace_that_runs_out_before_the_launcher_acts_still_settles_as_parent_end() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        session_with_children(&state, "T-late");
        state
            .state_store
            .finalize_thread("T-late", &finalize_record("failed"))
            .unwrap();
        // No launcher at all: the graceful stop proves nothing is running and
        // the row is settled on its behalf once the settle wait runs out. The
        // grace is only the budget the graceful stop is given before it is
        // forced, so it is production's own default, which the stop's store
        // work cannot outrun however loaded the runner is; what is waited on
        // is the stop's completion, under a deadline that reports where it
        // stood.
        let grace = ryeos_app::cascade::PARENT_END_GRACE_DEFAULT;
        let started = std::time::Instant::now();
        let report =
            ryeos_app::cascade::stop_flagged_children_on_parent_end(&state, "T-late", grace)
                .unwrap();
        let elapsed = started.elapsed();
        let status = state
            .state_store
            .get_thread("T-late-flagged")
            .unwrap()
            .map(|thread| thread.status);
        assert!(
            elapsed < grace,
            "the stop outlasted its {grace:?} grace and was forced: took {elapsed:?}, \
             T-late-flagged is {status:?}, report {report:?}"
        );
        assert_eq!(report.stopped, vec!["T-late-flagged".to_string()]);
        assert_stopped_by_parent_end(&state, "T-late-flagged", "cancelled");
    }

    #[test]
    fn one_child_that_cannot_be_stopped_does_not_fail_the_others() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        running_thread(&state, "T-iso");
        running_thread(&state, "T-iso-ok");
        // A flagged link whose child has no thread row cannot be stopped.
        state
            .state_store
            .record_child_link_with_cancel_flag("T-iso", "T-iso-ok", "dispatch", true)
            .unwrap();
        state
            .state_store
            .with_runtime_sql_for_test(|conn| {
                Ok(conn.execute(
                    "INSERT INTO thread_child_link
                        (child_thread_id, parent_thread_id, relation, created_at_ms,
                         cancel_on_parent_end)
                     VALUES ('T-iso-ghost', 'T-iso', 'dispatch', 1, 1)",
                    [],
                )?)
            })
            .unwrap();
        state
            .state_store
            .finalize_thread("T-iso", &finalize_record("completed"))
            .unwrap();
        let report = ryeos_app::cascade::stop_flagged_children_on_parent_end(
            &state,
            "T-iso",
            std::time::Duration::ZERO,
        )
        .expect("a child failure is reported, not raised");
        assert_eq!(report.stopped, vec!["T-iso-ok".to_string()]);
        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.failed[0].0, "T-iso-ghost");
        assert_stopped_by_parent_end(&state, "T-iso-ok", "killed");
    }

    #[test]
    fn the_stop_does_not_wait_on_the_ended_sessions_own_terminalization_gate() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        session_with_children(&state, "T-gate");
        // The session is mid-terminalization: the hosted-operation gate is in
        // the terminalizing state and stays so for the whole stop.
        let gate = ryeos_app::hosted_operation::begin_hosted_root_terminalization(
            &state.state_store,
            "T-gate",
        )
        .expect("terminalizing gate");
        state
            .state_store
            .finalize_thread("T-gate", &finalize_record("completed"))
            .unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        let worker_state = state.clone();
        let worker = std::thread::spawn(move || {
            let report = ryeos_app::cascade::stop_flagged_children_on_parent_end(
                &worker_state,
                "T-gate",
                std::time::Duration::ZERO,
            );
            let _ = done.send(report.map(|report| report.stopped));
        });
        let stopped = finished
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the stop must not wait on the parent's terminalization gate")
            .unwrap();
        worker.join().unwrap();
        assert_eq!(stopped, vec!["T-gate-flagged".to_string()]);
        drop(gate);
    }

    #[test]
    fn a_cancelled_parents_cascade_stops_flagged_children_with_the_same_outcome() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        session_with_children(&state, "T-cxl");
        // The explicit cancel: the root's stop is durable, then the cascade
        // and settle steps `threads.cancel` runs.
        state
            .state_store
            .request_thread_stop(
                "T-cxl",
                &ryeos_app::state_store::StopRequest::new(
                    ryeos_app::state_store::StopIntent::Cancel,
                    ryeos_app::state_store::StopRequestOrigin::Explicit,
                    ryeos_app::state_store::StopRequester::Node("node:test".to_owned()),
                ),
            )
            .unwrap();
        ryeos_app::cascade::cancel_queued_descendants(&state, "T-cxl").unwrap();
        ryeos_app::cascade::cascade_descendants(
            &state,
            "T-cxl",
            ryeos_app::cascade::CascadeMode::Graceful,
        )
        .unwrap();
        ryeos_app::cascade::settle_stopped_descendants(
            &state,
            "T-cxl",
            ryeos_app::cascade::CascadeMode::Graceful,
            std::time::Duration::ZERO,
        )
        .unwrap();
        assert_stopped_by_parent_end(&state, "T-cxl-flagged", "cancelled");
        // An unflagged descendant of a cancelled parent keeps its existing
        // plain cancel outcome.
        let (event_type, payload) = terminal_event(&state, "T-cxl-plain");
        assert_eq!(event_type, "thread_cancelled");
        assert_eq!(payload["outcome_code"], "cancelled");
    }

    #[test]
    fn a_child_born_under_a_stopped_parent_finalizes_with_the_parent_end_outcome() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        running_thread(&state, "T-race");
        state
            .state_store
            .request_thread_stop(
                "T-race",
                &ryeos_app::state_store::StopRequest::new(
                    ryeos_app::state_store::StopIntent::Cancel,
                    ryeos_app::state_store::StopRequestOrigin::Explicit,
                    ryeos_app::state_store::StopRequester::Node("node:test".to_owned()),
                ),
            )
            .unwrap();
        running_thread(&state, "T-race-child");
        let inherited = state
            .state_store
            .record_child_link_with_cancel_flag("T-race", "T-race-child", "dispatch", true)
            .unwrap();
        assert_eq!(inherited, Some(ryeos_app::state_store::StopIntent::Cancel));
        // What the spawn does for an inherited stop: settle the row from its
        // durable intent.
        state
            .threads
            .finalize_thread(&ThreadFinalizeParams {
                thread_id: "T-race-child".to_string(),
                status: "cancelled".to_string(),
                outcome_code: Some("cancelled".to_string()),
                result: None,
                error: Some(json!({ "reason": "cancelled_before_process_attachment" })),
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })
            .unwrap();
        assert_stopped_by_parent_end(&state, "T-race-child", "cancelled");
    }

    #[test]
    fn stopping_a_flagged_child_while_its_session_lives_is_an_ordinary_stop() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        running_thread(&state, "T-live");
        running_thread(&state, "T-live-child");
        state
            .state_store
            .record_child_link_with_cancel_flag("T-live", "T-live-child", "dispatch", true)
            .unwrap();
        state
            .state_store
            .request_thread_stop(
                "T-live-child",
                &ryeos_app::state_store::StopRequest::new(
                    ryeos_app::state_store::StopIntent::Cancel,
                    ryeos_app::state_store::StopRequestOrigin::Explicit,
                    ryeos_app::state_store::StopRequester::Node("node:test".to_owned()),
                ),
            )
            .unwrap();
        state
            .threads
            .finalize_thread(&ThreadFinalizeParams {
                thread_id: "T-live-child".to_string(),
                status: "failed".to_string(),
                outcome_code: Some("failed".to_string()),
                result: None,
                error: None,
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })
            .unwrap();
        let (event_type, payload) = terminal_event(&state, "T-live-child");
        assert_eq!(event_type, "thread_cancelled");
        assert_eq!(payload["outcome_code"], "cancelled");
    }

    /// Continue `first` as `second`: the successor joins `first`'s chain and
    /// `first` settles as `continued`. The successor is left `created`, which
    /// is a live segment.
    fn continue_session(state: &AppState, first: &str, second: &str) {
        let mut successor = lineage_thread(second);
        successor.chain_root_id = first.to_string();
        successor.upstream_thread_id = Some(first.to_string());
        successor.captured_history_policy = None;
        state
            .state_store
            .create_continuation_for_test(&successor, first, first, Some("continue"))
            .unwrap();
    }

    #[test]
    fn a_continued_sessions_flagged_children_stop_when_its_tail_ends_not_at_a_segment() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        let store = &state.state_store;
        running_thread(&state, "T-seg-a");
        running_thread(&state, "T-seg-a-child");
        store
            .record_child_link_with_cancel_flag("T-seg-a", "T-seg-a-child", "dispatch", true)
            .unwrap();
        continue_session(&state, "T-seg-a", "T-seg-b");
        // The tail launches its own flagged child.
        running_thread(&state, "T-seg-b-child");
        store
            .record_child_link_with_cancel_flag("T-seg-b", "T-seg-b-child", "dispatch", true)
            .unwrap();
        assert_eq!(
            store.get_thread("T-seg-a").unwrap().unwrap().status,
            "continued"
        );

        // Segment A is over but the session is not: its tail still runs.
        let zero = std::time::Duration::ZERO;
        assert_eq!(
            ryeos_app::cascade::stop_flagged_children_of_ended_parents(&state, zero).unwrap(),
            ryeos_app::cascade::ParentEndStopReport::default()
        );
        assert_eq!(
            ryeos_app::cascade::stop_flagged_children_on_parent_end(&state, "T-seg-a", zero)
                .unwrap(),
            ryeos_app::cascade::ParentEndStopReport::default()
        );
        assert_untouched(&state, "T-seg-a-child");
        assert_untouched(&state, "T-seg-b-child");

        // The tail ends: the children of every segment stop, once.
        store
            .finalize_thread("T-seg-b", &finalize_record("completed"))
            .unwrap();
        let report =
            ryeos_app::cascade::stop_flagged_children_of_ended_parents(&state, zero).unwrap();
        assert_eq!(report.parents, 1, "one session, one stop");
        let mut stopped = report.stopped.clone();
        stopped.sort();
        assert_eq!(
            stopped,
            vec!["T-seg-a-child".to_string(), "T-seg-b-child".to_string()]
        );
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_stopped_by_parent_end(&state, "T-seg-a-child", "killed");
        assert_stopped_by_parent_end(&state, "T-seg-b-child", "killed");
    }

    #[test]
    fn a_running_successor_keeps_the_session_alive_until_it_ends() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        let store = &state.state_store;
        running_thread(&state, "T-run-a");
        running_thread(&state, "T-run-a-child");
        store
            .record_child_link_with_cancel_flag("T-run-a", "T-run-a-child", "dispatch", true)
            .unwrap();
        continue_session(&state, "T-run-a", "T-run-b");
        // The successor is a running segment, not a created one.
        store.mark_thread_running("T-run-b", None).unwrap();
        assert_eq!(
            store.get_thread("T-run-b").unwrap().unwrap().status,
            "running"
        );
        assert!(!ryeos_app::cascade::session_chain_has_ended(store, "T-run-a").unwrap());
        let zero = std::time::Duration::ZERO;
        assert_eq!(
            ryeos_app::cascade::stop_flagged_children_of_ended_parents(&state, zero).unwrap(),
            ryeos_app::cascade::ParentEndStopReport::default()
        );
        assert_untouched(&state, "T-run-a-child");

        store
            .finalize_thread("T-run-b", &finalize_record("completed"))
            .unwrap();
        assert!(ryeos_app::cascade::session_chain_has_ended(store, "T-run-a").unwrap());
        let report =
            ryeos_app::cascade::stop_flagged_children_of_ended_parents(&state, zero).unwrap();
        assert_eq!(report.stopped, vec!["T-run-a-child".to_string()]);
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_stopped_by_parent_end(&state, "T-run-a-child", "killed");
    }

    #[test]
    fn a_continued_segment_with_no_successor_yet_is_not_an_ended_session() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        running_thread(&state, "T-gap");
        running_thread(&state, "T-gap-child");
        state
            .state_store
            .record_child_link_with_cancel_flag("T-gap", "T-gap-child", "dispatch", true)
            .unwrap();
        // Settled as a hand-off whose successor row has not been written.
        state
            .state_store
            .set_thread_projection_status_for_test("T-gap", "continued")
            .unwrap();
        assert!(!ryeos_app::cascade::session_chain_has_ended(&state.state_store, "T-gap").unwrap());
        let report = ryeos_app::cascade::stop_flagged_children_of_ended_parents(
            &state,
            std::time::Duration::ZERO,
        )
        .unwrap();
        assert_eq!(report, ryeos_app::cascade::ParentEndStopReport::default());
        assert_untouched(&state, "T-gap-child");
    }

    #[test]
    fn a_persons_cancel_of_a_flagged_child_after_its_session_ended_keeps_its_own_outcome() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        running_thread(&state, "T-person");
        running_thread(&state, "T-person-child");
        state
            .state_store
            .record_child_link_with_cancel_flag("T-person", "T-person-child", "dispatch", true)
            .unwrap();
        state
            .state_store
            .finalize_thread("T-person", &finalize_record("completed"))
            .unwrap();
        // The session is over and the sweep has not yet run: a person cancels.
        state
            .state_store
            .request_thread_stop(
                "T-person-child",
                &ryeos_app::state_store::StopRequest::new(
                    ryeos_app::state_store::StopIntent::Cancel,
                    ryeos_app::state_store::StopRequestOrigin::Explicit,
                    ryeos_app::state_store::StopRequester::Node("node:test".to_owned()),
                ),
            )
            .unwrap();
        state
            .threads
            .finalize_thread(&ThreadFinalizeParams {
                thread_id: "T-person-child".to_string(),
                status: "failed".to_string(),
                outcome_code: Some("failed".to_string()),
                result: None,
                error: None,
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })
            .unwrap();
        let (event_type, payload) = terminal_event(&state, "T-person-child");
        assert_eq!(event_type, "thread_cancelled");
        assert_eq!(payload["outcome_code"], "cancelled");
        assert_eq!(payload["error"]["reason"], "durable_stop_intent");
        assert_eq!(
            state
                .state_store
                .thread_stop_origin("T-person-child")
                .unwrap(),
            Some(ryeos_app::state_store::StopOrigin::Explicit)
        );
        // The sweep finds it already terminal and writes nothing.
        let report = ryeos_app::cascade::stop_flagged_children_on_parent_end(
            &state,
            "T-person",
            std::time::Duration::ZERO,
        )
        .unwrap();
        assert!(report.stopped.is_empty());
        assert_eq!(report.already_terminal, vec!["T-person-child".to_string()]);
    }

    #[test]
    fn a_persons_stop_written_before_the_sweep_keeps_its_label_through_the_sweeps_escalation() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        running_thread(&state, "T-first");
        running_thread(&state, "T-first-child");
        state
            .state_store
            .record_child_link_with_cancel_flag("T-first", "T-first-child", "dispatch", true)
            .unwrap();
        state
            .state_store
            .request_thread_stop(
                "T-first-child",
                &ryeos_app::state_store::StopRequest::new(
                    ryeos_app::state_store::StopIntent::Cancel,
                    ryeos_app::state_store::StopRequestOrigin::Explicit,
                    ryeos_app::state_store::StopRequester::Node("node:test".to_owned()),
                ),
            )
            .unwrap();
        state
            .state_store
            .finalize_thread("T-first", &finalize_record("completed"))
            .unwrap();
        // The sweep forces the stop (a kill). The first writer was a person,
        // so the escalated stop is a plain kill, not a parent-end stop.
        ryeos_app::cascade::stop_flagged_children_on_parent_end(
            &state,
            "T-first",
            std::time::Duration::ZERO,
        )
        .unwrap();
        let (event_type, payload) = terminal_event(&state, "T-first-child");
        assert_eq!(event_type, "thread_killed");
        assert_eq!(payload["outcome_code"], "killed");
        assert_eq!(payload["error"]["reason"], "durable_stop_intent");
        let child = state
            .state_store
            .get_thread("T-first-child")
            .unwrap()
            .unwrap();
        assert_eq!(
            child.runtime.stop_intent,
            Some(ryeos_app::state_store::StopIntent::Kill)
        );
        assert_eq!(
            state
                .state_store
                .thread_stop_origin("T-first-child")
                .unwrap(),
            Some(ryeos_app::state_store::StopOrigin::Explicit)
        );
    }

    #[test]
    fn a_launch_that_ignores_the_graceful_stop_is_hard_stopped_after_the_grace() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        running_thread(&state, "T-ignore");
        running_thread(&state, "T-ignore-child");
        state
            .state_store
            .record_child_link_with_cancel_flag("T-ignore", "T-ignore-child", "dispatch", true)
            .unwrap();
        state
            .state_store
            .finalize_thread("T-ignore", &finalize_record("completed"))
            .unwrap();
        let grace = std::time::Duration::from_millis(150);
        let started = std::time::Instant::now();
        // Stand-in for a launch that ignores the graceful stop: the tombstone
        // lands and nothing ever finalizes the child; the graceful stop stays
        // blocked until the forced stop reaches the child.
        let worker = state.clone();
        ryeos_app::cascade::stop_flagged_child_with(&state, "T-ignore-child", grace, move || {
            worker.state_store.request_thread_stop(
                "T-ignore-child",
                &ryeos_app::state_store::StopRequest::new(
                    ryeos_app::state_store::StopIntent::Cancel,
                    ryeos_app::state_store::StopRequestOrigin::ParentEnd,
                    ryeos_app::state_store::StopRequester::Node("node:test".to_owned()),
                ),
            )?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                let child = worker
                    .state_store
                    .get_thread("T-ignore-child")?
                    .ok_or_else(|| anyhow::anyhow!("child row vanished"))?;
                if child.runtime.stop_intent == Some(ryeos_app::state_store::StopIntent::Kill) {
                    return Ok(());
                }
                if std::time::Instant::now() >= deadline {
                    anyhow::bail!("the forced stop never arrived");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        })
        .unwrap();
        assert!(
            started.elapsed() >= grace,
            "the forced stop waited out the grace"
        );
        assert_stopped_by_parent_end(&state, "T-ignore-child", "killed");
    }

    #[test]
    fn a_launch_that_finalizes_within_the_grace_gets_the_graceful_result() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        running_thread(&state, "T-obey");
        running_thread(&state, "T-obey-child");
        state
            .state_store
            .record_child_link_with_cancel_flag("T-obey", "T-obey-child", "dispatch", true)
            .unwrap();
        state
            .state_store
            .finalize_thread("T-obey", &finalize_record("completed"))
            .unwrap();
        let launcher = simulate_launcher(&state, "T-obey-child");
        let worker = state.clone();
        ryeos_app::cascade::stop_flagged_child_with(
            &state,
            "T-obey-child",
            std::time::Duration::from_secs(20),
            move || {
                worker.state_store.request_thread_stop(
                    "T-obey-child",
                    &ryeos_app::state_store::StopRequest::new(
                        ryeos_app::state_store::StopIntent::Cancel,
                        ryeos_app::state_store::StopRequestOrigin::ParentEnd,
                        ryeos_app::state_store::StopRequester::Node("node:test".to_owned()),
                    ),
                )?;
                // The graceful stop returns once the launch has finalized.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                while std::time::Instant::now() < deadline {
                    let child = worker
                        .state_store
                        .get_thread("T-obey-child")?
                        .ok_or_else(|| anyhow::anyhow!("child row vanished"))?;
                    if ryeos_app::state_store::is_terminal_status(&child.status) {
                        return Ok(());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                anyhow::bail!("the launch never finalized")
            },
        )
        .unwrap();
        launcher.join().unwrap();
        assert_stopped_by_parent_end(&state, "T-obey-child", "cancelled");
    }

    #[test]
    fn reconcile_stops_an_orphaned_flagged_child_of_an_ended_session_once() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        let children = session_with_children(&state, "T-orph");
        // A live session's flagged child is not an orphan.
        running_thread(&state, "T-orph-live");
        running_thread(&state, "T-orph-live-child");
        state
            .state_store
            .record_child_link_with_cancel_flag(
                "T-orph-live",
                "T-orph-live-child",
                "dispatch",
                true,
            )
            .unwrap();
        // The session ended without its own stop running.
        state
            .state_store
            .finalize_thread("T-orph", &finalize_record("completed"))
            .unwrap();

        let report = reconcile_flagged_children_of_ended_parents(&state).unwrap();
        assert_eq!(report.parents, 1);
        assert_eq!(report.stopped, vec!["T-orph-flagged".to_string()]);
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_stopped_by_parent_end(&state, "T-orph-flagged", "killed");
        assert_untouched(&state, "T-orph-live-child");
        for (child, suffix) in &children {
            if !matches!(*suffix, "flagged" | "done") {
                assert_untouched(&state, child);
            }
        }

        // Idempotent: nothing left to stop.
        let again = reconcile_flagged_children_of_ended_parents(&state).unwrap();
        assert_eq!(again, ryeos_app::cascade::ParentEndStopReport::default());
    }

    #[tokio::test]
    async fn an_ended_session_with_a_live_flagged_child_wakes_the_recovery_pass() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
        let quiet = std::time::Duration::from_millis(200);
        // Drain any stored wake, then show a session with no flagged children
        // does not wake the pass.
        let _ = tokio::time::timeout(quiet, ryeos_app::recovery_nudge::nudged()).await;
        running_thread(&state, "T-wake-none");
        state
            .threads
            .finalize_thread(&ThreadFinalizeParams {
                thread_id: "T-wake-none".to_string(),
                status: "completed".to_string(),
                outcome_code: Some("completed".to_string()),
                result: None,
                error: None,
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })
            .unwrap();
        assert!(
            tokio::time::timeout(quiet, ryeos_app::recovery_nudge::nudged())
                .await
                .is_err()
        );
        // One with a live flagged child does.
        running_thread(&state, "T-wake");
        running_thread(&state, "T-wake-child");
        state
            .state_store
            .record_child_link_with_cancel_flag("T-wake", "T-wake-child", "dispatch", true)
            .unwrap();
        state
            .threads
            .finalize_thread(&ThreadFinalizeParams {
                thread_id: "T-wake".to_string(),
                status: "completed".to_string(),
                outcome_code: Some("completed".to_string()),
                result: None,
                error: None,
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })
            .unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ryeos_app::recovery_nudge::nudged(),
        )
        .await
        .expect("the ended session wakes the recovery pass");
    }

    use ryeos_app::launch_metadata::ResumeContext;
    use ryeos_engine::contracts::{
        EffectivePrincipal, ExecutionHints, NativeResumeSpec, Principal, ProjectContext,
    };
    use std::path::PathBuf;

    fn principal() -> EffectivePrincipal {
        EffectivePrincipal::Local(Principal {
            fingerprint: "fp:test".into(),
            scopes: vec!["execute".into()],
        })
    }

    #[test]
    fn in_process_reservation_race_classification_covers_every_convergence_arm() {
        use ryeos_app::runtime_db::InProcessHandlerReservationPhase::{Pending, Running};
        use ryeos_state::objects::ThreadStatus::{Completed, Created, Running as ThreadRunning};

        assert_eq!(
            classify_in_process_reservation_race(None, None, false),
            InProcessReservationRaceState::Removed
        );
        assert_eq!(
            classify_in_process_reservation_race(None, Some(Completed), false),
            InProcessReservationRaceState::TerminalWithoutReservation
        );
        assert_eq!(
            classify_in_process_reservation_race(Some(Running), Some(ThreadRunning), false,),
            InProcessReservationRaceState::Running
        );
        assert_eq!(
            classify_in_process_reservation_race(Some(Pending), Some(ThreadRunning), false,),
            InProcessReservationRaceState::PendingBirthPublished
        );
        assert_eq!(
            classify_in_process_reservation_race(Some(Running), Some(Completed), true),
            InProcessReservationRaceState::ActiveTerminal
        );
        assert_eq!(
            classify_in_process_reservation_race(Some(Running), Some(Completed), false),
            InProcessReservationRaceState::OwnerlessTerminal
        );
        assert_eq!(
            classify_in_process_reservation_race(Some(Pending), Some(Created), false),
            InProcessReservationRaceState::Diverged
        );
    }

    #[test]
    fn terminal_projection_integrity_uses_the_current_row_not_a_pass_start_status() {
        let current = ryeos_app::projection_health::ThreadProjectionHealthSnapshot {
            status: ryeos_app::projection_health::ThreadProjectionState::Current,
            generation: 1,
            pending_transitions: 0,
            chain_root_id: None,
            operation: None,
            error: None,
        };
        assert!(
            !terminal_projection_integrity_fault("completed", Some("completed"), &current),
            "a current re-read that matches authoritative terminal state must defeat a stale pass-start observation"
        );
        assert!(
            terminal_projection_integrity_fault("completed", Some("running"), &current),
            "a genuine mismatch with no pending repair remains an integrity fault"
        );
        assert!(
            !terminal_projection_integrity_fault("completed", None, &current),
            "an absent row during projection rebuild is repaired rather than treated as contradictory"
        );

        let repairing = ryeos_app::projection_health::ThreadProjectionHealthSnapshot {
            status: ryeos_app::projection_health::ThreadProjectionState::Stale,
            pending_transitions: 1,
            ..current
        };
        assert!(!terminal_projection_integrity_fault(
            "completed",
            Some("running"),
            &repairing
        ));
    }

    fn ctx() -> ResumeContext {
        let project_context = ProjectContext::LocalPath {
            path: PathBuf::from("/tmp/p"),
        };
        let stable_project_identity = Some(
            ryeos_app::launch_metadata::StableProjectIdentity::from_path(
                std::path::Path::new("/tmp/p"),
                "site:a",
            )
            .unwrap(),
        );
        let local_overlay_root = Some(PathBuf::from("/tmp/p"));
        let project_root = PathBuf::from("/tmp/p");
        let project_authority = ryeos_state::objects::ExecutionProjectAuthority::pinned(
            "site:a:/tmp/p".to_string(),
            Some(project_root.clone()),
            "a".repeat(64),
            ryeos_state::objects::PinnedProjectRealization::Cow {
                terminal_publication: ryeos_state::objects::PinnedTerminalPublication::Discard,
            },
            ryeos_state::objects::EnvironmentAuthority::ProjectOverlay {
                project_authority_id: lillux::sha256_hex(b"live-project\0site:a:/tmp/p\0/tmp/p"),
                source_identity: "dotenv:/tmp/p/.env".to_string(),
                include_operator_vault: true,
                recipient_principal: "operator".to_string(),
                recipient_scopes: Vec::new(),
                name_authority: ryeos_state::objects::EnvironmentNameAuthority::DeclaredRequired,
            },
            Vec::new(),
        )
        .unwrap();
        ResumeContext {
            kind: "tool_run".into(),
            item_ref: "ns/foo".into(),
            ref_bindings: std::collections::BTreeMap::new(),
            product_selections: Vec::new(),
            launch_mode: "detached".into(),
            parameters: serde_json::json!({}),
            project_context,
            project_authority,
            lifecycle_authority:
                ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
            stable_project_identity,
            local_overlay_root,
            original_snapshot_hash: Some("a".repeat(64)),
            original_pushed_head_ref: None,
            state_root: None,
            current_site_id: "site:a".into(),
            origin_site_id: "site:a".into(),
            requested_by: principal(),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            effective_caps: Vec::new(),
            parent_delegation_caps: None,
            thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            workspace_input: None,
            evaluator_origin_chain: None,
            executor_ref: None,
            runtime_ref: None,
            live_root_identity: None,
            confined_workspace: None,
        }
    }

    fn live_ctx(root: &std::path::Path) -> ResumeContext {
        let canonical_root = root.canonicalize().unwrap();
        let mut context = ctx();
        context.project_context = ProjectContext::LocalPath {
            path: canonical_root.clone(),
        };
        context.project_authority = ryeos_state::objects::ExecutionProjectAuthority::live(
            canonical_root.clone(),
            format!("local:{}", canonical_root.display()),
            ryeos_state::objects::LiveProjectAccess::ReadWrite,
            ryeos_state::objects::LiveFilesystemConfinement::standard_fixed_parents(),
            ryeos_state::objects::EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        context.stable_project_identity = Some(
            ryeos_app::launch_metadata::StableProjectIdentity::from_path(&canonical_root, "site:a")
                .unwrap(),
        );
        context.local_overlay_root = None;
        context.original_snapshot_hash = None;
        context.live_root_identity =
            ResumeContext::live_root_identity_for_test(&context.project_authority).unwrap();
        context
    }

    #[test]
    fn live_project_recovery_requires_a_real_descriptor_relative_ai_directory() {
        let project = tempfile::tempdir().unwrap();
        let context = live_ctx(project.path());
        assert!(matches!(
            live_project_authority_available(&context),
            Err(LiveProjectAuthorityError::Permanent(_))
        ));

        std::fs::write(
            project.path().join(ryeos_engine::AI_DIR),
            b"not a directory",
        )
        .unwrap();
        assert!(matches!(
            live_project_authority_available(&context),
            Err(LiveProjectAuthorityError::Permanent(_))
        ));
        std::fs::remove_file(project.path().join(ryeos_engine::AI_DIR)).unwrap();

        std::fs::create_dir(project.path().join(ryeos_engine::AI_DIR)).unwrap();
        assert!(live_project_authority_available(&context).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn live_project_recovery_rejects_a_symlinked_ai_directory() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        symlink(elsewhere.path(), project.path().join(ryeos_engine::AI_DIR)).unwrap();
        assert!(matches!(
            live_project_authority_available(&live_ctx(project.path())),
            Err(LiveProjectAuthorityError::Permanent(_))
        ));
    }

    #[test]
    fn missing_live_project_root_is_a_transient_authority_wait() {
        let parent = tempfile::tempdir().unwrap();
        let project = parent.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(project.join(ryeos_engine::AI_DIR)).unwrap();
        let context = live_ctx(&project);
        std::fs::remove_dir_all(&project).unwrap();

        assert!(matches!(
            live_project_authority_available(&context),
            Err(LiveProjectAuthorityError::Transient(_))
        ));
    }

    fn interrupted_freeze_journal() -> ryeos_app::runtime_db::WorkspaceRecord {
        ryeos_app::runtime_db::WorkspaceRecord {
            workspace_id: "W-frozen".into(),
            thread_id: Some("T-frozen".into()),
            launch_owner: Some("prior-generation-owner".into()),
            backend_id: Some("native".into()),
            backend_version: Some("1".into()),
            pinned_root_identities: Some("{}".into()),
            mount_identity: Some("retained-view".into()),
            base_snapshot: "a".repeat(64),
            workspace_output_partition_identity: Some("b".repeat(64)),
            base_output_capture_hash: None,
            frozen_snapshot_hash: None,
            frozen_output_capture_hash: None,
            root_path: "/private/W-frozen".into(),
            state: WorkspaceState::Freezing,
            process_identity: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        }
    }

    #[test]
    fn interrupted_freeze_can_finish_missing_pair_only_for_its_unreplaced_nonterminal_owner() {
        let mut workspace = interrupted_freeze_journal();
        assert!(should_recover_interrupted_freeze(&workspace, true, false).unwrap());
        assert!(!should_recover_interrupted_freeze(&workspace, false, false).unwrap());
        assert!(!should_recover_interrupted_freeze(&workspace, true, true).unwrap());
        workspace.state = WorkspaceState::Active;
        assert!(!should_recover_interrupted_freeze(&workspace, true, false).unwrap());
        workspace.state = WorkspaceState::Freezing;
        workspace.frozen_snapshot_hash = Some("c".repeat(64));
        workspace.frozen_output_capture_hash = Some("d".repeat(64));
        assert!(should_recover_interrupted_freeze(&workspace, true, false).unwrap());
    }

    #[test]
    fn interrupted_freeze_does_not_invent_missing_half_of_a_committed_generation() {
        let mut workspace = interrupted_freeze_journal();
        workspace.frozen_snapshot_hash = Some("c".repeat(64));
        assert!(should_recover_interrupted_freeze(&workspace, true, false).is_err());
        workspace.frozen_snapshot_hash = None;
        workspace.frozen_output_capture_hash = Some("d".repeat(64));
        assert!(should_recover_interrupted_freeze(&workspace, true, false).is_err());
        workspace.workspace_output_partition_identity = None;
        workspace.frozen_output_capture_hash = None;
        assert!(should_recover_interrupted_freeze(&workspace, true, false).unwrap());
    }

    fn thread_detail(
        thread_id: &str,
        status: &str,
        upstream: Option<&str>,
        successor: Option<&str>,
        lm: Option<RuntimeLaunchMetadata>,
    ) -> ThreadDetail {
        ThreadDetail {
            title: None,
            thread_id: thread_id.into(),
            chain_root_id: "C".into(),
            kind: "directive".into(),
            status: status.into(),
            item_ref: "ns/foo".into(),
            executor_ref: "ex".into(),
            launch_mode: "detached".into(),
            current_site_id: "site:a".into(),
            origin_site_id: "site:a".into(),
            upstream_thread_id: upstream.map(Into::into),
            successor_thread_id: successor.map(Into::into),
            requested_by: None,
            project_root: None,
            project_authority: None,
            result_project_snapshot_hash: None,
            result_workspace_output_capture_hash: None,
            lifecycle_authority: None,
            recording_depth: None,
            turn_metrics: None,
            admitted_launch_capsule_hash: None,
            created_at: "t".into(),
            updated_at: "t".into(),
            started_at: None,
            finished_at: None,
            runtime: ryeos_app::state_store::RuntimeInfo {
                pid: None,
                pgid: None,
                process_identity: None,
                process_release_fence: None,
                process_dead_observed_at_ms: None,
                stop_requested_at_ms: None,
                stop_intent: None,
                launch_metadata: lm,
                recovery_wait: None,
                process_quarantine: None,
            },
        }
    }

    fn native_resume_lm() -> RuntimeLaunchMetadata {
        RuntimeLaunchMetadata {
            native_resume: Some(NativeResumeSpec {
                checkpoint_interval_secs: 30,
                max_auto_resume_attempts: 1,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn daemon_owned_non_execution_thread_is_not_process_reconciled() {
        let mut seat = thread_detail("seat", "running", None, None, None);
        seat.kind = "seat_session".into();
        let non_execution = ryeos_app::kind_profiles::ThreadKindProfile {
            root_executable: false,
            supports_interrupt: false,
            supports_continuation: false,
            supports_operator_followup: false,
            acts_from_item: false,
            retirement_fence: false,
            listing: Default::default(),
        };
        assert!(is_daemon_owned_non_execution_thread(
            &seat,
            Some(&non_execution)
        ));

        // Any launch metadata moves the row back under process recovery. This
        // fails closed if a supposedly daemon-owned kind ever starts carrying
        // executable lifecycle state.
        seat.runtime.launch_metadata = Some(RuntimeLaunchMetadata::default());
        assert!(!is_daemon_owned_non_execution_thread(
            &seat,
            Some(&non_execution)
        ));

        let executable = ryeos_app::kind_profiles::ThreadKindProfile {
            root_executable: true,
            ..non_execution
        };
        seat.runtime.launch_metadata = None;
        assert!(!is_daemon_owned_non_execution_thread(
            &seat,
            Some(&executable)
        ));
    }

    #[test]
    fn continuation_shape_matches_created_upstream_with_resume_context() {
        let lm = RuntimeLaunchMetadata::default().with_resume_context(ctx());
        let t = thread_detail("S", "created", Some("SRC"), None, Some(lm));
        assert!(continuation_shape(&t));
    }

    #[test]
    fn continuation_shape_rejects_running_or_missing_pieces() {
        let lm = || RuntimeLaunchMetadata::default().with_resume_context(ctx());
        // Already launched (running) — not a stranded `created` successor.
        assert!(!continuation_shape(&thread_detail(
            "S",
            "running",
            Some("SRC"),
            None,
            Some(lm())
        )));
        // No upstream link — a fresh root, not a continuation.
        assert!(!continuation_shape(&thread_detail(
            "S",
            "created",
            None,
            None,
            Some(lm())
        )));
        // No captured ResumeContext — not launchable as a continuation.
        assert!(!continuation_shape(&thread_detail(
            "S",
            "created",
            Some("SRC"),
            None,
            Some(RuntimeLaunchMetadata::default())
        )));
    }

    #[test]
    fn continuation_shape_matches_native_resume_successor() {
        // Lineage wins over checkpoint resume: a `created` successor that links
        // upstream and carries a ResumeContext IS a continuation even when its
        // runtime declares native_resume (the graph case). A new successor must be
        // launched as a continuation, not checkpoint-resumed as the same thread.
        let nr = native_resume_lm().with_resume_context(ctx());
        assert!(continuation_shape(&thread_detail(
            "S",
            "created",
            Some("SRC"),
            None,
            Some(nr)
        )));
        // But a RUNNING native_resume thread stays out — the `created` gate hands
        // crashed same-threads to the decide_resume (checkpoint) path.
        let nr_running = native_resume_lm().with_resume_context(ctx());
        assert!(!continuation_shape(&thread_detail(
            "S",
            "running",
            Some("SRC"),
            None,
            Some(nr_running)
        )));
    }

    #[test]
    fn continuation_shape_rejects_fresh_native_resume_root_with_context() {
        // Native-resume launches now capture a ResumeContext even on a FRESH root
        // (so a follow-resume successor can copy the parent's launch identity). A
        // fresh root has no upstream, so it must NOT be misclassified as a
        // continuation successor — it is checkpoint-resumed as the same thread.
        let nr = native_resume_lm().with_resume_context(ctx());
        assert!(!continuation_shape(&thread_detail(
            "R",
            "created",
            None,
            None,
            Some(nr)
        )));
    }

    #[test]
    fn is_machine_successor_true_when_source_continued_and_points_back() {
        let succ = thread_detail("S", "created", Some("SRC"), None, None);
        let src = thread_detail("SRC", "continued", None, Some("S"), None);
        assert!(is_machine_successor(&succ, &src));
    }

    #[test]
    fn is_machine_successor_false_for_operator_followup() {
        // An operator follow-up PRESERVES its source's completed/failed status, so
        // a same-shaped stranded operator successor is NOT a machine continuation
        // and must not be relaunched with suppressed stimulus.
        let succ = thread_detail("S", "created", Some("SRC"), None, None);
        let completed_src = thread_detail("SRC", "completed", None, Some("S"), None);
        assert!(!is_machine_successor(&succ, &completed_src));
        let failed_src = thread_detail("SRC", "failed", None, Some("S"), None);
        assert!(!is_machine_successor(&succ, &failed_src));
    }

    #[test]
    fn is_machine_successor_false_when_source_points_elsewhere() {
        // A `continued` source that links to a DIFFERENT successor is not proof
        // for this one (stale/mismatched lineage).
        let succ = thread_detail("S", "created", Some("SRC"), None, None);
        let src = thread_detail("SRC", "continued", None, Some("OTHER"), None);
        assert!(!is_machine_successor(&succ, &src));
    }

    #[test]
    fn is_operator_successor_true_for_terminal_source_pointing_back() {
        // An operator follow-up PRESERVES its source's completed/failed status.
        let succ = thread_detail("S", "created", Some("SRC"), None, None);
        for status in ["completed", "failed"] {
            let src = thread_detail("SRC", status, None, Some("S"), None);
            assert!(is_operator_successor(&succ, &src), "source {status}");
        }
        // Points at a different successor → not proof for this one.
        let other = thread_detail("SRC", "completed", None, Some("OTHER"), None);
        assert!(!is_operator_successor(&succ, &other));
    }

    #[test]
    fn machine_and_operator_classification_are_mutually_exclusive() {
        // The two recovery paths key off the SOURCE status: `continued` ⇒ machine,
        // `completed`/`failed` ⇒ operator. A given source can only be one.
        let succ = thread_detail("S", "created", Some("SRC"), None, None);
        let continued = thread_detail("SRC", "continued", None, Some("S"), None);
        assert!(is_machine_successor(&succ, &continued));
        assert!(!is_operator_successor(&succ, &continued));
        let completed = thread_detail("SRC", "completed", None, Some("S"), None);
        assert!(is_operator_successor(&succ, &completed));
        assert!(!is_machine_successor(&succ, &completed));
    }

    #[test]
    fn no_metadata_finalizes() {
        assert_eq!(
            decide_resume(None, 0, None, 0),
            ResumeDecision::NoResumePolicy
        );
    }

    #[test]
    fn no_native_resume_finalizes() {
        let m = RuntimeLaunchMetadata::default();
        assert_eq!(
            decide_resume(Some(&m), 0, None, 0),
            ResumeDecision::NoResumePolicy
        );
    }

    #[test]
    fn missing_resume_context_distinct_variant() {
        let m = RuntimeLaunchMetadata {
            native_resume: Some(NativeResumeSpec {
                checkpoint_interval_secs: 30,
                max_auto_resume_attempts: 1,
            }),
            ..Default::default()
        };
        assert_eq!(
            decide_resume(Some(&m), 0, None, 0),
            ResumeDecision::MissingResumeContext
        );
    }

    #[test]
    fn within_budget_resumes() {
        let m = RuntimeLaunchMetadata {
            native_resume: Some(NativeResumeSpec {
                checkpoint_interval_secs: 30,
                max_auto_resume_attempts: 3,
            }),
            resume_context: Some(ctx()),
            ..Default::default()
        };
        assert_eq!(
            decide_resume(Some(&m), 0, None, 0),
            ResumeDecision::Resume {
                next_attempt: 1,
                max: 3
            }
        );
        assert_eq!(
            decide_resume(Some(&m), 2, None, 0),
            ResumeDecision::Resume {
                next_attempt: 3,
                max: 3
            }
        );
    }

    #[test]
    fn a_deadline_stop_keeps_a_frozen_advance_head_generation() {
        let generation = ryeos_state::objects::WorkspaceGenerationPair {
            snapshot_hash: "a".repeat(64),
            output_capture_hash: None,
        };
        assert_eq!(
            plan_deadline_settlement(Some((
                "head_advance_interrupted",
                serde_json::json!({}),
                generation.clone()
            ))),
            DeadlineSettlement::RetainGeneration(generation)
        );
        assert_eq!(plan_deadline_settlement(None), DeadlineSettlement::Plain);
    }

    #[test]
    fn a_resume_with_less_than_the_sealed_reserve_left_is_a_deadline_stop() {
        let m = RuntimeLaunchMetadata {
            native_resume: Some(NativeResumeSpec {
                checkpoint_interval_secs: 30,
                max_auto_resume_attempts: 3,
            }),
            resume_context: Some(ctx()),
            deadline_reserve_ms: Some(20_000),
            ..Default::default()
        };
        // 19.345 s left of a 20 s reserve: no runtime can settle in that time.
        assert_eq!(
            decide_resume(Some(&m), 0, Some(100_000), 80_655),
            ResumeDecision::DeadlineReached { end_at_ms: 100_000 }
        );
        // Exactly the reserve left, or more, resumes.
        assert_eq!(
            decide_resume(Some(&m), 0, Some(100_000), 80_000),
            ResumeDecision::Resume {
                next_attempt: 1,
                max: 3
            }
        );
        // A thread that never sealed a reserve keeps the plain rule.
        let unsealed = RuntimeLaunchMetadata {
            deadline_reserve_ms: None,
            ..m.clone()
        };
        assert_eq!(
            decide_resume(Some(&unsealed), 0, Some(100_000), 99_999),
            ResumeDecision::Resume {
                next_attempt: 1,
                max: 3
            }
        );
    }

    #[test]
    fn a_passed_deadline_beats_resume_and_an_open_one_does_not() {
        let m = RuntimeLaunchMetadata {
            native_resume: Some(NativeResumeSpec {
                checkpoint_interval_secs: 30,
                max_auto_resume_attempts: 3,
            }),
            resume_context: Some(ctx()),
            ..Default::default()
        };
        assert_eq!(
            decide_resume(Some(&m), 0, Some(1_000), 1_000),
            ResumeDecision::DeadlineReached { end_at_ms: 1_000 }
        );
        assert_eq!(
            decide_resume(Some(&m), 0, Some(1_000), 999),
            ResumeDecision::Resume {
                next_attempt: 1,
                max: 3
            }
        );
        // A thread that cannot resume is finalized as before, deadline or not.
        let plain = RuntimeLaunchMetadata::default();
        assert_eq!(
            decide_resume(Some(&plain), 0, Some(1_000), 2_000),
            ResumeDecision::NoResumePolicy
        );
    }

    #[test]
    fn over_budget_exhausts() {
        let m = RuntimeLaunchMetadata {
            native_resume: Some(NativeResumeSpec {
                checkpoint_interval_secs: 30,
                max_auto_resume_attempts: 2,
            }),
            resume_context: Some(ctx()),
            ..Default::default()
        };
        assert_eq!(
            decide_resume(Some(&m), 2, None, 0),
            ResumeDecision::Exhausted {
                attempts: 2,
                max: 2
            }
        );
        assert_eq!(
            decide_resume(Some(&m), 5, None, 0),
            ResumeDecision::Exhausted {
                attempts: 5,
                max: 2
            }
        );
    }

    fn stale_test_waiter(updated_at_ms: i64) -> ryeos_app::runtime_db::FollowWaiter {
        ryeos_app::runtime_db::FollowWaiter {
            follow_key: "P/gr/n/1".into(),
            parent_thread_id: "P".into(),
            parent_chain_root_id: "C".into(),
            parent_successor_thread_id: None,
            follow_node: "n".into(),
            graph_run_id: "gr".into(),
            step_count: 1,
            frontier_id: None,
            fanout: false,
            expected_children: 1,
            child_project_authority: None,
            children: Vec::new(),
            phase: ryeos_app::runtime_db::follow_phase::WAITING.into(),
            created_at_ms: 0,
            updated_at_ms,
        }
    }

    #[test]
    fn follow_waiter_staleness_is_age_based() {
        let now = 100 * FOLLOW_WAITER_STALE_MS;
        // Fresh (updated moments ago) is never stale.
        assert!(!follow_waiter_is_stale(&stale_test_waiter(now - 1), now));
        // Exactly at the window and beyond is stale.
        assert!(follow_waiter_is_stale(
            &stale_test_waiter(now - FOLLOW_WAITER_STALE_MS),
            now
        ));
        assert!(follow_waiter_is_stale(&stale_test_waiter(0), now));
        // A clock skew (future update) is not stale — saturating avoids underflow.
        assert!(!follow_waiter_is_stale(
            &stale_test_waiter(now + 5_000),
            now
        ));
    }
}
