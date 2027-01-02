//! Unified execution runner.
//!
//! Both `/execute` and inbound webhooks use this to run the full
//! execution lifecycle: CAS context → snapshot → spawn →
//! fold-back → finalize → cleanup.
//!
//! The `ExecutionGuard` struct tracks transient state (temp dir,
//! thread row and any protocol-requested callback/thread-auth tokens) and exposes
//! `cleanup()` / `fail_thread()` for callers to invoke on their
//! return paths. Its Drop fallback always revokes transient authority
//! and either conditionally finalizes a never-launched row or durably
//! tombstones, exact-kills, and settles an advanced wait-owned execution tree.
//! Shutdown gate closure transfers that cleanup to the coordinator. The
//! detached background path
//! additionally installs `CbTokenGuard` and `TatTokenGuard` inside
//! the spawned task so background-task panic, error, and success exits
//! all revoke the per-thread tokens.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use tokio::task;

use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::contracts::{ExecutionCompletion, ProjectContext};
use ryeos_engine::protocol_vocabulary::{
    CallbackChannel, EnvInjectionSource, produce_optional_env_value,
};
use ryeos_engine::subprocess_spec::SubprocessBuildRequest;

use ryeos_app::callback_token::launch_token_ttl;
use ryeos_app::callback_token::{
    AdmittedRemoteConsumerGrant, AdmittedScopedProducerGrant, effective_bundle_id_for_request,
};
use ryeos_app::env_contract::{EnvBinding, EnvSourceDetail};
use ryeos_app::execution_provenance::ExecutionProvenance;
use ryeos_app::launch_metadata::ResumeContext;
use ryeos_app::runtime_db::WorkspaceState;
use ryeos_app::state::AppState;
use ryeos_app::state_store::{
    StopIfAdmissionOpenOutcome, StopIntent, ThreadDetail, is_terminal_status,
};
use ryeos_app::temp_dir_guard::TempDirGuard;
use ryeos_app::thread_lifecycle::{
    self, ResolvedExecutionRequest, SealedRootExecutionRequest, ThreadFinalizeParams,
};

use super::admitted_callback_authority::{
    admitted_qualification_root, admitted_remote_consumer_grant,
};
use super::launch::RecoveryLaunchOutcome;
use super::launch_claim::{ThreadLaunchClaim, ThreadLaunchClaimOutcome};
use super::process_attachment::{
    AttachOptions, AuthorizedLaunch, HeldLaunch, LaunchFailure, LaunchOwnerCoordinate, LaunchStage,
    ReleasedLaunch,
};

#[cfg(all(test, target_os = "linux"))]
mod detached_input_checkout_tests;
pub(crate) mod discarded_writes;
mod external_direct;

// ── Resume-specific error type ────────────────────────────────────

/// Typed error for the resume path (`run_existing_detached`).
///
/// Each variant maps to a distinct `outcome_code` via `guard.fail_thread()`.
/// Resume preflight uses structured payloads for operator-fixable failures
/// such as missing required secrets so downstream consumers can extract
/// `env_var`, source attribution, and remediation without string parsing.
#[derive(Debug, thiserror::Error)]
pub enum ResumeError {
    #[error("cas context failed: {0}")]
    CasContext(#[source] anyhow::Error),
    #[error("vault read failed: {0}")]
    VaultRead(#[source] anyhow::Error),
    #[error("preflight failed: {0}")]
    Preflight(#[from] crate::execution::launch::MaterializationError),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// All inputs needed to run an execution.
pub struct ExecutionParams {
    pub resolved: ResolvedExecutionRequest,
    pub acting_principal: String,
    /// Exact ingress-authenticated handler authority, if the execution entered
    /// through such a boundary. This is invocation authority, not program
    /// identity, and remains absent for node-internal launches.
    pub handler_context: Option<ryeos_app::handler_context::HandlerContext>,
    pub parameters: Value,
    /// Caller-supplied thread id. When `Some(id)`, the new thread row
    /// uses that id (so an external subscriber registered against `id`
    /// receives every lifecycle event from `thread_started` onward).
    /// When `None`, a fresh id is minted via the lifecycle service.
    /// Mirrors the same field on `dispatch::DispatchRequest` and
    /// `execution::launch::build_and_launch`'s native runtime path.
    pub pre_minted_thread_id: Option<String>,
    /// Thread facets committed with a fresh root thread as its first events.
    pub initial_facets: std::collections::BTreeMap<String, String>,
    /// V5.5 P2: composed capability set the daemon will enforce on
    /// every callback dispatch the spawned subprocess attempts. The
    /// caller MUST supply this explicitly — empty `Vec` means deny-all
    /// (the trust-boundary default).
    pub effective_caps: Vec<String>,
    /// Required provenance for this execution. Drives engine,
    /// effective path, snapshot lifecycle gates, and callback minting.
    pub provenance: ExecutionProvenance,
    pub lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority,
    /// Captured runtime ref (`runtime:<name>`) the thread launched under, so the
    /// resume path resolves the SAME runtime by-ref rather than the kind's
    /// current default. `None` for fresh launches and non-runtime-registry kinds.
    pub runtime_ref: Option<String>,
    /// Validated callback parent, carried out-of-band from action params. Direct
    /// tool subprocesses use it to persist operational lineage before spawn so
    /// parent stop/kill cascades cannot miss them.
    pub parent_thread_id: Option<String>,
    /// The parent's callback declared this child a hook's own dispatch: it is
    /// linked to its parent and no lineage event is authored for it.
    pub parent_hook_owned: bool,
    /// Kind-neutral durable-effect authority selected and bounded before this
    /// exact terminal launch was prepared.
    pub effect_authority: Option<ryeos_effect_contract::PreparedEffectDispatchAuthority>,
    /// Fresh direct-program evidence captured before capability projection,
    /// vault access, executor compilation, or callback credential minting.
    pub(crate) finalized_direct: Option<FinalizedDirectAdmission>,
    /// The operator grant admitted at launch for a root that declared host
    /// authority, after launch trust. `None` for every confined launch and
    /// for every reconstructed or recovered launch: a host-direct run is never
    /// rebuilt from durable state, so its plan refuses without this.
    pub host_access: Option<ryeos_app::host_access::AdmittedHostAccess>,
    /// The end of the calling runtime's run, from the daemon's sealed deadline
    /// records, for a tool dispatched by a runtime under a run deadline. The
    /// tool's process timeout never outlasts it. `None` outside a deadlined
    /// callback dispatch.
    pub deadline_end_at_ms: Option<i64>,
    /// Bound on the workload authority of every tool call made from this
    /// launch's thread tree. A callback-dispatched tool carries its parent's
    /// ceiling; only a launch with no parent execution context is unbounded.
    pub thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling,
    /// Chain this launch originated from, sealed into its launch identity: the
    /// stamp of the execution that launched it (a callback parent's context or
    /// the service call that made the launch), `None` for a person's root
    /// launch, and the sealed value for a launch rebuilt from its identity.
    pub evaluator_origin_chain: Option<String>,
}

/// Bound a callback-dispatched tool's process timeout by its caller's hard
/// stop, from the daemon's sealed deadline records. Refuses a launch whose
/// hard stop is already reached. Returns whether the bound is now the
/// effective limit.
fn bound_tool_timeout_at_deadline(
    prepared_plan: &mut ryeos_app::thread_lifecycle::PreparedItemPlan,
    deadline_end_at_ms: Option<i64>,
) -> Result<bool> {
    prepared_plan.bound_timeout_at_deadline(deadline_end_at_ms, lillux::time::timestamp_millis())
}

/// A tool killed by its own bound was cut at the caller's deadline, not by its
/// own timeout. Record it as an interrupted call whose outcome is unknown: the
/// process was stopped mid-run, so side effects may have partially happened.
/// It is never a success and never retried automatically.
fn record_deadline_cut(completion: &mut ExecutionCompletion, cut_at_deadline: bool) {
    if !cut_at_deadline || completion.outcome_code.as_deref() != Some("timeout") {
        return;
    }
    completion.outcome_code = Some(ryeos_app::run_deadline::TOOL_INTERRUPTED_OUTCOME.to_owned());
    completion.result = None;
    let mut error = serde_json::json!({
        "code": ryeos_app::run_deadline::TOOL_INTERRUPTED_OUTCOME,
        "outcome": "unknown",
        "retryable": false,
        "message": "the tool was stopped at the run deadline while it was running; \
                    its outcome is unknown and side effects may have partially happened",
    });
    if let (Some(existing), Some(target)) = (completion.error.take(), error.as_object_mut())
        && let Some(existing) = existing.as_object()
    {
        for key in ["stdout", "stderr"] {
            if let Some(value) = existing.get(key) {
                target.insert(key.to_owned(), value.clone());
            }
        }
    }
    completion.error = Some(error);
}

/// A tool stopped by a timeout while the daemon was still writing a project
/// snapshot for it: the write is not cut by the stop, so say where its outcome
/// will be readable. A tool that ended any other way is left as it is.
fn record_snapshot_in_progress(completion: &mut ExecutionCompletion, snapshot_write_running: bool) {
    let stopped = matches!(
        completion.outcome_code.as_deref(),
        Some("timeout") | Some(ryeos_app::run_deadline::TOOL_INTERRUPTED_OUTCOME)
    );
    if !snapshot_write_running || !stopped {
        return;
    }
    let mut marker = serde_json::json!({});
    ryeos_app::run_deadline::mark_snapshot_in_progress(&mut marker);
    let mut error = match completion.error.take() {
        Some(error) if error.is_object() => error,
        Some(other) => serde_json::json!({ "message": other }),
        None => serde_json::json!({}),
    };
    error["snapshot_in_progress"] = marker["snapshot_in_progress"].clone();
    completion.error = Some(error);
}

/// Tracks execution state for explicit cleanup, with a conservative Drop net.
///
/// Callers still invoke `cleanup()` (success/normal-error returns) or
/// `fail_thread()` (pre-spawn errors) so failures can be reported at their
/// source. Drop covers panic/cancellation: it revokes tokens and releases the
/// temp-dir lifeline, then durably stops, exact-kills, and settles the owned
/// wait-owned execution tree. A closed shutdown gate transfers that work to the
/// shutdown coordinator; detached handoff explicitly disarms this guard.
pub(super) struct ExecutionGuard {
    state: AppState,
    thread_id: Option<String>,
    /// Owned project workspace used for journal/foldback authority.
    temp_dir: Option<Arc<TempDirGuard>>,
    /// Optional disposable process-input workspace. This is deliberately
    /// separate from `temp_dir`: candidate integration executes from a private
    /// copy while daemon authoring and terminal capture retain the owned COW.
    process_input_dir: Option<Arc<TempDirGuard>>,
    thread_finalized: bool,
    callback_token: Option<String>,
    thread_auth_token: Option<String>,
    launch_owner: Option<String>,
}

/// Every minted credential is owned immediately, before any later fallible
/// input/context conversion. Successful env construction transfers custody.
struct ProtocolCredentialMintGuard<'a> {
    state: &'a AppState,
    callback: Option<String>,
    thread_auth: Option<String>,
}

impl Drop for ProtocolCredentialMintGuard<'_> {
    fn drop(&mut self) {
        if let Some(token) = self.callback.take() {
            self.state.callback_tokens.invalidate(&token);
        }
        if let Some(token) = self.thread_auth.take() {
            self.state.thread_auth.invalidate(&token);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecutionCleanupOutcome {
    AlreadyFinalized,
    Finalized,
    AlreadyTerminal,
    DurableStopSettled,
    PreservedForShutdown,
    Failed,
}

impl ExecutionCleanupOutcome {
    fn disarms_guard(self) -> bool {
        !matches!(self, Self::Failed)
    }
}

#[derive(Debug)]
struct ExecutionCleanupFailure {
    operation: &'static str,
    operation_error: anyhow::Error,
    cleanup: Result<ExecutionCleanupOutcome>,
}

impl ExecutionCleanupFailure {
    fn cleanup_disarms_guard(&self) -> bool {
        self.cleanup
            .as_ref()
            .is_ok_and(|outcome| outcome.disarms_guard())
    }
}

impl std::fmt::Display for ExecutionCleanupFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} failed: {}",
            self.operation, self.operation_error
        )?;
        match &self.cleanup {
            Ok(outcome) => write!(formatter, "; cleanup outcome: {outcome:?}"),
            Err(error) => write!(formatter, "; terminal cleanup also failed: {error:#}"),
        }
    }
}

impl std::error::Error for ExecutionCleanupFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.operation_error.as_ref())
    }
}

impl ExecutionGuard {
    fn new(state: AppState) -> Self {
        Self {
            state,
            thread_id: None,
            temp_dir: None,
            process_input_dir: None,
            thread_finalized: false,
            callback_token: None,
            thread_auth_token: None,
            launch_owner: None,
        }
    }

    /// Mark thread as tracked by this guard.
    fn track_thread(&mut self, thread_id: &str) {
        self.thread_id = Some(thread_id.to_string());
    }

    fn track_launch_owner(&mut self, launch_owner: String) {
        self.launch_owner = Some(launch_owner);
    }

    /// Mark temp dir for cleanup. The Arc is cloned; the dir is removed
    /// when the last Arc holder drops.
    fn track_temp_dir(&mut self, guard: Arc<TempDirGuard>) {
        self.temp_dir = Some(guard);
    }

    fn track_process_input_dir(&mut self, guard: Arc<TempDirGuard>) {
        self.process_input_dir = Some(guard);
    }

    fn process_workspace_lifeline(&self) -> Option<Arc<TempDirGuard>> {
        self.process_input_dir
            .clone()
            .or_else(|| self.temp_dir.clone())
    }

    /// Track a callback token for revocation on cleanup.
    fn track_callback_token(&mut self, token: String) {
        self.callback_token = Some(token);
    }

    /// Track a protocol-requested thread-auth token for revocation on cleanup.
    /// The detached background task acquires a `TatTokenGuard` so revocation is
    /// symmetric with an optional callback token.
    fn track_thread_auth_token(&mut self, token: String) {
        self.thread_auth_token = Some(token);
    }

    /// Fail the tracked thread if it hasn't been finalized yet.
    /// Also revokes the callback and thread-auth tokens.
    fn fail_thread(&mut self, outcome_code: &str) -> ExecutionCleanupOutcome {
        self.fail_thread_with_error(outcome_code, json!({ "code": outcome_code }))
    }

    /// An explicit preparation error path, never an unconditional Drop hook.
    /// Call only before scheduling a spawn: once handed to a blocking task,
    /// cancellation or a generic error cannot prove absence of process contact.
    fn fail_before_spawn(&mut self, error: anyhow::Error) -> anyhow::Error {
        let code = super::launch_refusal::LaunchPreparationRefusal::retained_code(&error);
        self.fail_before_spawn_as(code, error)
    }

    /// [`Self::fail_before_spawn`] for an error already projected into the
    /// launch response, whose retained `code` was chosen from the original
    /// error chain before projection.
    fn fail_before_spawn_as(&mut self, code: &'static str, error: anyhow::Error) -> anyhow::Error {
        let cleanup = match (&self.thread_id, &self.launch_owner) {
            (Some(thread_id), Some(owner)) => {
                fail_settled_unattached_thread(&self.state, thread_id, code, owner)
            }
            _ => Err(anyhow::anyhow!(
                "preparation cleanup lacks exact launch ownership"
            )),
        };
        match cleanup {
            Ok(outcome) => {
                if outcome.disarms_guard() {
                    self.mark_finalized();
                }
                self.cleanup();
                error
            }
            Err(cleanup) => error.context(format!("precontact settlement failed: {cleanup:#}")),
        }
    }

    /// Like [`fail_thread`] but with a custom error JSON body.
    fn fail_thread_with_error(
        &mut self,
        outcome_code: &str,
        error: serde_json::Value,
    ) -> ExecutionCleanupOutcome {
        self.fail_thread_with_error_retaining(outcome_code, error, None)
    }

    /// [`Self::fail_thread_with_error`] whose failed terminal also commits a
    /// retained (unpublished) result generation, keeping it reachable from
    /// thread history after the workspace journal closes.
    fn fail_thread_with_error_retaining(
        &mut self,
        outcome_code: &str,
        error: serde_json::Value,
        result_generation: Option<&ryeos_state::objects::WorkspaceGenerationPair>,
    ) -> ExecutionCleanupOutcome {
        self.revoke_callback_token();
        self.revoke_thread_auth_token();
        if self.thread_finalized {
            return ExecutionCleanupOutcome::AlreadyFinalized;
        }
        if let Some(ref tid) = self.thread_id {
            match super::process_attachment::finalize_requested_stop_if_present(&self.state, tid) {
                Ok(true) => {
                    self.thread_finalized = true;
                    return ExecutionCleanupOutcome::DurableStopSettled;
                }
                Ok(false) => {}
                Err(settle_error) => {
                    tracing::error!(
                        thread_id = %tid,
                        error = %settle_error,
                        "failed to settle durable stop while failing execution"
                    );
                    return ExecutionCleanupOutcome::Failed;
                }
            }
            if !self
                .state
                .state_store
                .process_attachment_admission_is_open()
            {
                if let Err(reset_error) = self.state.state_store.reset_resume_attempts(tid) {
                    tracing::error!(
                        thread_id = %tid,
                        error = %reset_error,
                        "failed to re-arm preserved execution during shutdown"
                    );
                    return ExecutionCleanupOutcome::Failed;
                }
                // `thread_finalized` also disarms Drop. Shutdown deliberately
                // preserves this nonterminal row for coordinator ownership.
                self.thread_finalized = true;
                return ExecutionCleanupOutcome::PreservedForShutdown;
            }
            let params = ThreadFinalizeParams {
                thread_id: tid.clone(),
                status: "failed".to_string(),
                outcome_code: Some(outcome_code.to_string()),
                result: None,
                error: Some(error),
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            };
            let finalize = match (self.launch_owner.as_deref(), result_generation) {
                (Some(owner), Some(generation)) => self
                    .state
                    .threads
                    .finalize_thread_owned_retaining_generation(&params, owner, generation),
                (Some(owner), None) => self.state.threads.finalize_thread_owned(&params, owner),
                (None, _) => self.state.threads.finalize_thread(&params),
            };
            match finalize {
                Ok(_) => {
                    self.thread_finalized = true;
                    return ExecutionCleanupOutcome::Finalized;
                }
                Err(finalize_error) => {
                    match self.state.threads.get_thread(tid) {
                        Ok(Some(thread))
                            if ryeos_app::state_store::is_terminal_status(&thread.status) =>
                        {
                            self.thread_finalized = true;
                            return ExecutionCleanupOutcome::AlreadyTerminal;
                        }
                        Ok(_) => {}
                        Err(read_error) => tracing::error!(
                            thread_id = %tid,
                            error = %read_error,
                            "failed to verify lifecycle after terminal cleanup error"
                        ),
                    }
                    tracing::error!(
                        thread_id = %tid,
                        error = %finalize_error,
                        "failed to persist execution terminal cleanup"
                    );
                    return ExecutionCleanupOutcome::Failed;
                }
            }
        }
        ExecutionCleanupOutcome::Failed
    }

    /// Mark thread as finalized (by external code).
    fn mark_finalized(&mut self) {
        self.thread_finalized = true;
    }

    /// Revoke the callback token if one was tracked.
    fn revoke_callback_token(&mut self) {
        if let Some(token) = self.callback_token.take() {
            self.state.callback_tokens.invalidate(&token);
            if let Some(ref tid) = self.thread_id {
                self.state.callback_tokens.invalidate_for_thread(tid);
            }
        }
    }

    /// Revoke the thread-auth token if one was tracked. Symmetric to
    /// `revoke_callback_token` so resume/retry rotation that mints a
    /// fresh `tat-` token also kills the previous one server-side
    /// instead of leaving it dangling in `ThreadAuthStore`.
    fn revoke_thread_auth_token(&mut self) {
        if let Some(token) = self.thread_auth_token.take() {
            self.state.thread_auth.invalidate(&token);
            if let Some(ref tid) = self.thread_id {
                self.state.thread_auth.invalidate_for_thread(tid);
            }
        }
    }

    /// Perform all cleanup: drop the temp dir Arc (removes dir when
    /// last holder drops) and revoke tokens.
    fn cleanup(&mut self) {
        self.revoke_callback_token();
        self.revoke_thread_auth_token();
        self.process_input_dir = None;
        if let Some(thread_id) = self.thread_id.as_deref()
            && let Err(error) =
                close_aborted_owned_workspace(&self.state, self.temp_dir.as_ref(), thread_id)
        {
            tracing::warn!(thread_id, %error, "cleanup retains unresolved workspace journal");
        }
        self.temp_dir = None;
    }

    /// Consume into parts for moving into tokio::spawn.
    fn into_detached_parts(mut self) -> ExecutionGuardParts {
        // Ownership moves to the detached task and its token Drop guards. Disarm
        // this guard's lifecycle fallback before `self` drops at function exit;
        // otherwise it could race the background launcher and conditionally
        // fail the row before that task claims/attaches it.
        self.thread_finalized = true;
        self.thread_id = None;
        ExecutionGuardParts {
            state: self.state.clone(),
            temp_dir: self.temp_dir.take(),
            process_input_dir: self.process_input_dir.take(),
            callback_token: self.callback_token.take(),
            thread_auth_token: self.thread_auth_token.take(),
        }
    }
}

impl Drop for ExecutionGuard {
    fn drop(&mut self) {
        // Revoke callback authority immediately, but retain the workspace
        // lifeline until the owned process tree has stopped. A waited runtime
        // may still have its cwd inside that directory while cancellation is
        // synchronously killing/reaping it.
        self.revoke_callback_token();
        self.revoke_thread_auth_token();
        if self.thread_finalized {
            // Terminal history alone does not close the retained live view.
            // Use the same original-owner cleanup, including its shutdown and
            // unsettled-member refusals, before dropping the last lifeline.
            self.cleanup();
            return;
        }
        let Some(thread_id) = self.thread_id.clone() else {
            self.process_input_dir = None;
            self.temp_dir = None;
            return;
        };

        match stop_owner_dropped_execution_tree(&self.state, &thread_id) {
            Ok(OwnerDropStopOutcome::Settled) => {
                self.thread_finalized = true;
                if let Err(error) =
                    close_aborted_owned_workspace(&self.state, self.temp_dir.as_ref(), &thread_id)
                {
                    tracing::error!(thread_id, %error, "owner-drop preserved unresolved original workspace");
                }
            }
            Ok(OwnerDropStopOutcome::PreservedForShutdown) => tracing::info!(
                thread_id,
                "execution guard drop preserved row for shutdown coordinator"
            ),
            Err(error) => tracing::error!(
                thread_id,
                error = %error,
                "execution guard drop could not fully stop and settle owned execution tree"
            ),
        }
        self.process_input_dir = None;
        self.temp_dir = None;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerDropStopOutcome {
    Settled,
    PreservedForShutdown,
}

/// Cancellation/panic fallback for a waiting request owner.
///
/// Tombstoning under the admission gate closes the pre-attach race. For an
/// attached identity, the exact process group is synchronously hard-killed and
/// compare-cleared before the durable Kill is finalized. Descendants receive
/// the same treatment so dropping a parent request cannot leave callback-spawned
/// work alive. Shutdown gate closure wins atomically and leaves all remaining
/// work to the coordinator.
pub(crate) fn stop_owner_dropped_execution_tree(
    state: &AppState,
    root_thread_id: &str,
) -> Result<OwnerDropStopOutcome> {
    if !state.state_store.process_attachment_admission_is_open() {
        return Ok(OwnerDropStopOutcome::PreservedForShutdown);
    }
    // Fence new hosted mutations and wait for every pre-existing root-chain
    // lease to settle before terminalization. This is a pushed ownership
    // barrier, not a SQLite polling loop.
    let mut root_terminalization = ryeos_app::hosted_operation::begin_hosted_root_terminalization(
        &state.state_store,
        root_thread_id,
    )?;
    // These are independent ownership domains. A projection/cleanup error in
    // the subordinate session must never prevent the root process tree from
    // being stopped. Preserve both errors and report them only after the root
    // stop has been attempted.
    let mut failures = Vec::new();
    let mut scan_descendants = true;
    match stop_owner_dropped_thread(state, root_thread_id) {
        Err(error) => failures.push(format!("root {root_thread_id}: {error:#}")),
        Ok(OwnerDropThreadOutcome::AlreadyTerminal) => {
            // A terminal root no longer belongs to the request task. In
            // particular, `continued` means the follow callback has already
            // committed ownership to its child/successor chain. The terminal
            // event can reach an SSE client before that callback finishes its
            // spawn handoffs; cancelling descendants here would turn a normal
            // stream close into a durable chain kill.
            scan_descendants = false;
        }
        Ok(OwnerDropThreadOutcome::PreservedForShutdown) => {
            return Ok(OwnerDropStopOutcome::PreservedForShutdown);
        }
        Ok(OwnerDropThreadOutcome::Settled) => {}
    }

    const MAX_DESCENDANT_FIXED_POINT_PASSES: usize = 16;
    let mut seen = BTreeSet::from([root_thread_id.to_string()]);
    let mut reached_fixed_point = !scan_descendants;
    for _ in 0..MAX_DESCENDANT_FIXED_POINT_PASSES {
        if !scan_descendants {
            break;
        }
        let descendants = match state.state_store.descendant_thread_ids(root_thread_id) {
            Ok(descendants) => descendants,
            Err(error) => {
                failures.push(format!("enumerate descendants: {error:#}"));
                break;
            }
        };
        let new_descendants = descendants
            .into_iter()
            .filter(|thread_id| seen.insert(thread_id.clone()))
            .collect::<Vec<_>>();
        if new_descendants.is_empty() {
            reached_fixed_point = true;
            break;
        }
        for thread_id in new_descendants {
            let stop_outcome = stop_owner_dropped_thread(state, &thread_id);
            match stop_outcome {
                Ok(OwnerDropThreadOutcome::Settled | OwnerDropThreadOutcome::AlreadyTerminal) => {}
                Ok(OwnerDropThreadOutcome::PreservedForShutdown) => {
                    tracing::info!(
                        thread_id,
                        root_thread_id,
                        "shutdown coordinator took ownership before descendant cancellation"
                    );
                }
                Err(error) => failures.push(format!("{thread_id}: {error:#}")),
            }
        }
    }
    if !reached_fixed_point {
        failures.push(format!(
            "descendant fixed-point did not converge within \
             {MAX_DESCENDANT_FIXED_POINT_PASSES} passes"
        ));
    }
    if let Err(error) =
        ryeos_app::dedicated_session_service::abort_session_for_root_stop(state, root_thread_id)
            .context("settle session-bound worker after root-owner cancellation")
    {
        failures.push(format!("session-bound worker: {error:#}"));
    }
    if scan_descendants && reached_fixed_point {
        // The existing lineage query is breadth-first. Settle in reverse so
        // descendants cannot be hidden by clearing the root's attachment first.
        // This is one bounded tree pass, not status polling or another registry.
        let mut order = state.state_store.descendant_thread_ids(root_thread_id)?;
        order.reverse();
        order.push(root_thread_id.to_owned());
        for thread_id in order {
            if !seen.contains(&thread_id) {
                continue;
            }
            if let Err(error) = settle_stopped_workspace_member(state, &thread_id) {
                failures.push(format!("workspace member {thread_id}: {error:#}"));
            }
        }
    }
    if state
        .threads
        .get_thread(root_thread_id)?
        .is_some_and(|thread| is_terminal_status(&thread.status))
    {
        root_terminalization.commit();
    }
    if !failures.is_empty() {
        anyhow::bail!(
            "failed to settle {} owner-dropped descendant(s): {}",
            failures.len(),
            failures.join("; ")
        );
    }
    Ok(OwnerDropStopOutcome::Settled)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerDropThreadOutcome {
    Settled,
    AlreadyTerminal,
    PreservedForShutdown,
}

/// The kill the node requests when a launch's owner goes away or its cleanup
/// is unproved: a node decision, recorded with the node as requester.
fn node_kill_request(state: &AppState) -> ryeos_app::state_store::StopRequest {
    ryeos_app::state_store::StopRequest::new(
        StopIntent::Kill,
        ryeos_app::state_store::StopRequestOrigin::NodeAction,
        ryeos_app::state_store::StopRequester::Node(state.identity.principal_id()),
    )
}

fn stop_owner_dropped_thread(state: &AppState, thread_id: &str) -> Result<OwnerDropThreadOutcome> {
    let runtime = match state
        .state_store
        .request_thread_stop_if_admission_open(thread_id, &node_kill_request(state))?
    {
        StopIfAdmissionOpenOutcome::Requested(runtime) => runtime,
        StopIfAdmissionOpenOutcome::AlreadyTerminal => {
            return Ok(OwnerDropThreadOutcome::AlreadyTerminal);
        }
        StopIfAdmissionOpenOutcome::PreservedForFollow => {
            tracing::debug!(
                thread_id,
                "execution owner transferred to durable follow waiter"
            );
            return Ok(OwnerDropThreadOutcome::AlreadyTerminal);
        }
        StopIfAdmissionOpenOutcome::PreservedForShutdown => {
            return Ok(OwnerDropThreadOutcome::PreservedForShutdown);
        }
    };

    let mut clear_error = None;
    if let Some(identity) = runtime.process_identity.as_ref() {
        let killed =
            ryeos_app::process::kill_by_action(identity, ryeos_app::process::ShutdownAction::Hard);
        if !killed.success {
            anyhow::bail!(
                "identity-verified hard kill did not confirm process-group exit ({})",
                killed.method
            );
        }
        // Shared-view membership and exact attachment must settle atomically,
        // after descendants stop. Keep both until that child-first pass.
        if state
            .state_store
            .thread_workspace_binding(thread_id)?
            .is_none()
        {
            match state
                .state_store
                .clear_thread_process_if_matches(thread_id, identity)
            {
                Ok(true) => {}
                Ok(false) => {
                    let current_identity = state
                        .threads
                        .get_thread(thread_id)?
                        .and_then(|thread| thread.runtime.process_identity);
                    if current_identity.is_some() {
                        clear_error = Some(anyhow::anyhow!(
                            "killed process identity changed before compare-and-clear"
                        ));
                    }
                }
                Err(error) => {
                    clear_error = Some(error.context("compare-clear killed process identity"));
                }
            }
        }
    }

    if !super::process_attachment::finalize_requested_stop_if_present(state, thread_id)? {
        anyhow::bail!("owner-drop Kill tombstone disappeared before finalization");
    }
    let terminal = state
        .threads
        .get_thread(thread_id)?
        .is_some_and(|thread| is_terminal_status(&thread.status));
    if !terminal {
        anyhow::bail!("owner-dropped thread did not reach a terminal status");
    }
    if let Some(error) = clear_error {
        return Err(error);
    }
    Ok(OwnerDropThreadOutcome::Settled)
}

fn settle_stopped_workspace_member(state: &AppState, thread_id: &str) -> Result<()> {
    let Some(binding) = state.state_store.thread_workspace_binding(thread_id)? else {
        return Ok(());
    };
    let identity = state
        .threads
        .get_thread(thread_id)?
        .and_then(|thread| thread.runtime.process_identity)
        .ok_or_else(|| {
            anyhow::anyhow!("stopped member retains uncertain pre-attachment contact")
        })?;
    ryeos_app::process::assert_reaped_process_group_absent(&identity)?;
    let owner = lillux::canonical_json(&serde_json::to_value(&binding.borrower_launch_owner)?)?;
    let settled = if state.state_store.is_launch_owner_active(&owner) {
        state
            .state_store
            .settle_reaped_thread_workspace_owned(thread_id, &binding, &identity)?
    } else {
        state
            .state_store
            .settle_dead_thread_workspace_if_matches(thread_id, &binding, &identity)?
    };
    if !settled {
        anyhow::bail!("stopped workspace member still has unsettled launch authority");
    }
    Ok(())
}

/// Parts harvested from an `ExecutionGuard` before moving into a
/// detached `tokio::spawn`. The background task re-installs deferred
/// revocation guards (`CbTokenGuard`, `TatTokenGuard`) from the token
/// fields so the spawned task's success, error, and panic exits all
/// revoke the per-thread tokens.
///
/// `thread_id` is intentionally omitted — both detached call sites
/// already keep an owned `bg_thread_id` from the `ThreadInsertResult`
/// so the guard's copy would be redundant.
struct ExecutionGuardParts {
    state: AppState,
    temp_dir: Option<Arc<TempDirGuard>>,
    process_input_dir: Option<Arc<TempDirGuard>>,
    callback_token: Option<String>,
    thread_auth_token: Option<String>,
}

/// Prepared CAS execution context from canonical provenance.
///
/// Pinned project preparation facts derived from admitted provenance. Live
/// provenance carries none of these fields and never enters CAS publication.
struct PreparedCasContext {
    effective_path: PathBuf,
    pre_tree_hash: Option<String>,
    pre_policy_hash: Option<String>,
    /// Snapshot authority captured into launch metadata for native resume.
    /// A live-fs execution may acquire this only after spawn, when its source
    /// manifest is promoted to a durable resume pin.
    resume_snapshot_hash: Option<String>,
    tree_publication: Option<super::PendingCasPublication>,
}

/// Prepare CAS execution context from canonical provenance.
fn prepare_cas_context(
    state: &AppState,
    provenance: &ExecutionProvenance,
    thread_id: &str,
    guard: &mut ExecutionGuard,
) -> Result<PreparedCasContext> {
    // A read-only pinned generation's runtime state lives in a daemon scratch
    // that exists only for an execution that actually launches.
    provenance
        .ensure_read_only_runtime_state(&state.config.runtime_root().cache())
        .context("allocate read-only runtime state scratch")?;
    let prepared_result: Result<PreparedCasContext> = match provenance {
        ExecutionProvenance::Projectless {
            effective_path,
            workspace_lifeline,
            ..
        } => {
            guard.track_temp_dir(workspace_lifeline.clone());
            if !effective_path.is_dir() {
                anyhow::bail!(
                    "projectless execution workspace does not exist or is not a directory: {}",
                    effective_path.display()
                );
            }
            Ok(PreparedCasContext {
                effective_path: effective_path.clone(),
                pre_tree_hash: None,
                pre_policy_hash: None,
                resume_snapshot_hash: None,
                tree_publication: None,
            })
        }
        ExecutionProvenance::ChildLiveProject {
            project_path,
            workspace_lifeline,
            ..
        } => {
            if let Some(lifeline) = workspace_lifeline {
                guard.track_temp_dir(lifeline.clone());
            }
            if !project_path.is_dir() {
                anyhow::bail!(
                    "borrowed effective_path does not exist or is not a directory: {}",
                    project_path.display()
                );
            }
            tracing::trace!(
                thread_id = %thread_id,
                effective_path = %project_path.display(),
                "borrowed CAS context prepared"
            );
            Ok(PreparedCasContext {
                effective_path: project_path.clone(),
                pre_tree_hash: None,
                pre_policy_hash: None,
                resume_snapshot_hash: None,
                tree_publication: None,
            })
        }
        ExecutionProvenance::ChildPinnedGeneration {
            effective_path,
            workspace_lifeline,
            base_snapshot_hash,
            ..
        } => {
            guard.track_temp_dir(workspace_lifeline.clone());
            if !effective_path.is_dir() {
                anyhow::bail!(
                    "borrowed effective_path does not exist or is not a directory: {}",
                    effective_path.display()
                );
            }
            tracing::trace!(
                thread_id = %thread_id,
                effective_path = %effective_path.display(),
                "borrowed CAS context prepared"
            );
            let (tree_hash, policy_hash) = read_pre_tree_for_snapshot(state, base_snapshot_hash)?;
            Ok(PreparedCasContext {
                effective_path: effective_path.clone(),
                pre_tree_hash: Some(tree_hash),
                pre_policy_hash: Some(policy_hash),
                resume_snapshot_hash: Some(base_snapshot_hash.clone()),
                tree_publication: None,
            })
        }
        ExecutionProvenance::ChildImmutableWorkspaceInput {
            effective_path,
            workspace_lifeline,
            input_snapshot_hash,
            ..
        } => {
            guard.track_temp_dir(workspace_lifeline.clone());
            if !effective_path.is_dir() {
                anyhow::bail!(
                    "immutable child input does not exist or is not a directory: {}",
                    effective_path.display()
                );
            }
            let (tree_hash, policy_hash) = read_pre_tree_for_snapshot(state, input_snapshot_hash)?;
            tracing::trace!(
                thread_id = %thread_id,
                effective_path = %effective_path.display(),
                input_snapshot_hash = %input_snapshot_hash,
                "immutable shared-workspace input prepared"
            );
            Ok(PreparedCasContext {
                effective_path: effective_path.clone(),
                pre_tree_hash: Some(tree_hash),
                pre_policy_hash: Some(policy_hash),
                // Workload-operation recovery kills and settles the child; it
                // never promotes transient input capture to resume authority.
                resume_snapshot_hash: provenance.pinned_snapshot_hash().map(str::to_owned),
                tree_publication: None,
            })
        }
        ExecutionProvenance::RootLiveProject {
            project_path,
            workspace_lifeline,
            ..
        } => {
            if let Some(lifeline) = workspace_lifeline {
                guard.track_temp_dir(lifeline.clone());
            }
            tracing::trace!(
                thread_id = %thread_id,
                effective_path = %project_path.display(),
                "live project context prepared without snapshot materialization"
            );

            Ok(PreparedCasContext {
                effective_path: project_path.clone(),
                pre_tree_hash: None,
                pre_policy_hash: None,
                resume_snapshot_hash: None,
                tree_publication: None,
            })
        }
        ExecutionProvenance::RootPinnedGeneration {
            effective_path,
            workspace_lifeline,
            snapshot_hash,
            ..
        } => {
            guard.track_temp_dir(workspace_lifeline.clone());
            let (tree_hash, policy_hash) = read_pre_tree_for_snapshot(state, snapshot_hash)?;
            tracing::trace!(
                thread_id = %thread_id,
                effective_path = %effective_path.display(),
                snapshot_hash = %snapshot_hash,
                "pushed CAS context prepared"
            );
            Ok(PreparedCasContext {
                effective_path: effective_path.clone(),
                pre_tree_hash: Some(tree_hash),
                pre_policy_hash: Some(policy_hash),
                resume_snapshot_hash: Some(snapshot_hash.clone()),
                tree_publication: None,
            })
        }
    };
    prepared_result
}

/// Bind a daemon-owned workspace only after its durable thread birth.
///
/// Callback children borrow their parent's operational workspace. They may
/// execute within it, but must never adopt its journal row or independently
/// drive its create/freeze/destroy lifecycle.
pub(crate) fn bind_owned_workspace_after_thread_birth(
    state: &AppState,
    provenance: &ExecutionProvenance,
    thread_id: &str,
    launch_owner: &str,
) -> Result<()> {
    prepare_owned_workspace_after_thread_birth(
        state,
        provenance,
        thread_id,
        launch_owner,
        WorkspaceConstructionInput::PristineSource,
    )?;
    if let Some(lifeline) = provenance.workspace_lifeline()
        && let Some(lifeline) = lifeline.owned_workspace_lifeline()?
        && let Some((workspace_id, view_identity)) = lifeline.workspace_view_identity()?
    {
        state.state_store.bind_thread_workspace(
            thread_id,
            &ryeos_app::runtime_db::RuntimeWorkspaceBinding {
                workspace_id,
                view_identity,
                borrower_launch_owner: serde_json::from_str(launch_owner)
                    .context("decode exact workspace borrower launch owner")?,
            },
        )?;
    }
    Ok(())
}

/// A new descriptor/view is not necessarily new backing content. Cold recovery
/// carries the exact pre-rebind journal, after process settlement and retained
/// root verification; it must never reapply the initial input generation.
enum WorkspaceConstructionInput<'a> {
    PristineSource,
    RetainedBacking(&'a ryeos_app::runtime_db::WorkspaceRecord),
}

impl WorkspaceConstructionInput<'_> {
    fn preserves_retained_contents(
        &self,
        current: &ryeos_app::runtime_db::WorkspaceRecord,
        thread_id: &str,
    ) -> Result<bool> {
        let Self::RetainedBacking(previous) = self else {
            return Ok(false);
        };
        if !matches!(
            previous.state,
            WorkspaceState::Ready | WorkspaceState::Active | WorkspaceState::Freezing
        ) || current.state != WorkspaceState::Constructing
            || previous.thread_id.as_deref() != Some(thread_id)
            || current.thread_id.as_deref() != Some(thread_id)
            || previous.workspace_id != current.workspace_id
            || previous.root_path != current.root_path
            || previous.base_generation()? != current.base_generation()?
            || previous.frozen_generation()? != current.frozen_generation()?
            || previous.workspace_output_partition_identity
                != current.workspace_output_partition_identity
            || previous.backend_id.is_none()
            || previous.backend_id != current.backend_id
            || previous.backend_version.is_none()
            || previous.backend_version != current.backend_version
            || previous.pinned_root_identities.is_none()
            || previous.pinned_root_identities != current.pinned_root_identities
        {
            anyhow::bail!(
                "retained workspace reconstruction contradicts its exact pre-rebind journal"
            );
        }
        Ok(true)
    }
}

fn prepare_owned_workspace_after_thread_birth(
    state: &AppState,
    provenance: &ExecutionProvenance,
    thread_id: &str,
    launch_owner: &str,
    construction_input: WorkspaceConstructionInput<'_>,
) -> Result<()> {
    if provenance.is_borrowed_child() || !provenance.project_authority().requires_project_foldback()
    {
        return Ok(());
    }
    let Some(lifeline) = provenance.workspace_lifeline() else {
        return Ok(());
    };
    let workspace_outputs = provenance.project_authority().workspace_outputs();
    let Some(root) = lifeline.path() else {
        anyhow::bail!("execution workspace was released before launch birth");
    };
    let workspace_id = root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("execution workspace id is not valid UTF-8"))?;
    let Some(record) = state.state_store.execution_workspace(workspace_id)? else {
        anyhow::bail!("execution workspace journal row is missing: {workspace_id}");
    };
    validate_retained_workspace_output_coordinates(
        record.state,
        record.workspace_output_partition_identity.as_deref(),
        record.base_output_capture_hash.as_deref(),
        workspace_outputs.map(|outputs| outputs.partition.partition_identity.as_str()),
        workspace_outputs.and_then(|outputs| outputs.capture_hash.as_deref()),
    )?;
    if record.state == WorkspaceState::Constructing
        && (record.thread_id.is_none()
            || (record.thread_id.as_deref() == Some(thread_id)
                && record.launch_owner.as_deref() == Some(launch_owner)))
    {
        let layout = super::workspace::WorkspaceLayout::from_root(root.clone());
        let preserve_retained_contents =
            construction_input.preserves_retained_contents(&record, thread_id)?;
        if preserve_retained_contents {
            let retained = provenance.pinned_materialization().ok_or_else(|| {
                anyhow::anyhow!("retained workspace reconstruction lost its root proof")
            })?;
            if retained.snapshot_hash() != record.base_snapshot
                || !retained.owns_path(&layout.project)?
            {
                anyhow::bail!(
                    "retained workspace reconstruction changed its proven root or source generation"
                );
            }
            retained.ensure_root_binding()?;
        }
        state.state_store.claim_execution_workspace_construction(
            workspace_id,
            thread_id,
            launch_owner,
        )?;
        let (backend_id, backend_version) = state
            .isolation
            .workspace_backend_identity()
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        state.state_store.prepare_execution_workspace_backend(
            workspace_id,
            thread_id,
            launch_owner,
            backend_id,
            backend_version,
        )?;
        if let Some(outputs) = workspace_outputs {
            super::workspace_outputs::admission::validate_current_bounds(
                state,
                &outputs.partition,
            )?;
            if !preserve_retained_contents {
                let authority = super::pinned_state_authority(state)?;
                let guard = authority.acquire_shared_guard()?;
                // The source proof must precede output restoration. Restored
                // outputs are a separately admitted partition and therefore
                // intentionally make the resulting project root differ from
                // the source-only ProjectSnapshot.
                let source_materialization = ryeos_state::PinnedProjectMaterialization::verify(
                    &authority,
                    &guard,
                    &record.base_snapshot,
                    &layout.project,
                )?;
                if let Some(capture_hash) = outputs.capture_hash.as_deref() {
                    let budget = super::external_content::private_materialization_budget()?;
                    restore_process_workspace_output_generation(
                        state,
                        &authority,
                        &guard,
                        &source_materialization,
                        &outputs.partition,
                        capture_hash,
                        &budget,
                    )?;
                    budget.emit_metrics(thread_id)?;
                }
            }
        }
        let created = state
            .isolation
            .create_workspace(
                ryeos_engine::isolation::WorkspaceLifecycleInvocation {
                    operation: ryeos_isolation_protocol::WorkspaceLifecycleOperation::Create,
                    workspace_id,
                    launch_owner,
                    base_snapshot: &record.base_snapshot,
                    project_path: &layout.project,
                    mount_identity: None,
                    declared_placeholders: &[],
                },
                &|held| {
                    #[cfg(target_os = "linux")]
                    {
                        let identity =
                            ryeos_app::process::capture_execution_process_identity_from_pidfd(
                                i64::from(held.pid()),
                                Some(held.pgid()),
                                held.pidfd(),
                            )
                            .map_err(|error| error.to_string())?;
                        state
                            .state_store
                            .attach_workspace_creator(
                                workspace_id,
                                thread_id,
                                launch_owner,
                                &identity,
                            )
                            .map_err(|error| format!("{error:#}"))
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = held;
                        Err(
                            "workspace creator attachment requires exact process identity support"
                                .to_owned(),
                        )
                    }
                },
            )
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let evidence = created.evidence;
        lifeline.install_workspace_view(
            &evidence,
            created
                .created_view
                .ok_or_else(|| anyhow::anyhow!("workspace Create omitted its retained view"))?,
        )?;
        let pinned_root_identities =
            lillux::canonical_json(&serde_json::to_value(&evidence.pinned_root_identities)?)?;
        if record
            .pinned_root_identities
            .as_deref()
            .is_some_and(|expected| expected != pinned_root_identities)
            || record
                .backend_id
                .as_deref()
                .is_some_and(|expected| expected != evidence.backend_id)
            || record
                .backend_version
                .as_deref()
                .is_some_and(|expected| expected != evidence.backend_version)
        {
            anyhow::bail!(
                "workspace reconstruction changed its retained backend or pinned backing roots"
            );
        }
        if provenance
            .project_authority()
            .operational_snapshot_projection()
            != Some(record.base_snapshot.as_str())
        {
            anyhow::bail!("workspace source generation contradicts admitted project authority");
        }
        if state.isolation.is_enforced() {
            state
                .state_store
                .assert_execution_workspace_creator_reaped(workspace_id, thread_id, launch_owner)?;
        }
        state
            .state_store
            .bind_execution_workspace(ryeos_app::runtime_db::WorkspaceBinding {
                workspace_id,
                thread_id,
                launch_owner: Some(launch_owner),
                backend_id: Some(&evidence.backend_id),
                backend_version: Some(&evidence.backend_version),
                pinned_root_identities: Some(&pinned_root_identities),
                mount_identity: evidence.mount_identity.as_deref(),
                workspace_output_partition_identity: workspace_outputs
                    .map(|outputs| outputs.partition.partition_identity.as_str()),
                base_output_capture_hash: workspace_outputs
                    .and_then(|outputs| outputs.capture_hash.as_deref()),
            })?;
    } else if record.state != WorkspaceState::Ready
        || record.thread_id.as_deref() != Some(thread_id)
        || record.launch_owner.as_deref() != Some(launch_owner)
    {
        anyhow::bail!(
            "execution workspace {workspace_id} cannot be adopted from state {}",
            record.state
        );
    }
    Ok(())
}

fn validate_retained_workspace_output_coordinates(
    state: WorkspaceState,
    retained_partition_identity: Option<&str>,
    retained_base_capture_hash: Option<&str>,
    admitted_partition_identity: Option<&str>,
    admitted_base_capture_hash: Option<&str>,
) -> Result<()> {
    let retained_is_unbound =
        retained_partition_identity.is_none() && retained_base_capture_hash.is_none();
    if state == WorkspaceState::Constructing && retained_is_unbound {
        return Ok(());
    }
    if retained_partition_identity != admitted_partition_identity
        || retained_base_capture_hash != admitted_base_capture_hash
    {
        anyhow::bail!("retained workspace output generation contradicts admitted provenance");
    }
    Ok(())
}

/// Retrieve the original retained view only through its already admitted
/// per-launch membership. A path, chain relationship or absent runtime row
/// must never manufacture borrow authority. Process attachment repeats the
/// journal gate before releasing the held target.
///
/// `declared_placeholders` are the overlay mount placeholders this launch
/// declares (see [`super::declared_overlay_placeholders`]). A borrower that is
/// not the workspace owner may declare only placeholders in the owner's own
/// derived set, because the owner's freeze filters exactly that set.
pub(crate) fn borrow_bound_workspace_view(
    state: &AppState,
    lifeline: Option<&Arc<TempDirGuard>>,
    thread_id: &str,
    declared_placeholders: &[String],
) -> Result<Option<lillux::InheritedDescriptorAuthority>> {
    let original = lifeline
        .map(|lifeline| lifeline.owned_workspace_lifeline())
        .transpose()?
        .flatten();
    let Some(lifeline) = original else {
        if state
            .state_store
            .thread_workspace_binding(thread_id)?
            .is_some()
        {
            anyhow::bail!("workspace borrower lost its original lifeline");
        }
        return Ok(None);
    };
    let Some((workspace_id, view_identity)) = lifeline.workspace_view_identity()? else {
        if state
            .state_store
            .thread_workspace_binding(thread_id)?
            .is_some()
        {
            anyhow::bail!("ordinary materialization cannot replace a bound workspace view");
        }
        return Ok(None);
    };
    let binding = state
        .state_store
        .thread_workspace_binding(thread_id)?
        .ok_or_else(|| anyhow::anyhow!("workspace view has no admitted borrower"))?;
    if binding.workspace_id != workspace_id || binding.view_identity != view_identity {
        anyhow::bail!("workspace borrower no longer names its original view");
    }
    // Exact replay checks the current owner, admission barrier and root state.
    state
        .state_store
        .authorize_thread_workspace_contact(thread_id, &binding)?;
    let view = lifeline.borrow_workspace_view(&workspace_id, &view_identity)?;
    if view.is_some() && !declared_placeholders.is_empty() {
        let record = state
            .state_store
            .execution_workspace(&workspace_id)?
            .ok_or_else(|| anyhow::anyhow!("borrowed workspace journal row is missing"))?;
        let owner = record
            .thread_id
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("borrowed workspace has no owner thread"))?;
        if owner != thread_id {
            let owner_set =
                super::admitted_mount_placeholders(state, owner, &record.base_snapshot)?;
            super::require_placeholders_within_owner(declared_placeholders, &owner_set)?;
        }
    }
    Ok(view)
}

/// Activate an owner-bound workspace only after the held process identity is
/// durable. Borrowed children pass `owns_workspace = false` and leave the
/// parent's workspace lifecycle untouched.
pub(crate) fn activate_workspace_after_process_attachment(
    state: &AppState,
    workspace_lifeline: Option<&Arc<TempDirGuard>>,
    owns_workspace: bool,
    thread_id: &str,
    launch_owner: &str,
    process_identity: &ryeos_app::process::ExecutionProcessIdentity,
) -> Result<()> {
    if !owns_workspace {
        return Ok(());
    }
    let Some(root) = workspace_lifeline.and_then(|guard| guard.path()) else {
        anyhow::bail!("owned execution workspace was released before process attachment");
    };
    let workspace_id = root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("workspace id is not valid UTF-8"))?;
    let record = state
        .state_store
        .execution_workspace(workspace_id)?
        .ok_or_else(|| anyhow::anyhow!("owned execution workspace journal row is missing"))?;
    if record.thread_id.as_deref() != Some(thread_id)
        || record.launch_owner.as_deref() != Some(launch_owner)
    {
        anyhow::bail!("execution workspace {workspace_id} is not owned by this launch");
    }
    let identity = serde_json::to_string(process_identity)?;
    state.state_store.transition_execution_workspace_owned(
        workspace_id,
        thread_id,
        launch_owner,
        &[WorkspaceState::Ready],
        WorkspaceState::Active,
        Some(&identity),
    )
}

fn transition_owned_workspace(
    state: &AppState,
    lifeline: Option<&Arc<TempDirGuard>>,
    thread_id: &str,
    expected: &[WorkspaceState],
    next: WorkspaceState,
    process_identity: Option<&ryeos_app::process::ExecutionProcessIdentity>,
) -> Result<()> {
    let Some(root) = lifeline.and_then(|guard| guard.path()) else {
        return Ok(());
    };
    let workspace_id = root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("execution workspace id is not valid UTF-8"))?;
    let Some(record) = state.state_store.execution_workspace(workspace_id)? else {
        anyhow::bail!("execution workspace journal row is missing: {workspace_id}");
    };
    if record.thread_id.as_deref() != Some(thread_id) {
        anyhow::bail!("execution workspace {workspace_id} is owned by another thread");
    }
    let launch_owner = record
        .launch_owner
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("execution workspace has no launch owner"))?;
    let identity = process_identity
        .map(serde_json::to_string)
        .transpose()
        .context("serialize workspace process identity")?;
    state.state_store.transition_execution_workspace_owned(
        workspace_id,
        thread_id,
        launch_owner,
        expected,
        next,
        identity.as_deref(),
    )
}

fn close_owned_workspace(
    state: &AppState,
    lifeline: Option<&Arc<TempDirGuard>>,
    thread_id: &str,
) -> Result<()> {
    close_owned_workspace_from_states(state, lifeline, thread_id, &[WorkspaceState::Freezing])
}

/// Final/abnormal cleanup through the launch's retained original lifeline.
/// Projectless controllers can own a separate confined worker workspace; a
/// borrowed child can never close its parent's journal. Unknown pre-attachment
/// contact deliberately remains fenced for reconciliation.
pub(crate) fn close_aborted_owned_workspace(
    state: &AppState,
    lifeline: Option<&Arc<TempDirGuard>>,
    thread_id: &str,
) -> Result<()> {
    if !state.state_store.process_attachment_admission_is_open() {
        // Shutdown explicitly transfers recovery to the durable journal;
        // a request Drop must not race the coordinator's process teardown.
        return Ok(());
    }
    let original = lifeline
        .map(|guard| guard.owned_workspace_lifeline())
        .transpose()?
        .flatten();
    let Some(guard) = original else {
        return Ok(());
    };
    let Some(root) = guard.path() else {
        return Ok(());
    };
    let id = root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("owned workspace ID is not UTF-8"))?;
    let Some(record) = state.state_store.execution_workspace(id)? else {
        return Ok(());
    };
    if record.thread_id.as_deref() != Some(thread_id) || record.state == WorkspaceState::Closed {
        return Ok(());
    }
    let thread = state
        .threads
        .get_thread(thread_id)?
        .ok_or_else(|| anyhow::anyhow!("workspace cleanup root disappeared"))?;
    if !ryeos_state::objects::ThreadStatus::from_str_lossy(&thread.status)
        .is_some_and(|status| status.is_terminal())
    {
        anyhow::bail!("workspace cleanup requires settled terminal root authority");
    }
    if thread.runtime.process_identity.is_some() {
        anyhow::bail!("workspace cleanup still has an attached root process");
    }
    close_owned_workspace_from_states(
        state,
        Some(&guard),
        thread_id,
        &[
            WorkspaceState::Ready,
            WorkspaceState::Active,
            WorkspaceState::Freezing,
            WorkspaceState::Destroying,
            WorkspaceState::Closing,
        ],
    )
}

/// Destroy an execution's owned workspace only after its process has
/// exited and terminal state is authoritative. Retained/advanced generations
/// must already be frozen and named by terminal state; `Discard` deliberately
/// skips capture and may close directly from `active`. Direct subprocesses
/// and managed runtimes share this publication owner; don't infer `Freezing`
/// merely because a process has finished.
pub(crate) fn close_terminal_workspace(
    state: &AppState,
    lifeline: Option<&Arc<TempDirGuard>>,
    thread_id: &str,
    terminal_publication: &ryeos_state::objects::PinnedTerminalPublication,
    result_project_snapshot_hash: Option<&str>,
) -> Result<()> {
    let Some(guard) = lifeline else {
        return Ok(());
    };
    let Some(root) = guard.path() else {
        return Ok(());
    };
    let workspace_id = root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("execution workspace id is not valid UTF-8"))?;
    let record = state
        .state_store
        .execution_workspace(workspace_id)?
        .ok_or_else(|| anyhow::anyhow!("execution workspace journal row is missing"))?;
    let expected = terminal_workspace_close_source(
        terminal_publication,
        record.state,
        record.frozen_snapshot_hash.as_deref(),
        result_project_snapshot_hash,
    )?;
    close_owned_workspace_from_states(state, lifeline, thread_id, &[expected])
}

fn terminal_workspace_close_source(
    terminal_publication: &ryeos_state::objects::PinnedTerminalPublication,
    workspace_state: WorkspaceState,
    frozen_snapshot_hash: Option<&str>,
    result_project_snapshot_hash: Option<&str>,
) -> Result<WorkspaceState> {
    match terminal_publication {
        ryeos_state::objects::PinnedTerminalPublication::Discard => match workspace_state {
            WorkspaceState::Ready => Ok(WorkspaceState::Ready),
            WorkspaceState::Active => Ok(WorkspaceState::Active),
            WorkspaceState::Freezing => Ok(WorkspaceState::Freezing),
            state => anyhow::bail!("discarded managed workspace cannot close from state {state}"),
        },
        ryeos_state::objects::PinnedTerminalPublication::RetainResult
        | ryeos_state::objects::PinnedTerminalPublication::RetainCurrentHead { .. }
        | ryeos_state::objects::PinnedTerminalPublication::AdvanceHead { .. } => {
            if workspace_state != WorkspaceState::Freezing {
                anyhow::bail!("retained managed workspace was not frozen before terminal commit");
            }
            let frozen = frozen_snapshot_hash.ok_or_else(|| {
                anyhow::anyhow!("retained managed workspace has no frozen result generation")
            })?;
            if result_project_snapshot_hash != Some(frozen) {
                anyhow::bail!(
                    "retained managed workspace result generation disagrees with terminal state"
                );
            }
            Ok(WorkspaceState::Freezing)
        }
    }
}

fn close_owned_workspace_from_states(
    state: &AppState,
    lifeline: Option<&Arc<TempDirGuard>>,
    thread_id: &str,
    expected_states: &[WorkspaceState],
) -> Result<()> {
    let Some(guard) = lifeline else {
        return Ok(());
    };
    let Some(root) = guard.path() else {
        return Ok(());
    };
    let layout = super::workspace::WorkspaceLayout::from_root(root.clone());
    let workspace_id = root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("execution workspace id is not valid UTF-8"))?;
    let record = state
        .state_store
        .execution_workspace(workspace_id)?
        .ok_or_else(|| anyhow::anyhow!("execution workspace journal row is missing"))?;
    if record.thread_id.as_deref() != Some(thread_id) {
        anyhow::bail!("execution workspace is owned by another thread");
    }
    let launch_owner = record
        .launch_owner
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("execution workspace has no launch owner"))?;
    if record.state == WorkspaceState::Closed {
        return Ok(());
    }
    if !expected_states.contains(&record.state) {
        anyhow::bail!(
            "workspace close encountered unexpected state {}",
            record.state
        );
    }
    if !matches!(
        record.state,
        WorkspaceState::Destroying | WorkspaceState::Closing
    ) {
        transition_owned_workspace(
            state,
            Some(guard),
            thread_id,
            expected_states,
            WorkspaceState::Destroying,
            None,
        )?;
    }
    // The no-new-contact cut precedes the complete existing-owner check.
    // Refresh the exact journal coordinate after the state transition so the
    // worker/pool owner can detect any concurrent change without using stale
    // state as evidence. Root membership alone cannot cover a failed worker
    // start whose target identity was never reported.
    let record = state
        .state_store
        .execution_workspace(workspace_id)?
        .ok_or_else(|| anyhow::anyhow!("workspace disappeared during close"))?;
    let view_identity = record
        .mount_identity
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("workspace close has no created view identity"))?;
    super::assert_workspace_capture_processes_settled(state, &record)?;
    guard.close_workspace_view(
        workspace_id,
        view_identity,
        lillux::time::MonotonicDeadline::after(lillux::time::Duration::from_secs(30)),
    )?;
    if record.state == WorkspaceState::Closing {
        guard.remove_now()?;
        return state.state_store.transition_execution_workspace_owned(
            workspace_id,
            thread_id,
            launch_owner,
            &[WorkspaceState::Closing],
            WorkspaceState::Closed,
            None,
        );
    }
    let destroyed = state
        .isolation
        .workspace_lifecycle(ryeos_engine::isolation::WorkspaceLifecycleInvocation {
            operation: ryeos_isolation_protocol::WorkspaceLifecycleOperation::Destroy,
            workspace_id,
            launch_owner,
            base_snapshot: &record.base_snapshot,
            project_path: &layout.project,
            mount_identity: record.mount_identity.as_deref(),
            declared_placeholders: &[],
        })
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let pinned = lillux::canonical_json(&serde_json::to_value(&destroyed.pinned_root_identities)?)?;
    if record.backend_id.as_deref() != Some(destroyed.backend_id.as_str())
        || record.backend_version.as_deref() != Some(destroyed.backend_version.as_str())
        || record.pinned_root_identities.as_deref() != Some(pinned.as_str())
        || record.mount_identity != destroyed.mount_identity
    {
        anyhow::bail!("workspace destroy evidence does not match the durable journal");
    }
    transition_owned_workspace(
        state,
        Some(guard),
        thread_id,
        &[WorkspaceState::Destroying],
        WorkspaceState::Closing,
        None,
    )?;
    guard.remove_now()?;
    state.state_store.transition_execution_workspace_owned(
        workspace_id,
        thread_id,
        launch_owner,
        &[WorkspaceState::Closing],
        WorkspaceState::Closed,
        None,
    )
}

fn read_pre_tree_for_snapshot(state: &AppState, snap_hash: &str) -> Result<(String, String)> {
    let authority = super::pinned_state_authority(state)?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    let snapshot =
        ryeos_state::project_materialization::load_project_snapshot_bounded(&cas, snap_hash)?
            .ok_or_else(|| anyhow::anyhow!("snapshot {} not found in CAS", snap_hash))?;
    Ok((snapshot.project_tree_hash, snapshot.effective_policy_hash))
}

fn record_candidate_integration_process_completion(
    state: &AppState,
    thread_id: &str,
    authority: Option<&ryeos_app::thread_lifecycle::CandidateEvaluationAuthority>,
    completion: &ExecutionCompletion,
) -> Result<Option<ryeos_app::thread_lifecycle::CandidateIntegrationProcessCompletionFact>> {
    let Some(authority) = authority else {
        return Ok(None);
    };
    if !matches!(
        &authority.purpose,
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. }
    ) {
        return Ok(None);
    }
    if completion.status != ryeos_engine::contracts::ThreadTerminalStatus::Completed {
        return Ok(None);
    }
    // Outcome labels belong to the admitted terminal subprocess. A clean
    // direct tool execution is `exit:0`, while other admitted runtimes may
    // use `success`. The typed terminal status plus the absence of an error
    // is the cross-runtime success authority; do not reinterpret its label.
    if completion.error.is_some()
        || !completion.artifacts.is_empty()
        || completion.final_cost.is_some()
        || completion.continuation_request.is_some()
    {
        bail!("successful candidate integration returned a non-canonical terminal contract");
    }
    let thread = state
        .state_store
        .get_thread(thread_id)?
        .ok_or_else(|| anyhow::anyhow!("candidate integration thread disappeared"))?;
    if thread.thread_id != thread_id || thread.chain_root_id != thread_id {
        bail!("candidate integration completion is not attached to its sealed root");
    }
    let capsule_hash = thread
        .admitted_launch_capsule_hash
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("candidate integration root has no admitted capsule"))?;
    let process_completion_digest =
        ryeos_state::objects::canonical_value_digest(&serde_json::to_value(completion)?)?;
    let fact = ryeos_app::thread_lifecycle::CandidateIntegrationProcessCompletionFact::new(
        authority,
        thread_id,
        capsule_hash,
        process_completion_digest,
    )?;
    ryeos_app::authoritative_root_fact::append_once(
        state,
        thread_id,
        ryeos_app::thread_lifecycle::CANDIDATE_INTEGRATION_PROCESS_COMPLETED_EVENT,
        &fact.operation_id,
        serde_json::to_value(&fact)?,
    )?;
    Ok(Some(fact))
}

/// Once the whole process tree has settled, a candidate integration's view
/// is compared with its prepared baseline before anything is recorded: a
/// changed or uninventoriable view is refused and no completion fact is
/// appended. Otherwise the completion fact is recorded. Both the waited and
/// the detached path settle through this one step.
fn settle_candidate_integration_completion(
    state: &AppState,
    thread_id: &str,
    authority: Option<&ryeos_app::thread_lifecycle::CandidateEvaluationAuthority>,
    completion: &ExecutionCompletion,
    view: Option<&Arc<TempDirGuard>>,
) -> Result<
    std::result::Result<
        Option<ryeos_app::thread_lifecycle::CandidateIntegrationProcessCompletionFact>,
        CandidateIntegrationWrapperWrote,
    >,
> {
    // Only a candidate integration's view is judged here; another run's
    // baselined private root is judged by its own check.
    let integration = authority.is_some_and(|authority| {
        matches!(
            &authority.purpose,
            ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. }
        )
    });
    if integration && let Some(refusal) = integration_view_refusal(view) {
        return Ok(Err(refusal));
    }
    record_candidate_integration_process_completion(state, thread_id, authority, completion).map(Ok)
}

struct PostExecutionFoldbackParams<'a> {
    pub state: &'a AppState,
    pub contact_fence: &'a ryeos_app::hosted_operation::HostedRootTerminalizationGuard,
    pub thread_id: &'a str,
    pub acting_principal: &'a str,
    pub pre_tree_hash: &'a str,
    pub pre_policy_hash: &'a str,
    pub base_snapshot_hash: &'a str,
    pub terminal_publication: &'a ryeos_state::objects::PinnedTerminalPublication,
    pub project_path: &'a std::path::Path,
    pub execution_dir: Option<&'a std::path::Path>,
    pub completion: &'a ExecutionCompletion,
    pub daemon_mediated_source_capture: bool,
}

fn post_execution_foldback(
    params: PostExecutionFoldbackParams<'_>,
) -> Result<crate::execution::PendingProjectResult> {
    let PostExecutionFoldbackParams {
        state,
        contact_fence: _contact_fence,
        thread_id,
        acting_principal,
        pre_tree_hash,
        pre_policy_hash,
        base_snapshot_hash,
        terminal_publication,
        project_path,
        execution_dir,
        completion: _completion,
        daemon_mediated_source_capture,
    } = params;
    if matches!(
        terminal_publication,
        ryeos_state::objects::PinnedTerminalPublication::Discard
    ) {
        anyhow::bail!("discarded COW execution cannot publish a fold-back generation");
    }
    let authority = super::pinned_state_authority(state)
        .context("pin state authority for authoritative fold-back")?;
    // Need a working dir for fold-back. If neither an exec checkout
    // nor a LocalPath project_path is available (resume of a non-
    // LocalPath thread), nothing to fold back into.
    let working_dir = execution_dir.unwrap_or(project_path);
    let layout = super::workspace::WorkspaceLayout::from_root(working_dir.to_path_buf());
    let workspace_id = layout
        .root
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| anyhow::anyhow!("workspace id is not valid UTF-8"))?;
    let workspace_record = state
        .state_store
        .execution_workspace(workspace_id)?
        .ok_or_else(|| anyhow::anyhow!("workspace journal row is missing: {workspace_id}"))?;
    let launch_owner = workspace_record
        .launch_owner
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("workspace {workspace_id} has no launch owner"))?;
    state
        .state_store
        .assert_launch_owner(thread_id, launch_owner)
        .context("fence authoritative fold-back to current launch owner")?;
    super::assert_workspace_capture_processes_settled(state, &workspace_record)?;

    // The freeze adapter starts a process, so it runs before this thread
    // takes the CAS mutation guard. The guard below covers every staged CAS
    // write from the first fold-back object through the signed publication;
    // the adapter's output is workspace evidence, not staged CAS state.
    let lifecycle = crate::execution::freeze_workspace_for_foldback(
        state,
        thread_id,
        workspace_id,
        launch_owner,
        base_snapshot_hash,
        working_dir,
        &workspace_record,
    )?;

    // The shared CAS guard is the outer mutation lock. Keep it live from the
    // first fold-back object write through the signed HEAD publication so GC
    // cannot sweep an unpublished intermediate closure.
    let cas_mutation_guard = authority
        .acquire_shared_guard()
        .context("acquire pinned CAS mutation guard for authoritative fold-back")?;

    // Acquire write barrier for CAS mutations (fold-back + head advance).
    let permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| anyhow::anyhow!("acquire CAS write permit for fold-back: {error:#}"))?;

    // Fold back changes
    let (operational_shadow_paths, output_context) =
        super::admitted_workspace_capture_inputs(state, thread_id, &workspace_record)?;
    let crate::execution::FoldBackCapture {
        tree_hash: output_tree_hash,
        outputs,
        mut publication,
    } = crate::execution::fold_back_outputs(crate::execution::FoldBackOutputsParams {
        authority: &authority,
        cas_mutation_guard: &cas_mutation_guard,
        isolation: &state.isolation,
        lifecycle,
        working_dir,
        pre_tree_hash,
        policy_hash: pre_policy_hash,
        workspace_record: &workspace_record,
        operational_shadow_paths: &operational_shadow_paths,
        output_partition: output_context.as_ref().map(|context| &context.partition),
        daemon_mediated_source_capture,
    })
    .context("freeze, validate, and publish authoritative project delta")?;

    let advance_head = if output_tree_hash.is_some() {
        if let ryeos_state::objects::PinnedTerminalPublication::AdvanceHead { .. } =
            terminal_publication
        {
            let ryeos_state::objects::PinnedTerminalPublication::AdvanceHead {
                head_ref,
                expected_hash,
            } = terminal_publication
            else {
                unreachable!("advance-head branch is guarded by the publication variant")
            };
            // The sealed ref is the only head this fold-back may advance; it
            // is never rebuilt. The acting key's live grant must still write
            // that head's project: the one check at the head's owner, as the
            // launch judged it.
            let sealed = ryeos_state::project_identity::ProjectHeadKey::parse_ref_path(head_ref)
                .context("sealed terminal publication ref")?;
            ryeos_app::launch_authority::admit_launch(
                state,
                &ryeos_app::launch_authority::LaunchInputs {
                    acting_principal: acting_principal.to_owned(),
                    capabilities: vec![
                        ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY.to_owned(),
                    ],
                    owner: Ok(ryeos_runtime::grant_check::Owner::Known(
                        sealed.owner().clone(),
                    )),
                    request_facts: None,
                },
            )
            .map_err(|refusal| {
                anyhow::anyhow!(
                    "sealed terminal publication ref {head_ref:?}: the acting key may not write its head: {refusal}"
                )
            })?;
            Some((head_ref, expected_hash))
        } else {
            None
        }
    } else {
        None
    };
    let snapshot_hash = match output_tree_hash {
        Some(tree_hash) => crate::execution::store_foldback_snapshot(
            &authority,
            &cas_mutation_guard,
            &tree_hash,
            base_snapshot_hash,
            &mut publication,
        )?,
        None => base_snapshot_hash.to_owned(),
    };
    let generation = ryeos_state::objects::WorkspaceGenerationPair {
        output_capture_hash: super::store_workspace_output_capture(
            &authority,
            &cas_mutation_guard,
            output_context.as_ref(),
            outputs,
            base_snapshot_hash,
            &snapshot_hash,
            &mut publication,
        )?,
        snapshot_hash,
    };
    // The shared CAS guard and staged-root publication retain the completed
    // closure. Release the online mutation permit before StateStore acquires
    // its own permit for the owner-fenced workspace journal transaction.
    drop(permit);
    state
        .state_store
        .assert_launch_owner(thread_id, launch_owner)?;
    state.state_store.bind_frozen_execution_workspace(
        workspace_id,
        thread_id,
        launch_owner,
        &generation,
    )?;
    if let Some((head_ref, expected_hash)) = advance_head {
        super::advance_head_to_frozen_runtime_result(
            state,
            thread_id,
            launch_owner,
            head_ref,
            expected_hash,
            &generation,
        )?;
    }
    Ok(crate::execution::PendingProjectResult {
        generation,
        publication: Some(publication),
        quiesced: None,
    })
}

/// Verify restart metadata against the admitted project authority. Live and
/// projectless executions recover through that exact authority; this boundary
/// must never silently promote them into pinned executions after admission.
fn validate_resume_project_authority(
    _state: &AppState,
    launch_metadata: &mut ryeos_app::launch_metadata::RuntimeLaunchMetadata,
    _pre_tree_hash: &Option<String>,
    _pre_policy_hash: &Option<String>,
    resume_snapshot_hash: &Option<String>,
    _tree_publication: &mut Option<super::PendingCasPublication>,
) -> Result<Option<super::CapturedProjectGeneration>> {
    if launch_metadata.native_resume.is_none() {
        return Ok(None);
    }
    let authority = &launch_metadata
        .resume_context
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("native-resume launch is missing durable resume metadata"))?
        .project_authority;
    match authority {
        ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. }
        | ryeos_state::objects::ExecutionProjectAuthority::LiveProject { .. } => {
            if resume_snapshot_hash.is_some() {
                anyhow::bail!(
                    "live or projectless native-resume authority cannot carry an implicit snapshot"
                );
            }
        }
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            snapshot_hash, ..
        } => {
            if resume_snapshot_hash.as_deref() != Some(snapshot_hash.as_str()) {
                anyhow::bail!(
                    "pinned native-resume authority does not match its admitted generation"
                );
            }
        }
    }
    Ok(None)
}

fn release_tree_publication(
    publication: Option<super::PendingCasPublication>,
    context: &'static str,
) {
    if let Some(publication) = publication
        && let Err(error) = publication.publish()
    {
        tracing::warn!(%error, context, "failed to release staged CAS publication roots");
    }
}

fn release_snapshot_publication(
    publication: Option<super::CapturedProjectGeneration>,
    context: &'static str,
) {
    if let Some(publication) = publication
        && let Err(error) = publication.publish()
    {
        tracing::warn!(%error, context, "failed to release staged CAS snapshot roots");
    }
}

/// Class C failure after process contact, mapped by its physical disposition.
enum DirectLaunchFailure {
    /// Abort was proved and terminal settlement ran with the outcome code.
    Settled(ExecutionCleanupFailure),
    /// Cleanup is unproved: the row stays attached and non-terminal, and the
    /// typed [`LaunchFailure`] remains downcastable from the error.
    Unsettled(anyhow::Error),
}

/// Only a proved abort may finalize. An unsettled failure is never marked
/// failed while its process or scope may still live.
fn settle_direct_launch_failure(
    state: &AppState,
    thread_id: &str,
    launch_owner: &str,
    outcome_code: &str,
    failure: LaunchFailure,
) -> DirectLaunchFailure {
    if failure.is_unsettled() {
        return DirectLaunchFailure::Unsettled(anyhow::Error::new(failure));
    }
    let LaunchFailure { error, stage, .. } = failure;
    DirectLaunchFailure::Settled(ExecutionCleanupFailure {
        operation: stage.label(),
        operation_error: error,
        cleanup: fail_settled_unattached_thread(state, thread_id, outcome_code, launch_owner),
    })
}

/// A settled release whose target Lillux never executed is a spawn failure:
/// the thread ends `engine_error` with step `spawn` (code and step only, as
/// for a spawn that returned an error), and `reason` goes only to the
/// operator's diagnostics record, redacted, before the thread is finalized.
fn settle_not_executed_release(
    state: &AppState,
    thread_id: &str,
    launch_owner: &str,
    reason: &str,
    failure: LaunchFailure,
) -> ExecutionCleanupFailure {
    record_failure_reason(state, thread_id, "spawn", redacted_reason(reason));
    let LaunchFailure { error, stage, .. } = failure;
    ExecutionCleanupFailure {
        operation: stage.label(),
        operation_error: error,
        cleanup: fail_settled_unattached_thread_with_error(
            state,
            thread_id,
            "engine_error",
            engine_error_terminal("spawn"),
            launch_owner,
        ),
    }
}

/// Outcome code for a class C launch failure. Attachment and release
/// transitions carry their own codes; `step_code` names the caller's step.
fn direct_outcome_code<'a>(
    stage: LaunchStage,
    attach_code: &'a str,
    step_code: &'a str,
) -> &'a str {
    match stage {
        LaunchStage::Attach => attach_code,
        LaunchStage::WorkspaceActivation => "workspace_activation_failed",
        LaunchStage::IssueResources => "resource_operation_issue_failed",
        LaunchStage::AuthorizeRelease => "launch_release_not_authorized",
        LaunchStage::Release => "launch_release_after_attachment_failed",
        LaunchStage::PreAttach | LaunchStage::Attached | LaunchStage::Settlement => step_code,
    }
}

/// Waiting owner: a settled failure disarms per its cleanup outcome; an
/// unsettled one leaves the guard armed so its owner-drop stop runs before
/// any workspace cleanup.
fn wait_launch_failure(guard: &mut ExecutionGuard, failure: DirectLaunchFailure) -> anyhow::Error {
    match failure {
        DirectLaunchFailure::Settled(failure) => {
            if failure.cleanup_disarms_guard() {
                guard.mark_finalized();
            }
            guard.cleanup();
            anyhow::Error::new(failure)
        }
        DirectLaunchFailure::Unsettled(error) => error,
    }
}

/// Detached owner: an unsettled failure durably requests a Kill so live
/// reconcile kills the exact group, compare-clears and finalizes it.
/// The workspace is consumed here: an unsettled failure preserves it so the
/// exact process is killed by reconcile before its directory is removed.
fn report_detached_launch_failure(
    state: &AppState,
    thread_id: &str,
    failure: DirectLaunchFailure,
    workspace: Option<Arc<TempDirGuard>>,
) {
    match failure {
        DirectLaunchFailure::Settled(failure) => {
            tracing::error!(thread_id, %failure, "pending launch refused");
            drop(workspace);
        }
        DirectLaunchFailure::Unsettled(error) => {
            if let Some(workspace) = &workspace {
                workspace.preserve_for_explicit_cleanup();
            }
            drop(workspace);
            match state
                .state_store
                .request_thread_stop_if_admission_open(thread_id, &node_kill_request(state))
            {
                Ok(_) => tracing::error!(
                    thread_id,
                    %error,
                    "launch cleanup unproved; durable kill requested for reconcile"
                ),
                Err(stop_error) => tracing::error!(
                    thread_id,
                    %error,
                    %stop_error,
                    "launch cleanup unproved and durable kill request failed"
                ),
            }
        }
    }
}

/// Only call after bounded preparation failed before process contact, or after
/// the held process was successfully aborted and reaped. NULL PID, terminal
/// status, task cancellation and Drop are never substitutes for that proof.
fn fail_settled_unattached_thread(
    state: &AppState,
    thread_id: &str,
    outcome_code: &str,
    launch_owner: &str,
) -> Result<ExecutionCleanupOutcome> {
    fail_settled_unattached_thread_with_error(
        state,
        thread_id,
        outcome_code,
        json!({ "code": outcome_code }),
        launch_owner,
    )
}

/// [`fail_settled_unattached_thread`] with an explicit error payload, so the
/// failed terminal keeps the reason the launch ended.
fn fail_settled_unattached_thread_with_error(
    state: &AppState,
    thread_id: &str,
    outcome_code: &str,
    error_payload: serde_json::Value,
    launch_owner: &str,
) -> Result<ExecutionCleanupOutcome> {
    let outcome = fail_thread_static_owned_with_error(
        state,
        thread_id,
        outcome_code,
        error_payload,
        None,
        launch_owner,
    )?;
    if matches!(outcome, ExecutionCleanupOutcome::PreservedForShutdown) {
        return Ok(outcome);
    }
    if let Some(binding) = state.state_store.thread_workspace_binding(thread_id)? {
        let owner: ryeos_app::runtime_db::LaunchOwner = serde_json::from_str(launch_owner)?;
        if binding.borrower_launch_owner != owner {
            anyhow::bail!("settled launch cannot retire another workspace borrower's membership");
        }
        if !state
            .state_store
            .settle_thread_workspace_owned(thread_id, &binding)?
        {
            anyhow::bail!(
                "settled launch retains process contact or unsettled workspace descendants"
            );
        }
    }
    Ok(outcome)
}

/// Finalize a thread from its completion result.
fn finalize_completion(
    state: &AppState,
    thread_id: &str,
    completion: ExecutionCompletion,
    result_generation: Option<&ryeos_state::objects::WorkspaceGenerationPair>,
    launch_owner: &str,
) -> std::result::Result<ThreadDetail, ExecutionCleanupFailure> {
    // A target the adapter never executed is engine_error/spawn; its reason
    // is recorded operator-side before the thread is finalized, as for a
    // spawn that returned an error.
    if let Some(reason) = completion.launch_failure_diagnostic.as_deref() {
        record_failure_reason(state, thread_id, "spawn", redacted_reason(reason));
    }
    let finalized = state.threads.finalize_from_completion_owned(
        thread_id,
        launch_owner,
        &completion,
        result_generation,
    );
    match finalized {
        Ok(thread) => Ok(thread),
        Err(err) => {
            tracing::error!(error = %format!("{err:#}"), "invalid completion during finalization");
            Err(ExecutionCleanupFailure {
                operation: "finalize completion",
                operation_error: err,
                cleanup: fail_thread_static_owned(
                    state,
                    thread_id,
                    "invalid_completion",
                    launch_owner,
                ),
            })
        }
    }
}

/// Result returned after waiting for the admitted thread to settle.
pub struct WaitResult {
    pub finalized_thread: ThreadDetail,
    pub result: Value,
    /// Exact terminal project generation committed by this execution, when
    /// its project publication policy retains one.
    pub result_project_snapshot_hash: Option<String>,
    /// The `--debug-raw` block (resolved cmd/args/cwd/env keys + exit code and
    /// size-limited raw stdout/stderr), present only when the flag was set.
    pub debug: Option<Value>,
    /// Present only for an admitted durable callback dispatch. Live callback
    /// provenance is added by the callback boundary, which owns the exact
    /// wire action digest even when no effect authorization exists.
    pub dispatch_effect: Option<ryeos_runtime::callback_contract::RuntimeDispatchEvidence>,
}

/// Project the authoritative terminal thread and publish through the existing
/// effect owner, regardless of execution placement. Neither endpoint supplies
/// its own answer format, cache coordinate, or publication implementation.
fn build_wait_result(
    state: &AppState,
    finalized: ThreadDetail,
    result_project_snapshot_hash: Option<String>,
    debug: Option<Value>,
    dispatch_effect_identity: Option<ryeos_effect_contract::DispatchEffectIdentity>,
) -> Result<WaitResult> {
    let result = state.threads.build_execute_result(&finalized.thread_id)?;
    let result_value = serde_json::to_value(&result)?;
    let dispatch_effect = if let Some(identity) = dispatch_effect_identity {
        let action_digest = identity.action_digest.clone();
        let effect_class = runtime_effect_class(identity.authorization.class);
        let effect_identity = identity.cache_key()?;
        let response = json!({
            "thread": &finalized,
            "result": &result_value,
        });
        let publication =
            publish_dispatch_effect_record(state, identity, &response, &finalized.thread_id)?;
        Some(ryeos_runtime::callback_contract::RuntimeDispatchEvidence {
            source: ryeos_runtime::callback_contract::RuntimeDispatchSource::Executed,
            effect_class,
            action_digest,
            effect_identity: Some(effect_identity),
            publication: publication.publication,
            record_hash: Some(publication.record_hash),
            replayed_from: None,
            result_projection: publication.answer.result_projection(),
        })
    } else {
        None
    };
    Ok(WaitResult {
        finalized_thread: finalized,
        result: result_value,
        result_project_snapshot_hash,
        debug,
        dispatch_effect,
    })
}

/// Waiting for a durable dispatch can either execute a fresh child or return
/// the immutable answer without creating a child thread.
pub enum WaitOutcome {
    Executed(WaitResult),
    Replayed {
        result: Value,
        dispatch: ryeos_runtime::callback_contract::RuntimeDispatchEvidence,
    },
}

fn runtime_effect_class(
    class: ryeos_effect_contract::EffectClass,
) -> ryeos_runtime::callback_contract::RuntimeDispatchEffectClass {
    match class {
        ryeos_effect_contract::EffectClass::Recorded => {
            ryeos_runtime::callback_contract::RuntimeDispatchEffectClass::Recorded
        }
        ryeos_effect_contract::EffectClass::Sealed => {
            ryeos_runtime::callback_contract::RuntimeDispatchEffectClass::Sealed
        }
    }
}

fn verify_dispatch_effect_record(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    indexed: &ryeos_state::ReplayIndexRecord,
) -> ryeos_state::ReplayRecordVerification {
    let _guard = match authority.acquire_shared_guard() {
        Ok(guard) => guard,
        Err(error) => {
            return ryeos_state::ReplayRecordVerification::Unavailable {
                reason: format!("dispatch effect CAS authority unavailable: {error:#}"),
            };
        }
    };
    let value = match authority
        .cas_store()
        .and_then(|cas| cas.get_object(&indexed.record_hash))
    {
        Ok(Some(value)) => value,
        Ok(None) => {
            return ryeos_state::ReplayRecordVerification::IntegrityFailure {
                reason: format!(
                    "indexed dispatch-effect record {} is missing from CAS",
                    indexed.record_hash
                ),
            };
        }
        Err(error) => {
            return ryeos_state::ReplayRecordVerification::Unavailable {
                reason: format!(
                    "could not read indexed dispatch-effect record {}: {error:#}",
                    indexed.record_hash
                ),
            };
        }
    };
    let record = match ryeos_effect_contract::DispatchEffectRecord::from_current_value(&value) {
        Ok(record) => record,
        Err(error) => {
            return ryeos_state::ReplayRecordVerification::IntegrityFailure {
                reason: format!(
                    "indexed dispatch-effect record {} is invalid: {error:#}",
                    indexed.record_hash
                ),
            };
        }
    };
    if record.cache_key != indexed.cache_key || record.answer_digest != indexed.answer_digest {
        return ryeos_state::ReplayRecordVerification::IntegrityFailure {
            reason: format!(
                "indexed dispatch-effect row contradicts record {}",
                indexed.record_hash
            ),
        };
    }
    if let ryeos_effect_contract::DispatchEffectAnswer::Retained {
        result,
        retained_result,
    } = &record.answer
    {
        let verified = (|| -> Result<()> {
            let limits = state.node_policy.require::<ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy>()?.closure_limits()?;
            let cas = authority.cas_store()?;
            let closure = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
                &cas,
                [indexed.record_hash.clone()],
                limits,
            )?;
            if !closure.is_complete() {
                anyhow::bail!(
                    "retained dispatch record has an incomplete or malformed typed closure"
                );
            }
            if !closure.large_object_hashes.is_empty() {
                let large_store = authority.large_object_store()?;
                for hash in &closure.large_object_hashes {
                    let sidecar = large_store
                        .sidecar(hash)?
                        .context("retained dispatch record large object has no sidecar")?;
                    large_store.verify_resident_object(hash, sidecar.size)?;
                }
            }
            // This is typed-closure residency, not a second full product byte
            // scrub. Current-product admission below owns byte verification.
            let retained = ryeos_state::object_closure::load_exact_cas_object_with_cas(
                &cas, retained_result.object_hash(),
                (ryeos_state::external_content::products::accepted_result::MAX_PRODUCT_BUILD_ACCEPTED_RESULT_BYTES as u64).min(limits.max_object_bytes),
            )?;
            if retained != *result {
                anyhow::bail!("retained dispatch answer contradicts its exact accepted object");
            }
            Ok(())
        })();
        if let Err(error) = verified {
            return ryeos_state::ReplayRecordVerification::IntegrityFailure {
                reason: format!("retained dispatch record closure is invalid: {error:#}"),
            };
        }
    }
    let evidence_hash = &record.admission_evidence_hash;
    let evidence = match authority.cas_store().and_then(|cas| {
        cas.get_object_bounded(
            evidence_hash,
            ryeos_state::objects::MAX_ADMITTED_LAUNCH_CAPSULE_BYTES as u64,
        )
    }) {
        Ok(Some(value)) => value,
        Ok(None) => {
            return ryeos_state::ReplayRecordVerification::IntegrityFailure {
                reason: format!(
                    "dispatch-effect record {} names missing admission evidence {evidence_hash}",
                    indexed.record_hash
                ),
            };
        }
        Err(error) => {
            return ryeos_state::ReplayRecordVerification::Unavailable {
                reason: format!("could not read admission evidence {evidence_hash}: {error:#}"),
            };
        }
    };
    match ryeos_state::objects::AdmittedLaunchCapsule::from_current_value(evidence).and_then(
        |capsule| {
            let observed = capsule.content_hash()?;
            if observed != *evidence_hash {
                anyhow::bail!(
                    "admission evidence content hash {observed} contradicts {evidence_hash}"
                );
            }
            let (subject_ref, launch_authority_digest, caller_authority_digest) =
                dispatch_subject_components_from_capsule(&authority.cas_store()?, &capsule)?;
            if subject_ref != record.identity.subject.subject_ref
                || launch_authority_digest != record.identity.subject.launch_authority_digest
                || caller_authority_digest != record.identity.subject.caller_authority_digest
            {
                anyhow::bail!(
                    "dispatch-effect admission evidence contradicts its admitted subject"
                );
            }
            Ok(())
        },
    ) {
        Ok(()) => ryeos_state::ReplayRecordVerification::Verified,
        Err(error) => ryeos_state::ReplayRecordVerification::IntegrityFailure {
            reason: format!("dispatch-effect admission evidence is invalid: {error:#}"),
        },
    }
}

fn dispatch_subject_components_from_capsule(
    cas: &lillux::CasStore,
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
) -> Result<(String, String, String)> {
    if capsule.requires_unversioned_secret_input()? {
        anyhow::bail!(
            "durable dispatch subject requires late-bound secret input with no sealed generation authority"
        );
    }
    let subject_ref = capsule
        .exact_program
        .get("item_ref")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("admitted dispatch capsule has no subject ref"))?
        .to_string();
    // An accepted build consumes the entire exact producer source generation,
    // not only a dispatched leaf's definition closure. Keep this distinction
    // in the subject identity; output hashes and attempt IDs remain answers.
    let launch_authority_digest = if let Some(outputs) =
        capsule.project_authority.workspace_outputs()
    {
        let producer =
            ryeos_state::external_content::products::admission::admitted_product_producer(capsule)?;
        ryeos_state::external_content::products::admission::admitted_product_recipe(
            capsule,
            &outputs.partition.recipe_binding,
        )?;
        super::product_build_subject::product_build_subject_from_capsule(
            cas,
            capsule,
            &outputs.partition.partition_identity,
            &producer,
        )?
    } else {
        capsule.launch_authority().replay_digest()?
    };
    Ok((
        subject_ref,
        launch_authority_digest,
        capsule.dispatch_effect_caller_authority_digest()?,
    ))
}

pub(crate) enum PreparedManagedDispatchEffect {
    Execute {
        identity: ryeos_effect_contract::DispatchEffectIdentity,
    },
    Replay {
        result: Value,
        dispatch: ryeos_runtime::callback_contract::RuntimeDispatchEvidence,
    },
}

/// Called only after independent output authority and the exact producer
/// capsule have been admitted, and before the reserved child is born.
pub(crate) fn prepare_managed_dispatch_effect(
    state: &AppState,
    resolved: &ResolvedExecutionRequest,
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
    prepared: &ryeos_effect_contract::PreparedEffectDispatchAuthority,
) -> Result<PreparedManagedDispatchEffect> {
    prepared.validate()?;
    capsule
        .project_authority
        .workspace_outputs()
        .context("managed durable action requires admitted retained products")?;
    // The retained products are this path's whole effect; a head advance or a
    // live-project write is a write beyond it, refused with the same code.
    refuse_declared_writes(
        &resolved.item_ref,
        &capsule.project_authority,
        &capsule.effective_caps,
        true,
    )?;
    let authority = super::pinned_state_authority(state)?;
    let _guard = authority.acquire_shared_guard()?;
    let (subject_ref, launch_authority_digest, caller_authority_digest) =
        dispatch_subject_components_from_capsule(&authority.cas_store()?, capsule)?;
    if subject_ref != resolved.item_ref {
        anyhow::bail!("managed effect subject differs from its admitted producer");
    }
    let identity = ryeos_effect_contract::DispatchEffectIdentity {
        authorization: prepared.authorization.clone(),
        action_digest: prepared.action_digest.clone(),
        subject: ryeos_effect_contract::AdmittedDispatchSubject {
            subject_ref,
            launch_authority_digest,
            caller_authority_digest,
            effect_class_ceiling: prepared.subject_effect_class_ceiling,
        },
    };
    let cache_key = identity.cache_key()?;
    let namespace =
        ryeos_state::ReplayIndexNamespace::new(ryeos_effect_contract::EFFECT_REPLAY_NAMESPACE)?;
    match state
        .state_store
        .lookup_replay_record(&namespace, &cache_key, |indexed| {
            verify_dispatch_effect_record(state, &authority, indexed)
        })? {
        ryeos_state::ReplayLookupOutcome::Absent => {
            Ok(PreparedManagedDispatchEffect::Execute { identity })
        }
        ryeos_state::ReplayLookupOutcome::Present(indexed) => {
            // Current product policy and byte verification happen outside the
            // state-store mutex while this guard prevents concurrent GC.
            let record =
                load_verified_dispatch_effect_record(state, &authority, &indexed, Some(capsule))?;
            if record.identity != identity {
                anyhow::bail!("managed build replay contradicts admitted effect identity");
            }
            let ryeos_effect_contract::DispatchEffectAnswer::Retained { .. } = &record.answer
            else {
                anyhow::bail!("managed build replay has no retained product answer");
            };
            Ok(PreparedManagedDispatchEffect::Replay {
                result: record.answer.replay_leaf_envelope(&indexed.record_hash)?,
                dispatch: ryeos_runtime::callback_contract::RuntimeDispatchEvidence {
                    source: ryeos_runtime::callback_contract::RuntimeDispatchSource::EffectRecord,
                    effect_class: runtime_effect_class(identity.authorization.class),
                    action_digest: identity.action_digest,
                    effect_identity: Some(cache_key),
                    publication:
                        ryeos_runtime::callback_contract::RuntimeDispatchPublication::NotApplicable,
                    record_hash: Some(indexed.record_hash.clone()),
                    replayed_from: Some(indexed.record_hash),
                    result_projection: record.answer.result_projection(),
                },
            })
        }
        ryeos_state::ReplayLookupOutcome::Unavailable { reason } => {
            anyhow::bail!("build replay unavailable: {reason}")
        }
        ryeos_state::ReplayLookupOutcome::IntegrityFailure { reason } => {
            anyhow::bail!("build replay integrity failure: {reason}")
        }
    }
}

/// Typed refusal for a recorded or sealed dispatch whose callee declares a
/// write its result envelope does not carry.
const DURABLE_NODE_CALLEE_WRITES_BEYOND_RESULT: &str = "durable_node_callee_writes_beyond_result";

/// A replay serves the stored result and executes nothing, so a recorded
/// callee's result must be its entire effect. Refuse a callee whose admitted
/// capsule declares any other write: workspace outputs, a project generation
/// published as the new head, or the authority to write the live project.
/// The callee's effect-class ceiling is checked earlier, at preflight. Writes
/// a capsule does not declare are outside what the node can know.
fn refuse_callee_writes_beyond_result(
    subject_ref: &str,
    project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
    effective_caps: &[String],
) -> Result<()> {
    refuse_declared_writes(subject_ref, project_authority, effective_caps, false)
}

/// The writes a recorded dispatch's callee declares beyond its result. The
/// managed durable path retains declared products as its entire effect, so it
/// asks with `allow_retained_products`; every other write is refused on both
/// paths.
fn refuse_declared_writes(
    subject_ref: &str,
    project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
    effective_caps: &[String],
    allow_retained_products: bool,
) -> Result<()> {
    use ryeos_state::objects::{
        ExecutionProjectAuthority, PinnedProjectRealization, PinnedTerminalPublication,
    };
    let declared_write =
        if !allow_retained_products && project_authority.workspace_outputs().is_some() {
            Some("workspace outputs")
        } else if matches!(
            project_authority,
            ExecutionProjectAuthority::PinnedGeneration {
                realization: PinnedProjectRealization::Cow {
                    terminal_publication: PinnedTerminalPublication::AdvanceHead { .. },
                },
                ..
            }
        ) {
            Some("a project generation published as the new head")
        } else if effective_caps
            .iter()
            .any(|cap| cap == ryeos_engine::execution_contract::LIVE_PROJECT_WRITE_CAPABILITY)
        {
            Some("live project writes")
        } else {
            None
        };
    if let Some(write) = declared_write {
        anyhow::bail!(
            "{DURABLE_NODE_CALLEE_WRITES_BEYOND_RESULT}: a recorded node's result must be its entire effect; this callee declares {write} (`{subject_ref}`); use a live step for it"
        );
    }
    Ok(())
}

fn admitted_subject_from_capsule(
    state: &AppState,
    resolved: &ResolvedExecutionRequest,
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
    ceiling: ryeos_effect_contract::EffectClass,
) -> Result<ryeos_effect_contract::AdmittedDispatchSubject> {
    refuse_callee_writes_beyond_result(
        &resolved.item_ref,
        &capsule.project_authority,
        &capsule.effective_caps,
    )?;
    let (capsule_subject_ref, launch_authority_digest, caller_authority_digest) =
        dispatch_subject_components_from_capsule(
            &super::pinned_state_authority(state)?.cas_store()?,
            capsule,
        )?;
    if capsule_subject_ref != resolved.item_ref {
        anyhow::bail!(
            "admitted dispatch capsule subject `{capsule_subject_ref}` contradicts resolved subject `{}`",
            resolved.item_ref
        );
    }
    let subject = ryeos_effect_contract::AdmittedDispatchSubject {
        subject_ref: resolved.item_ref.clone(),
        launch_authority_digest,
        caller_authority_digest,
        effect_class_ceiling: ceiling,
    };
    subject.validate()?;
    Ok(subject)
}

fn load_verified_dispatch_effect_record(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    indexed: &ryeos_state::ReplayIndexRecord,
    expected_current_capsule: Option<&ryeos_state::objects::AdmittedLaunchCapsule>,
) -> Result<ryeos_effect_contract::DispatchEffectRecord> {
    // Callers have verified the full immutable record outside the index lock.
    // Hold CAS authority before reloading, and compare the exact index row;
    // repeating large closure verification here would scrub every hit twice.
    let guard = authority.acquire_shared_guard()?;
    let value = authority
        .cas_store()?
        .get_object(&indexed.record_hash)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "verified dispatch-effect record {} disappeared",
                indexed.record_hash
            )
        })?;
    let record = ryeos_effect_contract::DispatchEffectRecord::from_current_value(&value)?;
    if record.cache_key != indexed.cache_key || record.answer_digest != indexed.answer_digest {
        anyhow::bail!("dispatch-effect record changed after indexed verification");
    }
    if let ryeos_effect_contract::DispatchEffectAnswer::Retained {
        result,
        retained_result,
    } = &record.answer
    {
        let retained = ryeos_state::object_closure::load_exact_cas_object_with_cas(
            &authority.cas_store()?,
            retained_result.object_hash(),
            ryeos_state::external_content::products::accepted_result::MAX_PRODUCT_BUILD_ACCEPTED_RESULT_BYTES as u64,
        )?;
        if retained != *result {
            anyhow::bail!("retained dispatch answer contradicts its exact result object");
        }
        // Product witnesses attest the actual historical producer, including
        // its exact accounting reservation. Reuse proves current equivalence
        // separately; it must not rewrite that testimony to this attempt.
        let historical_capsule = ryeos_state::objects::AdmittedLaunchCapsule::from_current_value(
            authority
                .cas_store()?
                .get_object_bounded(
                    &record.admission_evidence_hash,
                    ryeos_state::objects::MAX_ADMITTED_LAUNCH_CAPSULE_BYTES as u64,
                )?
                .context("retained effect admission evidence disappeared")?,
        )?;
        if let Some(current) = expected_current_capsule {
            let cas = authority.cas_store()?;
            let current_subject = dispatch_subject_components_from_capsule(&cas, current)?;
            let historical_subject =
                dispatch_subject_components_from_capsule(&cas, &historical_capsule)?;
            if current_subject != historical_subject {
                anyhow::bail!(
                    "retained product effect does not match current admitted reuse authority"
                );
            }
        }
        ryeos_app::external_content::product_build::verify_current(
            state,
            &guard,
            &retained,
            &historical_capsule,
        )?;
    }
    Ok(record)
}

/// Reconstruct a durable callback answer from one already-terminal child.
///
/// The child capsule supplies the exact admitted subject. A previously
/// published effect is replayed without contacting the callee. If the daemon
/// died after terminal settlement but before effect publication, the signed
/// terminal response is sufficient to finish that publication; the action is
/// never executed again.
fn dispatch_effect_admission_capsule(
    state: &AppState,
    terminal_thread_id: &str,
) -> Result<ryeos_state::objects::AdmittedLaunchCapsule> {
    let (chain_root_id, _, terminal_capsule) = state
        .state_store
        .admitted_launch_capsule_with_coordinates(terminal_thread_id)?
        .context("durable action terminal has no admitted capsule")?;
    if terminal_capsule
        .project_authority
        .workspace_outputs()
        .is_none()
    {
        return Ok(terminal_capsule);
    }
    // A managed build's input is its admitted root. Continuation may advance
    // source/output generations, but cannot replace that original request
    // identity. Acceptance separately proves the exact root→terminal lineage.
    let root_capsule = state
        .state_store
        .admitted_launch_capsule(&chain_root_id)?
        .context("retained build root admission is unavailable")?;
    let root_outputs = root_capsule
        .project_authority
        .workspace_outputs()
        .context("retained build root has no admitted output partition")?;
    let terminal_outputs = terminal_capsule
        .project_authority
        .workspace_outputs()
        .context("retained build terminal lost output authority")?;
    if root_outputs.partition != terminal_outputs.partition {
        anyhow::bail!("retained build continuation changed its output partition");
    }
    Ok(root_capsule)
}

pub(crate) fn recover_terminal_dispatch_effect(
    state: &AppState,
    child_thread_id: &str,
    expected_subject_ref: &str,
    prepared: &ryeos_effect_contract::PreparedEffectDispatchAuthority,
    terminal_response: &Value,
) -> Result<Value> {
    prepared.validate()?;
    let authority = super::pinned_state_authority(state)?;
    let _recovery_guard = authority.acquire_shared_guard()?;
    let capsule = dispatch_effect_admission_capsule(state, child_thread_id)?;
    let (subject_ref, launch_authority_digest, caller_authority_digest) =
        dispatch_subject_components_from_capsule(&authority.cas_store()?, &capsule)?;
    if subject_ref != expected_subject_ref {
        anyhow::bail!(
            "terminal durable action child subject `{subject_ref}` contradicts `{expected_subject_ref}`"
        );
    }
    let subject = ryeos_effect_contract::AdmittedDispatchSubject {
        subject_ref,
        launch_authority_digest,
        caller_authority_digest,
        effect_class_ceiling: prepared.subject_effect_class_ceiling,
    };
    let identity = ryeos_effect_contract::DispatchEffectIdentity {
        authorization: prepared.authorization.clone(),
        action_digest: prepared.action_digest.clone(),
        subject,
    };
    identity.validate()?;
    let cache_key = identity.cache_key()?;
    let namespace =
        ryeos_state::ReplayIndexNamespace::new(ryeos_effect_contract::EFFECT_REPLAY_NAMESPACE)?;
    match state
        .state_store
        .lookup_replay_record(&namespace, &cache_key, |indexed| {
            verify_dispatch_effect_record(state, &authority, indexed)
        })? {
        ryeos_state::ReplayLookupOutcome::Present(indexed) => {
            let record =
                load_verified_dispatch_effect_record(state, &authority, &indexed, Some(&capsule))?;
            if record.identity != identity {
                anyhow::bail!(
                    "verified dispatch-effect record {} contradicts recovered child authority",
                    indexed.record_hash
                );
            }
            let result = record.answer.replay_leaf_envelope(&indexed.record_hash)?;
            Ok(json!({
                "thread": null,
                "result": result,
                "dispatch": ryeos_runtime::callback_contract::RuntimeDispatchEvidence {
                    source: ryeos_runtime::callback_contract::RuntimeDispatchSource::EffectRecord,
                    effect_class: runtime_effect_class(identity.authorization.class),
                    action_digest: identity.action_digest,
                    effect_identity: Some(cache_key),
                    publication: ryeos_runtime::callback_contract::RuntimeDispatchPublication::NotApplicable,
                    record_hash: Some(indexed.record_hash.clone()),
                    replayed_from: Some(indexed.record_hash),
                    result_projection: record.answer.result_projection(),
                },
            }))
        }
        ryeos_state::ReplayLookupOutcome::Absent => {
            let publication = publish_dispatch_effect_record(
                state,
                identity.clone(),
                terminal_response,
                child_thread_id,
            )?;
            let mut response = terminal_response.clone();
            let object = response.as_object_mut().ok_or_else(|| {
                anyhow::anyhow!("terminal durable action response is not an object")
            })?;
            if let ryeos_effect_contract::DispatchEffectAnswer::Retained { result, .. } =
                &publication.answer
            {
                object.insert(
                    "result".to_owned(),
                    json!({
                        "outcome_code": null,
                        "result": result,
                        "error": null,
                        "artifacts": [],
                    }),
                );
            }
            object.insert(
                "dispatch".to_string(),
                serde_json::to_value(ryeos_runtime::callback_contract::RuntimeDispatchEvidence {
                    source: ryeos_runtime::callback_contract::RuntimeDispatchSource::Executed,
                    effect_class: runtime_effect_class(identity.authorization.class),
                    action_digest: identity.action_digest,
                    effect_identity: Some(cache_key),
                    publication: publication.publication,
                    record_hash: Some(publication.record_hash),
                    replayed_from: None,
                    result_projection: publication.answer.result_projection(),
                })?,
            );
            Ok(response)
        }
        ryeos_state::ReplayLookupOutcome::Unavailable { reason } => {
            anyhow::bail!("dispatch-effect recovery is unavailable: {reason}")
        }
        ryeos_state::ReplayLookupOutcome::IntegrityFailure { reason } => {
            anyhow::bail!("dispatch-effect recovery integrity failure: {reason}")
        }
    }
}

struct DispatchEffectPublication {
    record_hash: String,
    publication: ryeos_runtime::callback_contract::RuntimeDispatchPublication,
    answer: ryeos_effect_contract::DispatchEffectAnswer,
}

fn publish_dispatch_effect_record(
    state: &AppState,
    identity: ryeos_effect_contract::DispatchEffectIdentity,
    response: &Value,
    produced_by_thread: &str,
) -> Result<DispatchEffectPublication> {
    let cache_key = identity.cache_key()?;
    let state_authority = state.state_store.pinned_state_authority()?;
    let publication_guard = state_authority.acquire_shared_guard()?;
    let observed_capsule = state
        .state_store
        .admitted_launch_capsule(produced_by_thread)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "durable dispatch producer {produced_by_thread} has no admitted launch capsule"
            )
        })?;
    let capsule = dispatch_effect_admission_capsule(state, produced_by_thread)?;
    // Keep the accepted object alive until the existing replay record becomes
    // its durable owner. Product captures use their ordinary immutable heads;
    // this operation introduces no additional cache/head or unguarded gap.
    let (answer, observed_response_digest) =
        if capsule.project_authority.workspace_outputs().is_some() {
            let accepted = ryeos_app::external_content::product_build::accept_terminal(
                state,
                &capsule,
                produced_by_thread,
                &publication_guard,
            )?;
            let result = accepted.to_value()?;
            ryeos_app::external_content::product_build::verify_current(
                state,
                &publication_guard,
                &result,
                &capsule,
            )?;
            let object_hash = state_authority.cas_store()?.store_object(&result)?;
            (
                ryeos_effect_contract::DispatchEffectAnswer::Retained {
                    result,
                    retained_result:
                        ryeos_effect_contract::RetainedEffectResult::ProductBuildAcceptedResult {
                            object_hash,
                        },
                },
                ryeos_state::objects::canonical_value_digest(response)?,
            )
        } else {
            let normalized = ryeos_runtime::normalize_dispatch_effect(response)
                .context("durable dispatch completed without a replay-safe answer")?;
            (normalized.answer, normalized.observed_response_digest)
        };
    let answer_digest = answer.digest()?;
    let realization = observed_capsule.verify_retained_execution_realization(
        &state_authority.cas_store()?,
        &state_authority.large_object_store()?,
        state_authority.trust_store(),
    )?;
    let identity_value = state_authority
        .cas_store()?
        .get_object(&realization.substrate_identity_hash)?
        .ok_or_else(|| anyhow::anyhow!("dispatch execution substrate identity is missing"))?;
    let substrate_identity =
        ryeos_state::objects::ExecutionIdentity::from_current_value(&identity_value)?;
    let record = ryeos_effect_contract::DispatchEffectRecord {
        schema: ryeos_effect_contract::EFFECT_RECORD_SCHEMA_VERSION,
        kind: ryeos_effect_contract::EFFECT_RECORD_KIND.to_string(),
        cache_key: cache_key.clone(),
        identity,
        admission_evidence_hash: capsule.content_hash()?,
        answer_digest: answer_digest.clone(),
        answer: answer.clone(),
        first_observation: ryeos_effect_contract::EffectFirstObservation {
            produced_by_thread: produced_by_thread.to_string(),
            response_digest: observed_response_digest,
            observed_at: ryeos_effect_contract::canonical_observation_timestamp_now(),
            execution_identity_digest: Some(substrate_identity.identity_digest()?),
            execution_identity_attestation_hash: Some(
                realization.substrate_attestation_hash.clone(),
            ),
            // The first observation belongs to the final executing placement.
            // This is still an admitted realization, not an observed-realization
            // object. The original admission remains owned by the record's
            // separate admission_evidence_hash above.
            admitted_execution_realization_hash: Some(observed_capsule.execution_realization_hash),
            observed_execution_realization_hash: None,
        },
    };
    let value = record.to_value()?;
    let authority = super::pinned_state_authority(state)?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let record_hash = authority
        .cas_store()?
        .store_object(&value)
        .context("dispatch-effect CAS publication is unavailable")?;
    authority.ensure_guard(&guard)?;
    let candidate = ryeos_state::ReplayIndexRecord {
        cache_key,
        answer_digest,
        record_hash,
    };
    let replay_namespace =
        ryeos_state::ReplayIndexNamespace::new(ryeos_effect_contract::EFFECT_REPLAY_NAMESPACE)?;
    // Verify immutable bytes before acquiring the global state mutex. The
    // publication callback may only recognize these exact previously checked
    // rows; a concurrently appearing incumbent is unavailable, not trusted.
    match verify_dispatch_effect_record(state, &authority, &candidate) {
        ryeos_state::ReplayRecordVerification::Verified => {}
        ryeos_state::ReplayRecordVerification::Unavailable { reason } => {
            anyhow::bail!("dispatch-effect candidate verification unavailable: {reason}");
        }
        ryeos_state::ReplayRecordVerification::IntegrityFailure { reason } => {
            anyhow::bail!("dispatch-effect candidate integrity failure: {reason}");
        }
    }
    let incumbent = match state.state_store.lookup_replay_record(
        &replay_namespace,
        &candidate.cache_key,
        |indexed| verify_dispatch_effect_record(state, &authority, indexed),
    )? {
        ryeos_state::ReplayLookupOutcome::Absent => None,
        ryeos_state::ReplayLookupOutcome::Present(indexed) => Some(indexed),
        ryeos_state::ReplayLookupOutcome::Unavailable { reason } => {
            anyhow::bail!("dispatch-effect incumbent verification unavailable: {reason}");
        }
        ryeos_state::ReplayLookupOutcome::IntegrityFailure { reason } => {
            anyhow::bail!("dispatch-effect incumbent integrity failure: {reason}");
        }
    };
    let outcome = state.state_store.with_state_db(|db| {
        db.publish_replay_record(&replay_namespace, &candidate, |indexed| {
            if indexed == &candidate || incumbent.as_ref() == Some(indexed) {
                ryeos_state::ReplayRecordVerification::Verified
            } else {
                ryeos_state::ReplayRecordVerification::Unavailable {
                    reason: "dispatch-effect incumbent changed after immutable verification; retry exact publication".into(),
                }
            }
        })
    })?;
    match outcome {
        ryeos_state::ReplayPublishOutcome::Inserted { record_hash } => {
            Ok(DispatchEffectPublication {
                record_hash,
                publication: ryeos_runtime::callback_contract::RuntimeDispatchPublication::Inserted,
                answer,
            })
        }
        ryeos_state::ReplayPublishOutcome::Folded { record_hash } => {
            Ok(DispatchEffectPublication {
                record_hash,
                publication: ryeos_runtime::callback_contract::RuntimeDispatchPublication::Folded,
                answer,
            })
        }
        ryeos_state::ReplayPublishOutcome::Unavailable { reason } => {
            anyhow::bail!("dispatch-effect index is unavailable: {reason}")
        }
        ryeos_state::ReplayPublishOutcome::IntegrityConflict {
            existing_record_hash,
            candidate_record_hash,
        } => anyhow::bail!(
            "dispatch-effect answer conflict: existing={existing_record_hash}, candidate={candidate_record_hash}"
        ),
        ryeos_state::ReplayPublishOutcome::IntegrityFailure { reason } => {
            anyhow::bail!("dispatch-effect index integrity failure: {reason}")
        }
    }
}

/// Result of a detached execution launch.
pub struct DetachedResult {
    pub running_thread: ThreadDetail,
}

struct ProtocolLaunchEnv {
    bindings: Vec<EnvBinding>,
    callback_token: Option<String>,
    thread_auth_token: Option<String>,
    isolation_daemon_socket_path: Option<PathBuf>,
}

/// Resolve the signed subprocess protocol declared by the item's actual kind.
/// Ordinary runner execution owns terminal and callback-free framed output.
/// Managed callback envelopes remain on the runtime path.
fn resolved_terminator_protocol<'a>(
    engine: &'a ryeos_engine::engine::Engine,
    resolved: &ResolvedExecutionRequest,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
) -> Result<&'a ryeos_engine::protocols::VerifiedProtocol> {
    let kind = &resolved.resolved_item.kind;
    let protocol = ryeos_app::thread_lifecycle::resolve_direct_terminator_protocol(
        engine, resolved, isolation,
    )?;
    let remote_consumer = resolved
        .root_admission
        .as_ref()
        .map(ryeos_app::remote_consumer_launch::RemoteConsumerLaunchProof::from_admission)
        .transpose()?
        .flatten();
    crate::dispatch::validate_direct_protocol_contract(
        protocol,
        kind,
        remote_consumer.as_ref(),
        &resolved.resolved_item.canonical_ref.to_string(),
    )
    .map_err(|error| anyhow::anyhow!(error))?;
    if protocol.descriptor.stdout.shape
        == ryeos_engine::protocol_vocabulary::StdoutShape::StreamingChunks
    {
        crate::dispatch::validate_direct_result_retention(
            protocol,
            resolved
                .root_admission
                .as_ref()
                .context("direct output lacks root admission")?
                .resolved_result_policy()
                .retention,
            kind,
        )?;
    }
    Ok(protocol)
}

/// Build only the environment declared by the verified protocol. Callback and
/// thread-auth authority are minted lazily from typed descriptor requirements;
/// callback-free tools therefore receive neither credentials nor daemon-socket
/// isolation access.
fn admitted_scoped_producer_grant(
    state: &AppState,
    metadata: &ryeos_app::launch_metadata::RuntimeLaunchMetadata,
    thread_id: &str,
    launch_owner: &str,
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
) -> Result<Option<AdmittedScopedProducerGrant>> {
    use ryeos_engine::protocols::QualificationCallbackAuthority;
    if protocol.descriptor.qualification_callback
        != Some(QualificationCallbackAuthority::ScopedProducer)
    {
        if protocol.descriptor.qualification_callback.is_none()
            && metadata
                .sealed_root_request
                .as_ref()
                .and_then(|request| request.qualification_purpose())
                .is_some_and(|purpose| !purpose.policy_source.policy.producer_scenarios.is_empty())
        {
            bail!("producer qualification requires explicit signed callback authority");
        }
        return Ok(None);
    }
    let (purpose, _) =
        admitted_qualification_root(state, metadata, thread_id, launch_owner, protocol)?
            .context("scoped producer callback has no admitted qualification root")?;
    if purpose.policy_source.policy.producer_scenarios.is_empty() {
        bail!("scoped producer callback has no admitted producer scenario");
    }
    let grant = AdmittedScopedProducerGrant {
        purpose,
        root_thread_id: thread_id.to_owned(),
        launch_owner: launch_owner.to_owned(),
        isolation_class: state.isolation.admission_class_provenance()?,
    };
    grant.validate()?;
    Ok(Some(grant))
}

/// Resolve every signed scenario under the admitted Bundle generation and
/// promote only realization-member executables from this root's retained
/// materialization. The callback may select a scenario, never its command.
fn promoted_scoped_producer_commands(
    state: &AppState,
    key: &ryeos_app::scoped_producer_authority::ScopedProducerAuthorityKey,
    purpose: &ryeos_state::external_content::qualification_purpose::QualificationLaunchPurpose,
    external: Option<&super::external_content::BoundExternalRealizations>,
) -> Result<(
    BTreeMap<
        String,
        (
            ryeos_state::external_content::products::qualification::ProductProducerRecipeSourceIdentity,
            ryeos_app::scoped_producer_authority::ScopedProducerScenarioCommands,
        ),
    >,
    bool,
)>{
    use ryeos_state::external_content::products::producer_recipe::ProducerExecutableSource;

    let mut commands = BTreeMap::new();
    let mut requires_ingress_handoff = false;
    for scenario_id in purpose.policy_source.policy.producer_scenarios.keys() {
        let selected =
            ryeos_app::external_content::product_qualification::resolve_current_bundle_producer_recipe_for_purpose(
                state,
                &purpose.execution_view()?,
                scenario_id,
            )?;
        requires_ingress_handoff |= selected.recipe.loopback_ingress.is_some();
        use ryeos_app::scoped_producer_authority::ScopedProducerScenarioCommands;
        let command = match &selected.recipe.executable_source {
            ProducerExecutableSource::AdmittedVerifierExecutable => continue,
            ProducerExecutableSource::AdmittedRealizationMember {
                realization_id,
                manifest_hash,
                relative_path,
                executable_sha256,
            } => {
                if realization_id != &purpose.subject_declaration_id
                    || manifest_hash != &purpose.subject_manifest_hash
                {
                    bail!("signed producer command differs from sealed qualification subject");
                }
                let external =
                    external.context("signed producer command has no retained realization")?;
                ScopedProducerScenarioCommands::SubjectMember(external.bind_recipe_member_command(
                    state.isolation.as_ref(),
                    realization_id,
                    manifest_hash,
                    Path::new(relative_path),
                    executable_sha256,
                )?)
            }
            ProducerExecutableSource::AdmittedMechanismHelpers {
                supervisor,
                launcher,
            } => {
                let external = external
                    .context("signed mechanism helpers have no retained root realizations")?;
                let bind = |member: &ryeos_state::external_content::products::producer_recipe::ProducerRealizationMemberIdentity| {
                    external.bind_recipe_member_command(
                        state.isolation.as_ref(), &member.realization_id, &member.manifest_hash,
                        Path::new(&member.relative_path), &member.executable_sha256,
                    )
                };
                // Both are pinned before registration. No callback resolver or
                // independent launcher attempt is created by this tuple.
                ScopedProducerScenarioCommands::MechanismHelpers {
                    supervisor: bind(supervisor)?,
                    launcher: bind(launcher)?,
                    probe_source: Arc::new(
                        ryeos_app::external_content::product_qualification::capture_root_mechanism_probe_source(
                            state, key, &purpose.execution_view()?, scenario_id, &selected,
                        )?,
                    ),
                }
            }
        };
        commands.insert(scenario_id.clone(), (selected.source_identity()?, command));
    }
    Ok((commands, requires_ingress_handoff))
}

/// The containment the sealed root demands, under the holding of the protocol
/// the launch was admitted with. The holding is read from the retained
/// descriptor in the admitted closure, so the wait path, the detached task and
/// a recovered launch all apply the one protocol selected at admission and none
/// selects again.
fn admitted_root_requires_process_scope(
    metadata: &ryeos_app::launch_metadata::RuntimeLaunchMetadata,
    enforced: bool,
) -> Result<ryeos_app::thread_lifecycle::ProcessContainmentRequirement> {
    let Some(sealed) = metadata.sealed_root_request.as_ref() else {
        return Ok(ryeos_app::thread_lifecycle::ProcessContainmentRequirement::None);
    };
    let holding = retained_protocol_holding(metadata)?;
    sealed.process_containment_for_qualification_under(holding.as_ref(), enforced)
}

/// The holding declared by the signed protocol descriptor retained in the
/// admitted closure, if the launch has a closure and the protocol declares one.
fn retained_protocol_holding(
    metadata: &ryeos_app::launch_metadata::RuntimeLaunchMetadata,
) -> Result<Option<ryeos_engine::protocols::ProtocolHolding>> {
    use ryeos_state::objects::AdmittedExecutionClosure;
    let Some(
        AdmittedExecutionClosure::DirectItemExecutor {
            protocol_descriptor_document: document,
            ..
        }
        | AdmittedExecutionClosure::ManagedRuntime {
            protocol_descriptor_document: document,
            ..
        },
    ) = metadata.admitted_execution_closure.as_ref()
    else {
        return Ok(None);
    };
    let body = lillux::signature::strip_signature_lines(document);
    let descriptor: ryeos_engine::protocols::ProtocolDescriptor = serde_yaml::from_str(&body)
        .context("decode retained protocol descriptor for qualification containment")?;
    Ok(descriptor.holding)
}

/// A host-direct grant that requires a scope seals the launch's containment
/// as a cgroup scope, so cancel and recovery reach every descendant. Any
/// stronger requirement already sealed stands.
fn with_host_access_containment(
    sealed: ryeos_app::thread_lifecycle::ProcessContainmentRequirement,
    host_access: Option<&ryeos_app::host_access::AdmittedHostAccess>,
) -> ryeos_app::thread_lifecycle::ProcessContainmentRequirement {
    match sealed {
        ryeos_app::thread_lifecycle::ProcessContainmentRequirement::None
            if ryeos_app::host_access::requires_scope(host_access) =>
        {
            ryeos_app::thread_lifecycle::ProcessContainmentRequirement::CgroupScope
        }
        other => other,
    }
}

/// Open the bundle state namespace a direct launch's sealed capabilities name,
/// or `None` when they name none. The caps were sealed by admission, which
/// judged both the signed manifest and the caller's `use` grant.
fn open_direct_bundle_state_home(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    effective_caps: &[String],
) -> Result<Option<ryeos_engine::isolation::IsolationBundleStateHome>> {
    ryeos_app::bundle_state_home::open_for_sealed_caps(
        &state.config.app_root,
        &state.identity,
        &engine.registered_bundle_generation_fingerprint(),
        effective_caps,
    )
    .map_err(|refusal| anyhow::anyhow!("{}: {refusal}", refusal.code()))
}

// Execution plumbing: each argument is a distinct leg of the thread's
// auth/provenance context, threaded verbatim — a struct would rename,
// not simplify. Restructure with a compiler in the loop, not here.
fn build_protocol_launch_env(
    state: &AppState,
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
    thread_id: &str,
    project_path: &std::path::Path,
    callback_project_path: &std::path::Path,
    duration_seconds: Option<u64>,
    effective_caps: Vec<String>,
    acting_principal: &str,
    handler_context: Option<&ryeos_app::handler_context::HandlerContext>,
    current_site_id: &str,
    origin_site_id: &str,
    provenance: ExecutionProvenance,
    item_ref: &str,
    root_raw_content_digest: String,
    // Bundle identity for the token, derived once from the resolved canonical
    // ref by the caller via `effective_bundle_id_for_request` so it matches the
    // identity the runtime-cap minter used. `item_ref` stays the requested ref
    // for provenance/display.
    effective_bundle_id: Option<String>,
    launch_owner: &str,
    scoped_producer_grant: Option<AdmittedScopedProducerGrant>,
    remote_consumer_grant: Option<AdmittedRemoteConsumerGrant>,
    bundle_state_home: Option<&ryeos_engine::isolation::IsolationBundleStateHome>,
    thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling,
) -> Result<ProtocolLaunchEnv> {
    let callback_socket_requested = protocol
        .descriptor
        .env_injections
        .iter()
        .any(|injection| injection.source == EnvInjectionSource::CallbackSocketPath);
    let callback_ipc_requested =
        protocol.descriptor.callback_channel != CallbackChannel::None || callback_socket_requested;
    let callback_token_requested = callback_ipc_requested
        || protocol
            .descriptor
            .env_injections
            .iter()
            .any(|injection| matches!(injection.source, EnvInjectionSource::CallbackToken));
    let thread_auth_requested = protocol
        .descriptor
        .env_injections
        .iter()
        .any(|injection| injection.source == EnvInjectionSource::ThreadAuthToken);
    let callback_authority = match (&scoped_producer_grant, &remote_consumer_grant) {
        (None, None) => None,
        (Some(_), None) => {
            Some(ryeos_engine::protocols::QualificationCallbackAuthority::ScopedProducer)
        }
        (None, Some(_)) => {
            Some(ryeos_engine::protocols::QualificationCallbackAuthority::RemoteConsumer)
        }
        (Some(_), Some(_)) => bail!("qualification callback authorities cannot be combined"),
    };
    if protocol.descriptor.qualification_callback != callback_authority
        || (callback_authority.is_some()
            && protocol.descriptor.callback_channel != CallbackChannel::RuntimeSocket)
    {
        bail!(
            "qualification verifier requires its signed scoped-only callback protocol and exact launch purpose"
        );
    }

    // Complete every fallible non-credential input before registering transient
    // authority so parse/CAS failures cannot leak an untracked token.
    let item_ref = CanonicalRef::parse(item_ref)
        .map_err(|error| anyhow::anyhow!("canonical item ref parse: {error}"))?;
    let authority = super::pinned_state_authority(state)?;
    let cas_root = authority.cas_directory().path().to_path_buf();
    let project_state_scope = provenance.project_authority().project_state_scope_id()?;

    // Run-scoped credentials cover the run's full duration plus finalization.
    let ttl = launch_token_ttl(duration_seconds);
    let mut mint_guard = ProtocolCredentialMintGuard {
        state,
        callback: None,
        thread_auth: None,
    };
    let callback_token = callback_token_requested
        .then(|| {
            let token = state
                .callback_tokens
                .generate_with_context(
                    thread_id,
                    callback_project_path.to_path_buf(),
                    ttl,
                    effective_caps.clone(),
                    provenance,
                    effective_bundle_id,
                    Some(item_ref.to_string()),
                    root_raw_content_digest.clone(),
                    remote_consumer_grant.as_ref().map(|grant| grant.purpose.verifier_realized_definition_digest.clone()),
                    serde_json::Value::Null,
                    0,
                    thread_ceiling,
                )
                .token;
            mint_guard.callback = Some(token.clone());
            token
        })
        .map(|token| {
            if !state
                .callback_tokens
                .set_launch_owner(&token, launch_owner.to_string())
            {
                anyhow::bail!("fresh callback capability disappeared before owner binding");
            }
            if let Some(grant) = scoped_producer_grant {
                match state
                    .callback_tokens
                    .set_scoped_producer_grant(&token, grant)
                {
                    Ok(true) => {}
                    Ok(false) => {
                        state.callback_tokens.invalidate(&token);
                        anyhow::bail!(
                            "fresh callback capability disappeared before scoped-producer binding"
                        );
                    }
                    Err(error) => {
                        state.callback_tokens.invalidate(&token);
                        return Err(error);
                    }
                }
                match state.callback_tokens.restrict_runtime_methods(
                    &token,
                    ryeos_app::callback_token::CallbackRuntimeMethodSurface::qualification_scoped_producer(),
                ) {
                    Ok(true) => {}
                    Ok(false) => {
                        state.callback_tokens.invalidate(&token);
                        anyhow::bail!("fresh qualification callback capability disappeared before method restriction");
                    }
                    Err(error) => {
                        state.callback_tokens.invalidate(&token);
                        return Err(error);
                    }
                }
            }
            if let Some(grant) = remote_consumer_grant {
                match state.callback_tokens.set_remote_consumer_grant(&token, grant) {
                    Ok(true) => {}
                    Ok(false) => {
                        state.callback_tokens.invalidate(&token);
                        bail!("fresh remote callback disappeared before authority binding");
                    }
                    Err(error) => {
                        state.callback_tokens.invalidate(&token);
                        return Err(error);
                    }
                }
            }
            Ok(token)
        })
        .transpose()?;
    let callback_handler_context = handler_context
        .map(|context| {
            context.narrowed_for_execution(effective_caps.clone(), current_site_id, origin_site_id)
        })
        .transpose()?;
    let thread_auth_token = thread_auth_requested
        .then(|| {
            state.thread_auth.mint(
                thread_id,
                acting_principal.to_string(),
                effective_caps,
                callback_handler_context,
                current_site_id,
                origin_site_id,
                ttl,
            )
        })
        .transpose()?
        .map(|authority| {
            mint_guard.thread_auth = Some(authority.token.clone());
            authority.token
        });

    let isolation_daemon_socket_path =
        callback_ipc_requested.then(|| state.config.runtime_uds_path());
    let callback_socket_path = if callback_socket_requested {
        Some(
            state
                .config
                .runtime_uds_path()
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("callback socket path is not valid UTF-8"))?
                .to_owned(),
        )
    } else {
        None
    };

    let request = SubprocessBuildRequest {
        cmd: PathBuf::new(),
        args: Vec::new(),
        cwd: project_path.to_path_buf(),
        timeout: lillux::time::Duration::from_secs(0),
        item_ref,
        thread_id: thread_id.to_string(),
        project_path: project_path.to_path_buf(),
        // Under enforced isolation the workload sees the fixed mount
        // destination; otherwise there is no mount and it uses the real
        // directory.
        bundle_state_home: bundle_state_home.map(|home| {
            if state.isolation.is_enforced() {
                std::path::PathBuf::from(
                    ryeos_engine::isolation::BUNDLE_STATE_ISOLATION_DESTINATION,
                )
            } else {
                home.namespace_dir.clone()
            }
        }),
        runtime_state_root: callback_project_path.to_path_buf(),
        acting_principal: acting_principal.to_string(),
        cas_root,
        callback_token: callback_token.clone(),
        callback_socket_path,
        project_state_scope,
        thread_auth_token: thread_auth_token.clone(),
        params: json!({}),
        resolution_output: None,
    };

    let mut bindings = Vec::with_capacity(protocol.descriptor.env_injections.len());
    for injection in &protocol.descriptor.env_injections {
        // A launch without a bundle state home sets no state-home variable.
        let value = match produce_optional_env_value(injection.source, &request) {
            Ok(Some(value)) => value,
            Ok(None) => continue,
            Err(error) => {
                if let Some(token) = callback_token.as_deref() {
                    state.callback_tokens.invalidate(token);
                    state.callback_tokens.invalidate_for_thread(thread_id);
                }
                if let Some(token) = thread_auth_token.as_deref() {
                    state.thread_auth.invalidate(token);
                    state.thread_auth.invalidate_for_thread(thread_id);
                }
                return Err(anyhow::anyhow!(
                    "protocol '{}' env injection '{}': {error}",
                    protocol.canonical_ref,
                    injection.name
                ));
            }
        };
        bindings.push(EnvBinding::new(
            injection.name.clone(),
            value,
            EnvSourceDetail::ProtocolInjection {
                source: injection.source,
            },
        ));
    }

    // No fallible work remains: the returned env owns the exact identities,
    // which its caller immediately transfers to the actual ExecutionGuard.
    mint_guard.callback = None;
    mint_guard.thread_auth = None;
    Ok(ProtocolLaunchEnv {
        bindings,
        callback_token,
        thread_auth_token,
        isolation_daemon_socket_path,
    })
}

/// Which verification bound a direct secret read to its admitted subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecretReadAdmission {
    /// `verify_fresh_root_admission` has just matched the exact root.
    FreshRoot,
    /// The recovered plan matched its CAS-rooted admitted capsule.
    RevalidatedCapsule,
}

/// Read the declared secrets of an admitted direct launch through its sealed
/// environment authority. Call only after the admission named by `admission`
/// has been verified: substituted code must never use the read as an oracle.
fn read_admitted_direct_secrets(
    state: &AppState,
    params: &ExecutionParams,
    admission: SecretReadAdmission,
) -> std::result::Result<
    ryeos_engine::contracts::DeliveredSecretEnv,
    ryeos_app::vault::VaultReadError,
> {
    let names: Vec<String> = crate::execution::launch::build_secret_requirements(
        &params.resolved.resolved_item.metadata.required_secrets,
    )
    .into_iter()
    .map(|requirement| requirement.name)
    .collect();
    if names.is_empty() {
        return Ok(ryeos_engine::contracts::DeliveredSecretEnv::empty());
    }
    // Second layer: fresh verification already refuses a missing admission.
    if admission == SecretReadAdmission::FreshRoot && params.resolved.root_admission.is_none() {
        return Err(ryeos_app::vault::VaultReadError::AuthorityViolation(
            "declared secrets require an exact admitted root execution".to_string(),
        ));
    }
    ryeos_app::vault::authorize_secret_delivery(
        &state.secret_sources(),
        ryeos_app::vault::SecretRecipient {
            principal: &params.acting_principal,
            lineage: if params.parent_thread_id.is_none() {
                ryeos_app::vault::RecipientLineage::RootExecution
            } else {
                ryeos_app::vault::RecipientLineage::Child
            },
        },
        &names,
        params.provenance.project_authority(),
    )
}

fn require_fresh_root_admission<A>(admission: Option<&A>) -> Result<&A> {
    admission.context("fresh direct launch has no exact admitted root")
}

fn verify_fresh_root_admission(params: &ExecutionParams) -> Result<()> {
    // Only fresh roots reach this check, and a fresh root without its exact
    // admission has nothing that binds its subject: refuse before any CAS
    // context or secret side effect.
    let admission = require_fresh_root_admission(params.resolved.root_admission.as_ref())?;
    admission.ensure_matches_provenance(&params.provenance)?;
    let engine = admission.request_engine();
    admission.ensure_matches_request(&params.resolved)?;
    admission.ensure_matches_subject(engine, admission.verified_subject(), &params.resolved.kind)
}

#[derive(Debug, thiserror::Error)]
#[error("{reason}")]
pub struct ExecutionNotRestartEligible {
    pub item_ref: String,
    pub reason: String,
    pub remediation: String,
}

fn ensure_restart_eligible_artifact(
    lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority,
    item_ref: &str,
    direct_executable_identity: Option<&ryeos_state::objects::DirectExecutableIdentity>,
) -> Result<()> {
    if lifecycle_authority.recovery
        == ryeos_state::objects::ExecutionRecoveryAuthority::RestartRecoverable
        && matches!(
            direct_executable_identity,
            Some(ryeos_state::objects::DirectExecutableIdentity::NodePolicy)
        )
    {
        return Err(anyhow::Error::new(ExecutionNotRestartEligible {
            item_ref: item_ref.to_string(),
            reason: "the direct executable is authorized only by mutable node policy, not verified content identity".to_string(),
            remediation: "install or resolve a content-verified executable, or use an explicitly request-scoped offline execution surface".to_string(),
        }));
    }
    Ok(())
}

/// Fresh direct realization state carried from finalization to spawn: the
/// staged-root publication to finish once the row is durable, and the bound
/// mounts plus generation leases to hold for the runtime's lifetime.
struct DirectExternalRealizations {
    publication: Option<super::PendingCasPublication>,
    retained_resolution: ryeos_engine::resolution::ResolutionOutput,
}

/// Mechanical input delivery derived from the already-finalized retained
/// resolution. This never participates in program, capsule, or effect
/// identity; it exists only for the lifetime of one process launch.
pub(crate) struct PreparedProcessInputs {
    pub(crate) path: PathBuf,
    /// Spawn-only default for copied projectless inputs, never project authority.
    pub(crate) default_input_cwd: Option<PathBuf>,
    pub(crate) lifeline: Option<Arc<TempDirGuard>>,
    pub(crate) isolation_project_authority: ryeos_engine::isolation::IsolationProjectAuthority,
    pub(crate) isolation_immutable_project: Option<ryeos_state::PinnedProjectMaterialization>,
    pub(crate) isolation_live_access_authority:
        Option<ryeos_engine::isolation::IsolationLiveAccessAuthority>,
    pub(crate) external: Option<super::external_content::BoundExternalRealizations>,
    pub(crate) source: Option<super::source_closure::BoundSourceClosure>,
}

fn retained_resolution_has_filesystem_bindings(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> Result<bool> {
    ryeos_engine::execution_contract::derived_has_filesystem_bindings(&resolution.composed.derived)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessProjectClass {
    Live,
    Projectless,
    PinnedReadOnly,
    PinnedCow,
}

fn process_project_class(provenance: &ExecutionProvenance) -> ProcessProjectClass {
    match provenance.project_authority() {
        ryeos_state::objects::ExecutionProjectAuthority::LiveProject { .. } => {
            ProcessProjectClass::Live
        }
        ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. } => {
            ProcessProjectClass::Projectless
        }
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            realization: ryeos_state::objects::PinnedProjectRealization::ReadOnly,
            ..
        } => ProcessProjectClass::PinnedReadOnly,
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            realization: ryeos_state::objects::PinnedProjectRealization::Cow { .. },
            ..
        } => ProcessProjectClass::PinnedCow,
    }
}

pub(crate) use ryeos_engine::execution_contract::{
    LIVE_PROJECT_UNAVAILABLE_CODE, LiveProjectUnavailableToSourcedRuntime,
    ProcessInputRootSelection, live_project_refusal_applies,
};

fn process_input_root_kind(
    project: ProcessProjectClass,
    root: ProcessInputRootSelection,
) -> ryeos_engine::execution_contract::ProcessInputRootKind {
    use ryeos_engine::execution_contract::ProcessInputRootKind as Kind;
    match root {
        ProcessInputRootSelection::SparsePrivate => Kind::SparsePrivate,
        ProcessInputRootSelection::PinnedReadOnlyPrivate => Kind::Pinned,
        ProcessInputRootSelection::CandidateIntegrationPrivate => Kind::CandidateIntegration,
        ProcessInputRootSelection::Existing => match project {
            ProcessProjectClass::Live => Kind::Live,
            ProcessProjectClass::Projectless => Kind::Projectless,
            ProcessProjectClass::PinnedReadOnly | ProcessProjectClass::PinnedCow => Kind::Pinned,
        },
    }
}

/// Hand the already-admitted physical input root to isolation without changing
/// the plan's logical project context. A pinned read-only snapshot still needs
/// its materialized path here; isolation checks that path against the retained
/// immutable-project proof before mounting it.
fn process_isolation_workspace(
    project: ProcessProjectClass,
    process_path: &Path,
) -> Option<PathBuf> {
    match project {
        ProcessProjectClass::Projectless | ProcessProjectClass::PinnedReadOnly => {
            Some(process_path.to_path_buf())
        }
        ProcessProjectClass::Live | ProcessProjectClass::PinnedCow => None,
    }
}

fn private_input_default_cwd(
    project: ProcessProjectClass,
    private_copy: bool,
    process_path: &Path,
) -> Option<PathBuf> {
    (project == ProcessProjectClass::Projectless && private_copy)
        .then(|| process_path.to_path_buf())
}

fn select_process_input_root(
    project: ProcessProjectClass,
    has_bindings: bool,
    isolation_enforced: bool,
    candidate_integration: bool,
    restore_outputs: bool,
    by_hash_workspace_input: bool,
) -> ProcessInputRootSelection {
    if candidate_integration {
        return ProcessInputRootSelection::CandidateIntegrationPrivate;
    }
    // A detached child's workspace input is data: it is materialized by hash
    // into a private root whatever the child's own project class, so the
    // process never reaches the parent's workspace or a shared checkout.
    //
    // Which authority describes which: the child's recorded project authority
    // (a copy-on-write pinned workspace that discards at the end) belongs to
    // the child's own pinned workspace, which the process is never given. The
    // private by-hash root chosen here is an ephemeral scratch copy, and it is
    // what the process sees. Both discard and neither writes back. The sealed
    // `workspace_input` generation is the reader's record of what the process
    // saw.
    if restore_outputs || by_hash_workspace_input {
        return ProcessInputRootSelection::PinnedReadOnlyPrivate;
    }
    match (project, has_bindings, isolation_enforced) {
        (ProcessProjectClass::Live, true, _) => ProcessInputRootSelection::SparsePrivate,
        (ProcessProjectClass::PinnedReadOnly, _, false) => {
            ProcessInputRootSelection::PinnedReadOnlyPrivate
        }
        // Under an enforced class the bindings are mounted, not copied, and a
        // mount's destination beneath the project root must already exist
        // there: the sandbox refuses to create it under a source-backed
        // ancestor. The pinned snapshot's materialization is immutable and
        // shared, so a pinned project with bindings gets its own scratch
        // checkout, where the executor prepares the exact targets, as it does
        // for the live project's sparse root.
        (ProcessProjectClass::PinnedReadOnly, true, true) => {
            ProcessInputRootSelection::PinnedReadOnlyPrivate
        }
        _ => ProcessInputRootSelection::Existing,
    }
}

fn bindings_require_private_copy(
    project: ProcessProjectClass,
    root: ProcessInputRootSelection,
    has_bindings: bool,
    isolation_enforced: bool,
) -> bool {
    has_bindings
        && !isolation_enforced
        && (root != ProcessInputRootSelection::Existing
            || matches!(
                project,
                ProcessProjectClass::Projectless | ProcessProjectClass::PinnedCow
            ))
}

/// Whether the executor prepares the exact mount targets itself in the
/// scratch input root: the bindings are mounted rather than copied into the
/// private root, and the root is one the executor owns. Those are exactly the
/// three admitted-input scratch roots `prepare_process_inputs` creates: the
/// live project's sparse root, a pinned project's read-only scratch checkout,
/// and a candidate integration's scratch checkout. A new private root kind is
/// added here, or this comment says why it needs no prepared targets;
/// otherwise its mounted bindings are refused at launch for an absent target.
fn prepares_mount_targets(
    live_private_root: bool,
    pinned_read_only_private_root: bool,
    candidate_integration_private_root: bool,
    private_copy: bool,
) -> bool {
    (live_private_root || pinned_read_only_private_root || candidate_integration_private_root)
        && !private_copy
}

/// A candidate integration's prepared view, proved read-only for its wrapper:
/// the checkout's own proof extended by exactly the mount targets prepared in
/// it. When there is a proof the launch authority becomes read-only, so a write
/// fails at the process; with none (any other root) the authority is left as it
/// was.
fn prove_candidate_view(
    checkout: Option<ryeos_state::PinnedProjectMaterialization>,
    targets: &[ryeos_state::PreparedViewTarget],
    authority: &mut ryeos_engine::isolation::IsolationProjectAuthority,
) -> Result<Option<ryeos_state::PinnedProjectMaterialization>> {
    let proof = checkout
        .map(|checkout| checkout.with_prepared_targets(targets))
        .transpose()
        .context("prove the candidate integration's prepared view")?;
    if proof.is_some() {
        *authority = ryeos_engine::isolation::IsolationProjectAuthority::ReadOnly;
    }
    Ok(proof)
}

fn prepared_view_target(
    relative: &str,
    kind: ryeos_engine::external_content::ExternalContentKind,
) -> ryeos_state::PreparedViewTarget {
    match kind {
        ryeos_engine::external_content::ExternalContentKind::Tree => {
            ryeos_state::PreparedViewTarget::EmptyDirectory(relative.to_owned())
        }
        ryeos_engine::external_content::ExternalContentKind::File => {
            ryeos_state::PreparedViewTarget::EmptyFile(relative.to_owned())
        }
    }
}

/// Mount attachment may not create entries beneath a bound source directory.
/// The executor therefore prepares exact empty targets in its freshly owned
/// sparse input root, before handing that root to isolation. No admitted bytes
/// are copied and no live project or materialization cache is modified.
fn prepare_sparse_input_mount_target(
    root: &lillux::PinnedDirectory,
    relative: &str,
    kind: ryeos_engine::external_content::ExternalContentKind,
) -> Result<()> {
    use lillux::secure_fs::PinnedEntryType;
    ryeos_state::objects::validate_canonical_project_relative_path(relative)?;
    // An entry of the wrong kind at an ancestor or at the target is refused
    // with the shared placeholder reasons, before anything is created; every
    // look is no-follow.
    let mut walked = root.try_clone()?;
    let components: Vec<&str> = relative.split('/').collect();
    for (index, component) in components.iter().enumerate() {
        let name = std::ffi::OsStr::new(component);
        let found = walked.entry_no_follow(name)?.map(|entry| entry.entry_type);
        if index + 1 < components.len() {
            match found {
                Some(PinnedEntryType::Directory) => {}
                Some(_) => {
                    return Err(
                        ryeos_engine::error::EngineError::OverlayPlaceholderRefused {
                            reason: lillux::LinuxOverlayPlaceholderReason::ComponentNotDirectory,
                            path: components[..=index].join("/"),
                        }
                        .into(),
                    );
                }
                None => break,
            }
            walked = walked
                .open_child_directory(name)?
                .ok_or_else(|| anyhow::anyhow!("mount target ancestor disappeared: {relative}"))?;
            continue;
        }
        let expected = match kind {
            ryeos_engine::external_content::ExternalContentKind::Tree => PinnedEntryType::Directory,
            ryeos_engine::external_content::ExternalContentKind::File => PinnedEntryType::Regular,
        };
        if found.is_some_and(|found| found != expected) {
            return Err(
                ryeos_engine::error::EngineError::OverlayPlaceholderRefused {
                    reason: match kind {
                        ryeos_engine::external_content::ExternalContentKind::Tree => {
                            lillux::LinuxOverlayPlaceholderReason::PlaceholderNotDirectory
                        }
                        ryeos_engine::external_content::ExternalContentKind::File => {
                            lillux::LinuxOverlayPlaceholderReason::PlaceholderNotRegularFile
                        }
                    },
                    path: relative.to_owned(),
                }
                .into(),
            );
        }
    }
    let (parent, name) = super::pinned_output_parent(root, relative)?;
    match kind {
        ryeos_engine::external_content::ExternalContentKind::Tree => {
            // The owned root already contains its control-directory skeleton.
            // Reuse only a real directory; this no-follow primitive still
            // refuses a regular file or symlink at the exact target.
            parent.open_or_create_child(&name, 0o700)?;
        }
        ryeos_engine::external_content::ExternalContentKind::File => {
            parent.open_regular_create(&name, true, true, 0o600)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod engine_error_diagnostics_tests {
    use super::*;

    /// A freeze that refused an overlay placeholder fails the run with the
    /// closed reason and the project-relative path, read by type through any
    /// context the fold-back added; any other failure is not mistaken for it.
    #[test]
    fn a_refused_overlay_placeholder_fails_the_run_typed() {
        let refused = anyhow::Error::new(
            ryeos_engine::error::EngineError::OverlayPlaceholderRefused {
                reason: lillux::LinuxOverlayPlaceholderReason::LowerWhiteout,
                path: ".ryeos/tools/ryeos/core".into(),
            },
        )
        .context("freeze, validate, and publish authoritative project delta");
        let failure = overlay_placeholder_failure(&refused).expect("typed failure");
        assert_eq!(
            failure,
            json!({
                "code": "overlay_placeholder_refused",
                "reason": "lower_whiteout",
                "path": ".ryeos/tools/ryeos/core",
            })
        );
        assert!(!failure["path"].as_str().unwrap().starts_with('/'));
        assert!(overlay_placeholder_failure(&anyhow::anyhow!("lower_whiteout")).is_none());
    }

    #[derive(Debug)]
    struct Layer(&'static str, Option<Box<dyn std::error::Error + 'static>>);

    impl std::fmt::Display for Layer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for Layer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1.as_deref()
        }
    }

    fn chain(texts: &[&'static str]) -> Layer {
        let mut inner: Option<Box<dyn std::error::Error + 'static>> = None;
        for text in texts.iter().rev() {
            inner = Some(Box::new(Layer(text, inner.take())));
        }
        *inner.unwrap().downcast::<Layer>().map_err(|_| ()).unwrap()
    }

    fn reason_of(texts: &[&'static str]) -> String {
        engine_error_reason(&chain(texts))
    }

    /// The thread's terminal error holds only the code and the step; the
    /// reason never rides on it.
    #[test]
    fn the_terminal_holds_only_code_and_step() {
        let terminal = engine_error_terminal("spawn");
        assert_eq!(
            terminal,
            serde_json::json!({ "code": "engine_error", "step": "spawn" })
        );
    }

    /// The reason is the cause chain, outermost first.
    #[test]
    fn a_reason_keeps_the_cause_chain() {
        let reason = reason_of(&[
            "spawn item",
            "subprocess launch failed",
            "isolation adapter refused launch: prepare mount /x/.ryeos/tools/a: inspect source-backed sandbox mount target: No such file or directory",
        ]);
        assert!(reason.starts_with("spawn item: subprocess launch failed: isolation adapter"));
        assert!(reason.contains("inspect source-backed sandbox mount target"));
    }

    #[test]
    fn a_wrapper_that_repeats_its_inner_error_is_not_repeated() {
        assert_eq!(
            reason_of(&["spawn item", "spawn item", "cause"]),
            "spawn item: cause"
        );
    }

    #[test]
    fn environment_assignments_are_redacted() {
        let reason =
            reason_of(&["launch failed with RYEOS_SECRET=hunter2 and PATH=/usr/bin; went on"]);
        assert!(!reason.contains("hunter2"), "{reason}");
        assert!(reason.contains("RYEOS_SECRET=<redacted>"), "{reason}");
        assert!(reason.contains("PATH=<redacted>"), "{reason}");
        assert!(reason.contains("went on"), "{reason}");
    }

    #[test]
    fn authorization_and_bearer_credentials_are_redacted_keeping_the_scheme() {
        let reason = reason_of(&[
            "request failed: Authorization: Basic dXNlcjpwYXNz rest",
            "authorization:   Bearer abc.def.ghi end",
            "retry with BEARER zzz999 now",
            "AUTHORIZATION: onlycredential",
        ]);
        assert!(
            reason.contains("Authorization: Basic <redacted> rest"),
            "{reason}"
        );
        assert!(
            reason.contains("authorization:   Bearer <redacted> end"),
            "{reason}"
        );
        assert!(reason.contains("BEARER <redacted> now"), "{reason}");
        assert!(reason.contains("AUTHORIZATION: <redacted>"), "{reason}");
        for secret in ["dXNlcjpwYXNz", "abc.def.ghi", "zzz999", "onlycredential"] {
            assert!(!reason.contains(secret), "{reason}");
        }
    }

    #[test]
    fn url_userinfo_is_redacted() {
        let reason = reason_of(&[
            "fetch https://user:p4ss@example.com/path failed, also postgres://tok3n@db:5432/x and https://plain.example/ok",
        ]);
        assert!(
            reason.contains("https://<redacted>@example.com/path"),
            "{reason}"
        );
        assert!(
            reason.contains("postgres://<redacted>@db:5432/x"),
            "{reason}"
        );
        assert!(reason.contains("https://plain.example/ok"), "{reason}");
        assert!(
            !reason.contains("p4ss") && !reason.contains("tok3n"),
            "{reason}"
        );
    }

    #[test]
    fn secret_query_values_are_redacted() {
        let reason = reason_of(&[
            "GET https://h.example/p?page=2&access_token=abc123&X-Amz-Signature=s1g&ApiKey=k3y&password=pw&author=bob&Auth=zz#frag",
        ]);
        assert!(reason.contains("page=2"), "{reason}");
        assert!(reason.contains("access_token=<redacted>"), "{reason}");
        assert!(reason.contains("X-Amz-Signature=<redacted>"), "{reason}");
        assert!(reason.contains("ApiKey=<redacted>"), "{reason}");
        assert!(reason.contains("password=<redacted>"), "{reason}");
        assert!(reason.contains("Auth=<redacted>"), "{reason}");
        assert!(reason.contains("#frag"), "{reason}");
        for secret in ["abc123", "s1g", "k3y", "=pw", "=zz"] {
            assert!(!reason.contains(secret), "{reason}");
        }
    }

    #[test]
    fn the_reason_is_bounded_on_a_char_boundary() {
        static LONG: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| "é".repeat(5000));
        let reason = reason_of(&[LONG.as_str()]);
        assert!(reason.len() <= 1024 + 3, "bounded: {}", reason.len());
        assert!(reason.ends_with("..."));
        let stored = ryeos_app::runtime_db::ThreadFailureDiagnostics::new("spawn", &reason);
        assert!(stored.reason.len() <= 1024);
    }

    /// Both engine_error sites of a launch store the code-and-step terminal
    /// and record the diagnostics before finalizing, and none finalizes a
    /// bare string-only engine_error. The needles are assembled so this
    /// test's own text does not match them.
    #[test]
    fn both_spawn_failure_sites_record_the_diagnostics_before_finalizing() {
        let source = include_str!("runner.rs");
        let terminal_call = ["let payload = spawn_failure_", "terminal(&err);"].concat();
        assert_eq!(
            source.matches(terminal_call.as_str()).count(),
            2,
            "the detached and the waited spawn failures"
        );
        let record_call = ["record_engine_error_", "diagnostics("].concat();
        let recorded = source
            .match_indices(terminal_call.as_str())
            .filter(|(at, _)| {
                let tail = &source[*at + terminal_call.len()..];
                let finalize = tail.find("fail_").unwrap_or(tail.len());
                tail[..finalize].contains(record_call.as_str())
            })
            .count();
        assert_eq!(recorded, 2, "diagnostics are recorded before each finalize");
        let bare_guard = ["guard.fail_thread(", "\"engine_error\")"].concat();
        assert!(!source.contains(bare_guard.as_str()));
        let bare_static = [
            "fail_thread_static_owned(",
            "&bg_state, &bg_thread_id, \"engine_error\"",
        ]
        .concat();
        assert!(!source.contains(bare_static.as_str()));
    }

    /// A tool that failed for its own reason, or whose snapshot write is not
    /// running, is left as it was: a genuine failure stays a failure and is
    /// never reported as a snapshot in progress.
    #[test]
    fn a_failure_is_never_marked_as_a_snapshot_in_progress() {
        let failed = |code: &str| -> ExecutionCompletion {
            serde_json::from_value(serde_json::json!({
                "status": "failed",
                "outcome_code": code,
                "error": {"code": "snapshot_write_failed"},
            }))
            .expect("a failed completion")
        };
        for running in [true, false] {
            let mut completion = failed("exit:1");
            record_snapshot_in_progress(&mut completion, running);
            assert_eq!(
                completion.error,
                Some(serde_json::json!({"code": "snapshot_write_failed"})),
                "a failed tool was marked (write running: {running})"
            );
        }
        let mut stopped = failed("timeout");
        record_snapshot_in_progress(&mut stopped, false);
        assert!(
            stopped
                .error
                .as_ref()
                .unwrap()
                .get("snapshot_in_progress")
                .is_none()
        );
        record_snapshot_in_progress(&mut stopped, true);
        let error = stopped.error.as_ref().unwrap();
        assert_eq!(
            error["snapshot_in_progress"]["code"],
            "snapshot_in_progress"
        );
        assert_eq!(error["code"], "snapshot_write_failed");
    }

    /// A store that stored nothing, or failed, is a fault that names the thread
    /// and the step; a stored or already-held reason is not.
    #[test]
    fn a_reason_the_store_did_not_keep_is_a_fault_naming_the_thread_and_step() {
        use ryeos_app::runtime_db::FailureRecord;
        for kept in [FailureRecord::Written, FailureRecord::AlreadyHeld] {
            assert!(failure_record_fault("T-1", "spawn", &Ok(kept)).is_none());
        }
        let nothing = failure_record_fault("T-1", "spawn", &Ok(FailureRecord::NothingWritten))
            .expect("nothing written is a fault");
        assert!(
            nothing.contains("T-1") && nothing.contains("spawn"),
            "{nothing}"
        );
        let failed = failure_record_fault("T-2", "admit", &Err(anyhow::anyhow!("disk full")))
            .expect("a store error is a fault");
        assert!(
            failed.contains("T-2") && failed.contains("admit") && failed.contains("disk full"),
            "{failed}"
        );
    }
}

#[cfg(test)]
mod process_input_selection_tests {
    use super::*;

    #[test]
    fn only_projectless_private_input_delivery_defaults_spawn_cwd() {
        let scratch = Path::new("/owned-current-attempt/inputs");
        for project in [
            ProcessProjectClass::Projectless,
            ProcessProjectClass::Live,
            ProcessProjectClass::PinnedReadOnly,
            ProcessProjectClass::PinnedCow,
        ] {
            assert_eq!(private_input_default_cwd(project, false, scratch), None);
            assert_eq!(
                private_input_default_cwd(project, true, scratch),
                (project == ProcessProjectClass::Projectless).then(|| scratch.to_path_buf())
            );
        }
        let recovered = Path::new("/owned-recovered-attempt/inputs");
        assert_eq!(
            private_input_default_cwd(ProcessProjectClass::Projectless, true, recovered),
            Some(recovered.to_path_buf())
        );
    }

    #[test]
    fn sparse_input_targets_are_empty_and_leave_admitted_sources_untouched() {
        use ryeos_engine::external_content::ExternalContentKind::{File, Tree};
        let private = tempfile::tempdir().unwrap();
        let live = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(live.path().join(".ryeos/tools/test")).unwrap();
        std::fs::write(live.path().join(".ryeos/tools/test/main.py"), b"original").unwrap();
        let root = lillux::PinnedDirectory::open(private.path())
            .unwrap()
            .unwrap();
        for (relative, kind) in [
            (".ryeos/tools/test", Tree),
            ("vendor/simulator", Tree),
            ("contracts/input.json", File),
        ] {
            prepare_sparse_input_mount_target(&root, relative, kind).unwrap();
        }
        assert!(private.path().join(".ryeos/tools/test").is_dir());
        assert!(private.path().join("vendor/simulator").is_dir());
        assert_eq!(
            std::fs::read(private.path().join("contracts/input.json")).unwrap(),
            b""
        );
        assert!(!private.path().join(".ryeos/tools/test/main.py").exists());
        assert_eq!(
            std::fs::read(live.path().join(".ryeos/tools/test/main.py")).unwrap(),
            b"original"
        );
        assert!(!live.path().join("vendor").exists());
        assert!(!live.path().join("contracts").exists());
        assert!(prepare_sparse_input_mount_target(&root, "contracts/input.json", File).is_err());
    }

    #[test]
    fn sparse_input_targets_refuse_noncanonical_paths_and_symlink_parents() {
        use ryeos_engine::external_content::ExternalContentKind::Tree;
        let private = tempfile::tempdir().unwrap();
        let root = lillux::PinnedDirectory::open(private.path())
            .unwrap()
            .unwrap();
        for relative in [
            "",
            "/escape",
            "../escape",
            "one/../escape",
            "one//two",
            "one/",
        ] {
            assert!(
                prepare_sparse_input_mount_target(&root, relative, Tree).is_err(),
                "{relative}"
            );
        }
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), private.path().join("link")).unwrap();
            assert!(prepare_sparse_input_mount_target(&root, "link/escape", Tree).is_err());
            assert!(!outside.path().join("escape").exists());
        }
    }

    #[test]
    fn sparse_input_targets_reuse_owned_directories_but_refuse_other_leaf_types() {
        use ryeos_engine::external_content::ExternalContentKind::Tree;
        let private = tempfile::tempdir().unwrap();
        let root = lillux::PinnedDirectory::open(private.path())
            .unwrap()
            .unwrap();
        let existing = root
            .create_child(std::ffi::OsStr::new(".ryeos"), 0o700)
            .unwrap();
        let identity = existing.identity().unwrap();
        prepare_sparse_input_mount_target(&root, ".ryeos", Tree).unwrap();
        assert_eq!(
            root.open_child_directory(std::ffi::OsStr::new(".ryeos"))
                .unwrap()
                .unwrap()
                .identity()
                .unwrap(),
            identity
        );
        std::fs::write(private.path().join("file"), b"unchanged").unwrap();
        assert!(prepare_sparse_input_mount_target(&root, "file", Tree).is_err());
        assert_eq!(
            std::fs::read(private.path().join("file")).unwrap(),
            b"unchanged"
        );
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), private.path().join("link")).unwrap();
            assert!(prepare_sparse_input_mount_target(&root, "link", Tree).is_err());
            assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn sparse_input_targets_follow_owned_descriptor_not_replacement_path() {
        use ryeos_engine::external_content::ExternalContentKind::Tree;
        let base = tempfile::tempdir().unwrap();
        let original = base.path().join("private");
        let retained = base.path().join("retained");
        std::fs::create_dir(&original).unwrap();
        let root = lillux::PinnedDirectory::open(&original).unwrap().unwrap();
        std::fs::rename(&original, &retained).unwrap();
        std::fs::create_dir(&original).unwrap();
        prepare_sparse_input_mount_target(&root, ".ryeos/tools/test", Tree).unwrap();
        assert!(retained.join(".ryeos/tools/test").is_dir());
        assert!(!original.join(".ryeos").exists());
    }

    #[test]
    fn projectless_and_pinned_read_only_spawns_use_their_admitted_input_roots() {
        let scratch = Path::new("/exact-owned-execution/scratch");
        assert_eq!(
            process_isolation_workspace(ProcessProjectClass::Projectless, scratch),
            Some(scratch.to_path_buf())
        );
        let pinned = Path::new("/exact-materialized-snapshot/input");
        assert_eq!(
            process_isolation_workspace(ProcessProjectClass::PinnedReadOnly, pinned),
            Some(pinned.to_path_buf())
        );
        for project in [ProcessProjectClass::Live, ProcessProjectClass::PinnedCow] {
            assert_eq!(process_isolation_workspace(project, scratch), None);
        }
    }

    #[test]
    fn exact_input_root_selection_matrix_is_closed() {
        assert_eq!(
            select_process_input_root(ProcessProjectClass::Live, false, false, false, false, false),
            ProcessInputRootSelection::Existing
        );
        assert_eq!(
            select_process_input_root(ProcessProjectClass::Live, true, false, false, false, false),
            ProcessInputRootSelection::SparsePrivate
        );
        assert_eq!(
            select_process_input_root(ProcessProjectClass::Live, true, true, false, false, false),
            ProcessInputRootSelection::SparsePrivate
        );
        assert_eq!(
            select_process_input_root(
                ProcessProjectClass::PinnedReadOnly,
                false,
                false,
                false,
                false,
                false,
            ),
            ProcessInputRootSelection::PinnedReadOnlyPrivate
        );
        // Enforced with bindings: the bindings are mounted under the project
        // root, so the pinned project gets a scratch checkout to hold the
        // mount targets. Enforced without bindings keeps the shared,
        // immutable materialization.
        assert_eq!(
            select_process_input_root(
                ProcessProjectClass::PinnedReadOnly,
                true,
                true,
                false,
                false,
                false,
            ),
            ProcessInputRootSelection::PinnedReadOnlyPrivate
        );
        assert_eq!(
            select_process_input_root(
                ProcessProjectClass::PinnedReadOnly,
                false,
                true,
                false,
                false,
                false,
            ),
            ProcessInputRootSelection::Existing
        );
        assert_eq!(
            select_process_input_root(
                ProcessProjectClass::PinnedCow,
                true,
                false,
                false,
                false,
                false
            ),
            ProcessInputRootSelection::Existing
        );
        assert_eq!(
            select_process_input_root(
                ProcessProjectClass::PinnedCow,
                true,
                true,
                true,
                false,
                false
            ),
            ProcessInputRootSelection::CandidateIntegrationPrivate
        );
        assert_eq!(
            select_process_input_root(
                ProcessProjectClass::PinnedReadOnly,
                false,
                false,
                false,
                true,
                false,
            ),
            ProcessInputRootSelection::PinnedReadOnlyPrivate
        );
    }

    #[test]
    fn mount_targets_are_prepared_for_the_three_scratch_roots_only_when_mounted() {
        // live sparse root, mounted: prepared (as before)
        assert!(prepares_mount_targets(true, false, false, false));
        // pinned scratch checkout under an enforced class, mounted: prepared
        assert!(prepares_mount_targets(false, true, false, false));
        // a candidate integration's scratch checkout, mounted: prepared
        assert!(prepares_mount_targets(false, false, true, false));
        // copied into the private root: the copy creates the directories
        assert!(!prepares_mount_targets(true, false, false, true));
        assert!(!prepares_mount_targets(false, true, false, true));
        assert!(!prepares_mount_targets(false, false, true, true));
        // the shared pinned materialization or any other root: never touched
        assert!(!prepares_mount_targets(false, false, false, false));
        assert!(!prepares_mount_targets(false, false, false, true));
    }

    fn listing(root: &std::path::Path) -> Vec<String> {
        let mut found = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(directory) = pending.pop() {
            for entry in std::fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                if std::fs::symlink_metadata(&path).unwrap().is_dir() {
                    pending.push(path);
                    found.push(format!("{relative}/"));
                } else {
                    found.push(relative);
                }
            }
        }
        found.sort();
        found
    }

    /// A candidate integration's scratch checkout lacks the core integration
    /// wrapper's tool directory. Preparing its mount target adds exactly that
    /// directory and its missing ancestors, and nothing else.
    #[test]
    fn a_candidate_integration_root_gains_exactly_the_admitted_mount_target() {
        let scratch = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(scratch.path().join(".ryeos/knowledge")).unwrap();
        std::fs::write(
            scratch.path().join(".ryeos/knowledge/note.md"),
            b"candidate",
        )
        .unwrap();
        std::fs::write(scratch.path().join("README.md"), b"candidate").unwrap();
        let before = listing(scratch.path());
        let root = lillux::PinnedDirectory::open(scratch.path())
            .unwrap()
            .unwrap();
        let target = ".ryeos/tools/ryeos/core/integrate";

        prepare_sparse_input_mount_target(
            &root,
            target,
            ryeos_engine::external_content::ExternalContentKind::Tree,
        )
        .unwrap();

        let mut expected = before.clone();
        expected.extend(
            [
                ".ryeos/tools/",
                ".ryeos/tools/ryeos/",
                ".ryeos/tools/ryeos/core/",
                ".ryeos/tools/ryeos/core/integrate/",
            ]
            .map(String::from),
        );
        expected.sort();
        assert_eq!(listing(scratch.path()), expected);
    }

    /// A candidate integration's prepared view is handed to its wrapper
    /// read-only, through a proof that owns the scratch root; any other root
    /// keeps its authority.
    #[test]
    fn a_candidate_integration_view_is_read_only_with_a_proof_that_owns_its_root() {
        use ryeos_engine::isolation::IsolationProjectAuthority;
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".ryeos/knowledge")).unwrap();
        let note = b"candidate";
        std::fs::write(root.join(".ryeos/knowledge/note.md"), note).unwrap();
        let pinned = lillux::PinnedDirectory::open(&root).unwrap().unwrap();
        let checkout = ryeos_state::PinnedProjectMaterialization::from_observed_tree_for_test(
            "a".repeat(64),
            &root,
            std::collections::BTreeMap::from([(
                ".ryeos/knowledge/note.md".to_owned(),
                ryeos_state::objects::ProjectFile {
                    blob_hash: lillux::sha256_hex(note),
                    size: note.len() as u64,
                    normalized_mode: 0o644,
                },
            )]),
        )
        .unwrap();
        let target = ".ryeos/tools/ryeos/core/integrate";
        prepare_sparse_input_mount_target(
            &pinned,
            target,
            ryeos_engine::external_content::ExternalContentKind::Tree,
        )
        .unwrap();
        let targets = [prepared_view_target(
            target,
            ryeos_engine::external_content::ExternalContentKind::Tree,
        )];

        let mut authority = IsolationProjectAuthority::EphemeralScratch;
        let proof = prove_candidate_view(Some(checkout.clone()), &targets, &mut authority)
            .unwrap()
            .expect("a candidate view carries a proof");
        assert_eq!(authority, IsolationProjectAuthority::ReadOnly);
        assert!(proof.owns_path(&root).unwrap());
        proof.ensure_path_binding().unwrap();

        // A write after preparing is refused by the proof.
        std::fs::write(root.join("written"), b"x").unwrap();
        assert!(proof.ensure_path_binding().is_err());
        std::fs::remove_file(root.join("written")).unwrap();

        // Any other root has no checkout proof and keeps its authority.
        let mut other = IsolationProjectAuthority::EphemeralScratch;
        assert!(
            prove_candidate_view(None, &targets, &mut other)
                .unwrap()
                .is_none()
        );
        assert_eq!(other, IsolationProjectAuthority::EphemeralScratch);

        // A target the checkout holds as a file is refused, leaving the
        // authority writable.
        let mut refused_authority = IsolationProjectAuthority::EphemeralScratch;
        let clash = [ryeos_state::PreparedViewTarget::EmptyFile(
            ".ryeos/knowledge/note.md".to_owned(),
        )];
        assert!(prove_candidate_view(Some(checkout), &clash, &mut refused_authority).is_err());
        assert_eq!(
            refused_authority,
            IsolationProjectAuthority::EphemeralScratch
        );
    }

    /// A candidate integration's result is the daemon-mediated capture of its
    /// provenance's execution workspace, never of the admitted-input root its
    /// process is given. Targets prepared in that root, a directory leaf and
    /// a file leaf, stay there: the two roots are different directories and
    /// the workspace's captured tree and digest are unchanged.
    #[test]
    fn prepared_targets_stay_in_the_admitted_input_root_and_never_reach_the_capture() {
        let cache = tempfile::tempdir().unwrap();
        let thread_id = "T-00000000-0000-0000-0000-000000000066";
        let (input_path, lifeline) =
            ryeos_app::temp_dir_guard::create_admitted_input_workspace(cache.path(), thread_id)
                .unwrap();
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(workspace.path().join(".ryeos/knowledge")).unwrap();
        std::fs::write(workspace.path().join(".ryeos/knowledge/note.md"), b"c").unwrap();
        std::fs::write(workspace.path().join("README.md"), b"candidate").unwrap();
        let input = input_path.canonicalize().unwrap();
        let captured_root = workspace.path().canonicalize().unwrap();
        assert_ne!(input, captured_root);
        assert!(!input.starts_with(&captured_root) && !captured_root.starts_with(&input));

        let state = ryeos_app::test_support::TestState::open(
            cache.path().join("state").as_path(),
            std::sync::Arc::new(ryeos_state::TrustStore::new()),
        )
        .unwrap();
        let authority = state.pinned_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let policy = ryeos_state::objects::ProjectSnapshotPolicy::new(
            ryeos_state::project_sync::ProjectSyncScope::FullProject,
            Vec::new(),
            Vec::new(),
            Default::default(),
        )
        .unwrap();
        let capture = || {
            let project = lillux::PinnedDirectory::open(workspace.path())
                .unwrap()
                .unwrap();
            ryeos_project_capture::ingest_project_tree(&authority, &guard, &project, &policy)
                .unwrap()
        };
        let before = capture();

        let root = lifeline.owned_scratch_root().unwrap();
        prepare_sparse_input_mount_target(
            root,
            ".ryeos/tools/ryeos/core/integrate",
            ryeos_engine::external_content::ExternalContentKind::Tree,
        )
        .unwrap();
        prepare_sparse_input_mount_target(
            root,
            ".ryeos/config/integration-input.yaml",
            ryeos_engine::external_content::ExternalContentKind::File,
        )
        .unwrap();
        assert!(input.join(".ryeos/tools/ryeos/core/integrate").is_dir());
        assert!(input.join(".ryeos/config/integration-input.yaml").is_file());

        let after = capture();
        assert_eq!(after, before);
        assert_eq!(
            ryeos_state::objects::canonical_value_digest(&after.to_value()).unwrap(),
            ryeos_state::objects::canonical_value_digest(&before.to_value()).unwrap()
        );
    }

    /// A candidate integration's admitted-input view: a generation, X-66's
    /// prepared mount target, and its installed baseline.
    fn prepared_integration_view(
        cache: &std::path::Path,
    ) -> (std::path::PathBuf, Arc<TempDirGuard>) {
        let (path, lifeline) = ryeos_app::temp_dir_guard::create_admitted_input_workspace(
            cache,
            "T-00000000-0000-0000-0000-000000000067",
        )
        .unwrap();
        std::fs::create_dir_all(path.join(".ryeos/knowledge")).unwrap();
        std::fs::write(path.join("README.md"), b"candidate").unwrap();
        prepare_sparse_input_mount_target(
            lifeline.owned_scratch_root().unwrap(),
            ".ryeos/tools/ryeos/core/integrate",
            ryeos_engine::external_content::ExternalContentKind::Tree,
        )
        .unwrap();
        install_integration_view_baseline(&lifeline, INTEGRATION_VIEW_BOUNDS).unwrap();
        (path, lifeline)
    }

    /// Bounds a small view exceeds: too few entries, or too few bytes.
    fn exceeded_bounds() -> [IntegrationViewBounds; 2] {
        [
            IntegrationViewBounds {
                budget: lillux::DirectoryTraversalBudget {
                    max_entries: 1,
                    max_depth: 256,
                },
                max_bytes: INTEGRATION_VIEW_BOUNDS.max_bytes,
            },
            IntegrationViewBounds {
                budget: INTEGRATION_VIEW_BOUNDS.budget,
                max_bytes: 1,
            },
        ]
    }

    /// A view that exceeds its bounds fails closed, refused typed
    /// `InventoryFailed`, both when the baseline is taken and at exit.
    #[test]
    fn an_exceeded_bound_refuses_at_baseline_and_at_exit() {
        for bounds in exceeded_bounds() {
            let cache = tempfile::tempdir().unwrap();
            let (path, lifeline) = ryeos_app::temp_dir_guard::create_admitted_input_workspace(
                cache.path(),
                "T-00000000-0000-0000-0000-000000000069",
            )
            .unwrap();
            std::fs::create_dir_all(path.join(".ryeos/knowledge")).unwrap();
            std::fs::write(path.join("README.md"), b"candidate").unwrap();
            let error = install_integration_view_baseline(&lifeline, bounds).unwrap_err();
            assert_eq!(
                error.downcast_ref::<CandidateIntegrationWrapperWrote>(),
                Some(&CandidateIntegrationWrapperWrote::InventoryFailed),
                "{error:#}"
            );
            assert!(lifeline.prepared_view_baseline().is_none());

            let cache = tempfile::tempdir().unwrap();
            let (_path, lifeline) = prepared_integration_view(cache.path());
            assert_eq!(integration_view_refusal(Some(&lifeline)), None);
            assert_eq!(
                integration_view_refusal_within(Some(&lifeline), bounds),
                Some(CandidateIntegrationWrapperWrote::InventoryFailed)
            );
        }
    }

    /// The post-reap step both launch paths settle through: a changed view is
    /// refused typed and the thread holds no integration-completed fact; an
    /// unchanged view goes on to the completion record (here refused for the
    /// fixture's missing capsule, which shows the record was reached).
    #[test]
    #[cfg(target_os = "linux")]
    fn a_refused_integration_records_no_completion_fact() {
        use crate::augmentations::compose_context_positions::tests::{
            augmentation_child_record, lifecycle_test_state,
        };
        use ryeos_app::thread_lifecycle::{
            CANDIDATE_INTEGRATION_PROCESS_COMPLETED_EVENT, CandidateEvaluationAuthority,
            CandidateOperationPurpose,
        };
        let (_temp, _store_owner, state) = lifecycle_test_state();
        let thread_id = "T-00000000-0000-4000-8000-000000000067";
        state
            .state_store
            .create_thread_for_test(&augmentation_child_record(thread_id))
            .unwrap();
        let authority = CandidateEvaluationAuthority {
            schema_version: CandidateEvaluationAuthority::SCHEMA_VERSION,
            source_chain_root_id: "T-00000000-0000-4000-8000-000000000001".to_owned(),
            source_placement_thread_id: "T-00000000-0000-4000-8000-000000000002".to_owned(),
            owner_principal: "node:integration-view-test".to_owned(),
            base_snapshot_hash: "a".repeat(64),
            candidate_snapshot_hash: "c".repeat(64),
            candidate_validation_hash: "b".repeat(64),
            integration_operation_hash: Some("d".repeat(64)),
            integration_launch_id: Some("L-0123456789abcdef0123456789abcdef".to_owned()),
            purpose: CandidateOperationPurpose::Integrate {
                accepted_evaluation_hash: "e".repeat(64),
            },
        };
        let completion = ExecutionCompletion {
            status: ryeos_engine::contracts::ThreadTerminalStatus::Completed,
            outcome_code: Some("exit:0".into()),
            result: None,
            error: None,
            artifacts: vec![],
            final_cost: None,
            continuation_request: None,
            metadata: None,
            launch_failure_diagnostic: None,
        };
        let completion_facts = || {
            state
                .state_store
                .replay_events_of_types(
                    thread_id,
                    Some(thread_id),
                    None,
                    100,
                    1 << 20,
                    Some(&[CANDIDATE_INTEGRATION_PROCESS_COMPLETED_EVENT.to_owned()]),
                )
                .unwrap()
                .events
        };

        let cache = tempfile::tempdir().unwrap();
        let (path, lifeline) = prepared_integration_view(cache.path());
        std::fs::write(path.join("src-wrote.txt"), b"written").unwrap();
        let settled = settle_candidate_integration_completion(
            &state,
            thread_id,
            Some(&authority),
            &completion,
            Some(&lifeline),
        )
        .unwrap();
        let Err(refusal) = settled else {
            panic!("a changed view was not refused");
        };
        assert_eq!(
            refusal,
            CandidateIntegrationWrapperWrote::Changed("src-wrote.txt".into())
        );
        assert!(completion_facts().is_empty());

        let cache = tempfile::tempdir().unwrap();
        let (_path, lifeline) = prepared_integration_view(cache.path());
        let Err(error) = settle_candidate_integration_completion(
            &state,
            thread_id,
            Some(&authority),
            &completion,
            Some(&lifeline),
        ) else {
            panic!("an unchanged view did not reach the completion record");
        };
        assert!(
            format!("{error:#}").contains("has no admitted capsule"),
            "{error:#}"
        );
        assert!(completion_facts().is_empty());
    }

    /// The candidate integration's view check: prepared targets with no write
    /// are not refused; a write outside the view (the sandbox's private /tmp)
    /// is not refused; a write in the view is refused naming its path; an
    /// uninventoriable view is refused (fail closed); a root without a
    /// baseline is never checked.
    #[test]
    fn the_integration_view_check_refuses_only_a_changed_view_and_fails_closed() {
        let view = prepared_integration_view;

        let cache = tempfile::tempdir().unwrap();
        let (path, lifeline) = view(cache.path());
        assert_eq!(integration_view_refusal(Some(&lifeline)), None);
        let private_tmp = tempfile::tempdir().unwrap();
        std::fs::write(private_tmp.path().join("scratch"), b"temp").unwrap();
        assert_eq!(integration_view_refusal(Some(&lifeline)), None);
        std::fs::write(path.join("src-wrote.txt"), b"written").unwrap();
        assert_eq!(
            integration_view_refusal(Some(&lifeline)),
            Some(CandidateIntegrationWrapperWrote::Changed(
                "src-wrote.txt".into()
            ))
        );

        // A write that creates its directory is refused naming the file.
        let cache = tempfile::tempdir().unwrap();
        let (path, lifeline) = view(cache.path());
        std::fs::create_dir(path.join("src")).unwrap();
        std::fs::write(path.join("src/integration-wrote.txt"), b"written").unwrap();
        assert_eq!(
            integration_view_refusal(Some(&lifeline)),
            Some(CandidateIntegrationWrapperWrote::Changed(
                "src/integration-wrote.txt".into()
            ))
        );

        let cache = tempfile::tempdir().unwrap();
        let (path, lifeline) = view(cache.path());
        lillux::tree_entry::test_support::make_fifo(&path.join("pipe")).unwrap();
        assert_eq!(
            integration_view_refusal(Some(&lifeline)),
            Some(CandidateIntegrationWrapperWrote::InventoryFailed)
        );

        let cache = tempfile::tempdir().unwrap();
        let (path, other) = ryeos_app::temp_dir_guard::create_admitted_input_workspace(
            cache.path(),
            "T-00000000-0000-0000-0000-000000000068",
        )
        .unwrap();
        std::fs::write(path.join("anything"), b"x").unwrap();
        assert_eq!(integration_view_refusal(Some(&other)), None);
        assert_eq!(integration_view_refusal(None), None);
    }

    /// An entry of another kind at an ancestor or at the target refuses,
    /// typed, and nothing is created.
    #[test]
    fn a_wrong_kind_ancestor_or_target_is_refused_typed() {
        let scratch = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(scratch.path().join(".ryeos")).unwrap();
        std::fs::write(scratch.path().join(".ryeos/tools"), b"a file").unwrap();
        let root = lillux::PinnedDirectory::open(scratch.path())
            .unwrap()
            .unwrap();
        let before = listing(scratch.path());
        let error = prepare_sparse_input_mount_target(
            &root,
            ".ryeos/tools/ryeos/core/integrate",
            ryeos_engine::external_content::ExternalContentKind::Tree,
        )
        .unwrap_err();
        assert_eq!(
            overlay_placeholder_failure(&error),
            Some(json!({
                "code": OVERLAY_PLACEHOLDER_REFUSED,
                "reason": "component_not_directory",
                "path": ".ryeos/tools",
            }))
        );
        assert_eq!(listing(scratch.path()), before);

        std::fs::remove_file(scratch.path().join(".ryeos/tools")).unwrap();
        std::fs::create_dir_all(scratch.path().join(".ryeos/tools/ryeos/core")).unwrap();
        lillux::PinnedDirectory::open(&scratch.path().join(".ryeos/tools/ryeos/core"))
            .unwrap()
            .unwrap()
            .create_symlink(std::ffi::OsStr::new("integrate"), b"/tmp")
            .unwrap();
        let error = prepare_sparse_input_mount_target(
            &root,
            ".ryeos/tools/ryeos/core/integrate",
            ryeos_engine::external_content::ExternalContentKind::Tree,
        )
        .unwrap_err();
        assert_eq!(
            overlay_placeholder_failure(&error),
            Some(json!({
                "code": OVERLAY_PLACEHOLDER_REFUSED,
                "reason": "placeholder_not_directory",
                "path": ".ryeos/tools/ryeos/core/integrate",
            }))
        );

        // A file mount whose target is a directory.
        std::fs::create_dir_all(scratch.path().join("contracts/input.json")).unwrap();
        let error = prepare_sparse_input_mount_target(
            &root,
            "contracts/input.json",
            ryeos_engine::external_content::ExternalContentKind::File,
        )
        .unwrap_err();
        assert_eq!(
            overlay_placeholder_failure(&error),
            Some(json!({
                "code": OVERLAY_PLACEHOLDER_REFUSED,
                "reason": "placeholder_not_regular_file",
                "path": "contracts/input.json",
            }))
        );
    }

    /// The scratch root of a pinned project carries no `.ryeos/tools/...` of the
    /// bundle-provided tool, so the item-directory mount's target is made
    /// there, and only there: an exact empty directory, nothing copied.
    #[test]
    fn the_item_directory_target_is_made_under_a_pinned_scratch_root() {
        let scratch = tempfile::tempdir().unwrap();
        // A scratch checkout of a candidate project: it has its own tree and
        // no copy of the core bundle's tool directory.
        std::fs::create_dir_all(scratch.path().join(".ryeos/knowledge")).unwrap();
        std::fs::write(scratch.path().join("README.md"), b"candidate").unwrap();
        let root = lillux::PinnedDirectory::open(scratch.path())
            .unwrap()
            .unwrap();
        let target = ".ryeos/tools/ryeos/core/evaluate";
        assert!(!scratch.path().join(target).exists());

        prepare_sparse_input_mount_target(
            &root,
            target,
            ryeos_engine::external_content::ExternalContentKind::Tree,
        )
        .unwrap();

        let made = scratch.path().join(target);
        assert!(
            made.is_dir(),
            "the mount target exists under the scratch root"
        );
        assert_eq!(
            std::fs::read_dir(&made).unwrap().count(),
            0,
            "nothing is copied in"
        );
        assert_eq!(
            std::fs::read(scratch.path().join("README.md")).unwrap(),
            b"candidate",
            "the project's own files are untouched"
        );
        // Preparing it again is idempotent (a retried launch).
        prepare_sparse_input_mount_target(
            &root,
            target,
            ryeos_engine::external_content::ExternalContentKind::Tree,
        )
        .unwrap();
    }

    /// A detached child's workspace input is data mounted by hash into a
    /// private root, whatever the child's own project class or tool shape:
    /// the process never receives the parent's workspace, an existing
    /// checkout, or the live project.
    #[test]
    fn a_workspace_input_forces_a_private_by_hash_root_for_every_project_class() {
        for project in [
            ProcessProjectClass::Live,
            ProcessProjectClass::Projectless,
            ProcessProjectClass::PinnedReadOnly,
            ProcessProjectClass::PinnedCow,
        ] {
            for has_bindings in [false, true] {
                for isolation_enforced in [false, true] {
                    assert_eq!(
                        select_process_input_root(
                            project,
                            has_bindings,
                            isolation_enforced,
                            false,
                            false,
                            true,
                        ),
                        ProcessInputRootSelection::PinnedReadOnlyPrivate,
                        "{project:?} bindings={has_bindings} enforced={isolation_enforced}"
                    );
                }
            }
        }
        // Without an input the child's own class still decides.
        assert_eq!(
            select_process_input_root(
                ProcessProjectClass::PinnedCow,
                true,
                true,
                false,
                false,
                false
            ),
            ProcessInputRootSelection::Existing
        );
    }

    fn sourced_python_tool_resolution(
        with_source: bool,
    ) -> ryeos_engine::resolution::ResolutionOutput {
        use ryeos_engine::contracts::{ItemSourceRoot, ItemSpace};
        use ryeos_engine::resolution::{
            KindComposedView, ResolutionOutput, ResolutionStepName, ResolvedAncestor, TrustClass,
        };
        let mut derived = std::collections::HashMap::new();
        if with_source {
            derived.insert(
                ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY.to_owned(),
                json!({}),
            );
        }
        ResolutionOutput {
            root: ResolvedAncestor {
                requested_id: "tool:acme/sweep".to_owned(),
                resolved_ref: "tool:acme/sweep".to_owned(),
                source_path: "/fixture/sweep.yaml".into(),
                source_space: ItemSpace::Project,
                source_root: ItemSourceRoot::Project,
                trust_class: TrustClass::TrustedProject,
                signer_fingerprint: Some("e".repeat(64)),
                alias_resolution: None,
                added_by: ResolutionStepName::PipelineInit,
                raw_content: "executor_id: tool:ryeos/core/runtimes/python/script\n".to_owned(),
                source_content_digest: "f".repeat(64),
                raw_content_digest: "1".repeat(64),
            },
            ancestors: Vec::new(),
            references_edges: Vec::new(),
            referenced_items: Vec::new(),
            step_outputs: Default::default(),
            effective_trust_class: TrustClass::TrustedProject,
            composed: KindComposedView {
                composed: Value::Null,
                derived: derived.into_iter().collect(),
                policy_facts: Default::default(),
            },
        }
    }

    #[test]
    fn live_project_refusal_is_typed_and_names_tool_runtime_and_ways_out() {
        let resolution = sourced_python_tool_resolution(true);
        // The refusal applies exactly where the selection is SparsePrivate.
        assert_eq!(
            select_process_input_root(ProcessProjectClass::Live, true, false, false, false, false),
            ProcessInputRootSelection::SparsePrivate
        );
        for access in [
            ryeos_state::objects::LiveProjectAccess::ReadWrite,
            ryeos_state::objects::LiveProjectAccess::ReadOnly,
        ] {
            let error = anyhow::Error::new(live_project_unavailable_error(&resolution, access));
            let classified =
                super::super::external_content::classify_quarantined_large_object(&error)
                    .expect("typed refusal classifies");
            assert_eq!(
                classified.code(),
                "live_project_unavailable_to_sourced_runtime"
            );
            let text = classified.to_string();
            assert!(text.contains("tool:acme/sweep"), "{text}");
            assert!(
                text.contains("tool:ryeos/core/runtimes/python/script"),
                "{text}"
            );
            assert!(text.contains("source_scope"), "{text}");
            assert!(text.contains("@subprocess"), "{text}");
            assert!(text.contains("--pin-project"), "{text}");
        }
        // Only an explicit live demand is refused; a defaulted launch keeps
        // its sparse private root.
        assert!(live_project_refusal_applies(
            ProcessInputRootSelection::SparsePrivate,
            true
        ));
        assert!(!live_project_refusal_applies(
            ProcessInputRootSelection::SparsePrivate,
            false
        ));
        assert!(!live_project_refusal_applies(
            ProcessInputRootSelection::Existing,
            true
        ));
        // Not live, or no bindings: selection never reaches the refusal.
        for project in [
            ProcessProjectClass::Projectless,
            ProcessProjectClass::PinnedCow,
        ] {
            assert_ne!(
                select_process_input_root(project, true, false, false, false, false),
                ProcessInputRootSelection::SparsePrivate
            );
        }
        assert_ne!(
            select_process_input_root(ProcessProjectClass::Live, false, false, false, false, false),
            ProcessInputRootSelection::SparsePrivate
        );
    }

    #[test]
    fn disabled_binding_delivery_copies_only_into_private_or_owned_roots() {
        assert!(!bindings_require_private_copy(
            ProcessProjectClass::Live,
            ProcessInputRootSelection::SparsePrivate,
            true,
            true,
        ));
        assert!(bindings_require_private_copy(
            ProcessProjectClass::Live,
            ProcessInputRootSelection::SparsePrivate,
            true,
            false,
        ));
        assert!(bindings_require_private_copy(
            ProcessProjectClass::Projectless,
            ProcessInputRootSelection::Existing,
            true,
            false,
        ));
        assert!(bindings_require_private_copy(
            ProcessProjectClass::PinnedCow,
            ProcessInputRootSelection::Existing,
            true,
            false,
        ));
        assert!(!bindings_require_private_copy(
            ProcessProjectClass::Live,
            ProcessInputRootSelection::Existing,
            false,
            false,
        ));
    }
}

fn validate_process_inputs_outside_workspace_outputs(
    state: &AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    partition: &ryeos_state::objects::WorkspaceOutputPartition,
    source_placement: super::source_closure::SourceMountPlacement,
) -> Result<()> {
    partition.validate()?;
    let mut mounts = super::external_content::admitted_realization_mounts(resolution)?;
    if source_placement == super::source_closure::SourceMountPlacement::Project
        && let Some(source) = super::source_closure::admitted_source_mount(state, resolution)?
    {
        mounts.push(source);
    }
    for mount in mounts {
        let mount = Path::new(&mount);
        for output in &partition.roots {
            let output_path = Path::new(&output.path);
            if mount.starts_with(output_path) || output_path.starts_with(mount) {
                anyhow::bail!(
                    "workspace output `{}` overlaps process input mount `{}`",
                    output.name,
                    mount.display()
                );
            }
        }
    }
    Ok(())
}

fn restore_process_workspace_output_generation(
    state: &AppState,
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    source: &ryeos_state::PinnedProjectMaterialization,
    partition: &ryeos_state::objects::WorkspaceOutputPartition,
    capture_hash: &str,
    budget: &super::external_content::PrivateMaterializationBudget,
) -> Result<()> {
    super::workspace_outputs::admission::validate_current_bounds(state, partition)?;
    let cas = authority.cas_store()?;
    let value = ryeos_state::object_closure::load_exact_cas_object_with_cas(
        &cas,
        capture_hash,
        ryeos_state::objects::MAX_WORKSPACE_OUTPUT_CAPTURE_BYTES as u64,
    )?;
    let capture = ryeos_state::objects::WorkspaceOutputCapture::from_value(&value)?;
    if capture.partition != *partition
        || capture.result_project_snapshot_hash != source.snapshot_hash()
    {
        anyhow::bail!("workspace output capture contradicts the selected process generation");
    }
    let result = ryeos_state::project_materialization::load_project_snapshot_bounded(
        &cas,
        &capture.result_project_snapshot_hash,
    )?
    .ok_or_else(|| anyhow::anyhow!("workspace output result snapshot is unavailable"))?;
    let policy = ryeos_state::project_materialization::load_project_policy_bounded(
        &cas,
        &partition.project_snapshot_policy_hash,
    )?
    .ok_or_else(|| anyhow::anyhow!("workspace output capture policy is unavailable"))?;
    partition.validate_result_source_policy(&result, &policy)?;
    super::workspace_outputs::restore_workspace_outputs_before_view(
        authority,
        guard,
        source,
        &capture,
        &policy,
        budget,
        Some(&state.state_store),
    )
}

fn live_project_unavailable_error(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    access: ryeos_state::objects::LiveProjectAccess,
) -> LiveProjectUnavailableToSourcedRuntime {
    let tool = resolution.root.resolved_ref.as_str();
    // The tool header is YAML or a `# ryeos-tool:` comment block; either way
    // the declared executor is the line `executor_id: <ref>`.
    let runtime = resolution
        .root
        .raw_content
        .lines()
        .find_map(|line| {
            line.trim_start_matches(['#', ' ', '\t'])
                .strip_prefix("executor_id:")
        })
        .map(|value| value.trim().trim_matches(['"', '\'']).to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "its executor chain".to_owned());
    let has_source = resolution
        .composed
        .derived
        .contains_key(ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY);
    let access = match access {
        ryeos_state::objects::LiveProjectAccess::ReadOnly => "read_only",
        ryeos_state::objects::LiveProjectAccess::ReadWrite => "read_write",
    };
    ryeos_engine::execution_contract::live_project_unavailable_error(
        tool, &runtime, has_source, access,
    )
}

/// A large object scrub quarantined surfaces here, at store redemption after
/// thread birth. Keep it the typed operator-correctable refusal rather than an
/// internal failure; the thread is still failed by the caller.
pub(crate) fn classify_prepared_input_error(error: anyhow::Error) -> anyhow::Error {
    match super::external_content::classify_quarantined_large_object(&error) {
        Some(typed) => anyhow::Error::new(typed),
        None => error,
    }
}

pub(crate) fn prepare_process_inputs(
    state: &AppState,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    provenance: &ExecutionProvenance,
    thread_id: &str,
    retained_resolution: &ryeos_engine::resolution::ResolutionOutput,
    base_path: &Path,
    source_placement: super::source_closure::SourceMountPlacement,
    private_runtime_view_realizations: bool,
) -> Result<PreparedProcessInputs> {
    // `retained_resolution` is the execution being spawned. For a borrowed
    // child this already materializes/mounts the child's finalized source and
    // external realizations into the borrowed workspace while preserving the
    // parent's workspace lifeline. Do not route a managed parent's prepared
    // launch dependencies around this path as a second child environment.
    super::source_closure::validate_external_mount_separation(
        state,
        retained_resolution,
        source_placement,
    )?;
    let has_bindings = retained_resolution_has_filesystem_bindings(retained_resolution)?;
    let project_class = process_project_class(provenance);
    let workspace_outputs = provenance.project_authority().workspace_outputs();
    if let Some(outputs) = workspace_outputs {
        validate_process_inputs_outside_workspace_outputs(
            state,
            retained_resolution,
            &outputs.partition,
            source_placement,
        )?;
    }
    let immutable_input_generation = provenance.immutable_workspace_input_generation();
    // Only a pinned root carries a detached child's workspace input; an
    // immutable borrowed child already runs from its own input materialization.
    // The process sees this input as a private scratch copy, not as the
    // child's own pinned workspace (see `select_process_input_root`).
    let by_hash_workspace_input = matches!(
        provenance,
        ExecutionProvenance::RootPinnedGeneration {
            workspace_input: Some(_),
            ..
        }
    );
    if let Some(generation) = &immutable_input_generation {
        generation.validate()?;
        if generation.output_capture_hash.is_some() && workspace_outputs.is_none() {
            anyhow::bail!(
                "immutable workspace input source/output pair contradicts subject authority"
            );
        }
    }
    let pinned_read_only_generation = match project_class {
        ProcessProjectClass::PinnedReadOnly => Some(match immutable_input_generation.clone() {
            Some(generation) => generation,
            None => ryeos_state::objects::WorkspaceGenerationPair {
                snapshot_hash: provenance
                    .project_authority()
                    .operational_snapshot_projection()
                    .ok_or_else(|| anyhow::anyhow!("pinned process lost its source generation"))?
                    .to_owned(),
                output_capture_hash: workspace_outputs
                    .and_then(|outputs| outputs.capture_hash.clone()),
            },
        }),
        ProcessProjectClass::PinnedCow if by_hash_workspace_input => {
            immutable_input_generation.clone()
        }
        ProcessProjectClass::Live
        | ProcessProjectClass::Projectless
        | ProcessProjectClass::PinnedCow => None,
    };
    if let Some(generation) = &pinned_read_only_generation {
        generation.validate()?;
    }
    let restore_outputs = pinned_read_only_generation
        .as_ref()
        .is_some_and(|generation| generation.output_capture_hash.is_some());
    let candidate_integration = provenance
        .candidate_evaluation_scope()
        .is_some_and(|scope| {
            matches!(
                &scope.authority().purpose,
                ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. }
            )
        });
    let root_selection = select_process_input_root(
        project_class,
        has_bindings,
        isolation.is_enforced(),
        candidate_integration,
        restore_outputs,
        by_hash_workspace_input,
    );
    let live_private_root = root_selection == ProcessInputRootSelection::SparsePrivate;
    // A request that explicitly demanded the live project (`--live-project`,
    // execution policy `project.intent: live`, or a schedule's `live_direct`
    // policy; every child inherits it) can never reach it from a private
    // admitted-input root: refuse rather than run with the project silently
    // absent. A request that only defaulted to a live project keeps whatever
    // root the tool shape gets (see the root table in execution-isolation.md).
    if live_project_refusal_applies(
        root_selection,
        provenance.project_authority().demands_live_project(),
    ) && let Some(live) = provenance.project_authority().live_access()
    {
        return Err(anyhow::Error::new(live_project_unavailable_error(
            retained_resolution,
            live.access,
        )));
    }
    // Record what the tool actually gets; the sealed capsule only knows the
    // request's intent. Kind only, no paths.
    state
        .threads
        .record_process_input_root_selected(
            thread_id,
            process_input_root_kind(project_class, root_selection),
        )
        .context("record the selected process input root")?;
    let pinned_read_only_private_root =
        root_selection == ProcessInputRootSelection::PinnedReadOnlyPrivate;
    let candidate_integration_private_root =
        root_selection == ProcessInputRootSelection::CandidateIntegrationPrivate;

    let (path, lifeline, mut isolation_project_authority, isolation_live_access_authority) =
        if live_private_root || pinned_read_only_private_root || candidate_integration_private_root
        {
            let (path, lifeline) = ryeos_app::temp_dir_guard::create_admitted_input_workspace(
                &state.config.runtime_root().cache(),
                thread_id,
            )?;
            (
                path,
                Some(lifeline),
                // Starts as a writable scratch; a candidate integration's view
                // is proved and handed to the wrapper read-only once its mount
                // targets exist (below). Its integrity is also the inventory,
                // compared once the process tree has settled.
                ryeos_engine::isolation::IsolationProjectAuthority::EphemeralScratch,
                None,
            )
        } else {
            (
                base_path.to_path_buf(),
                None,
                provenance.isolation_project_authority(),
                provenance.isolation_live_access_authority()?,
            )
        };

    let private_copy = bindings_require_private_copy(
        project_class,
        root_selection,
        has_bindings,
        isolation.is_enforced(),
    );
    let budget =
        (private_copy || pinned_read_only_private_root || candidate_integration_private_root)
            .then(super::external_content::private_materialization_budget)
            .transpose()?;
    // The checkout's own proof, kept for a candidate integration so its prepared
    // view can be proved once the mount targets exist.
    let mut candidate_checkout_proof = None;
    if pinned_read_only_private_root || candidate_integration_private_root {
        let snapshot_hash = pinned_read_only_generation
            .as_ref()
            .map(|generation| generation.snapshot_hash.as_str())
            .or_else(|| {
                provenance
                    .project_authority()
                    .operational_snapshot_projection()
            })
            .ok_or_else(|| anyhow::anyhow!("private pinned root lost its source generation"))?;
        let authority = super::pinned_state_authority(state)?;
        let guard = authority.acquire_shared_guard()?;
        let cache = super::cache::MaterializationCache::new(
            state.config.runtime_root().cache().join("snapshots"),
        );
        let (materialized_path, generation_lease, source_materialization) =
            super::checkout_project_snapshot(
                &authority,
                &guard,
                snapshot_hash,
                super::ProjectMaterialization::PrivateWritableWorkspace {
                    target_dir: &path,
                    budget: budget.as_ref(),
                },
                &cache,
            )?;
        if materialized_path != path {
            anyhow::bail!("private pinned project materialization changed its selected root");
        }
        lifeline
            .as_ref()
            .expect("private pinned project root always has a lifeline")
            .retain_lease(generation_lease);
        if candidate_integration_private_root {
            candidate_checkout_proof = Some(source_materialization.clone());
        }
        if let Some(capture_hash) = pinned_read_only_generation
            .as_ref()
            .and_then(|generation| generation.output_capture_hash.as_deref())
        {
            let partition = workspace_outputs
                .map(|outputs| &outputs.partition)
                .ok_or_else(|| anyhow::anyhow!("workspace output capture lost its partition"))?;
            restore_process_workspace_output_generation(
                state,
                &authority,
                &guard,
                &source_materialization,
                partition,
                capture_hash,
                budget
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("workspace output restore has no budget"))?,
            )?;
        }
    }

    // Only a copy-on-write project view has a lower whose base generation
    // decides which source-mount destinations are placeholders.
    // It is the workspace journal's base generation, the same one the freeze
    // reads, and must agree with this launch's pinned provenance.
    let copy_on_write_base = if isolation_project_authority
        == ryeos_engine::isolation::IsolationProjectAuthority::RuntimeWorkspace
    {
        let workspace_id = path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .ok_or_else(|| anyhow::anyhow!("copy-on-write project has no workspace id"))?;
        let record = state
            .state_store
            .execution_workspace(workspace_id)?
            .ok_or_else(|| anyhow::anyhow!("copy-on-write workspace journal row is missing"))?;
        anyhow::ensure!(
            provenance.pinned_snapshot_hash() == Some(record.base_snapshot.as_str()),
            "copy-on-write launch provenance contradicts its workspace base generation"
        );
        Some(record.base_snapshot)
    } else {
        None
    };
    let (external, source) = if private_copy {
        let budget = match budget.as_ref() {
            Some(budget) => budget,
            None => {
                anyhow::bail!("private input delivery has no armed materialization budget")
            }
        };
        let external = if private_runtime_view_realizations {
            // The view lives under the private scratch root, whose lifeline
            // outlives the process; only its path is handed to the child.
            let view = super::persistent_session::create_node_owned_runtime_view(&path)?;
            super::external_content::bind_external_realizations_in_private_runtime_view_with_budget(
                state,
                retained_resolution,
                view.path(),
                budget,
            )?
        } else {
            super::external_content::bind_external_realizations_in_private_workspace_with_budget(
                state,
                retained_resolution,
                &path,
                budget,
            )?
        };
        (
            external,
            super::source_closure::bind_source_in_private_workspace_with_budget(
                state,
                retained_resolution,
                &path,
                budget,
            )?,
        )
    } else {
        (
            super::external_content::bind_external_realizations(state, retained_resolution, &path)?,
            super::source_closure::bind_source(
                state,
                retained_resolution,
                &path,
                source_placement,
                copy_on_write_base.as_deref(),
            )?,
        )
    };
    let mut prepared_view_targets = Vec::new();
    if prepares_mount_targets(
        live_private_root,
        pinned_read_only_private_root,
        candidate_integration_private_root,
        private_copy,
    ) {
        let root = lifeline
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("sparse input root lost its owner"))?
            .owned_scratch_root()?;
        if let Some(external) = external.as_ref() {
            for (relative, kind) in external.project_mount_targets() {
                prepare_sparse_input_mount_target(root, relative, kind)?;
                prepared_view_targets.push(prepared_view_target(relative, kind));
            }
        }
        if source_placement == super::source_closure::SourceMountPlacement::Project
            && let Some(relative) =
                super::source_closure::admitted_source_mount(state, retained_resolution)?
        {
            prepare_sparse_input_mount_target(
                root,
                &relative,
                ryeos_engine::external_content::ExternalContentKind::Tree,
            )?;
            prepared_view_targets.push(prepared_view_target(
                &relative,
                ryeos_engine::external_content::ExternalContentKind::Tree,
            ));
        }
    }
    if let Some(budget) = budget.as_ref() {
        budget.emit_metrics(thread_id)?;
    }
    if let Some(external) = external.as_ref() {
        external.emit_binding_metrics(thread_id);
    }
    // Private copied inputs have their own scratch authority. Only an exact
    // unchanged immutable input may carry the retained materialization proof.
    // A candidate integration's prepared view (its generation plus the exact
    // mount targets) is inventoried before the process exists; any change by
    // the time the process tree has settled refuses the integration.
    if candidate_integration_private_root {
        let root = lifeline
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("candidate integration view lost its owner"))?;
        install_integration_view_baseline(root, INTEGRATION_VIEW_BOUNDS)?;
    }
    // The candidate's prepared view (the snapshot's files plus exactly the
    // mount targets above) is proved read-only for the wrapper: a write fails
    // at the process, and the exit comparison above stays as the second check.
    let candidate_view_proof = prove_candidate_view(
        candidate_checkout_proof,
        &prepared_view_targets,
        &mut isolation_project_authority,
    )?;
    // A sourced tool's private root is discarded with the process: inventory
    // it now so a write there is named when the process tree settles.
    if live_private_root {
        let root = lifeline
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("sparse input root lost its owner"))?;
        discarded_writes::install_baseline(root)?;
    }
    let isolation_immutable_project = if let Some(proof) = candidate_view_proof {
        anyhow::ensure!(
            proof.owns_path(&path)?,
            "candidate integration view proof does not own its scratch root"
        );
        Some(proof)
    } else if isolation_project_authority
        == ryeos_engine::isolation::IsolationProjectAuthority::ReadOnly
    {
        let proof = provenance.execution_input_materialization();
        if let Some(proof) = proof {
            anyhow::ensure!(
                proof.owns_path(&path)?,
                "immutable process input does not match retained materialization"
            );
        }
        proof.cloned()
    } else {
        None
    };
    Ok(PreparedProcessInputs {
        default_input_cwd: private_input_default_cwd(project_class, private_copy, &path),
        path,
        lifeline,
        isolation_project_authority,
        isolation_immutable_project,
        isolation_live_access_authority,
        external,
        source,
    })
}

/// Fresh direct-program authority captured before executor compilation. A
/// failed later compile drops the staged publication; it never turns source
/// bytes discovered after compilation into admitted behavior.
pub(crate) struct FinalizedDirectAdmission {
    program: ryeos_engine::effective_program::FinalizedEffectiveProgram,
    publication: Option<super::PendingCasPublication>,
    source_policy: Option<ryeos_engine::launch::plan_builder::ExecutorSourcePolicyProjection>,
}

/// Concrete root used to compile an admitted direct plan before its paths are
/// normalized into the portable execution closure. For a pinned snapshot this
/// is the verified subject materialization, which can differ from the process
/// input workspace selected later for a child or private execution.
fn admitted_direct_project_root(params: &ExecutionParams) -> Result<Option<&Path>> {
    match &params.resolved.plan_context.project_context {
        ProjectContext::LocalPath { path } => Ok(Some(path.as_path())),
        ProjectContext::SnapshotHash { hash } => {
            let root = params.provenance.subject_effective_path();
            anyhow::ensure!(
                params.provenance.pinned_snapshot_hash() == Some(hash.as_str())
                    && params
                        .resolved
                        .resolved_item
                        .materialized_project_root
                        .as_deref()
                        == Some(root),
                "pinned direct plan root differs from its verified subject materialization"
            );
            Ok(Some(root))
        }
        ProjectContext::None | ProjectContext::ProjectRef { .. } => Ok(None),
    }
}

fn admitted_root_launch_metadata(
    state: &AppState,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    params: &ExecutionParams,
    project_authority: ryeos_state::objects::ExecutionProjectAuthority,
    finalized: FinalizedDirectAdmission,
    prepared_plan: &mut thread_lifecycle::PreparedItemPlan,
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
    preflighted: Option<&ryeos_app::external_placement::PreflightedExternalEndpoint>,
) -> Result<(
    ryeos_app::launch_metadata::RuntimeLaunchMetadata,
    DirectExternalRealizations,
)> {
    let runtime_ref = match &params.runtime_ref {
        Some(runtime_ref) => runtime_ref.clone(),
        None => prepared_plan.runtime_ref()?.to_owned(),
    };
    let FinalizedDirectAdmission {
        program: finalized_program,
        publication: mut external_publication,
        source_policy,
    } = finalized;
    if let Some(parent_thread_id) = params.parent_thread_id.as_deref() {
        let (filesystem, network) =
            super::execution_realization::admitted_parent_isolation_ceilings(
                state,
                parent_thread_id,
            )?;
        let resources = super::execution_realization::admitted_parent_resource_authority_ceiling(
            state,
            parent_thread_id,
        )?;
        prepared_plan.restrict_isolation_authority(filesystem, network, resources);
    }
    if let Some(source_policy) = source_policy.as_ref() {
        source_policy.assert_matches_plan(prepared_plan.execution_plan())?;
    }
    let sealed = SealedRootExecutionRequest::capture_finalized(
        &params.resolved,
        runtime_ref.clone(),
        &finalized_program,
        params.handler_context.as_ref(),
    )?;
    let stable_project_identity = match &project_authority {
        ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. } => None,
        _ => Some(
            ryeos_app::launch_metadata::StableProjectIdentity::from_path(
                params.provenance.original_project_path(),
                &params.resolved.origin_site_id,
            )?,
        ),
    };
    let local_overlay_root = matches!(
        project_authority.environment(),
        ryeos_state::objects::EnvironmentAuthority::ProjectOverlay { .. }
    )
    .then(|| params.provenance.original_project_path().to_path_buf());
    let live_root_identity =
        ResumeContext::live_root_identity_for(&project_authority, &params.provenance)?;
    let resume = ResumeContext {
        kind: params.resolved.kind.clone(),
        item_ref: params.resolved.item_ref.clone(),
        ref_bindings: params.resolved.ref_bindings.clone(),
        product_selections: params.resolved.product_selections.clone(),
        launch_mode: params.resolved.launch_mode.clone(),
        parameters: params.parameters.clone(),
        project_context: params.resolved.plan_context.project_context.clone(),
        project_authority,
        lifecycle_authority: params.lifecycle_authority,
        stable_project_identity,
        local_overlay_root,
        original_snapshot_hash: params.provenance.pinned_snapshot_hash().map(str::to_owned),
        original_pushed_head_ref:
            ryeos_app::launch_metadata::OriginalPushedHeadRef::from_provenance(&params.provenance),
        state_root: params
            .provenance
            .state_root_override()
            .map(std::path::Path::to_path_buf),
        current_site_id: params.resolved.current_site_id.clone(),
        origin_site_id: params.resolved.origin_site_id.clone(),
        requested_by: params.resolved.plan_context.requested_by.clone(),
        execution_hints: params.resolved.plan_context.execution_hints.clone(),
        scheduled_fire: params.resolved.plan_context.scheduled_fire.clone(),
        effective_caps: params.effective_caps.clone(),
        parent_delegation_caps: None,
        thread_ceiling: params.thread_ceiling,
        workspace_input: None,
        evaluator_origin_chain: params.evaluator_origin_chain.clone(),
        executor_ref: Some(params.resolved.executor_ref.clone()),
        runtime_ref: Some(runtime_ref),
        live_root_identity,
        confined_workspace: params
            .provenance
            .confined_workspace()
            .map(Path::to_path_buf),
    };
    let concrete_project_root = admitted_direct_project_root(params)?;
    let admitted_project_root = prepared_plan.bind_logical_project_root(concrete_project_root)?;
    let admitted_artifact_identity =
        prepared_plan.admitted_artifact_identity(&params.resolved, protocol)?;
    let (realization_contract_ref, realization_contract_digest) = match &admitted_artifact_identity
    {
        ryeos_state::objects::AdmittedLaunchArtifactIdentity::DirectItemExecutor {
            runtime_identity,
            ..
        } => (
            runtime_identity.runtime_ref.clone(),
            runtime_identity.runtime_content_hash.clone(),
        ),
        ryeos_state::objects::AdmittedLaunchArtifactIdentity::ManagedRuntime { .. } => {
            anyhow::bail!("direct launch produced a managed runtime artifact identity")
        }
    };
    let direct_executable_identity = match &admitted_artifact_identity {
        ryeos_state::objects::AdmittedLaunchArtifactIdentity::DirectItemExecutor {
            executable_identity,
            ..
        } => Some(executable_identity),
        ryeos_state::objects::AdmittedLaunchArtifactIdentity::ManagedRuntime { .. } => None,
    };
    ensure_restart_eligible_artifact(
        params.lifecycle_authority,
        &params.resolved.item_ref,
        direct_executable_identity,
    )?;
    let cas = state.state_store.pinned_state_authority()?.cas_store()?;
    prepared_plan.confirm_external_preflight_guarded(state, preflighted)?;
    let execution_closure = prepared_plan.admit_execution_closure(
        &cas,
        isolation,
        protocol,
        &params.provenance.request_engine().node_trust_store,
        admitted_project_root.as_deref(),
        Some(&resume.project_authority),
    )?;
    let mut metadata = ryeos_app::launch_metadata::RuntimeLaunchMetadata::admitted(format!(
        "sha256:{}",
        state.node_policy.generation_digest()
    ))
    .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::DirectItemExecutor)
    .with_admitted_artifact_identity(admitted_artifact_identity)
    .with_admitted_execution_closure(execution_closure)
    .with_resume_context(resume)
    .with_sealed_root_request(sealed);
    metadata = super::launch::with_root_covering_authority(
        metadata,
        &params.acting_principal,
        params.handler_context.as_ref(),
    );
    // External guest requirements were checked above and admit no controller
    // device resources. Host architecture/availability is not guest authority.
    let selected_resources = match prepared_plan.execution_plan().endpoint_requirement {
        ryeos_engine::contracts::ExecutionEndpointRequirement::Local {} => Some(
            state
                .execution_resources
                .select(prepared_plan.target_requirement())?,
        ),
        ryeos_engine::contracts::ExecutionEndpointRequirement::External { .. } => None,
    };
    let realization_admission = super::execution_realization::admit_or_verify(
        state,
        &metadata,
        finalized_program.resolution(),
        finalized_program.effective_definition_digest().as_str(),
        &realization_contract_ref,
        &realization_contract_digest,
        selected_resources
            .as_ref()
            .map(|selection| selection.selections())
            .unwrap_or(&[]),
        external_publication.as_mut(),
    )?;
    if external_publication.is_none() {
        external_publication = realization_admission.publication;
    }
    metadata = metadata.with_execution_realization_hash(realization_admission.hash);
    metadata.validate()?;
    super::source_closure::validate_external_mount_separation(
        state,
        finalized_program.resolution(),
        match prepared_plan.execution_plan().endpoint_requirement {
            ryeos_engine::contracts::ExecutionEndpointRequirement::Local {} => {
                super::source_closure::SourceMountPlacement::Project
            }
            ryeos_engine::contracts::ExecutionEndpointRequirement::External { .. } => {
                // Match the guest's admitted source layout, independently of
                // whether this controller can enforce local execution isolation.
                super::source_closure::SourceMountPlacement::ExecutionRuntime
            }
        },
    )?;
    let retained_resolution = finalized_program.resolution().clone();
    Ok((
        metadata,
        DirectExternalRealizations {
            publication: external_publication,
            retained_resolution,
        },
    ))
}

/// Finalize the exact resolution used by non-managed/direct execution before
/// it becomes restart authority. Hook-capable kinds are deliberately excluded:
/// their configured policy must be captured by the managed-launch finalizer,
/// never bypassed by this direct protocol path.
pub(crate) fn finalize_direct_effective_program(
    state: &AppState,
    resolved: &ResolvedExecutionRequest,
    provenance: &ExecutionProvenance,
    parent_thread_id: Option<&str>,
    handler_context: Option<&ryeos_app::handler_context::HandlerContext>,
) -> Result<FinalizedDirectAdmission> {
    let admission = resolved.root_admission.as_ref().ok_or_else(|| {
        anyhow::anyhow!("cannot finalize a direct root execution without root admission")
    })?;
    let engine = admission.request_engine();
    // `ResolvedExecutionRequest.kind` is the lifecycle row kind (`tool_run`,
    // `service_run`, ...). Kind-schema composition and execution contracts are
    // owned by the verified item's canonical kind. Conflating the two makes a
    // direct tool ask the registry for a synthetic thread kind and can move
    // source/external policy outside the authority that declared it.
    let item_kind = resolved.resolved_item.kind.as_str();
    if engine
        .kinds
        .get(item_kind)
        .and_then(|schema| schema.execution.as_ref())
        .and_then(|execution| execution.hooks.as_ref())
        .is_some()
    {
        anyhow::bail!(
            "hook-capable kind `{}` must use managed effective-program finalization",
            item_kind
        );
    }

    let mut resolution = admission.resolution_output().clone();
    let roots = engine.resolution_roots(
        admission
            .resolution_workspace()
            .map(std::path::Path::to_path_buf),
        admission
            .verified_subject()
            .resolved
            .logical_project
            .clone(),
    );
    // A declaring kind captures here exactly as the managed path does. A
    // direct launch dispatched as a child (`parent_thread_id`) may reuse the
    // parent's outer sealed realization set under the existing inheritance
    // rule, resolved from the durable parent capsule and fail-closed on broken
    // lineage. This is dependency-byte inheritance, not permission to treat a
    // managed parent's prepared launch as the child's environment: a child
    // declaration and command remain owned by the child's effective program.
    let inherited_external = parent_thread_id
        .map(|parent_thread_id| {
            state
                .state_store
                .admitted_launch_capsule(parent_thread_id)?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "dispatching parent {parent_thread_id} has no authoritative admitted launch capsule"
                    )
                })?
                .external_realization_set()
        })
        .transpose()?
        .flatten();
    let materialization = admission.resolution_materialization_binding()?;
    let project_content = materialization.authoritative_project_content()?;
    let project = project_content.as_ref().map(|(root, content)| {
        (
            *root,
            *content as &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
        )
    });
    let source_contract = engine
        .kinds
        .get(item_kind)
        .and_then(|schema| schema.execution.as_ref())
        .and_then(|execution| execution.source_closure.as_ref());
    let source_policy = if source_contract.is_some() {
        let executor_id = resolved
            .resolved_item
            .metadata
            .executor_id
            .as_deref()
            .ok_or_else(|| ryeos_engine::error::EngineError::InvalidRuntimeConfig {
                path: resolved.item_ref.clone(),
                reason: "source-owning direct item has no executor chain".to_owned(),
            })?;
        ryeos_engine::launch::plan_builder::resolve_executor_source_policy(
            executor_id,
            &resolution.root.source_path,
            item_kind,
            &engine.kinds,
            &engine.parser_dispatcher,
            &roots,
            &engine.trust_store,
            &engine.node_trust_store,
            project,
        )?
    } else {
        None
    };
    let project_identity = provenance.pinned_snapshot_hash().map(str::to_owned);
    let mut publication = None;
    let captured_source = ryeos_app::source_closure_admission::admit_source_closure_in_publication(
        state,
        engine,
        item_kind,
        &mut resolution,
        &roots,
        project
            .map(|(root, content)| {
                Ok::<_, anyhow::Error>((
                    root,
                    content,
                    project_identity.clone().ok_or_else(|| {
                        anyhow::anyhow!("pinned project content has no snapshot identity")
                    })?,
                ))
            })
            .transpose()?,
        source_policy.as_ref(),
        &mut publication,
        None,
    )?;
    ryeos_app::effective_program_preparation::prepare_hookless_preselection_effective_program(
        engine,
        item_kind,
        &mut resolution,
    )?;
    let qualification_project_context_resolver =
        super::project_source::qualification_project_context_resolver(state);
    ryeos_app::external_content::product_composition::admit_root_product_selections(
        state,
        &resolved.current_site_id,
        engine,
        &roots,
        materialization.subject_authority(),
        &mut resolution,
        resolved.requested_by.as_deref(),
        handler_context,
        &resolved.product_selections,
        Some(qualification_project_context_resolver.as_ref()),
        false,
    )?;
    let captured_external =
        ryeos_app::external_content_admission::admit_external_realizations_in_publication(
            state,
            engine,
            item_kind,
            &mut resolution,
            &roots,
            materialization.subject_authority(),
            inherited_external.as_ref(),
            &mut publication,
        )?;
    let semantic_projection =
        ryeos_engine::effective_program::take_recovered_effective_program_derived(&mut resolution);
    let validation = engine
        .effective_validators
        .validate(item_kind, &resolution)?;
    let candidate = ryeos_engine::effective_program::relock_recovered_effective_program(
        resolution,
        validation,
        semantic_projection,
    )?;
    let proof = ryeos_engine::effective_program::prove_finalization_authority(
        &candidate,
        engine
            .kinds
            .get(item_kind)
            .and_then(|schema| schema.external_content_contract()),
        &[],
        &roots,
        project,
        captured_external
            .as_ref()
            .map(|captured| captured.finalization_evidence()),
        captured_source
            .as_ref()
            .map(|captured| captured.finalization_evidence()),
    )?;
    let finalized = ryeos_engine::effective_program::finalize_effective_program(candidate, proof)?;
    Ok(FinalizedDirectAdmission {
        program: finalized,
        publication,
        source_policy,
    })
}

/// End a recovered launch whose retained protocol closure no longer admits.
/// A recording depth the retained executor does not provide keeps its typed
/// code; every other refusal is an invalid protocol closure.
fn fail_recovered_protocol_before_spawn(
    guard: &mut ExecutionGuard,
    error: anyhow::Error,
) -> anyhow::Error {
    let depth_refusal = error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<crate::dispatch_error::DispatchError>(),
            Some(crate::dispatch_error::DispatchError::RecordingDepthUnavailable { .. })
        )
    });
    if depth_refusal {
        return guard.fail_before_spawn_as("recording_depth_unavailable", error);
    }
    guard.fail_before_spawn(error.context("admitted_protocol_closure_invalid"))
}

fn recovered_direct_protocol(
    engine: &ryeos_engine::engine::Engine,
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
    item_kind: &str,
) -> Result<ryeos_engine::protocols::VerifiedProtocol> {
    let ryeos_state::objects::AdmittedLaunchArtifactIdentity::DirectItemExecutor {
        root_subject_source_identity,
        protocol_ref,
        protocol_content_hash,
        protocol_signer_fingerprint,
        executable_identity,
        runtime_identity,
        ..
    } = &capsule.artifact_identity
    else {
        bail!("direct recovery found a non-direct admitted artifact identity");
    };
    let ryeos_state::objects::AdmittedExecutionClosure::DirectItemExecutor {
        protocol_descriptor_document,
        ..
    } = &capsule.execution_closure
    else {
        bail!("direct recovery found a non-direct admitted execution closure");
    };
    if !engine
        .node_trust_store
        .is_trusted(protocol_signer_fingerprint)
    {
        bail!(
            "admitted direct protocol signer is no longer trusted: {protocol_signer_fingerprint}"
        );
    }
    if let Some(bundle_signer) = runtime_identity
        .runtime_bundle_signer_fingerprint
        .as_deref()
        && !engine.node_trust_store.is_trusted(bundle_signer)
    {
        bail!("admitted direct runtime bundle signer is no longer trusted: {bundle_signer}");
    }
    if let ryeos_state::objects::DirectRootSourceIdentity::Bundle {
        manifest_signer_fingerprint,
        ..
    } = root_subject_source_identity
        && !engine
            .node_trust_store
            .is_trusted(manifest_signer_fingerprint)
    {
        bail!(
            "admitted direct root manifest signer is no longer trusted: {manifest_signer_fingerprint}"
        );
    }
    if let ryeos_state::objects::DirectExecutableIdentity::BundleExecutor {
        executor_manifest_signer_fingerprint,
        ..
    } = executable_identity
        && !engine
            .node_trust_store
            .is_trusted(executor_manifest_signer_fingerprint)
    {
        bail!(
            "admitted direct executable bundle signer is no longer trusted: {executor_manifest_signer_fingerprint}"
        );
    }
    let header = lillux::signature::parse_signature_line(
        protocol_descriptor_document.lines().next().unwrap_or(""),
        "#",
        None,
    )
    .ok_or_else(|| anyhow::anyhow!("admitted direct protocol has no signature header"))?;
    let protocol_body = lillux::signature::strip_signature_lines(protocol_descriptor_document);
    let observed_hash = lillux::signature::content_hash(&protocol_body);
    if observed_hash != *protocol_content_hash
        || header.content_hash != *protocol_content_hash
        || header.signer_fingerprint != *protocol_signer_fingerprint
    {
        bail!("admitted direct protocol document contradicts its sealed identity");
    }
    let protocol_signer = engine
        .node_trust_store
        .get(protocol_signer_fingerprint)
        .ok_or_else(|| anyhow::anyhow!("admitted direct protocol signer was revoked"))?;
    if !lillux::signature::verify_line_signature(
        lillux::signature::envelope::LineDomain::Item,
        &header.timestamp,
        protocol_content_hash,
        &header.signer_fingerprint,
        &header.signature_b64,
        &protocol_signer.verifying_key,
    ) {
        bail!("admitted direct protocol signature no longer verifies");
    }
    let descriptor: ryeos_engine::protocols::ProtocolDescriptor =
        serde_yaml::from_str(&protocol_body)
            .context("decode admitted direct protocol descriptor")?;
    ryeos_engine::protocols::validate_admitted_protocol_descriptor(protocol_ref, &descriptor)
        .context("validate admitted direct protocol descriptor")?;
    // Judged after the signer and signature refusals, from the closure alone.
    ryeos_app::persistent_session_admission::admit_retained_recording_depth(
        protocol_ref,
        &descriptor,
        &capsule.execution_closure,
    )
    .map_err(|refusal| {
        anyhow::Error::new(
            crate::dispatch_error::DispatchError::RecordingDepthUnavailable {
                reason: refusal.reason,
            },
        )
    })?;
    let protocol = ryeos_engine::protocols::VerifiedProtocol {
        canonical_ref: protocol_ref.clone(),
        raw_content_digest: protocol_content_hash.clone(),
        signer_fingerprint: protocol_signer_fingerprint.clone(),
        descriptor,
        trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
        bundle_root: PathBuf::new(),
        descriptor_path: PathBuf::new(),
    };
    crate::dispatch::validate_admitted_direct_protocol(&protocol, item_kind)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    Ok(protocol)
}

fn validate_retained_bundle_member_source_trust(
    engine: &ryeos_engine::engine::Engine,
    primary: &ryeos_engine::resolution::ResolutionOutput,
    plan: &ryeos_engine::contracts::ExecutionPlan,
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
) -> Result<()> {
    let ryeos_state::objects::AdmittedLaunchArtifactIdentity::DirectItemExecutor {
        executable_identity:
            ryeos_state::objects::DirectExecutableIdentity::BundleExecutor {
                content_hash,
                executor_manifest_hash,
                executor_manifest_signer_fingerprint,
                member_source_proof,
            },
        ..
    } = &capsule.artifact_identity
    else {
        return Ok(());
    };

    let selection = &member_source_proof.runtime_selection;
    let index = selection.definition_owner_chain_index;
    if plan.executor_chain.get(index).map(String::as_str)
        != Some(selection.definition_owner.requested_id.as_str())
    {
        anyhow::bail!("retained Bundle runtime owner is not at its exact executor-chain position");
    }
    let expected_owner = if index == 0 {
        if plan.root_ref != primary.root.resolved_ref {
            anyhow::bail!("retained Bundle root owner has no matching authenticated root");
        }
        serde_json::json!({
            "requested_id": plan.root_ref,
            "canonical_ref": plan.root_ref,
            "source_space": primary.root.source_space,
            "trust_class": primary.root.trust_class,
            "signer_fingerprint": primary.root.signer_fingerprint,
            "content_hash": primary.root.source_content_digest,
            "raw_content_digest": primary.root.raw_content_digest,
        })
    } else {
        let authority = plan.executor_authorities.get(index - 1).ok_or_else(|| {
            anyhow::anyhow!("retained Bundle runtime owner position has no plan authority")
        })?;
        serde_json::to_value(authority)?
    };
    if serde_json::to_value(&selection.definition_owner)? != expected_owner {
        anyhow::bail!(
            "retained Bundle runtime owner differs from its exact authenticated chain authority"
        );
    }

    if !engine
        .node_trust_store
        .is_trusted(&member_source_proof.selected_bundle.signer_fingerprint)
    {
        anyhow::bail!("retained Bundle selection signer is no longer trusted");
    }
    let verifier = engine
        .node_trust_store
        .get(executor_manifest_signer_fingerprint)
        .ok_or_else(|| anyhow::anyhow!("retained executor manifest signer was revoked"))?;
    ryeos_engine::binary_resolver::verify_retained_bundle_executor_member_proof(
        member_source_proof,
        executor_manifest_hash,
        executor_manifest_signer_fingerprint,
        content_hash,
        &verifier.verifying_key,
    )?;
    Ok(())
}

fn validate_recovered_direct_request_authority(
    state: &AppState,
    thread_id: &str,
    params: &ExecutionParams,
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
) -> Result<()> {
    if capsule.launch_driver != ryeos_state::objects::ExecutionLaunchDriver::DirectItemExecutor
        || params.lifecycle_authority != capsule.lifecycle_authority
        || params.runtime_ref.as_deref() != Some(capsule.runtime_ref.as_str())
    {
        anyhow::bail!(
            "direct recovery operational launch authority contradicts its admitted capsule"
        );
    }
    let mut operational_caps = params.effective_caps.clone();
    operational_caps.sort();
    operational_caps.dedup();
    if operational_caps != params.effective_caps || operational_caps != capsule.effective_caps {
        anyhow::bail!(
            "direct recovery operational capability ceiling contradicts its admitted capsule"
        );
    }
    let sealed =
        ryeos_app::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
            capsule,
        )?;
    sealed.validate_current_operator_authority(state)?;
    let authoritative = if sealed.qualification_purpose().is_some_and(|purpose| matches!(
        purpose.subject,
        ryeos_state::external_content::qualification_purpose::QualificationSubject::ActivatedContent { .. }
    )) {
        sealed.restore_for_authoritative_root(
            state, thread_id, params.provenance.request_engine(),
            &ryeos_app::launch_metadata::daemon_thread_state_dir(&state.config.app_root, thread_id).join("launch-capsule"),
            &params.provenance,
        )?
    } else {
        ryeos_app::thread_lifecycle::SealedRootExecutionRequest::restore_from_admitted_capsule(
            capsule,
            params.provenance.request_engine(),
            &ryeos_app::launch_metadata::daemon_thread_state_dir(&state.config.app_root, thread_id)
                .join("launch-capsule"),
            &params.provenance,
        )
        .context("restore authoritative direct request from CAS capsule")?
    };
    let actual = &params.resolved;
    if params.parameters != authoritative.parameters
        || params.acting_principal != authoritative.requested_by.as_deref().unwrap_or_default()
        || params.pre_minted_thread_id.is_some()
        || params.parent_thread_id.is_some()
        || actual.kind != authoritative.kind
        || actual.item_ref != authoritative.item_ref
        || actual.executor_ref != authoritative.executor_ref
        || actual.launch_mode != authoritative.launch_mode
        || actual.current_site_id != authoritative.current_site_id
        || actual.origin_site_id != authoritative.origin_site_id
        || actual.target_site_id != authoritative.target_site_id
        || actual.requested_by != authoritative.requested_by
        || actual.usage_subject != authoritative.usage_subject
        || actual.usage_subject_asserted_by != authoritative.usage_subject_asserted_by
        || actual.parameters != authoritative.parameters
        || actual.ref_bindings != authoritative.ref_bindings
        || actual.root_raw_content_digest != authoritative.root_raw_content_digest
        || actual.resolved_item.canonical_ref != authoritative.resolved_item.canonical_ref
        || actual.resolved_item.kind != authoritative.resolved_item.kind
        || actual.resolved_item.source_space != authoritative.resolved_item.source_space
        || actual.resolved_item.raw_content_digest != authoritative.resolved_item.raw_content_digest
        || actual.resolved_item.content_hash != authoritative.resolved_item.content_hash
        || actual.resolved_item.signature_header != authoritative.resolved_item.signature_header
        || serde_json::to_value(&actual.resolved_item.metadata)?
            != serde_json::to_value(&authoritative.resolved_item.metadata)?
    {
        anyhow::bail!(
            "direct recovery request differs from the authoritative CAS capsule invocation"
        );
    }
    let actual_admission = actual
        .root_admission
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("direct recovery request has no exact root admission"))?;
    let authoritative_admission = authoritative
        .root_admission
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("authoritative direct request lost its root admission"))?;
    authoritative_admission.ensure_matches_request(actual)?;
    actual_admission.ensure_matches_request(&authoritative)?;
    if serde_json::to_value(actual_admission.resolution_output())?
        != serde_json::to_value(authoritative_admission.resolution_output())?
    {
        anyhow::bail!(
            "direct recovery resolution differs from the authoritative CAS capsule program"
        );
    }
    Ok(())
}

/// Retain the executable coordinate at admission. External plans capture the
/// same CAS member identity without binding a controller-native executable.
fn capture_direct_command(
    state: &AppState,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    engine: &ryeos_engine::engine::Engine,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    prepared: &mut thread_lifecycle::PreparedItemPlan,
) -> Result<()> {
    match prepared.execution_plan().endpoint_requirement {
        ryeos_engine::contracts::ExecutionEndpointRequirement::Local {} => {
            prepared.bind_realization_command(state, engine, resolution, isolation)?;
        }
        ryeos_engine::contracts::ExecutionEndpointRequirement::External { .. } => {
            let authority = state.state_store.pinned_state_authority()?;
            let guard = authority.acquire_shared_guard()?;
            prepared.capture_external_realization_command_guarded(
                &authority,
                &guard,
                engine,
                resolution,
                isolation.verified_command_file_bytes(),
            )?;
        }
    }
    Ok(())
}

/// Admit an execution and wait for its current thread to settle.
///
/// Handles the full lifecycle: CAS context, snapshot, spawn,
/// fold-back, finalize, cleanup. On any handled error, the thread
/// is finalized as failed and `guard.cleanup()` is invoked
/// explicitly. Panic or future cancellation falls back to the guard's
/// owner-drop stop path, which revokes transient authority and either
/// synchronously kills/settles the owned execution tree or preserves it
/// for an already-active shutdown coordinator.
#[tracing::instrument(
    name = "thread:execute",
    skip(state, params, launch_handoff),
    fields(
        thread_id = tracing::field::Empty,
        item_ref = %params.resolved.item_ref,
    )
)]
pub async fn run_and_wait(
    state: AppState,
    mut params: ExecutionParams,
    launch_handoff: Option<&super::launch::LaunchHandoff>,
) -> Result<WaitOutcome> {
    // The launch is judged before anything is reserved or written.
    admit_direct_launch(&state, &params)?;
    let mut guard = ExecutionGuard::new(state.clone());

    // Pre-mint and reserve the launch ID before its row is published. An SSE
    // caller's supplied ID remains exact; ordinary roots receive the same
    // persistence-first ownership boundary.
    let thread_id = params
        .pre_minted_thread_id
        .clone()
        .unwrap_or_else(ryeos_app::thread_lifecycle::new_thread_id);
    let launch_claim = ThreadLaunchClaim::acquire_fresh(&state, &thread_id)?;
    let wait_launch_owner = launch_claim.canonical_owner()?;
    guard.track_launch_owner(wait_launch_owner.clone());

    verify_fresh_root_admission(&params).context("revalidate exact admitted waiting root")?;
    #[cfg(feature = "test-support")]
    if let Some(text) = super::fault_injection::take(super::fault_injection::Site::PreThread) {
        return Err(anyhow::anyhow!(text).context(RunStep("admit")));
    }
    #[cfg(feature = "test-support")]
    if let Some(text) = super::fault_injection::take(super::fault_injection::Site::Scope) {
        return Err(anyhow::Error::new(
            ryeos_app::execution_resources::JobMemoryLimitUnavailable {
                limit_bytes: 1,
                reason: text,
            },
        )
        .context(RunStep("spawn")));
    }
    // Prepare only the project facts selected at admission. Live authority
    // remains direct; pinned authority binds its admitted CAS generation.
    let PreparedCasContext {
        mut effective_path,
        pre_tree_hash,
        pre_policy_hash,
        resume_snapshot_hash,
        mut tree_publication,
    } = prepare_cas_context(&state, &params.provenance, &thread_id, &mut guard)?;
    let secret_env = read_admitted_direct_secrets(&state, &params, SecretReadAdmission::FreshRoot)
        .context("authorize declared secrets for the admitted waiting root")?;
    let wait_project_authority = params.provenance.project_authority().clone();
    let admission_isolation_live_access_authority =
        params.provenance.isolation_live_access_authority()?;
    let engine = params.provenance.request_engine().clone();
    let finalized_direct = params.finalized_direct.take().ok_or_else(|| {
        anyhow::anyhow!("fresh direct launch has no pre-authorized effective program")
    })?;
    // The node's shared isolation runtime for a confined launch; the
    // per-launch host-direct view for an operator-granted host-authority root.
    let wait_launch_isolation =
        super::host_access_gate::launch_isolation(&state, params.host_access.as_ref())?;
    // Block-scoped: the sealed-bytes source holds non-Send descriptor state
    // and plan build is fully synchronous, so it must be statically dead
    // before this future's next await point.
    let mut prepared_plan = {
        let sealed_dependency_bytes =
            super::external_content::sealed_dependency_bytes_for_child_dispatch(
                &state,
                &params,
                finalized_direct.program.resolution(),
            )
            .context("derive sealed dependency bytes for child dispatch")?;
        thread_lifecycle::prepare_item_plan(
            &engine,
            &params.resolved,
            wait_launch_isolation.as_ref(),
            params.lifecycle_authority,
            admission_isolation_live_access_authority.as_ref(),
            sealed_dependency_bytes
                .as_ref()
                .map(|sealed| sealed as &dyn ryeos_engine::project_content::SealedDependencyBytes),
            match params.parent_thread_id.as_deref() {
                Some(parent) => {
                    super::execution_realization::admitted_parent_isolation_ceilings(
                        &state, parent,
                    )?
                    .0
                }
                None => ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            },
        )?
    };
    super::host_access_gate::require_plan_matches_admission(
        prepared_plan.execution_plan(),
        params.host_access.as_ref(),
    )?;
    prepared_plan.bind_finalized_execution_endpoint(
        &state,
        &engine,
        finalized_direct.program.resolution(),
    )?;
    capture_direct_command(
        &state,
        wait_launch_isolation.as_ref(),
        &engine,
        finalized_direct.program.resolution(),
        &mut prepared_plan,
    )?;
    if params.provenance.project_source()
        == ryeos_app::execution_provenance::ProjectSourceKind::LiveFs
        && retained_resolution_has_filesystem_bindings(finalized_direct.program.resolution())?
    {
        prepared_plan.ensure_no_project_local_interpreter(params.provenance.effective_path())?;
    }
    let protocol =
        resolved_terminator_protocol(&engine, &params.resolved, wait_launch_isolation.as_ref())?;
    let stdout_shape = protocol.descriptor.stdout.shape;
    let wait_preflighted =
        prepared_plan.preflight_external_execution(&state, protocol, &wait_project_authority)?;
    let wait_cas_guard = state
        .state_store
        .pinned_state_authority()?
        .acquire_shared_guard()
        .context("acquire direct admission CAS mutation authority")?;
    let (wait_launch_metadata, mut wait_external) = admitted_root_launch_metadata(
        &state,
        wait_launch_isolation.as_ref(),
        &params,
        wait_project_authority.clone(),
        finalized_direct,
        &mut prepared_plan,
        protocol,
        wait_preflighted.as_ref(),
    )?;
    let wait_requires_process_scope = with_host_access_containment(
        admitted_root_requires_process_scope(&wait_launch_metadata, state.isolation.is_enforced())?,
        params.host_access.as_ref(),
    )
    .with_job_ceiling(state.isolation.job_scope_limits().is_some());
    let dispatch_effect_identity = if let Some(prepared) = params.effect_authority.as_ref() {
        if !params
            .resolved
            .resolved_item
            .metadata
            .required_secrets
            .is_empty()
        {
            anyhow::bail!(
                "durable execution refused: the callee uses late-bound secret values with no sealed generation authority"
            );
        }
        if params.provenance.project_source()
            == ryeos_app::execution_provenance::ProjectSourceKind::LiveFs
            && !retained_resolution_has_filesystem_bindings(&wait_external.retained_resolution)?
        {
            anyhow::bail!(
                "recorded execution refused: a live-project subprocess with no admitted filesystem bindings can observe undeclared project bytes"
            );
        }
        prepared.validate()?;
        let capsule = wait_launch_metadata
            .admitted_launch_capsule()?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "durable dispatch subject `{}` produced no admission capsule",
                    params.resolved.item_ref
                )
            })?;
        let subject = admitted_subject_from_capsule(
            &state,
            &params.resolved,
            &capsule,
            prepared.subject_effect_class_ceiling,
        )?;
        let identity = ryeos_effect_contract::DispatchEffectIdentity {
            authorization: prepared.authorization.clone(),
            action_digest: prepared.action_digest.clone(),
            subject,
        };
        identity.validate()?;
        let cache_key = identity.cache_key()?;
        let authority = super::pinned_state_authority(&state)?;
        let replay_namespace =
            ryeos_state::ReplayIndexNamespace::new(ryeos_effect_contract::EFFECT_REPLAY_NAMESPACE)?;
        let lookup =
            state
                .state_store
                .lookup_replay_record(&replay_namespace, &cache_key, |indexed| {
                    verify_dispatch_effect_record(&state, &authority, indexed)
                })?;
        match lookup {
            ryeos_state::ReplayLookupOutcome::Absent => Some(identity),
            ryeos_state::ReplayLookupOutcome::Present(indexed) => {
                let record = load_verified_dispatch_effect_record(
                    &state,
                    &authority,
                    &indexed,
                    Some(&capsule),
                )?;
                if record.identity != identity {
                    anyhow::bail!(
                        "verified dispatch-effect record {} contradicts the current admitted identity",
                        indexed.record_hash
                    );
                }
                let result = record.answer.replay_leaf_envelope(&indexed.record_hash)?;
                release_tree_publication(
                    tree_publication.take(),
                    "dispatch-effect replay without child launch",
                );
                drop(wait_cas_guard);
                guard.cleanup();
                let effect_identity = identity.cache_key()?;
                return Ok(WaitOutcome::Replayed {
                    result,
                    dispatch: ryeos_runtime::callback_contract::RuntimeDispatchEvidence {
                        source: ryeos_runtime::callback_contract::RuntimeDispatchSource::EffectRecord,
                        effect_class: runtime_effect_class(identity.authorization.class),
                        action_digest: identity.action_digest.clone(),
                        effect_identity: Some(effect_identity),
                        publication: ryeos_runtime::callback_contract::RuntimeDispatchPublication::NotApplicable,
                        record_hash: Some(indexed.record_hash.clone()),
                        replayed_from: Some(indexed.record_hash),
                        result_projection: record.answer.result_projection(),
                    },
                });
            }
            ryeos_state::ReplayLookupOutcome::Unavailable { reason } => {
                anyhow::bail!("dispatch-effect lookup is unavailable: {reason}")
            }
            ryeos_state::ReplayLookupOutcome::IntegrityFailure { reason } => {
                anyhow::bail!("dispatch-effect replay integrity failure: {reason}")
            }
        }
    } else {
        None
    };
    let (created, inherited_stop) = birth_direct_root(
        &state,
        &thread_id,
        params.parent_thread_id.as_deref(),
        params.parent_hook_owned,
        &params.resolved,
        wait_project_authority.clone(),
        ryeos_app::state_store::NewEventRecord::thread_facet_set_events(
            &ryeos_app::thread_lifecycle::facets_with_default_title(
                &params.initial_facets,
                &params.resolved.item_ref,
            ),
        ),
        &wait_launch_metadata,
    )
    .map_err(|error| {
        anyhow::anyhow!("persist admitted waiting root before runtime preparation: {error:#}")
    })
    .inspect_err(|_e| {
        guard.cleanup();
    })?;
    guard.track_thread(&created.thread_id);
    drop(wait_cas_guard);
    // The row and its capsule are durable, so realization roots are
    // capsule-reachable; retire the staging lease. Failure before this point
    // drops the publication and conservatively abandons the staged roots.
    if let Some(publication) = wait_external.publication.take() {
        publication.publish().map_err(|error| {
            anyhow::anyhow!("publish direct external realization roots: {error:#}")
        })?;
    }
    if inherited_stop.is_some() {
        super::process_attachment::finalize_requested_stop_if_present(&state, &created.thread_id)?;
        guard.mark_finalized();
        guard.cleanup();
        anyhow::bail!(
            "parent {} was stop-requested before tool launch",
            params.parent_thread_id.as_deref().unwrap_or_default()
        );
    }
    if matches!(
        prepared_plan.execution_plan().endpoint_requirement,
        ryeos_engine::contracts::ExecutionEndpointRequirement::External { .. }
    ) {
        release_tree_publication(tree_publication.take(), "born external direct root");
        let result = external_direct::spawn(
            state.clone(),
            created.thread_id.clone(),
            created.chain_root_id.clone(),
            params,
            external_direct::Entry::Fresh,
            launch_claim,
            guard,
            dispatch_effect_identity,
        )?;
        // Scheduling transferred every execution obligation, not just its
        // notification receiver. A dropped HTTP waiter cannot relaunch it.
        if let Some(handoff) = launch_handoff {
            handoff.publish(created.thread_id);
        }
        return result
            .await
            .context("external direct owner ended without a result notification")?
            .map(WaitOutcome::Executed);
    }
    bind_owned_workspace_after_thread_birth(
        &state,
        &params.provenance,
        &created.thread_id,
        &wait_launch_owner,
    )?;
    let PreparedProcessInputs {
        path: process_path,
        default_input_cwd,
        lifeline: process_input_lifeline,
        isolation_project_authority: wait_isolation_project_authority,
        isolation_immutable_project: wait_isolation_immutable_project,
        isolation_live_access_authority: wait_isolation_live_access_authority,
        external: wait_bound_external,
        source: wait_bound_source,
    } = prepare_process_inputs(
        &state,
        wait_launch_isolation.as_ref(),
        &params.provenance,
        &created.thread_id,
        &wait_external.retained_resolution,
        &effective_path,
        super::source_closure::direct_source_placement(
            &prepared_plan,
            wait_launch_isolation.is_enforced(),
        ),
        super::persistent_session::tool_supports_private_descriptor_realizations(
            &protocol.descriptor,
            wait_launch_isolation.as_ref(),
        ),
    )
    .map_err(|error| {
        let code = super::launch_refusal::LaunchPreparationRefusal::retained_code(&error);
        guard.fail_before_spawn_as(code, classify_prepared_input_error(error))
    })?;
    let wait_bound_external = wait_bound_external.map(Arc::new);
    let wait_bound_source = wait_bound_source.map(Arc::new);
    effective_path = process_path;
    if let Some(lifeline) = process_input_lifeline {
        guard.track_process_input_dir(lifeline);
    }
    tracing::Span::current().record("thread_id", created.thread_id.as_str());

    if let Some(cwd) = default_input_cwd.as_deref() {
        prepared_plan
            .bind_default_input_cwd_for_spawn(cwd)
            .map_err(|error| guard.fail_before_spawn(error))?;
    }
    // The capsule retains a stable logical project root. This in-memory spawn
    // copy executes against the concrete live or pinned workspace selected for
    // this launch. Rebind only typed/validated project paths after birth has
    // rooted the logical closure.
    if admitted_direct_project_root(&params)
        .map_err(|error| guard.fail_before_spawn(error))?
        .is_some()
    {
        let admitted_project_root =
            Path::new(ryeos_app::thread_lifecycle::ADMITTED_DIRECT_PROJECT_ROOT);
        prepared_plan
            .relocate_project_for_spawn(Some(admitted_project_root), Some(&effective_path))
            .map_err(|error| guard.fail_before_spawn(error))?;
    }
    if matches!(
        &params.resolved.plan_context.project_context,
        ProjectContext::LocalPath { .. }
    ) {
        params.resolved.plan_context.project_context =
            ryeos_engine::contracts::ProjectContext::LocalPath {
                path: effective_path.clone(),
            };
    }
    super::source_closure::bind_prepared_source_members(
        &mut prepared_plan,
        wait_bound_source.as_deref(),
    )
    .map_err(|error| guard.fail_before_spawn(error))?;
    super::external_content::bind_prepared_realization_command(
        &mut prepared_plan,
        wait_bound_external.as_deref(),
        wait_launch_isolation.as_ref(),
    )
    .map_err(|error| guard.fail_before_spawn(error))?;

    // Spawn — use the per-request engine (pushed_head overlay or
    // daemon startup engine), NOT state.engine directly.
    // The caller's hard stop bounds the tool's process timeout (only ever
    // shortening it); a hard stop already reached refuses the launch.
    let tool_deadline_cut =
        bound_tool_timeout_at_deadline(&mut prepared_plan, params.deadline_end_at_ms)
            .map_err(|error| guard.fail_before_spawn(error))?;
    let launch_timeout_secs = prepared_plan.timeout_secs;
    let tid = created.thread_id.clone();
    let crid = created.chain_root_id.clone();
    let resolved = params.resolved.clone();

    // Resolve the terminator's signed protocol and materialize exactly its env
    // contract. Callback authority exists only when that descriptor asks for
    // it; the guard owns any credentials that were actually minted.
    // This token authenticates callbacks made by the terminal root process
    // itself. Keep its exact root provenance (including an admitted candidate
    // integration authoring root). Callback-dispatched descendants derive a
    // borrowed projection in `runtime_dispatch`, so they cannot inherit root
    // publication authority.
    let callback_provenance = params.provenance.clone();
    // Callback-state project path: the deliberate `state_root` override when
    // requested, otherwise the effective project path. Protocol `project_path`
    // injections remain anchored at `effective_path`; only callback authority
    // moves to the isolated state anchor.
    let runtime_state_root = params
        .provenance
        .state_root_override()
        .unwrap_or(params.provenance.effective_path())
        .to_path_buf();
    tracing::info!(
        source_root = %effective_path.display(),
        state_root = %runtime_state_root.display(),
        "execution roots resolved"
    );
    if super::process_attachment::finalize_requested_stop_if_present(&state, &tid)? {
        return Err(guard.fail_before_spawn(anyhow::anyhow!(
            "terminal subprocess {tid} was stopped before credential mint"
        )));
    }
    let wait_scoped_producer_grant = admitted_scoped_producer_grant(
        &state,
        &wait_launch_metadata,
        &tid,
        &wait_launch_owner,
        protocol,
    )
    .map_err(|error| guard.fail_before_spawn(error))?;
    let wait_remote_consumer_grant = admitted_remote_consumer_grant(
        &state,
        &wait_launch_metadata,
        &tid,
        &wait_launch_owner,
        protocol,
        &params.resolved.root_raw_content_digest,
    )
    .map_err(|error| guard.fail_before_spawn(error))?;
    let wait_bundle_state_home =
        open_direct_bundle_state_home(&state, &engine, &params.effective_caps)
            .map_err(|error| guard.fail_before_spawn(error))?;
    let ProtocolLaunchEnv {
        bindings: mut protocol_env_bindings,
        callback_token,
        thread_auth_token,
        isolation_daemon_socket_path,
    } = build_protocol_launch_env(
        &state,
        protocol,
        &tid,
        &effective_path,
        &runtime_state_root,
        Some(launch_timeout_secs),
        params.effective_caps.clone(),
        &params.acting_principal,
        params.handler_context.as_ref(),
        &params.resolved.current_site_id,
        &params.resolved.origin_site_id,
        callback_provenance,
        &params.resolved.item_ref,
        params.resolved.root_raw_content_digest.clone(),
        effective_bundle_id_for_request(&params.resolved),
        &wait_launch_owner,
        wait_scoped_producer_grant.clone(),
        wait_remote_consumer_grant,
        wait_bundle_state_home.as_ref(),
        params.thread_ceiling,
    )
    .map_err(|error| guard.fail_before_spawn(error))?;
    if let Some(bound) = wait_bound_external.as_ref() {
        protocol_env_bindings.extend(
            bound
                .delivery_env_bindings()
                .map_err(|error| guard.fail_before_spawn(error))?,
        );
    }
    if let Some(token) = callback_token {
        guard.track_callback_token(token);
    }
    if let Some(token) = thread_auth_token {
        guard.track_thread_auth_token(token);
    }

    // Daemon-owned per-thread state dir under config.app_root — does
    // NOT live under the (ephemeral, CAS-checkout) working directory,
    // so checkpoints survive working-dir cleanup and daemon restart.
    // See `launch_metadata::daemon_thread_state_dir`.
    let thread_state_dir =
        ryeos_app::launch_metadata::daemon_thread_state_dir(&state.config.app_root, &tid);
    let wait_snapshot = resume_snapshot_hash.clone();
    let wait_owns_workspace = !params.provenance.is_borrowed_child()
        && wait_project_authority.requires_project_foldback();
    let wait_requires_foldback = wait_owns_workspace;
    let wait_records_terminal_generation =
        wait_project_authority.records_terminal_project_generation();
    let wait_state_root = params
        .provenance
        .state_root_override()
        .map(std::path::Path::to_path_buf);
    let wait_roots = ryeos_app::env_contract::DaemonRootEnv::from_resolution_roots(
        &engine.resolution_roots(
            Some(effective_path.clone()),
            params.provenance.signer_project(),
        ),
        &state.config.app_root,
    )
    .map_err(|error| guard.fail_before_spawn(error))?;
    let wait_isolation = wait_launch_isolation.clone();
    let wait_isolation_daemon_socket_path = isolation_daemon_socket_path;
    if super::process_attachment::finalize_requested_stop_if_present(&state, &tid)? {
        return Err(guard.fail_before_spawn(anyhow::anyhow!(
            "terminal subprocess {tid} was stopped before isolation and process spawn"
        )));
    }
    // Mounts travel into the spawn; `wait_external.bound` (the generation
    // leases) stays in this scope, which outlives the in-fn wait.
    let wait_external_mounts = wait_bound_external
        .as_ref()
        .map(|bound| bound.mounts().to_vec())
        .unwrap_or_default();
    let wait_external_sealed_env = wait_bound_external
        .as_ref()
        .map(|bound| bound.sealed_set_env().to_string());
    let wait_source_sealed_env = wait_bound_source
        .as_ref()
        .map(|bound| bound.sealed_identity_env().to_string());
    let mut wait_source_mounts = wait_bound_source
        .as_ref()
        .map(|bound| bound.mounts().to_vec())
        .unwrap_or_default();
    let mut wait_external_mounts = wait_external_mounts;
    wait_external_mounts.append(&mut wait_source_mounts);
    let spawn_workspace_lifeline = guard.process_workspace_lifeline();
    let wait_workspace_view = if wait_isolation_project_authority
        == ryeos_engine::isolation::IsolationProjectAuthority::RuntimeWorkspace
    {
        borrow_bound_workspace_view(
            &state,
            guard.temp_dir.as_ref(),
            &created.thread_id,
            &super::declared_overlay_placeholders(&wait_external_mounts),
        )
        .map_err(|error| guard.fail_before_spawn(error))?
    } else {
        None
    };
    let wait_isolation_workspace =
        process_isolation_workspace(process_project_class(&params.provenance), &effective_path);
    let wait_selected_resources = state
        .execution_resources
        .select(prepared_plan.target_requirement())
        .map_err(|error| guard.fail_before_spawn(error))?;
    let (_wait_scoped_producer_registration, wait_scoped_relay_channels) = if let Some(grant) =
        wait_scoped_producer_grant.as_ref()
    {
        use ryeos_app::scoped_producer_authority::{
            ScopedProducerAuthorityKey, ScopedProducerLiveAuthority,
        };
        let owner: ryeos_app::runtime_db::LaunchOwner = serde_json::from_str(&wait_launch_owner)
            .map_err(|error| guard.fail_before_spawn(error.into()))?;
        let key = ScopedProducerAuthorityKey::new(tid.clone(), owner)
            .map_err(|error| guard.fail_before_spawn(error))?;
        let command = prepared_plan
            .admitted_command_for_scoped_producer()
            .map_err(|error| guard.fail_before_spawn(error))?;
        let (scenario_commands, requires_ingress_handoff) = promoted_scoped_producer_commands(
            &state,
            &key,
            &grant.purpose,
            wait_bound_external.as_deref(),
        )
        .map_err(|error| guard.fail_before_spawn(error))?;
        let (ingress_handoff, target_channels) = if requires_ingress_handoff {
            let (parent, child) = lillux::inherited_duplex_channel_pair()
                .map_err(|error| guard.fail_before_spawn(anyhow::anyhow!(error)))?;
            let target = ryeos_engine::isolation::IsolationTargetChannelAuthority::new(
                child,
                9,
                "RYEOS_SCOPED_RELAY_FD",
            )
            .map_err(|error| guard.fail_before_spawn(error))?;
            (Some(parent), vec![target])
        } else {
            (None, Vec::new())
        };
        let workspace = lillux::PinnedDirectory::open(&effective_path)
            .map_err(|error| guard.fail_before_spawn(error))?
            .ok_or_else(|| {
                guard.fail_before_spawn(anyhow::anyhow!(
                    "scoped producer private workspace is absent"
                ))
            })?;
        let lifelines: Arc<dyn Send + Sync> = Arc::new((
            wait_bound_external.clone(),
            wait_bound_source.clone(),
            guard.process_workspace_lifeline(),
        ));
        let authority = ScopedProducerLiveAuthority::new(
            command,
            workspace,
            wait_external_sealed_env.clone(),
            wait_external_mounts.clone(),
            ingress_handoff,
            lifelines,
        )
        .and_then(|authority| authority.with_scenario_commands(scenario_commands))
        .map_err(|error| guard.fail_before_spawn(error))?;
        (
            Some(
                state
                    .scoped_producer_authorities
                    .register(key, authority)
                    .map_err(|error| guard.fail_before_spawn(error))?,
            ),
            target_channels,
        )
    } else {
        (None, Vec::new())
    };
    let wait_spawn_state = state.clone();
    let wait_spawn_owner = state
        .state_store
        .register_service_owner("launch spawn worker (waited launch)");
    let wait_accounting_scope = wait_launch_metadata.accounting_scope.clone();
    let wait_spawn_launch_owner = wait_launch_owner.clone();
    let spawn_handle = task::spawn_blocking(move || {
        let _spawn_owner = wait_spawn_owner;
        let _spawn_workspace_lifeline = spawn_workspace_lifeline;
        #[cfg(feature = "test-support")]
        if let Some(text) = super::fault_injection::take(super::fault_injection::Site::Spawn) {
            panic!("{text}");
        }
        thread_lifecycle::spawn_item(thread_lifecycle::SpawnItemParams {
            state: &wait_spawn_state,
            engine: &engine,
            resolved: &resolved,
            prepared_plan,
            thread_id: &tid,
            chain_root_id: &crid,
            launch_owner: &wait_spawn_launch_owner,
            accounting_scope: wait_accounting_scope.as_ref(),
            secret_env,
            protocol_env_bindings,
            roots: wait_roots,
            isolation: wait_isolation,
            isolation_project_authority: wait_isolation_project_authority,
            isolation_immutable_project: wait_isolation_immutable_project,
            isolation_workspace_view: wait_workspace_view,
            isolation_live_access_authority: wait_isolation_live_access_authority,
            bundle_state_home: wait_bundle_state_home,
            isolation_external_read_only_mounts: wait_external_mounts,
            isolation_target_channels: wait_scoped_relay_channels,
            isolation_workspace: wait_isolation_workspace,
            inherited_fds: Vec::new(),
            external_realizations_env: wait_external_sealed_env,
            admitted_source_env: wait_source_sealed_env,
            isolation_daemon_socket_path: wait_isolation_daemon_socket_path.as_deref(),
            thread_state_dir: Some(thread_state_dir.as_path()),
            is_resume: false,
            original_snapshot_hash: wait_snapshot.as_deref(),
            state_root: wait_state_root.as_deref(),
            selected_resources: wait_selected_resources,
            process_containment: wait_requires_process_scope,
        })
    });

    // The durable row and complete execution request are now owned by the
    // scheduled spawn task. Accepted launch may expose its pre-minted id at
    // this point; spawn/attach/runtime failures remain inspectable on that row.
    if let Some(handoff) = launch_handoff {
        handoff.publish(created.thread_id.clone());
    }

    let spawned = match spawn_handle.await {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            tracing::error!(error = ?err, "engine error while spawning waited execution");
            let payload = spawn_failure_terminal(&err);
            record_engine_error_diagnostics(&state, &created.thread_id, "spawn", &err);
            if err.contact_is_settled() {
                let outcome = fail_settled_unattached_thread_with_error(
                    &state,
                    &created.thread_id,
                    "engine_error",
                    payload,
                    &wait_launch_owner,
                )?;
                if outcome.disarms_guard() {
                    guard.mark_finalized();
                }
            } else {
                guard.fail_thread_with_error("engine_error", payload);
            }
            guard.cleanup();
            return Err(err.into_error());
        }
        Err(join_err) => {
            tracing::error!(error = %join_err, "task panic while spawning waited execution");
            // The panic text is the operator-side reason; the answer names
            // the step only.
            let reason = match join_err.try_into_panic() {
                Ok(payload) => payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| {
                        payload
                            .downcast_ref::<&str>()
                            .map(|text| (*text).to_owned())
                    })
                    .unwrap_or_else(|| "spawn task panicked".to_owned()),
                Err(other) => other.to_string(),
            };
            record_anyhow_diagnostics(
                &state,
                &created.thread_id,
                "spawn",
                &anyhow::anyhow!("spawn task panic: {reason}"),
            );
            guard.fail_thread("task_panic");
            guard.cleanup();
            return Err(anyhow::anyhow!("spawn task failed").context(RunStep("spawn")));
        }
    };
    let wait_coord = LaunchOwnerCoordinate::thread(&created.thread_id, &wait_launch_owner);
    let wait_identity = spawned.process_identity.clone();
    let mut held = HeldLaunch::new(&state, wait_coord, wait_identity, spawned);
    match wait_launch_metadata.merge_for_process_attach(&held.process().launch_metadata) {
        Ok(metadata) => held.process_mut().launch_metadata = metadata,
        Err(error) => {
            tracing::error!(%error, "spawn attempt contradicted admitted waiting launch metadata");
            let failure = held.abort(
                LaunchStage::PreAttach,
                error.context("merge admitted launch metadata"),
            );
            return Err(wait_launch_failure(
                &mut guard,
                settle_direct_launch_failure(
                    &state,
                    &created.thread_id,
                    &wait_launch_owner,
                    "launch_metadata_conflict",
                    failure,
                ),
            ));
        }
    }

    // Validate restart authority before attach. This boundary never changes a
    // live execution into a pinned execution.
    let snapshot_publication = if !params.provenance.is_borrowed_child() {
        match validate_resume_project_authority(
            &state,
            &mut held.process_mut().launch_metadata,
            &pre_tree_hash,
            &pre_policy_hash,
            &resume_snapshot_hash,
            &mut tree_publication,
        ) {
            Ok(publication) => publication,
            Err(err) => {
                tracing::error!(error = %err, "native-resume project authority validation failed");
                let failure = held.abort(
                    LaunchStage::PreAttach,
                    err.context("validate native-resume project authority"),
                );
                return Err(wait_launch_failure(
                    &mut guard,
                    settle_direct_launch_failure(
                        &state,
                        &created.thread_id,
                        &wait_launch_owner,
                        "resume_project_authority_invalid",
                        failure,
                    ),
                ));
            }
        }
    } else {
        None
    };

    // Attach the held process. Failure is settled only after checked abort/reap.
    let launch_metadata = held.process().launch_metadata.clone();
    let attached = match held.attach(AttachOptions {
        workspace_lifeline: guard.temp_dir.as_ref(),
        owns_workspace: wait_owns_workspace,
        launch_metadata: Some(launch_metadata),
        rearm_resume_budget: false,
    }) {
        Ok(attached) => attached,
        Err(failure) => {
            let code = direct_outcome_code(failure.stage, "attach_failed", "attach_failed");
            return Err(wait_launch_failure(
                &mut guard,
                settle_direct_launch_failure(
                    &state,
                    &created.thread_id,
                    &wait_launch_owner,
                    code,
                    failure,
                ),
            ));
        }
    };
    let running = match state.threads.mark_running(&created.thread_id) {
        Ok(running) => running,
        Err(error) => {
            let failure = attached.abort(
                LaunchStage::Attached,
                error.context("mark attached execution running"),
            );
            return Err(wait_launch_failure(
                &mut guard,
                settle_direct_launch_failure(
                    &state,
                    &created.thread_id,
                    &wait_launch_owner,
                    "launch_mark_running_failed",
                    failure,
                ),
            ));
        }
    };
    let released = match attached
        .authorize_release()
        .and_then(AuthorizedLaunch::release)
    {
        Ok(released) => released,
        Err(failure) => {
            if let Some(reason) = failure.target_not_executed_reason().map(str::to_owned) {
                // The thread is terminal with code and step only; the caller
                // gets that thread, never the launch error's text.
                let failure = settle_not_executed_release(
                    &state,
                    &created.thread_id,
                    &wait_launch_owner,
                    &reason,
                    failure,
                );
                if !failure.cleanup_disarms_guard() {
                    return Err(wait_launch_failure(
                        &mut guard,
                        DirectLaunchFailure::Settled(failure),
                    ));
                }
                guard.mark_finalized();
                guard.cleanup();
                let thread = state
                    .threads
                    .get_thread(&created.thread_id)?
                    .context("the thread whose target was not executed disappeared")?;
                let result =
                    build_wait_result(&state, thread, None, None, dispatch_effect_identity)?;
                return Ok(WaitOutcome::Executed(result));
            }
            let code = direct_outcome_code(
                failure.stage,
                "attach_failed",
                "launch_release_after_attachment_failed",
            );
            return Err(wait_launch_failure(
                &mut guard,
                settle_direct_launch_failure(
                    &state,
                    &created.thread_id,
                    &wait_launch_owner,
                    code,
                    failure,
                ),
            ));
        }
    };
    let ReleasedLaunch {
        running: spawned,
        settlement: mut wait_settlement,
    } = released;
    release_snapshot_publication(snapshot_publication, "waiting launch metadata attachment");
    release_tree_publication(
        tree_publication.take(),
        "waiting authoritative birth and launch metadata attachment",
    );

    // Wait
    let wait_workspace_lifeline = guard.process_workspace_lifeline();
    let mut completion = match super::direct_output::wait(
        spawned,
        stdout_shape,
        state.clone(),
        running.chain_root_id.clone(),
        running.thread_id.clone(),
        wait_launch_owner.clone(),
        wait_workspace_lifeline,
    )
    .await
    {
        Ok(mut c) => {
            if let Some(outcome) = wait_settlement.scope_memory_outcome() {
                ryeos_app::execution_resources::apply_job_memory_outcome(&mut c, outcome);
            }
            // Unproved settlement keeps the guard armed: its owner-drop stop
            // runs before any workspace cleanup.
            if let Err(error) = wait_settlement.settle_after_reap() {
                record_anyhow_diagnostics(&state, &running.thread_id, "settle", &error);
                return Err(
                    anyhow::Error::new(wait_settlement.into_unsettled_failure(error))
                        .context(RunStep("settle")),
                );
            }
            wait_settlement.retire_scope_after_settlement();
            record_deadline_cut(&mut c, tool_deadline_cut);
            record_snapshot_in_progress(
                &mut c,
                ryeos_app::runtime_project_snapshot_service::snapshot_write_in_flight(
                    &running.thread_id,
                ),
            );
            c
        }
        Err(join_err) => {
            tracing::error!(error = %join_err, "failed to observe waiting execution");
            record_anyhow_diagnostics(&state, &running.thread_id, "observe", &join_err);
            if let Err(error) = wait_settlement.settle_after_reap() {
                return Err(
                    anyhow::Error::new(wait_settlement.into_unsettled_failure(error))
                        .context(format!("observe waiting execution: {join_err:#}"))
                        .context(RunStep("observe")),
                );
            }
            wait_settlement.retire_scope_after_settlement();
            guard.fail_thread("process_observation_failed");
            guard.cleanup();
            return Err(join_err.context(RunStep("observe")));
        }
    };

    // Lift the `--debug-raw` block out of the completion metadata before
    // finalization consumes the completion. `None` on the normal path.
    let debug_block = completion
        .metadata
        .as_ref()
        .and_then(|m| m.get("debug"))
        .cloned();

    // The whole process tree has settled (settle_after_reap above): only now
    // is the view compared, so no descendant writes after the check.
    let candidate_integration_completion = match settle_candidate_integration_completion(
        &state,
        &running.thread_id,
        params
            .provenance
            .candidate_evaluation_scope()
            .map(|scope| scope.authority()),
        &completion,
        guard.process_input_dir.as_ref(),
    )? {
        Ok(fact) => fact,
        Err(refusal) => {
            guard.fail_thread_with_error(CANDIDATE_INTEGRATION_WRAPPER_WROTE, refusal.failure());
            guard.cleanup();
            return Err(anyhow::Error::new(refusal));
        }
    };

    if let Some((outcome_code, failure)) = discarded_writes::scratch_writes_refusal(
        guard.process_input_dir.as_ref(),
        completion.status == ryeos_engine::contracts::ThreadTerminalStatus::Completed,
        candidate_integration_completion.is_some()
            || params.provenance.candidate_evaluation_scope().is_some(),
    ) {
        let named: Vec<String> = failure["paths"]
            .as_array()
            .map(|paths| {
                paths
                    .iter()
                    .filter_map(|entry| entry["path"].as_str().map(str::to_owned))
                    .take(8)
                    .collect()
            })
            .unwrap_or_default();
        guard.fail_thread_with_error(outcome_code, failure);
        guard.cleanup();
        // The refusal names the caller's own project paths and carries its
        // code; it is typed so the wire keeps both.
        return Err(anyhow::Error::new(
            crate::dispatch_error::DispatchError::LaunchPolicyForbidden {
                code: outcome_code.to_owned(),
                message: format!(
                    "execution {} wrote files its private workspace discards ({outcome_code}): {}",
                    running.thread_id,
                    named.join(", ")
                ),
                binding: None,
            },
        ));
    }
    if !state.state_store.process_attachment_admission_is_open() {
        let _ = state.state_store.reset_resume_attempts(&running.thread_id);
        release_tree_publication(tree_publication, "waiting shutdown without CAS publication");
        guard.cleanup();
        anyhow::bail!("execution interrupted by daemon shutdown; row preserved for recovery");
    }

    let callback_sealed_result = state
        .state_store
        .authoritative_result_generation(&running.thread_id)?;
    if candidate_integration_completion.is_some() && callback_sealed_result.is_some() {
        guard.fail_thread("candidate_integration_result_authority_conflict");
        guard.cleanup();
        anyhow::bail!(
            "candidate integration cannot bypass its retained workspace freeze with a callback result"
        );
    }
    let mut pending_project_result = None;
    let result_generation = if let Some(snapshot) = callback_sealed_result.as_ref() {
        if !wait_requires_foldback {
            guard.fail_thread("readonly_project_result_rejected");
            guard.cleanup();
            anyhow::bail!("read-only project authority cannot publish a project result generation");
        }
        wait_records_terminal_generation.then(|| snapshot.clone())
    } else if !wait_requires_foldback || !wait_records_terminal_generation {
        None
    } else {
        let contact_fence = ryeos_app::hosted_operation::begin_hosted_root_terminalization_async(
            &state.state_store,
            &running.thread_id,
        )
        .await?;
        transition_owned_workspace(
            &state,
            guard.temp_dir.as_ref(),
            &running.thread_id,
            &[WorkspaceState::Active],
            WorkspaceState::Freezing,
            None,
        )
        .inspect_err(|_| {
            guard.fail_thread("workspace_freeze_failed");
        })?;
        match (
            pre_tree_hash.as_deref(),
            pre_policy_hash.as_deref(),
            resume_snapshot_hash.as_deref(),
            guard.temp_dir.as_ref().and_then(|guard| guard.path()),
        ) {
            (
                Some(pre_tree_hash),
                Some(pre_policy_hash),
                Some(base_snapshot_hash),
                Some(workspace),
            ) => {
                let pending = post_execution_foldback(PostExecutionFoldbackParams {
                    state: &state,
                    contact_fence: &contact_fence,
                    thread_id: &running.thread_id,
                    acting_principal: &params.acting_principal,
                    pre_tree_hash,
                    pre_policy_hash,
                    base_snapshot_hash,
                    terminal_publication: wait_project_authority
                        .terminal_publication()
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "fold-back execution is missing sealed terminal publication authority"
                            )
                        })?,
                    project_path: params.provenance.original_project_path(),
                    execution_dir: Some(&workspace),
                    completion: &completion,
                    daemon_mediated_source_capture: candidate_integration_completion.is_some(),
                })
                .inspect_err(|error| {
                    // A HEAD advance refused before any write leaves the bound
                    // generation retained: report it, distinct from a broken
                    // fold-back.
                    match super::HeadAdvanceNotApplied::find(error) {
                        Some(not_applied) => {
                            guard.fail_thread_with_error_retaining(
                                super::HEAD_ADVANCE_NOT_APPLIED,
                                not_applied.error_payload(),
                                Some(&not_applied.retained),
                            );
                        }
                        None => match overlay_placeholder_failure(error) {
                            Some(failure) => {
                                guard.fail_thread_with_error(OVERLAY_PLACEHOLDER_REFUSED, failure);
                            }
                            None => {
                                guard.fail_thread("foldback_failed");
                            }
                        },
                    }
                })?;
                let generation = pending.generation().clone();
                pending_project_result = Some(pending);
                wait_records_terminal_generation.then_some(generation)
            }
            (None, None, None, _) => None,
            _ => {
                guard.fail_thread("foldback_lineage_missing");
                guard.cleanup();
                anyhow::bail!(
                    "execution {} lost its authoritative workspace generation",
                    running.thread_id
                );
            }
        }
    };
    let result_project_snapshot_hash = result_generation
        .as_ref()
        .map(|generation| generation.snapshot_hash.clone());
    if let Some(fact) = candidate_integration_completion.as_ref() {
        let result_snapshot_hash = result_project_snapshot_hash.as_deref().ok_or_else(|| {
            anyhow::anyhow!("successful candidate integration produced no frozen result generation")
        })?;
        completion = fact.canonical_completion(result_snapshot_hash)?;
    }
    // A non-resumable live-tree execution has no durable snapshot root. Keep
    // its staged project tree protected through execution, then release it here.
    // Native-resume pinning transferred the same permit into
    // `snapshot_publication` and released it after launch-metadata attachment.
    release_tree_publication(tree_publication, "waited execution completion");

    // A session-bound worker finishing its process is not the terminal ryeos
    // execution boundary. Freeze and durably bind the retained candidate while
    // the ordinary root thread/event chain is still running, then wait for the
    // owner-authorized publish/discard disposition. This keeps validation and
    // publication evidence on the one authoritative root chain and avoids the
    // old terminal -> frozen state reversal.
    let mut dedicated_workspace_closed = false;
    if let (Some(snapshot_hash), Some(session)) = (
        result_project_snapshot_hash.as_deref(),
        state.state_store.dedicated_session(&running.thread_id)?,
    ) && session.state == "freezing"
    {
        if wait_requires_foldback {
            close_owned_workspace(&state, guard.temp_dir.as_ref(), &running.thread_id)
                .context("close session-bound workspace before candidate disposition")?;
            dedicated_workspace_closed = true;
        }
        if !state
            .state_store
            .bind_dedicated_session_candidate(&running.thread_id, snapshot_hash)
            .context("bind retained session-bound candidate")?
        {
            anyhow::bail!("session-bound candidate lost its freezing identity/state CAS");
        }
        // Closing the view releases the workspace journal's GC root. Keep
        // the staged source generation owned until its candidate row has
        // durably taken over; a process crash leaves the stage for the
        // existing closed-workspace candidate-binding reconciliation.
        if let Some(pending) = pending_project_result.take() {
            pending
                .publish()
                .context("publish retained candidate recovery root")?;
        }
        loop {
            let session = state
                .state_store
                .dedicated_session(&running.thread_id)?
                .ok_or_else(|| anyhow::anyhow!("session-bound projection disappeared"))?;
            if session.state == "terminal" {
                break;
            }
            if !matches!(
                session.state.as_str(),
                "frozen"
                    | "verifying"
                    | "qualifying"
                    | "publish_ready"
                    | "publishing"
                    | "discarding"
            ) {
                anyhow::bail!(
                    "session-bound candidate entered invalid disposition state {}",
                    session.state
                );
            }
            tokio::select! {
                result = ryeos_app::dedicated_session_service::wait_for_projection_change(
                    &state,
                    &running.thread_id,
                    session.updated_at_ms,
                    lillux::time::Duration::from_secs(24 * 60 * 60),
                ) => {
                    result?;
                }
                _ = state.state_store.wait_for_process_attachment_admission_close() => {
                    let _ = state.state_store.reset_resume_attempts(&running.thread_id);
                    anyhow::bail!(
                        "session-bound candidate disposition interrupted by daemon shutdown"
                    );
                }
            }
        }
    }

    // Finalize only after any session-bound retained candidate has a terminal
    // owner disposition.
    let finalize_result = if callback_sealed_result.is_some() {
        state
            .threads
            .get_thread(&running.thread_id)?
            .ok_or_else(|| anyhow::anyhow!("callback-sealed thread disappeared"))
            .map_err(|error| ExecutionCleanupFailure {
                operation: "read callback-sealed completion",
                operation_error: error,
                cleanup: Ok(ExecutionCleanupOutcome::AlreadyTerminal),
            })
    } else {
        finalize_completion(
            &state,
            &running.thread_id,
            completion,
            result_generation.as_ref(),
            &wait_launch_owner,
        )
    };
    let finalized = match finalize_result {
        Ok(t) => {
            let publication = if wait_records_terminal_generation {
                pending_project_result
                    .take()
                    .map(crate::execution::PendingProjectResult::publish)
                    .transpose()
                    .map(|_| ())
            } else {
                drop(pending_project_result.take());
                Ok(())
            };
            let close = if wait_requires_foldback && !dedicated_workspace_closed {
                close_terminal_workspace(
                    &state,
                    guard.temp_dir.as_ref(),
                    &running.thread_id,
                    wait_project_authority
                        .terminal_publication()
                        .ok_or_else(|| {
                            anyhow::anyhow!("owned workspace has no terminal publication authority")
                        })?,
                    result_project_snapshot_hash.as_deref(),
                )
            } else {
                Ok(())
            };
            if let Err(error) = close {
                if let Some(workspace) = guard.temp_dir.as_ref() {
                    workspace.disarm();
                }
                guard.mark_finalized();
                // The immutable thread already records the tool outcome.
                // Preserve its exact coordinate and the cleanup cause in the
                // public refusal instead of masking both with an outer label.
                return Err(anyhow::anyhow!(
                    "close execution workspace journal for {}: {error:#}",
                    running.thread_id
                ));
            }
            guard.mark_finalized();
            publication.context("release owner-bound fold-back publication")?;
            t
        }
        Err(failure) => {
            if failure.cleanup_disarms_guard() {
                guard.mark_finalized();
            }
            guard.cleanup();
            return Err(anyhow::Error::new(failure));
        }
    };

    let result = build_wait_result(
        &state,
        finalized,
        result_project_snapshot_hash,
        debug_block,
        dispatch_effect_identity,
    )?;
    guard.cleanup();
    Ok(WaitOutcome::Executed(result))
}

/// Launch a detached execution (returns immediately, runs in background).
///
/// Handles the full lifecycle in a background tokio task: CAS
/// context, snapshot, spawn, fold-back, finalize, cleanup. The
/// pre-spawn synchronous setup uses the same cancellation-safe
/// `ExecutionGuard` discipline as `run_and_wait`; once ownership is
/// transferred, that guard is disarmed and the deferred
/// `CbTokenGuard` / `TatTokenGuard` inside it cover token revocation
/// on success, error, and panic.
#[tracing::instrument(
    name = "thread:execute",
    skip(state, params, launch_handoff),
    fields(
        thread_id = tracing::field::Empty,
        item_ref = %params.resolved.item_ref,
    )
)]
pub async fn run_detached(
    state: AppState,
    mut params: ExecutionParams,
    launch_handoff: Option<&super::launch::LaunchHandoff>,
) -> Result<DetachedResult> {
    // The launch is judged before anything is reserved or written.
    admit_direct_launch(&state, &params)?;
    let mut guard = ExecutionGuard::new(state.clone());

    // See `run_and_wait` for the pre-publish launch reservation contract.
    let thread_id = params
        .pre_minted_thread_id
        .clone()
        .unwrap_or_else(ryeos_app::thread_lifecycle::new_thread_id);
    let launch_claim = ThreadLaunchClaim::acquire_fresh(&state, &thread_id)?;
    let detached_launch_owner = launch_claim.canonical_owner()?;
    guard.track_launch_owner(detached_launch_owner.clone());

    verify_fresh_root_admission(&params).context("revalidate exact admitted detached root")?;
    let PreparedCasContext {
        mut effective_path,
        pre_tree_hash,
        pre_policy_hash,
        resume_snapshot_hash,
        tree_publication,
    } = prepare_cas_context(&state, &params.provenance, &thread_id, &mut guard)?;
    let bg_secret_env =
        read_admitted_direct_secrets(&state, &params, SecretReadAdmission::FreshRoot)
            .context("authorize declared secrets for the admitted detached root")?;
    let bg_project_authority = params.provenance.project_authority().clone();
    let bg_candidate_operation_authority = params
        .provenance
        .candidate_evaluation_scope()
        .map(|scope| scope.authority().clone());
    let admission_isolation_live_access_authority =
        params.provenance.isolation_live_access_authority()?;
    let engine = params.provenance.request_engine().clone();
    let finalized_direct = params.finalized_direct.take().ok_or_else(|| {
        anyhow::anyhow!("fresh direct launch has no pre-authorized effective program")
    })?;
    // The node's shared isolation runtime for a confined launch; the
    // per-launch host-direct view for an operator-granted host-authority root.
    let bg_launch_isolation =
        super::host_access_gate::launch_isolation(&state, params.host_access.as_ref())?;
    // Block-scoped: the sealed-bytes source holds non-Send descriptor state
    // and plan build is fully synchronous, so it must be statically dead
    // before this future's next await point.
    let mut prepared_plan = {
        let sealed_dependency_bytes =
            super::external_content::sealed_dependency_bytes_for_child_dispatch(
                &state,
                &params,
                finalized_direct.program.resolution(),
            )
            .context("derive sealed dependency bytes for child dispatch")?;
        thread_lifecycle::prepare_item_plan(
            &engine,
            &params.resolved,
            bg_launch_isolation.as_ref(),
            params.lifecycle_authority,
            admission_isolation_live_access_authority.as_ref(),
            sealed_dependency_bytes
                .as_ref()
                .map(|sealed| sealed as &dyn ryeos_engine::project_content::SealedDependencyBytes),
            match params.parent_thread_id.as_deref() {
                Some(parent) => {
                    super::execution_realization::admitted_parent_isolation_ceilings(
                        &state, parent,
                    )?
                    .0
                }
                None => ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            },
        )?
    };
    super::host_access_gate::require_plan_matches_admission(
        prepared_plan.execution_plan(),
        params.host_access.as_ref(),
    )?;
    prepared_plan.bind_finalized_execution_endpoint(
        &state,
        &engine,
        finalized_direct.program.resolution(),
    )?;
    capture_direct_command(
        &state,
        bg_launch_isolation.as_ref(),
        &engine,
        finalized_direct.program.resolution(),
        &mut prepared_plan,
    )?;
    if params.provenance.project_source()
        == ryeos_app::execution_provenance::ProjectSourceKind::LiveFs
        && retained_resolution_has_filesystem_bindings(finalized_direct.program.resolution())?
    {
        prepared_plan.ensure_no_project_local_interpreter(params.provenance.effective_path())?;
    }
    let protocol =
        resolved_terminator_protocol(&engine, &params.resolved, bg_launch_isolation.as_ref())?;
    let bg_preflighted =
        prepared_plan.preflight_external_execution(&state, protocol, &bg_project_authority)?;
    let bg_cas_guard = state
        .state_store
        .pinned_state_authority()?
        .acquire_shared_guard()
        .context("acquire detached direct admission CAS mutation authority")?;
    let (bg_launch_metadata, mut bg_fresh_external) = admitted_root_launch_metadata(
        &state,
        bg_launch_isolation.as_ref(),
        &params,
        bg_project_authority.clone(),
        finalized_direct,
        &mut prepared_plan,
        protocol,
        bg_preflighted.as_ref(),
    )?;
    let (created, inherited_stop) = birth_direct_root(
        &state,
        &thread_id,
        params.parent_thread_id.as_deref(),
        params.parent_hook_owned,
        &params.resolved,
        bg_project_authority.clone(),
        ryeos_app::state_store::NewEventRecord::thread_facet_set_events(
            &ryeos_app::thread_lifecycle::facets_with_default_title(
                &params.initial_facets,
                &params.resolved.item_ref,
            ),
        ),
        &bg_launch_metadata,
    )
    .map_err(|error| {
        anyhow::anyhow!("persist admitted detached root before runtime preparation: {error:#}")
    })
    .inspect_err(|_e| {
        guard.cleanup();
    })?;
    guard.track_thread(&created.thread_id);
    drop(bg_cas_guard);
    // Row and capsule are durable: realization roots are capsule-reachable,
    // so retire the staging lease before scheduling the detached task.
    if let Some(publication) = bg_fresh_external.publication.take() {
        publication.publish().map_err(|error| {
            anyhow::anyhow!("publish direct external realization roots: {error:#}")
        })?;
    }
    if inherited_stop.is_some() {
        super::process_attachment::finalize_requested_stop_if_present(&state, &created.thread_id)?;
        guard.mark_finalized();
        guard.cleanup();
        anyhow::bail!(
            "parent {} was stop-requested before tool launch",
            params.parent_thread_id.as_deref().unwrap_or_default()
        );
    }
    if matches!(
        prepared_plan.execution_plan().endpoint_requirement,
        ryeos_engine::contracts::ExecutionEndpointRequirement::External { .. }
    ) {
        release_tree_publication(tree_publication, "born detached external direct root");
        let notification = external_direct::spawn(
            state.clone(),
            created.thread_id.clone(),
            created.chain_root_id.clone(),
            params,
            external_direct::Entry::Fresh,
            launch_claim,
            guard,
            None,
        )?;
        drop(notification); // The host owner retains completion and cleanup.
        if let Some(handoff) = launch_handoff {
            handoff.publish(created.thread_id.clone());
        }
        let running_thread = state
            .threads
            .get_thread(&created.thread_id)?
            .context("external direct thread disappeared after handoff")?;
        return Ok(DetachedResult { running_thread });
    }
    bind_owned_workspace_after_thread_birth(
        &state,
        &params.provenance,
        &created.thread_id,
        &detached_launch_owner,
    )?;
    let PreparedProcessInputs {
        path: process_path,
        default_input_cwd,
        lifeline: process_input_lifeline,
        isolation_project_authority: bg_isolation_project_authority,
        isolation_immutable_project: bg_isolation_immutable_project,
        isolation_live_access_authority: bg_isolation_live_access_authority,
        external: bg_bound_external,
        source: bg_bound_source,
    } = prepare_process_inputs(
        &state,
        bg_launch_isolation.as_ref(),
        &params.provenance,
        &created.thread_id,
        &bg_fresh_external.retained_resolution,
        &effective_path,
        super::source_closure::direct_source_placement(
            &prepared_plan,
            bg_launch_isolation.is_enforced(),
        ),
        super::persistent_session::tool_supports_private_descriptor_realizations(
            &protocol.descriptor,
            bg_launch_isolation.as_ref(),
        ),
    )
    .map_err(|error| {
        let code = super::launch_refusal::LaunchPreparationRefusal::retained_code(&error);
        guard.fail_before_spawn_as(code, classify_prepared_input_error(error))
    })?;
    effective_path = process_path;
    if let Some(lifeline) = process_input_lifeline {
        guard.track_process_input_dir(lifeline);
    }
    tracing::Span::current().record("thread_id", created.thread_id.as_str());

    // Keep the serialized logical admission plan sealed while rebinding this
    // spawn copy to the selected live or pinned workspace; see `run_and_wait`.
    if let Some(cwd) = default_input_cwd.as_deref() {
        prepared_plan
            .bind_default_input_cwd_for_spawn(cwd)
            .map_err(|error| guard.fail_before_spawn(error))?;
    }
    if admitted_direct_project_root(&params)
        .map_err(|error| guard.fail_before_spawn(error))?
        .is_some()
    {
        let admitted_project_root =
            Path::new(ryeos_app::thread_lifecycle::ADMITTED_DIRECT_PROJECT_ROOT);
        prepared_plan
            .relocate_project_for_spawn(Some(admitted_project_root), Some(&effective_path))
            .map_err(|error| guard.fail_before_spawn(error))?;
    }
    if matches!(
        &params.resolved.plan_context.project_context,
        ProjectContext::LocalPath { .. }
    ) {
        params.resolved.plan_context.project_context =
            ryeos_engine::contracts::ProjectContext::LocalPath {
                path: effective_path.clone(),
            };
    }
    super::source_closure::bind_prepared_source_members(
        &mut prepared_plan,
        bg_bound_source.as_ref(),
    )
    .map_err(|error| guard.fail_before_spawn(error))?;
    super::external_content::bind_prepared_realization_command(
        &mut prepared_plan,
        bg_bound_external.as_ref(),
        bg_launch_isolation.as_ref(),
    )
    .map_err(|error| guard.fail_before_spawn(error))?;

    // Capture thread details before moving guard
    let admitted_thread_id = created.thread_id.clone();

    // Build the exact signed protocol env. Any minted credentials transfer to
    // the background task's revocation guards; callback-free protocols mint
    // none and do not receive isolation access to the daemon socket.
    // The detached terminal process is still this execution root. Descendant
    // callback launches are narrowed at their dispatch boundary.
    let callback_provenance = params.provenance.clone();
    // Same runtime-state root selection as `run_and_wait` (see comment there).
    let runtime_state_root = params
        .provenance
        .state_root_override()
        .unwrap_or(params.provenance.effective_path())
        .to_path_buf();
    tracing::info!(
        source_root = %effective_path.display(),
        state_root = %runtime_state_root.display(),
        "execution roots resolved"
    );
    if super::process_attachment::finalize_requested_stop_if_present(&state, &created.thread_id)? {
        return Err(guard.fail_before_spawn(anyhow::anyhow!(
            "detached terminal subprocess {} was stopped before credential mint",
            created.thread_id
        )));
    }
    // The caller's hard stop bounds the tool's process timeout (only ever
    // shortening it); a hard stop already reached refuses the launch.
    let tool_deadline_cut =
        bound_tool_timeout_at_deadline(&mut prepared_plan, params.deadline_end_at_ms)
            .map_err(|error| guard.fail_before_spawn(error))?;
    let launch_timeout_secs = prepared_plan.timeout_secs;
    let bg_bundle_state_home =
        open_direct_bundle_state_home(&state, &engine, &params.effective_caps)
            .map_err(|error| guard.fail_before_spawn(error))?;
    let ProtocolLaunchEnv {
        bindings: mut protocol_env_bindings,
        callback_token,
        thread_auth_token,
        isolation_daemon_socket_path,
    } = build_protocol_launch_env(
        &state,
        protocol,
        &created.thread_id,
        &effective_path,
        &runtime_state_root,
        Some(launch_timeout_secs),
        params.effective_caps.clone(),
        &params.acting_principal,
        params.handler_context.as_ref(),
        &params.resolved.current_site_id,
        &params.resolved.origin_site_id,
        callback_provenance,
        &params.resolved.item_ref,
        params.resolved.root_raw_content_digest.clone(),
        effective_bundle_id_for_request(&params.resolved),
        &detached_launch_owner,
        None,
        None,
        bg_bundle_state_home.as_ref(),
        params.thread_ceiling,
    )
    .map_err(|error| guard.fail_before_spawn(error))?;
    if let Some(bound) = bg_bound_external.as_ref() {
        protocol_env_bindings.extend(
            bound
                .delivery_env_bindings()
                .map_err(|error| guard.fail_before_spawn(error))?,
        );
    }
    if let Some(token) = callback_token {
        guard.track_callback_token(token);
    }
    if let Some(token) = thread_auth_token {
        guard.track_thread_auth_token(token);
    }

    // Take the task's place in the state-task tracker before the guard's
    // fallback is disarmed: a daemon that is shutting down refuses here, while
    // the guard can still settle the thread as failed, and a place once taken
    // cannot be refused at the spawn below.
    let reservation = state
        .state_tasks
        .reserve()
        .map_err(|error| guard.fail_before_spawn(anyhow::Error::new(error)))?;

    // Move guard parts into the background task
    let parts = guard.into_detached_parts();
    let bg_state = parts.state;
    let bg_temp_dir = parts.temp_dir;
    let bg_process_input_dir = parts.process_input_dir;
    let bg_cb_token = parts.callback_token;
    let bg_tat_token = parts.thread_auth_token;
    let bg_thread_id = created.thread_id.clone();
    let bg_chain_root_id = created.chain_root_id.clone();
    let bg_resolved = params.resolved.clone();
    let bg_prepared_plan = prepared_plan;
    let bg_stdout_shape = protocol.descriptor.stdout.shape;
    // Per-request engine (pushed_head overlay or daemon startup engine).
    let bg_engine = engine;
    let bg_protocol_env_bindings = protocol_env_bindings;
    let bg_acting_principal = params.acting_principal.clone();
    let bg_pre_tree_hash = pre_tree_hash;
    let bg_pre_policy_hash = pre_policy_hash;
    let bg_resume_snapshot_hash = resume_snapshot_hash;
    let bg_tree_publication = tree_publication;
    let bg_project_path = Some(params.provenance.original_project_path().to_path_buf());
    let bg_skip_resume_snapshot_pin = params.provenance.is_borrowed_child();
    let bg_terminal_publication = params
        .provenance
        .project_authority()
        .terminal_publication()
        .cloned();
    let bg_state_root = params
        .provenance
        .state_root_override()
        .map(std::path::Path::to_path_buf);
    let bg_runtime_state_dir = state.config.app_root.clone();

    let bg_isolation_workspace =
        process_isolation_workspace(process_project_class(&params.provenance), &effective_path);

    reservation.spawn(dispatch_detached_bg_task(
        bg_state,
        bg_thread_id,
        bg_chain_root_id,
        bg_resolved,
        bg_prepared_plan,
        bg_engine,
        bg_secret_env,
        bg_protocol_env_bindings,
        bg_stdout_shape,
        bg_acting_principal,
        bg_pre_tree_hash,
        bg_pre_policy_hash,
        bg_resume_snapshot_hash,
        bg_tree_publication,
        bg_project_path,
        bg_project_authority,
        bg_candidate_operation_authority,
        bg_state_root,
        bg_isolation_workspace,
        bg_isolation_project_authority,
        bg_isolation_immutable_project,
        bg_isolation_live_access_authority,
        bg_bundle_state_home,
        isolation_daemon_socket_path,
        bg_temp_dir,
        bg_process_input_dir,
        bg_skip_resume_snapshot_pin,
        bg_terminal_publication,
        bg_bound_external,
        bg_bound_source,
        bg_runtime_state_dir,
        params.host_access.clone(),
        DetachedDispatchKind::Detached,
        Some(
            ryeos_state::objects::ThreadStatus::Created
                .as_str()
                .to_string(),
        ),
        bg_cb_token,
        bg_tat_token,
        Some(launch_claim),
        tool_deadline_cut,
    ));

    // Every execution input and cleanup guard is now owned by the scheduled
    // detached task. This is the terminal-subprocess acknowledgement boundary.
    if let Some(handoff) = launch_handoff {
        handoff.publish(admitted_thread_id.clone());
    }

    // Re-fetch the thread detail (the original was consumed by the background task setup)
    let admitted_detail = state
        .threads
        .get_thread(&admitted_thread_id)?
        .ok_or_else(|| anyhow::anyhow!("thread {admitted_thread_id} not found after spawn"))?;

    Ok(DetachedResult {
        running_thread: admitted_detail,
    })
}

/// Shared background-task body for detached spawns.
///
/// Used by fresh detached execution, never-started admitted-root recovery, and
/// checkpoint resume. Centralizes the
/// spawn → pin → attach → wait → fold-back → finalize → cleanup flow
/// so both paths stay in lock-step on the fail-closed contract:
/// any failure between spawn and attach kills the live PG and
/// finalizes the thread; finalize errors are logged loudly.
///
/// `prior_status_for_mark_running` is `Some("created")` only on a recovery
/// path when the persisted thread row has not yet been
/// transitioned out of `created`. The dispatcher calls
/// `mark_running` after attach so `drain_running_threads` (which
/// only queries `["running"]`) can reach the live child on shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetachedDispatchKind {
    /// A newly admitted ordinary detached execution.
    Detached,
    /// Recovery of an admitted root that never reached its first process attach.
    RecoveredAdmittedRoot,
    /// Recovery of a process that previously ran and emitted a checkpoint.
    NativeResume,
}

impl DetachedDispatchKind {
    fn is_checkpoint_resume(self) -> bool {
        matches!(self, Self::NativeResume)
    }

    fn waits_for_recovery_gate(self) -> bool {
        !matches!(self, Self::Detached)
    }

    fn log_phase(self) -> &'static str {
        match self {
            Self::Detached => "detached",
            Self::RecoveredAdmittedRoot => "admitted_root_recovery",
            Self::NativeResume => "resume",
        }
    }
}

#[tracing::instrument(
    name = "thread:dispatch",
    skip(
        bg_state, bg_chain_root_id, bg_resolved, bg_prepared_plan, bg_engine, bg_secret_env,
        bg_protocol_env_bindings, bg_acting_principal, bg_pre_tree_hash,
        bg_pre_policy_hash,
        bg_resume_snapshot_hash, bg_tree_publication,
        bg_project_path, bg_state_root, bg_isolation_workspace,
        bg_project_authority,
        bg_candidate_operation_authority,
        bg_isolation_project_authority, bg_isolation_immutable_project, bg_bundle_state_home, bg_isolation_daemon_socket_path, bg_temp_dir,
        bg_process_input_dir,
        bg_skip_resume_snapshot_pin, bg_terminal_publication, bg_external_realizations,
        bg_source_closure,
        bg_runtime_state_dir,
        bg_host_access,
        prior_status_for_mark_running,
        bg_cb_token, bg_tat_token, launch_claim
    ),
    fields(
        thread_id = %bg_thread_id,
        item_ref = %bg_resolved.item_ref,
        dispatch_kind = ?dispatch_kind,
        prior_status = tracing::field::Empty,
    )
)]
async fn dispatch_detached_bg_task(
    bg_state: AppState,
    bg_thread_id: String,
    bg_chain_root_id: String,
    bg_resolved: ResolvedExecutionRequest,
    bg_prepared_plan: thread_lifecycle::PreparedItemPlan,
    bg_engine: std::sync::Arc<ryeos_engine::engine::Engine>,
    bg_secret_env: ryeos_engine::contracts::DeliveredSecretEnv,
    bg_protocol_env_bindings: Vec<EnvBinding>,
    bg_stdout_shape: ryeos_engine::protocol_vocabulary::StdoutShape,
    bg_acting_principal: String,
    bg_pre_tree_hash: Option<String>,
    bg_pre_policy_hash: Option<String>,
    bg_resume_snapshot_hash: Option<String>,
    mut bg_tree_publication: Option<super::PendingCasPublication>,
    bg_project_path: Option<PathBuf>,
    bg_project_authority: ryeos_state::objects::ExecutionProjectAuthority,
    bg_candidate_operation_authority: Option<
        ryeos_app::thread_lifecycle::CandidateEvaluationAuthority,
    >,
    bg_state_root: Option<PathBuf>,
    bg_isolation_workspace: Option<PathBuf>,
    bg_isolation_project_authority: ryeos_engine::isolation::IsolationProjectAuthority,
    bg_isolation_immutable_project: Option<ryeos_state::PinnedProjectMaterialization>,
    bg_isolation_live_access_authority: Option<
        ryeos_engine::isolation::IsolationLiveAccessAuthority,
    >,
    bg_bundle_state_home: Option<ryeos_engine::isolation::IsolationBundleStateHome>,
    bg_isolation_daemon_socket_path: Option<PathBuf>,
    mut bg_temp_dir: Option<Arc<TempDirGuard>>,
    bg_process_input_dir: Option<Arc<TempDirGuard>>,
    bg_skip_resume_snapshot_pin: bool,
    bg_terminal_publication: Option<ryeos_state::objects::PinnedTerminalPublication>,
    bg_external_realizations: Option<super::external_content::BoundExternalRealizations>,
    bg_source_closure: Option<super::source_closure::BoundSourceClosure>,
    bg_runtime_state_dir: PathBuf,
    bg_host_access: Option<ryeos_app::host_access::AdmittedHostAccess>,
    dispatch_kind: DetachedDispatchKind,
    prior_status_for_mark_running: Option<String>,
    bg_cb_token: Option<String>,
    bg_tat_token: Option<String>,
    launch_claim: Option<ThreadLaunchClaim>,
    bg_deadline_cut: bool,
) {
    // Keep recovery's durable spawn authorization alive through spawn, attach,
    // running, wait, and failure/finalization. Every early return drops it; a
    // completed task releases it at the function boundary.
    let launch_claim_guard = launch_claim;
    let bg_external_realizations = bg_external_realizations.map(Arc::new);
    let bg_source_closure = bg_source_closure.map(Arc::new);
    // Mount authorities travel into the spawn; the bound value itself — the
    // materialization generation leases — lives to the end of this task,
    // which spans spawn, attach, running, and wait.
    let bg_external_mounts = bg_external_realizations
        .as_ref()
        .map(|bound| bound.mounts().to_vec())
        .unwrap_or_default();
    let bg_external_sealed_env = bg_external_realizations
        .as_ref()
        .map(|bound| bound.sealed_set_env().to_string());
    let bg_source_sealed_env = bg_source_closure
        .as_ref()
        .map(|bound| bound.sealed_identity_env().to_string());
    let mut bg_source_mounts = bg_source_closure
        .as_ref()
        .map(|bound| bound.mounts().to_vec())
        .unwrap_or_default();
    let mut bg_external_mounts = bg_external_mounts;
    bg_external_mounts.append(&mut bg_source_mounts);
    let launch_owner = match launch_claim_guard
        .as_ref()
        .map(ThreadLaunchClaim::canonical_owner)
        .transpose()
    {
        Ok(Some(owner)) => owner,
        Ok(None) => {
            tracing::error!(thread_id = %bg_thread_id, "detached launch lost its durable owner");
            return;
        }
        Err(error) => {
            tracing::error!(thread_id = %bg_thread_id, %error, "serialize detached launch owner");
            return;
        }
    };
    let admitted_launch_metadata = match bg_state
        .state_store
        .get_launch_metadata(&bg_thread_id)
        .and_then(|metadata| {
            metadata.ok_or_else(|| {
                anyhow::anyhow!(
                    "thread {bg_thread_id} has no admitted launch metadata before process spawn"
                )
            })
        }) {
        Ok(metadata) => metadata,
        Err(error) => {
            tracing::error!(thread_id = %bg_thread_id, %error, "load admitted launch metadata before detached spawn");
            if let Err(cleanup) = fail_settled_unattached_thread(
                &bg_state,
                &bg_thread_id,
                "launch_metadata_missing",
                &launch_owner,
            ) {
                tracing::error!(thread_id = %bg_thread_id, %cleanup, "settle launch with missing metadata");
            }
            return;
        }
    };
    let bg_requires_process_scope = match admitted_root_requires_process_scope(
        &admitted_launch_metadata,
        bg_state.isolation.is_enforced(),
    ) {
        Ok(required) => with_host_access_containment(required, bg_host_access.as_ref())
            .with_job_ceiling(bg_state.isolation.job_scope_limits().is_some()),
        Err(error) => {
            tracing::error!(thread_id = %bg_thread_id, %error, "invalid retained process-scope requirement");
            let _ = fail_settled_unattached_thread(
                &bg_state,
                &bg_thread_id,
                "process_scope_requirement_invalid",
                &launch_owner,
            );
            return;
        }
    };
    // Revoke every protocol-requested credential on every exit path. A
    // callback-free protocol passes `None` and installs inert guards.
    let _cb_guard = defer_cb_token_revocation(&bg_state, &bg_thread_id, &bg_cb_token);
    let _tat_guard = defer_tat_token_revocation(&bg_state, &bg_thread_id, &bg_tat_token);
    if dispatch_kind.waits_for_recovery_gate()
        && !ryeos_app::recovery_execution_gate::wait_if_armed().await
    {
        // Reconcile reserved this native-resume attempt before enqueueing the
        // launch. If startup fails before the execution gate opens, no worker
        // was contacted and the reservation must not consume the bounded
        // retry budget. The owned launch claim drops immediately after this
        // reset, preserving the same rearm-before-release ordering as stale
        // dead-generation claim recovery.
        if dispatch_kind.is_checkpoint_resume()
            && let Err(error) = bg_state.state_store.reset_resume_attempts(&bg_thread_id)
        {
            tracing::error!(
                thread_id = %bg_thread_id,
                error = %error,
                "failed to rearm native-resume attempt interrupted before recovery-gate release"
            );
        }
        return;
    }

    if let Some(ref s) = prior_status_for_mark_running {
        tracing::Span::current().record("prior_status", s.as_str());
    }
    let is_resume = dispatch_kind.is_checkpoint_resume();
    let log_phase = dispatch_kind.log_phase();
    let attach_outcome_code = if is_resume {
        "resume_attach_failed"
    } else if matches!(dispatch_kind, DetachedDispatchKind::RecoveredAdmittedRoot) {
        "admitted_root_attach_failed"
    } else {
        "attach_failed"
    };

    let thread_state_dir =
        ryeos_app::launch_metadata::daemon_thread_state_dir(&bg_runtime_state_dir, &bg_thread_id);

    let tid_for_spawn = bg_thread_id.clone();
    let crid_for_spawn = bg_chain_root_id.clone();
    let res_for_spawn = bg_resolved.clone();
    let eng_for_spawn = bg_engine.clone();
    let secret_env_for_spawn = bg_secret_env;
    let protocol_env_for_spawn = bg_protocol_env_bindings;
    let snap_for_spawn = bg_resume_snapshot_hash.clone();
    let bg_requires_foldback =
        !bg_skip_resume_snapshot_pin && bg_project_authority.requires_project_foldback();
    let bg_records_terminal_generation = bg_project_authority.records_terminal_project_generation();
    let state_root_for_spawn = bg_state_root;
    // A host-direct root runs under its per-launch view; a host-direct plan
    // without a launch-time admission (a recovered launch) refuses.
    let isolation_for_spawn = match super::host_access_gate::require_plan_matches_admission(
        bg_prepared_plan.execution_plan(),
        bg_host_access.as_ref(),
    )
    .and_then(|()| super::host_access_gate::launch_isolation(&bg_state, bg_host_access.as_ref()))
    {
        Ok(isolation) => isolation,
        Err(error) => {
            tracing::error!(thread_id = %bg_thread_id, %error, "host-direct launch refused");
            let _ = fail_settled_unattached_thread(
                &bg_state,
                &bg_thread_id,
                "host_access_refused",
                &launch_owner,
            );
            return;
        }
    };
    let isolation_daemon_socket_path_for_spawn = bg_isolation_daemon_socket_path;
    let spawn_workspace_lifeline = bg_process_input_dir.clone().or_else(|| bg_temp_dir.clone());

    match super::process_attachment::finalize_requested_stop_if_present(&bg_state, &bg_thread_id) {
        Ok(true) => {
            if let Err(cleanup) = fail_settled_unattached_thread(
                &bg_state,
                &bg_thread_id,
                "stopped_before_spawn",
                &launch_owner,
            ) {
                tracing::error!(thread_id = %bg_thread_id, %cleanup, "settle stopped uncontacted launch");
            }
            drop(bg_temp_dir.take());
            return;
        }
        Ok(false) => {}
        Err(error) => {
            tracing::error!(
                phase = log_phase,
                thread_id = %bg_thread_id,
                %error,
                "durable stop fence failed before detached isolation and process spawn"
            );
            if let Err(cleanup_error) = fail_settled_unattached_thread(
                &bg_state,
                &bg_thread_id,
                "stop_fence_failed",
                &launch_owner,
            ) {
                tracing::error!(
                    phase = log_phase,
                    thread_id = %bg_thread_id,
                    error = %cleanup_error,
                    "detached stop-fence failure and terminal cleanup both failed"
                );
            }
            drop(bg_temp_dir.take());
            return;
        }
    }

    let bg_spawn_state = bg_state.clone();
    let bg_spawn_owner = bg_state
        .state_store
        .register_service_owner("launch spawn worker (background launch)");
    let bg_accounting_scope = admitted_launch_metadata.accounting_scope.clone();
    let bg_spawn_launch_owner = launch_owner.clone();
    let bg_workspace_view = if bg_isolation_project_authority
        == ryeos_engine::isolation::IsolationProjectAuthority::RuntimeWorkspace
    {
        match borrow_bound_workspace_view(
            &bg_state,
            bg_temp_dir.as_ref(),
            &bg_thread_id,
            &super::declared_overlay_placeholders(&bg_external_mounts),
        ) {
            Ok(view) => view,
            Err(error) => {
                tracing::error!(thread_id = %bg_thread_id, %error, "workspace borrow refused before detached spawn");
                let _ = fail_settled_unattached_thread(
                    &bg_state,
                    &bg_thread_id,
                    "workspace_borrow_refused",
                    &launch_owner,
                );
                return;
            }
        }
    } else {
        None
    };
    // Resolve before scheduling: this error is demonstrably before process
    // contact, unlike an arbitrary error returned by the engine spawn owner.
    let project_root = match &res_for_spawn.plan_context.project_context {
        ryeos_engine::contracts::ProjectContext::LocalPath { path } => Some(path.clone()),
        _ => None,
    };
    let roots = match ryeos_app::env_contract::DaemonRootEnv::from_resolution_roots(
        &eng_for_spawn.resolution_roots(
            project_root,
            res_for_spawn.plan_context.logical_project.clone(),
        ),
        &bg_runtime_state_dir,
    ) {
        Ok(roots) => roots,
        Err(error) => {
            tracing::error!(thread_id = %bg_thread_id, %error, "resolve detached launch roots");
            if let Err(cleanup) = fail_settled_unattached_thread(
                &bg_state,
                &bg_thread_id,
                "launch_roots_invalid",
                &launch_owner,
            ) {
                tracing::error!(thread_id = %bg_thread_id, %cleanup, "settle uncontacted detached launch");
            }
            return;
        }
    };
    let bg_selected_resources = match bg_state
        .execution_resources
        .select(bg_prepared_plan.target_requirement())
    {
        Ok(selected) => selected,
        Err(error) => {
            tracing::error!(thread_id = %bg_thread_id, %error, "select detached execution resources");
            if let Err(cleanup) = fail_settled_unattached_thread(
                &bg_state,
                &bg_thread_id,
                "resource_selection_refused",
                &launch_owner,
            ) {
                tracing::error!(thread_id = %bg_thread_id, %cleanup, "settle resource selection refusal");
            }
            return;
        }
    };
    let (_bg_scoped_producer_registration, bg_scoped_relay_channels) = if let Some(purpose) =
        admitted_launch_metadata
            .sealed_root_request
            .as_ref()
            .and_then(|sealed| sealed.qualification_purpose())
    {
        use ryeos_app::scoped_producer_authority::{
            ScopedProducerAuthorityKey, ScopedProducerLiveAuthority,
        };
        let registration = (|| -> Result<_> {
            let owner: ryeos_app::runtime_db::LaunchOwner = serde_json::from_str(&launch_owner)?;
            let key = ScopedProducerAuthorityKey::new(bg_thread_id.clone(), owner)?;
            let command = bg_prepared_plan.admitted_command_for_scoped_producer()?;
            let (scenario_commands, requires_ingress_handoff) = promoted_scoped_producer_commands(
                &bg_state,
                &key,
                purpose,
                bg_external_realizations.as_deref(),
            )?;
            let (ingress_handoff, target_channels) = if requires_ingress_handoff {
                let (parent, child) =
                    lillux::inherited_duplex_channel_pair().map_err(anyhow::Error::msg)?;
                let target = ryeos_engine::isolation::IsolationTargetChannelAuthority::new(
                    child,
                    9,
                    "RYEOS_SCOPED_RELAY_FD",
                )?;
                (Some(parent), vec![target])
            } else {
                (None, Vec::new())
            };
            // A sealed qualification purpose admits only Projectless authority
            // and ProjectContext::None, so this is the exact freshly prepared
            // private input root, not a project or isolation fallback path.
            let workspace_path = bg_isolation_workspace.as_ref().ok_or_else(|| {
                anyhow::anyhow!("recovered qualification root has no private workspace")
            })?;
            let workspace = lillux::PinnedDirectory::open(workspace_path)?
                .ok_or_else(|| anyhow::anyhow!("recovered qualification workspace is absent"))?;
            let lifelines: Arc<dyn Send + Sync> = Arc::new((
                bg_external_realizations.clone(),
                bg_source_closure.clone(),
                bg_process_input_dir.clone().or_else(|| bg_temp_dir.clone()),
            ));
            let authority = ScopedProducerLiveAuthority::new(
                command,
                workspace,
                bg_external_sealed_env.clone(),
                bg_external_mounts.clone(),
                ingress_handoff,
                lifelines,
            )?
            .with_scenario_commands(scenario_commands)?;
            let registration = bg_state
                .scoped_producer_authorities
                .register(key, authority)?;
            Ok((registration, target_channels))
        })();
        match registration {
            Ok((registration, target_channels)) => (Some(registration), target_channels),
            Err(error) => {
                tracing::error!(thread_id = %bg_thread_id, %error, "recovered scoped producer authority refused before spawn");
                if let Err(cleanup) = fail_settled_unattached_thread(
                    &bg_state,
                    &bg_thread_id,
                    "scoped_producer_authority_refused",
                    &launch_owner,
                ) {
                    tracing::error!(thread_id = %bg_thread_id, %cleanup, "settle refused recovered qualification launch");
                }
                return;
            }
        }
    } else {
        (None, Vec::new())
    };
    let spawn_result = task::spawn_blocking(move || {
        let _spawn_owner = bg_spawn_owner;
        let _spawn_workspace_lifeline = spawn_workspace_lifeline;
        thread_lifecycle::spawn_item(thread_lifecycle::SpawnItemParams {
            state: &bg_spawn_state,
            engine: &eng_for_spawn,
            resolved: &res_for_spawn,
            prepared_plan: bg_prepared_plan,
            thread_id: &tid_for_spawn,
            chain_root_id: &crid_for_spawn,
            launch_owner: &bg_spawn_launch_owner,
            accounting_scope: bg_accounting_scope.as_ref(),
            secret_env: secret_env_for_spawn,
            protocol_env_bindings: protocol_env_for_spawn,
            roots,
            isolation: isolation_for_spawn,
            isolation_project_authority: bg_isolation_project_authority,
            isolation_immutable_project: bg_isolation_immutable_project,
            isolation_workspace_view: bg_workspace_view,
            isolation_live_access_authority: bg_isolation_live_access_authority,
            bundle_state_home: bg_bundle_state_home,
            isolation_external_read_only_mounts: bg_external_mounts,
            isolation_target_channels: bg_scoped_relay_channels,
            isolation_workspace: bg_isolation_workspace,
            inherited_fds: Vec::new(),
            external_realizations_env: bg_external_sealed_env,
            admitted_source_env: bg_source_sealed_env,
            isolation_daemon_socket_path: isolation_daemon_socket_path_for_spawn.as_deref(),
            thread_state_dir: Some(thread_state_dir.as_path()),
            is_resume,
            original_snapshot_hash: snap_for_spawn.as_deref(),
            state_root: state_root_for_spawn.as_deref(),
            selected_resources: bg_selected_resources,
            process_containment: bg_requires_process_scope,
        })
    })
    .await;

    let spawned = match spawn_result {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            tracing::error!(
                phase = log_phase,
                error = ?err,
                "engine error during spawn"
            );
            let payload = spawn_failure_terminal(&err);
            record_engine_error_diagnostics(&bg_state, &bg_thread_id, "spawn", &err);
            let cleanup = if err.contact_is_settled() {
                fail_settled_unattached_thread_with_error(
                    &bg_state,
                    &bg_thread_id,
                    "engine_error",
                    payload,
                    &launch_owner,
                )
            } else {
                fail_thread_static_owned_with_error(
                    &bg_state,
                    &bg_thread_id,
                    "engine_error",
                    payload,
                    None,
                    &launch_owner,
                )
            };
            if let Err(cleanup_error) = cleanup {
                tracing::error!(
                    phase = log_phase,
                    thread_id = %bg_thread_id,
                    error = %cleanup_error,
                    "engine spawn and terminal cleanup both failed"
                );
            }
            drop(bg_temp_dir.take());
            return;
        }
        Err(join_err) => {
            tracing::error!(
                phase = log_phase,
                error = %join_err,
                "task panic during spawn"
            );
            if let Err(cleanup_error) =
                fail_thread_static_owned(&bg_state, &bg_thread_id, "task_panic", &launch_owner)
            {
                tracing::error!(
                    phase = log_phase,
                    thread_id = %bg_thread_id,
                    error = %cleanup_error,
                    "spawn-task panic and terminal cleanup both failed"
                );
            }
            drop(bg_temp_dir.take());
            return;
        }
    };
    let detached_coord = LaunchOwnerCoordinate::thread(&bg_thread_id, &launch_owner);
    let detached_identity = spawned.process_identity.clone();
    let mut held = HeldLaunch::new(&bg_state, detached_coord, detached_identity, spawned);
    match admitted_launch_metadata.merge_for_process_attach(&held.process().launch_metadata) {
        Ok(metadata) => held.process_mut().launch_metadata = metadata,
        Err(error) => {
            tracing::error!(
                phase = log_phase,
                thread_id = %bg_thread_id,
                %error,
                "spawn attempt contradicted admitted launch metadata"
            );
            let failure = held.abort(
                LaunchStage::PreAttach,
                error.context("merge admitted launch metadata"),
            );
            report_detached_launch_failure(
                &bg_state,
                &bg_thread_id,
                settle_direct_launch_failure(
                    &bg_state,
                    &bg_thread_id,
                    &launch_owner,
                    "launch_metadata_conflict",
                    failure,
                ),
                bg_temp_dir.take(),
            );
            return;
        }
    }

    // Validate restart authority before attach without changing its mode.
    let snapshot_publication = if !bg_skip_resume_snapshot_pin {
        match validate_resume_project_authority(
            &bg_state,
            &mut held.process_mut().launch_metadata,
            &bg_pre_tree_hash,
            &bg_pre_policy_hash,
            &bg_resume_snapshot_hash,
            &mut bg_tree_publication,
        ) {
            Ok(publication) => publication,
            Err(err) => {
                tracing::error!(
                    phase = log_phase,
                    error = %err,
                    "native-resume project authority validation failed"
                );
                let failure = held.abort(
                    LaunchStage::PreAttach,
                    err.context("validate native-resume project authority"),
                );
                report_detached_launch_failure(
                    &bg_state,
                    &bg_thread_id,
                    settle_direct_launch_failure(
                        &bg_state,
                        &bg_thread_id,
                        &launch_owner,
                        "resume_project_authority_invalid",
                        failure,
                    ),
                    bg_temp_dir.take(),
                );
                return;
            }
        }
    } else {
        None
    };

    // Attach the held process. Failure is settled only after checked abort/reap.
    let launch_metadata = held.process().launch_metadata.clone();
    let attached = match held.attach(AttachOptions {
        workspace_lifeline: bg_temp_dir.as_ref(),
        owns_workspace: bg_requires_foldback,
        launch_metadata: Some(launch_metadata),
        rearm_resume_budget: false,
    }) {
        Ok(attached) => attached,
        Err(failure) => {
            tracing::error!(
                phase = log_phase,
                thread_id = %bg_thread_id,
                error = %failure,
                "{}: held launch attachment refused",
                attach_outcome_code,
            );
            let code = direct_outcome_code(failure.stage, attach_outcome_code, attach_outcome_code);
            report_detached_launch_failure(
                &bg_state,
                &bg_thread_id,
                settle_direct_launch_failure(
                    &bg_state,
                    &bg_thread_id,
                    &launch_owner,
                    code,
                    failure,
                ),
                bg_temp_dir.take(),
            );
            return;
        }
    };
    release_snapshot_publication(snapshot_publication, "detached launch metadata attachment");
    release_tree_publication(
        bg_tree_publication.take(),
        "detached authoritative birth and launch metadata attachment",
    );

    // Recovery of a `created` row: transition to `running` so
    // `drain_running_threads` sees it on shutdown.
    if matches!(prior_status_for_mark_running.as_deref(), Some("created"))
        && let Err(err) = bg_state.threads.mark_running(&bg_thread_id)
    {
        tracing::error!(
            phase = log_phase,
            thread_id = %bg_thread_id,
            error = %err,
            "failed to transition recovered created thread to running; terminating its process"
        );
        let failure = attached.abort(
            LaunchStage::Attached,
            err.context("mark recovered execution running"),
        );
        report_detached_launch_failure(
            &bg_state,
            &bg_thread_id,
            settle_direct_launch_failure(
                &bg_state,
                &bg_thread_id,
                &launch_owner,
                "recovery_mark_running_failed",
                failure,
            ),
            bg_temp_dir.take(),
        );
        return;
    }

    let released = match attached
        .authorize_release()
        .and_then(AuthorizedLaunch::release)
    {
        Ok(released) => released,
        Err(failure) => {
            tracing::error!(
                phase = log_phase,
                thread_id = %bg_thread_id,
                error = %failure,
                "detached execution was not released after attachment"
            );
            if let Some(reason) = failure.target_not_executed_reason().map(str::to_owned) {
                let failure = settle_not_executed_release(
                    &bg_state,
                    &bg_thread_id,
                    &launch_owner,
                    &reason,
                    failure,
                );
                report_detached_launch_failure(
                    &bg_state,
                    &bg_thread_id,
                    DirectLaunchFailure::Settled(failure),
                    bg_temp_dir.take(),
                );
                return;
            }
            let code = direct_outcome_code(
                failure.stage,
                attach_outcome_code,
                "launch_release_after_attachment_failed",
            );
            report_detached_launch_failure(
                &bg_state,
                &bg_thread_id,
                settle_direct_launch_failure(
                    &bg_state,
                    &bg_thread_id,
                    &launch_owner,
                    code,
                    failure,
                ),
                bg_temp_dir.take(),
            );
            return;
        }
    };
    let ReleasedLaunch {
        running: spawned,
        settlement: mut detached_settlement,
    } = released;

    let wait_workspace_lifeline = bg_process_input_dir.clone().or_else(|| bg_temp_dir.clone());
    let wait_result = super::direct_output::wait(
        spawned,
        bg_stdout_shape,
        bg_state.clone(),
        bg_chain_root_id.clone(),
        bg_thread_id.clone(),
        launch_owner.clone(),
        wait_workspace_lifeline,
    )
    .await;
    let memory_outcome = detached_settlement.scope_memory_outcome();
    if let Err(error) = detached_settlement.settle_after_reap() {
        tracing::error!(thread_id = %bg_thread_id, %error, "detached process settlement refused; no capture or publication");
        let failure = detached_settlement.into_unsettled_failure(error);
        report_detached_launch_failure(
            &bg_state,
            &bg_thread_id,
            DirectLaunchFailure::Unsettled(anyhow::Error::new(failure)),
            bg_temp_dir.take(),
        );
        return;
    }
    detached_settlement.retire_scope_after_settlement();
    // Extract the execution dir path while the Arc is still alive.
    let bg_exec_dir_path = bg_temp_dir.as_ref().and_then(|g| g.path());
    match wait_result {
        Ok(mut completion) => {
            if let Some(outcome) = memory_outcome {
                ryeos_app::execution_resources::apply_job_memory_outcome(&mut completion, outcome);
            }
            record_deadline_cut(&mut completion, bg_deadline_cut);
            record_snapshot_in_progress(
                &mut completion,
                ryeos_app::runtime_project_snapshot_service::snapshot_write_in_flight(
                    &bg_thread_id,
                ),
            );
            // The whole process tree settled above (settle_after_reap).
            let candidate_integration_completion = match settle_candidate_integration_completion(
                &bg_state,
                &bg_thread_id,
                bg_candidate_operation_authority.as_ref(),
                &completion,
                bg_process_input_dir.as_ref(),
            ) {
                Ok(Err(refusal)) => {
                    tracing::error!(thread_id = %bg_thread_id, %refusal, "candidate integration refused");
                    let _ = fail_thread_static_owned_with_error(
                        &bg_state,
                        &bg_thread_id,
                        CANDIDATE_INTEGRATION_WRAPPER_WROTE,
                        refusal.failure(),
                        None,
                        &launch_owner,
                    );
                    drop(bg_temp_dir.take());
                    return;
                }
                Ok(Ok(fact)) => fact,
                Err(error) => {
                    tracing::error!(
                        phase = log_phase,
                        thread_id = %bg_thread_id,
                        %error,
                        "candidate integration completion could not be journaled"
                    );
                    let _ = fail_thread_static_owned(
                        &bg_state,
                        &bg_thread_id,
                        "candidate_integration_completion_invalid",
                        &launch_owner,
                    );
                    drop(bg_temp_dir.take());
                    return;
                }
            };
            if let Some((outcome_code, failure)) = discarded_writes::scratch_writes_refusal(
                bg_process_input_dir.as_ref(),
                completion.status == ryeos_engine::contracts::ThreadTerminalStatus::Completed,
                candidate_integration_completion.is_some()
                    || bg_candidate_operation_authority.is_some(),
            ) {
                tracing::error!(
                    phase = log_phase,
                    thread_id = %bg_thread_id,
                    code = outcome_code,
                    "refusing successful settlement of a run whose private root writes are discarded"
                );
                let _ = fail_thread_static_owned_with_error(
                    &bg_state,
                    &bg_thread_id,
                    outcome_code,
                    failure,
                    None,
                    &launch_owner,
                );
                drop(bg_temp_dir.take());
                return;
            }
            if !bg_state.state_store.process_attachment_admission_is_open() {
                let _ = bg_state.state_store.reset_resume_attempts(&bg_thread_id);
                release_tree_publication(
                    bg_tree_publication,
                    "detached shutdown without CAS publication",
                );
                drop(bg_temp_dir);
                tracing::info!(
                    phase = log_phase,
                    thread_id = %bg_thread_id,
                    "preserving execution row after shutdown-owned interruption"
                );
                return;
            }
            let callback_sealed_result = match bg_state
                .state_store
                .authoritative_result_generation(&bg_thread_id)
            {
                Ok(value) => value,
                Err(error) => {
                    tracing::error!(thread_id = %bg_thread_id, %error, "read callback-sealed generation failed");
                    return;
                }
            };
            if candidate_integration_completion.is_some() && callback_sealed_result.is_some() {
                tracing::error!(
                    phase = log_phase,
                    thread_id = %bg_thread_id,
                    "candidate integration attempted to bypass retained-workspace freeze"
                );
                let _ = fail_thread_static_owned(
                    &bg_state,
                    &bg_thread_id,
                    "candidate_integration_result_authority_conflict",
                    &launch_owner,
                );
                drop(bg_temp_dir.take());
                return;
            }
            // Acquire before any synchronous capture/CAS permit, so draining
            // operations cannot be starved of the resources they need to exit.
            let contact_fence = if callback_sealed_result.is_none()
                && bg_requires_foldback
                && bg_records_terminal_generation
            {
                match ryeos_app::hosted_operation::begin_hosted_root_terminalization_async(
                    &bg_state.state_store,
                    &bg_thread_id,
                )
                .await
                {
                    Ok(fence) => Some(fence),
                    Err(error) => {
                        tracing::error!(thread_id = %bg_thread_id, %error, "terminal capture contact fence failed");
                        let _ = fail_thread_static_owned(
                            &bg_state,
                            &bg_thread_id,
                            "workspace_capture_fence_failed",
                            &launch_owner,
                        );
                        return;
                    }
                }
            } else {
                None
            };
            if callback_sealed_result.is_none()
                && bg_requires_foldback
                && let Err(error) = transition_owned_workspace(
                    &bg_state,
                    bg_temp_dir.as_ref(),
                    &bg_thread_id,
                    &[WorkspaceState::Active],
                    WorkspaceState::Freezing,
                    None,
                )
            {
                tracing::error!(
                    phase = log_phase,
                    thread_id = %bg_thread_id,
                    error = %error,
                    "workspace freeze transition failed"
                );
                let _ = fail_thread_static_owned(
                    &bg_state,
                    &bg_thread_id,
                    "workspace_freeze_failed",
                    &launch_owner,
                );
                return;
            }
            let mut pending_project_result = None;
            let result_generation = if let Some(snapshot) = callback_sealed_result.as_ref() {
                if !bg_requires_foldback {
                    tracing::error!(
                        phase = log_phase,
                        thread_id = %bg_thread_id,
                        "read-only project authority attempted to publish a result generation"
                    );
                    let _ = fail_thread_static_owned(
                        &bg_state,
                        &bg_thread_id,
                        "readonly_project_result_rejected",
                        &launch_owner,
                    );
                    drop(bg_temp_dir.take());
                    return;
                }
                bg_records_terminal_generation.then(|| snapshot.clone())
            } else if !bg_requires_foldback || !bg_records_terminal_generation {
                None
            } else {
                match (
                    bg_pre_tree_hash.as_deref(),
                    bg_pre_policy_hash.as_deref(),
                    bg_resume_snapshot_hash.as_deref(),
                    bg_project_path.as_deref(),
                    bg_exec_dir_path.as_deref(),
                ) {
                    (
                        Some(pre_tree_hash),
                        Some(pre_policy_hash),
                        Some(base_snapshot_hash),
                        Some(project_path),
                        Some(workspace),
                    ) => match post_execution_foldback(PostExecutionFoldbackParams {
                        state: &bg_state,
                        contact_fence: contact_fence
                            .as_ref()
                            .expect("terminal foldback acquired its contact fence"),
                        thread_id: &bg_thread_id,
                        acting_principal: &bg_acting_principal,
                        pre_tree_hash,
                        pre_policy_hash,
                        base_snapshot_hash,
                        terminal_publication: match bg_terminal_publication.as_ref() {
                            Some(publication) => publication,
                            None => {
                                tracing::error!(
                                    phase = log_phase,
                                    thread_id = %bg_thread_id,
                                    "fold-back execution is missing sealed terminal publication authority"
                                );
                                let _ = fail_thread_static_owned(
                                    &bg_state,
                                    &bg_thread_id,
                                    "foldback_authority_missing",
                                    &launch_owner,
                                );
                                drop(bg_temp_dir.take());
                                return;
                            }
                        },
                        project_path,
                        execution_dir: Some(workspace),
                        completion: &completion,
                        daemon_mediated_source_capture: candidate_integration_completion.is_some(),
                    }) {
                        Ok(pending) => {
                            let generation = pending.generation().clone();
                            pending_project_result = Some(pending);
                            bg_records_terminal_generation.then_some(generation)
                        }
                        Err(error) => {
                            tracing::error!(
                                phase = log_phase,
                                thread_id = %bg_thread_id,
                                error = format!("{error:#}"),
                                "authoritative fold-back failed; refusing successful settlement"
                            );
                            let not_applied = super::HeadAdvanceNotApplied::find(&error);
                            let (outcome_code, failure) = match not_applied {
                                Some(not_applied) => {
                                    (super::HEAD_ADVANCE_NOT_APPLIED, not_applied.error_payload())
                                }
                                None => match overlay_placeholder_failure(&error) {
                                    Some(failure) => (OVERLAY_PLACEHOLDER_REFUSED, failure),
                                    None => {
                                        ("foldback_failed", json!({ "code": "foldback_failed" }))
                                    }
                                },
                            };
                            if let Err(cleanup_error) = fail_thread_static_owned_with_error(
                                &bg_state,
                                &bg_thread_id,
                                outcome_code,
                                failure,
                                not_applied.map(|not_applied| &not_applied.retained),
                                &launch_owner,
                            ) {
                                tracing::error!(
                                    phase = log_phase,
                                    thread_id = %bg_thread_id,
                                    error = %cleanup_error,
                                    "fold-back failure cleanup did not settle"
                                );
                            }
                            drop(bg_temp_dir.take());
                            return;
                        }
                    },
                    (None, None, None, _, _) => None,
                    _ => {
                        tracing::error!(
                            thread_id = %bg_thread_id,
                            "execution lost its authoritative workspace generation"
                        );
                        let _ = fail_thread_static_owned(
                            &bg_state,
                            &bg_thread_id,
                            "foldback_lineage_missing",
                            &launch_owner,
                        );
                        drop(bg_temp_dir.take());
                        return;
                    }
                }
            };
            // Freezing now durably rejects new workspace contact. Candidate
            // disposition has its own operations; do not retain this temporary
            // drain gate through review/publication or reacquire it on failure.
            drop(contact_fence);
            let result_project_snapshot_hash = result_generation
                .as_ref()
                .map(|generation| generation.snapshot_hash.clone());
            if let Some(fact) = candidate_integration_completion.as_ref() {
                let Some(result_snapshot_hash) = result_project_snapshot_hash.as_deref() else {
                    tracing::error!(
                        phase = log_phase,
                        thread_id = %bg_thread_id,
                        "successful candidate integration produced no frozen result generation"
                    );
                    let _ = fail_thread_static_owned(
                        &bg_state,
                        &bg_thread_id,
                        "candidate_integration_result_missing",
                        &launch_owner,
                    );
                    drop(bg_temp_dir.take());
                    return;
                };
                completion = match fact.canonical_completion(result_snapshot_hash) {
                    Ok(completion) => completion,
                    Err(error) => {
                        tracing::error!(
                            phase = log_phase,
                            thread_id = %bg_thread_id,
                            %error,
                            "candidate integration terminal result canonicalization failed"
                        );
                        let _ = fail_thread_static_owned(
                            &bg_state,
                            &bg_thread_id,
                            "candidate_integration_result_invalid",
                            &launch_owner,
                        );
                        drop(bg_temp_dir.take());
                        return;
                    }
                };
            }
            let mut dedicated_disposition = false;
            if let (Some(snapshot_hash), Ok(Some(session))) = (
                result_project_snapshot_hash.as_deref(),
                bg_state.state_store.dedicated_session(&bg_thread_id),
            ) && session.state == "freezing"
            {
                let disposition = async {
                    if bg_requires_foldback {
                        close_owned_workspace(&bg_state, bg_temp_dir.as_ref(), &bg_thread_id)
                            .context("close detached session-bound workspace")?;
                    }
                    if !bg_state
                        .state_store
                        .bind_dedicated_session_candidate(&bg_thread_id, snapshot_hash)?
                    {
                        anyhow::bail!(
                            "detached session-bound candidate lost its freezing identity/state CAS"
                        );
                    }
                    if let Some(pending) = pending_project_result.take() {
                        pending
                            .publish()
                            .context("publish detached retained-candidate recovery root")?;
                    }
                    loop {
                        let session = bg_state
                            .state_store
                            .dedicated_session(&bg_thread_id)?
                            .ok_or_else(|| anyhow::anyhow!("session-bound projection disappeared"))?;
                        if session.state == "terminal" {
                            break;
                        }
                        if !matches!(
                            session.state.as_str(),
                            "frozen"
                                | "verifying"
                                | "qualifying"
                                | "publish_ready"
                                | "publishing"
                                | "discarding"
                        ) {
                            anyhow::bail!(
                                "detached session-bound candidate entered invalid disposition state {}",
                                session.state
                            );
                        }
                        tokio::select! {
                            result = ryeos_app::dedicated_session_service::wait_for_projection_change(
                                &bg_state,
                                &bg_thread_id,
                                session.updated_at_ms,
                                lillux::time::Duration::from_secs(24 * 60 * 60),
                            ) => {
                                result?;
                            }
                            _ = bg_state.state_store.wait_for_process_attachment_admission_close() => {
                                let _ = bg_state.state_store.reset_resume_attempts(&bg_thread_id);
                                anyhow::bail!(
                                    "detached session-bound candidate disposition interrupted by daemon shutdown"
                                );
                            }
                        }
                    }
                    Ok::<(), anyhow::Error>(())
                }
                .await;
                if let Err(error) = disposition {
                    tracing::error!(
                        phase = log_phase,
                        thread_id = %bg_thread_id,
                        %error,
                        "detached session-bound candidate disposition failed"
                    );
                    let _ = fail_thread_static_owned(
                        &bg_state,
                        &bg_thread_id,
                        "candidate_disposition_failed",
                        &launch_owner,
                    );
                    drop(bg_temp_dir.take());
                    return;
                }
                dedicated_disposition = true;
            }
            let settlement = if callback_sealed_result.is_some() {
                bg_state
                    .threads
                    .get_thread(&bg_thread_id)
                    .and_then(|thread| {
                        thread.ok_or_else(|| anyhow::anyhow!("callback-sealed thread disappeared"))
                    })
                    .map(|_| ())
            } else {
                finalize_completion(
                    &bg_state,
                    &bg_thread_id,
                    completion,
                    result_generation.as_ref(),
                    &launch_owner,
                )
                .map(|_| ())
                .map_err(anyhow::Error::new)
            };
            if let Err(err) = settlement {
                tracing::error!(
                    phase = log_phase,
                    thread_id = %bg_thread_id,
                    error = %err,
                    "completion finalization failed; terminal cleanup outcome is included"
                );
            } else {
                if bg_records_terminal_generation && !dedicated_disposition {
                    if let Some(pending) = pending_project_result.take()
                        && let Err(error) = pending.publish()
                    {
                        tracing::error!(
                            phase = log_phase,
                            thread_id = %bg_thread_id,
                            %error,
                            "failed to release owner-bound fold-back publication"
                        );
                    }
                } else {
                    drop(pending_project_result.take());
                }
                let close = if bg_requires_foldback && !dedicated_disposition {
                    match bg_project_authority.terminal_publication() {
                        Some(publication) => close_terminal_workspace(
                            &bg_state,
                            bg_temp_dir.as_ref(),
                            &bg_thread_id,
                            publication,
                            result_project_snapshot_hash.as_deref(),
                        ),
                        None => Err(anyhow::anyhow!(
                            "owned workspace has no terminal publication authority"
                        )),
                    }
                } else {
                    Ok(())
                };
                if let Err(error) = close {
                    if let Some(workspace) = bg_temp_dir.as_ref() {
                        workspace.disarm();
                    }
                    tracing::error!(
                        phase = log_phase,
                        thread_id = %bg_thread_id,
                        error = %error,
                        "workspace close transition failed"
                    );
                }
            }
        }
        Err(join_err) => {
            tracing::error!(
                phase = log_phase,
                error = %join_err,
                "task panic during wait"
            );
            if let Err(cleanup_error) =
                fail_thread_static_owned(&bg_state, &bg_thread_id, "task_panic", &launch_owner)
            {
                tracing::error!(
                    phase = log_phase,
                    thread_id = %bg_thread_id,
                    error = %cleanup_error,
                    "wait-task panic and terminal cleanup both failed"
                );
            }
        }
    }
    // If no resumable snapshot was published, retain the staged project tree
    // through execution and release its publication permit now.
    release_tree_publication(bg_tree_publication, "detached execution completion");

    // Drop the Arc<TempDirGuard>. If this is the last holder, the
    // directory is removed by the TempDirGuard Drop impl.
    drop(bg_temp_dir);
}

/// Outcome code of a run whose workspace freeze refused an overlay mount
/// placeholder.
const OVERLAY_PLACEHOLDER_REFUSED: &str = "overlay_placeholder_refused";

/// The typed failure of a freeze that refused an overlay placeholder: the
/// closed reason and the project-relative path, read from the typed engine
/// error, never from its text.
fn overlay_placeholder_failure(error: &anyhow::Error) -> Option<serde_json::Value> {
    error.chain().find_map(
        |cause| match cause.downcast_ref::<ryeos_engine::error::EngineError>() {
            Some(ryeos_engine::error::EngineError::OverlayPlaceholderRefused { reason, path }) => {
                Some(json!({
                    "code": OVERLAY_PLACEHOLDER_REFUSED,
                    "reason": reason.as_str(),
                    "path": path,
                }))
            }
            _ => None,
        },
    )
}

/// The terminal payload of a spawn that returned an error: engine_error at
/// step spawn, plus, when the isolation adapter refused a declared overlay
/// placeholder at creation, its closed reason and project-relative path, read
/// by type from the error chain.
fn spawn_failure_terminal(error: &(dyn std::error::Error + 'static)) -> serde_json::Value {
    let mut payload = engine_error_terminal("spawn");
    let mut current = Some(error);
    while let Some(link) = current {
        if let Some(ryeos_engine::error::EngineError::SubprocessSpawnFailed {
            placeholder_refusal: Some(refusal),
            ..
        }) = link.downcast_ref::<ryeos_engine::error::EngineError>()
        {
            payload["placeholder_refusal"] = json!({
                "reason": refusal.reason.as_str(),
                "path": refusal.path,
            });
            break;
        }
        current = link.source();
    }
    payload
}

/// Outcome code of a candidate integration whose wrapper changed its
/// admitted-input view, or whose view could not be inventoried.
const CANDIDATE_INTEGRATION_WRAPPER_WROTE: &str = "candidate_integration_wrapper_wrote";
/// The bounds a candidate integration's view is inventoried within, at
/// baseline and at exit. Exceeding either refuses the integration.
#[derive(Clone, Copy)]
struct IntegrationViewBounds {
    budget: lillux::DirectoryTraversalBudget,
    max_bytes: u64,
}

const INTEGRATION_VIEW_BOUNDS: IntegrationViewBounds = IntegrationViewBounds {
    budget: lillux::DirectoryTraversalBudget {
        max_entries: 200_000,
        max_depth: 256,
    },
    max_bytes: 64 * 1024 * 1024 * 1024,
};

/// Inventory the prepared view (its generation plus the exact mount
/// targets) before the process exists and install it as the baseline. A view
/// that cannot be inventoried within `bounds` refuses the integration.
fn install_integration_view_baseline(
    root: &TempDirGuard,
    bounds: IntegrationViewBounds,
) -> Result<()> {
    let baseline = root
        .owned_scratch_root()?
        .inventory_tree_bounded(bounds.budget, bounds.max_bytes)
        .map_err(|error| {
            anyhow::Error::new(CandidateIntegrationWrapperWrote::InventoryFailed).context(format!(
                "inventory the prepared candidate integration view: {error:#}"
            ))
        })?;
    root.install_prepared_view_baseline(baseline)
}

/// Why a candidate integration was refused at its view check. Fail closed:
/// an inventory that cannot be taken refuses like a write.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum CandidateIntegrationWrapperWrote {
    #[error("candidate_integration_wrapper_wrote: the wrapper changed {0} in its view")]
    Changed(String),
    #[error("candidate_integration_wrapper_wrote: the integration view could not be inventoried")]
    InventoryFailed,
}

impl CandidateIntegrationWrapperWrote {
    fn failure(&self) -> serde_json::Value {
        match self {
            Self::Changed(path) => {
                json!({"code": CANDIDATE_INTEGRATION_WRAPPER_WROTE, "path": path})
            }
            Self::InventoryFailed => {
                json!({"code": CANDIDATE_INTEGRATION_WRAPPER_WROTE, "inventory_failed": true})
            }
        }
    }
}

/// After the supervisor settled the whole process tree: whether the
/// candidate integration's wrapper changed its view against the baseline
/// taken before it existed. `None` when the view has no baseline (any other
/// root) or is unchanged.
fn integration_view_refusal(
    view: Option<&Arc<TempDirGuard>>,
) -> Option<CandidateIntegrationWrapperWrote> {
    integration_view_refusal_within(view, INTEGRATION_VIEW_BOUNDS)
}

fn integration_view_refusal_within(
    view: Option<&Arc<TempDirGuard>>,
    bounds: IntegrationViewBounds,
) -> Option<CandidateIntegrationWrapperWrote> {
    let view = view?;
    let baseline = view.prepared_view_baseline()?;
    let after = view
        .owned_scratch_root()
        .and_then(|root| root.inventory_tree_bounded(bounds.budget, bounds.max_bytes));
    match after {
        Ok(after) => lillux::first_inventory_difference(baseline, &after)
            .map(CandidateIntegrationWrapperWrote::Changed),
        Err(_) => Some(CandidateIntegrationWrapperWrote::InventoryFailed),
    }
}

/// The error a launch that ended in `engine_error` stores on its thread: the
/// code and the step that failed, nothing else. The thread is readable by its
/// non-operator owner, so the reason lives in the operator-side diagnostics
/// record (see [`record_engine_error_diagnostics`]), never here.
fn engine_error_terminal(step: &str) -> serde_json::Value {
    typed_failure("engine_error", step)
}

/// The step of a run that failed after its thread existed (`settle`,
/// `observe`): attached to the error as context, answered as the typed `step`
/// of `subprocess_run_failed`.
#[derive(Debug)]
pub(crate) struct RunStep(pub(crate) &'static str);

impl std::fmt::Display for RunStep {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "run step {}", self.0)
    }
}

/// The stored error of a failed thread: a code and the step that failed, never
/// a cause chain, path or OS message. The reason goes to the diagnostics
/// record through [`record_engine_error_diagnostics`].
pub(crate) fn typed_failure(code: &str, step: &str) -> serde_json::Value {
    json!({ "code": code, "step": step })
}

/// The reason a launch ended in `engine_error`: the error's cause chain,
/// outermost first, with a layer that only repeats the one before it
/// collapsed, then redacted of environment values, authorization credentials,
/// URL userinfo and secret-looking query values, then bounded. It never
/// carries a request or tool input.
fn engine_error_reason(error: &(dyn std::error::Error + 'static)) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(link) = current {
        let text = link.to_string();
        // A wrapper that prints only its inner error repeats it.
        if parts.last() != Some(&text) {
            parts.push(text);
        }
        current = link.source();
    }
    redacted_reason(&parts.join(": "))
}

/// Redact environment values, authorization credentials, URL userinfo and
/// secret-looking query values from a reason, then bound it.
fn redacted_reason(text: &str) -> String {
    let reason = redact_url_userinfo(text);
    let reason = redact_authorization_credentials(&reason);
    let reason = redact_environment_assignments(&reason);
    let reason = redact_secret_query_values(&reason);
    bound_reason(reason)
}

/// Cut the reason to the stored bound on a character boundary.
fn bound_reason(reason: String) -> String {
    let max = ryeos_app::runtime_db::MAX_FAILURE_DIAGNOSTICS_REASON_BYTES;
    if reason.len() <= max {
        return reason;
    }
    let mut end = max;
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &reason[..end])
}

/// Record a reason given as text (redacted and bounded) for `step`.
pub(crate) fn record_reason_text(state: &AppState, thread_id: &str, step: &str, reason: &str) {
    record_failure_reason(state, thread_id, step, redacted_reason(reason));
}

/// [`record_engine_error_diagnostics`] for an `anyhow` error.
fn record_anyhow_diagnostics(state: &AppState, thread_id: &str, step: &str, error: &anyhow::Error) {
    let cause: &(dyn std::error::Error + 'static) = error.as_ref();
    record_engine_error_diagnostics(state, thread_id, step, cause);
}

/// Record the operator-side reason for an `engine_error` launch failure,
/// before the thread is finalized. A failed write is logged and never fails
/// the failure path it describes; the answer says whether the reason is now
/// held, so a caller points at diagnostics only when it is.
pub(crate) fn record_engine_error_diagnostics(
    state: &AppState,
    thread_id: &str,
    step: &str,
    error: &(dyn std::error::Error + 'static),
) -> ryeos_app::runtime_db::FailureRecord {
    record_failure_reason(state, thread_id, step, engine_error_reason(error))
}

/// Store an already-redacted operator-side reason for `step`. A failed write
/// is logged and never fails the failure path it describes.
fn record_failure_reason(
    state: &AppState,
    thread_id: &str,
    step: &str,
    reason: String,
) -> ryeos_app::runtime_db::FailureRecord {
    // The stored document is bounded again at its own constructor, so the
    // trailing marker of an over-long reason is cut with it.
    let diagnostics = ryeos_app::runtime_db::ThreadFailureDiagnostics::new(step, &reason);
    let outcome = state
        .state_store
        .record_thread_failure_diagnostics(thread_id, &diagnostics);
    if let Some(fault) = failure_record_fault(thread_id, step, &outcome) {
        tracing::warn!(thread_id = %thread_id, step = %step, "{fault}");
    }
    outcome.unwrap_or(ryeos_app::runtime_db::FailureRecord::NothingWritten)
}

/// The fault to log when recording a failure reason did not store it: a store
/// error, or a store that accepted the call and wrote nothing. A reason that
/// was written, or that the thread already held, is not a fault.
fn failure_record_fault(
    thread_id: &str,
    step: &str,
    outcome: &anyhow::Result<ryeos_app::runtime_db::FailureRecord>,
) -> Option<String> {
    use ryeos_app::runtime_db::FailureRecord;
    match outcome {
        Ok(FailureRecord::Written | FailureRecord::AlreadyHeld) => None,
        Ok(FailureRecord::NothingWritten) => Some(format!(
            "the failure reason of thread {thread_id} at step {step} was not stored: the store wrote nothing"
        )),
        Err(error) => Some(format!(
            "could not record the failure reason of thread {thread_id} at step {step}: {error:#}"
        )),
    }
}

/// A URL's `user:pass@` (or `token@`) authority prefix becomes `<redacted>@`,
/// keeping the scheme and host: `scheme://user:pass@host` is recorded as
/// `scheme://<redacted>@host`.
fn redact_url_userinfo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let (head, tail) = rest.split_at(at + 3);
        out.push_str(head);
        let authority_end = tail
            .find(|c: char| {
                c == '/' || c == '?' || c == '#' || c.is_whitespace() || c == '"' || c == '\''
            })
            .unwrap_or(tail.len());
        let authority = &tail[..authority_end];
        match authority.rfind('@') {
            Some(at_sign) => {
                out.push_str("<redacted>");
                out.push_str(&authority[at_sign..]);
            }
            None => out.push_str(authority),
        }
        rest = &tail[authority_end..];
    }
    out.push_str(rest);
    out
}

/// `Authorization: <scheme> <credential>` keeps the header and the scheme word
/// and redacts the credential; a header with a single word has that word
/// redacted. A bare `Bearer <token>` elsewhere is redacted the same way. Both
/// are matched case-insensitively.
fn redact_authorization_credentials(text: &str) -> String {
    let after_header = redact_after_marker(text, "authorization:", true);
    redact_after_marker(&after_header, "bearer", false)
}

/// Redact the credential that follows each case-insensitive `marker`. With
/// `scheme_word` the marker is followed by a scheme word and then the
/// credential (or the credential alone); without it the credential follows
/// the marker directly and the marker must start a word.
fn redact_after_marker(text: &str, marker: &str, scheme_word: bool) -> String {
    let lower = text.to_ascii_lowercase();
    let is_stop = |c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',' || c == ';';
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(found) = lower[cursor..].find(marker) {
        let start = cursor + found;
        let marker_end = start + marker.len();
        let starts_word = text[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let skip_blank = |from: usize| {
            from + text[from..]
                .find(|c: char| c != ' ' && c != '\t')
                .unwrap_or(text.len() - from)
        };
        let first = skip_blank(marker_end);
        if !starts_word || first == text.len() || (!scheme_word && first == marker_end) {
            out.push_str(&text[cursor..marker_end]);
            cursor = marker_end;
            continue;
        }
        let first_end = first + text[first..].find(is_stop).unwrap_or(text.len() - first);
        let (keep_to, cred_start) = if scheme_word {
            let second = skip_blank(first_end);
            let on_same_line = text[first_end..second].find('\n').is_none();
            if second < text.len() && on_same_line && !text[second..].starts_with(is_stop) {
                (first_end, second)
            } else {
                (marker_end, first)
            }
        } else {
            (marker_end, first)
        };
        let cred_end = cred_start
            + text[cred_start..]
                .find(is_stop)
                .unwrap_or(text.len() - cred_start);
        out.push_str(&text[cursor..keep_to]);
        out.push_str(&text[keep_to..cred_start]);
        out.push_str("<redacted>");
        cursor = cred_end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// A query-string value whose key contains `token`, `secret`, `key`,
/// `password`, `auth` or `sig` (any case) becomes `key=<redacted>`. A key
/// starts after a `?` or `&`.
fn redact_secret_query_values(text: &str) -> String {
    const SECRET_KEY_PARTS: [&str; 6] = ["token", "secret", "key", "password", "auth", "sig"];
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(delim) = rest.find(['?', '&']) {
        let (head, tail) = rest.split_at(delim + 1);
        out.push_str(head);
        let key_len = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
            .unwrap_or(tail.len());
        let key = &tail[..key_len];
        if key_len > 0
            && tail[key_len..].starts_with('=')
            && SECRET_KEY_PARTS
                .iter()
                .any(|part| key.to_ascii_lowercase().contains(part))
        {
            out.push_str(key);
            out.push_str("=<redacted>");
            let value = &tail[key_len + 1..];
            let end = value
                .find(|c: char| c == '&' || c == '#' || c.is_whitespace() || c == '"' || c == '\'')
                .unwrap_or(value.len());
            rest = &value[end..];
        } else {
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

/// `NAME=value` with an upper-case `NAME` becomes `NAME=<redacted>`: an
/// environment value, which may be a secret, is never recorded.
fn redact_environment_assignments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(eq) = rest.find('=') {
        let (before, after) = rest.split_at(eq);
        let name_start = before
            .rfind(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
            .map_or(0, |i| i + 1);
        let name = &before[name_start..];
        if name.len() >= 2 && name.starts_with(|c: char| c.is_ascii_uppercase()) {
            out.push_str(&before[..name_start]);
            out.push_str(name);
            out.push_str("=<redacted>");
            let value = &after[1..];
            let end = value
                .find(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '"' || c == '\'')
                .unwrap_or(value.len());
            rest = &value[end..];
        } else {
            out.push_str(before);
            out.push('=');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

fn fail_thread_static_owned(
    state: &AppState,
    thread_id: &str,
    outcome_code: &str,
    launch_owner: &str,
) -> Result<ExecutionCleanupOutcome> {
    fail_thread_static_owned_with_error(
        state,
        thread_id,
        outcome_code,
        json!({ "code": outcome_code }),
        None,
        launch_owner,
    )
}

/// [`fail_thread_static_owned`] with an explicit error payload.
fn fail_thread_static_owned_with_error(
    state: &AppState,
    thread_id: &str,
    outcome_code: &str,
    error_payload: serde_json::Value,
    result_generation: Option<&ryeos_state::objects::WorkspaceGenerationPair>,
    launch_owner: &str,
) -> Result<ExecutionCleanupOutcome> {
    match super::process_attachment::finalize_requested_stop_if_present(state, thread_id) {
        Ok(true) => return Ok(ExecutionCleanupOutcome::DurableStopSettled),
        Ok(false) => {}
        Err(error) => {
            return Err(error.context("settle durable stop before owned failure finalization"));
        }
    }
    if !state.state_store.process_attachment_admission_is_open() {
        state.state_store.reset_resume_attempts(thread_id)?;
        return Ok(ExecutionCleanupOutcome::PreservedForShutdown);
    }
    let params = ThreadFinalizeParams {
        thread_id: thread_id.to_string(),
        status: "failed".to_string(),
        outcome_code: Some(outcome_code.to_string()),
        result: None,
        error: Some(error_payload),
        metadata: None,
        artifacts: Vec::new(),
        final_cost: None,
        summary_json: None,
    };
    let finalized = match result_generation {
        Some(generation) => state.threads.finalize_thread_owned_retaining_generation(
            &params,
            launch_owner,
            generation,
        ),
        None => state.threads.finalize_thread_owned(&params, launch_owner),
    };
    match finalized {
        Ok(_) => Ok(ExecutionCleanupOutcome::Finalized),
        Err(error) => {
            let terminal = state
                .threads
                .get_thread(thread_id)?
                .is_some_and(|thread| is_terminal_status(&thread.status));
            if terminal {
                Ok(ExecutionCleanupOutcome::AlreadyTerminal)
            } else {
                Err(error.context("persist owner-fenced terminal cleanup"))
            }
        }
    }
}

/// Revoke a callback token. Called on every exit path of the background task.
fn revoke_token(state: &AppState, thread_id: &str, token: &Option<String>) {
    if let Some(t) = token {
        state.callback_tokens.invalidate(t);
    }
    state.callback_tokens.invalidate_for_thread(thread_id);
}

/// Set up deferred token revocation. Returns a guard struct that revokes
/// the token when dropped. Used as the first statement in the detached bg
/// task so every return path (success, error, panic) revokes the token.
struct CbTokenGuard {
    state: AppState,
    thread_id: String,
    token: Option<String>,
}

impl CbTokenGuard {
    fn new(state: AppState, thread_id: String, token: Option<String>) -> Self {
        Self {
            state,
            thread_id,
            token,
        }
    }
}

impl Drop for CbTokenGuard {
    fn drop(&mut self) {
        revoke_token(&self.state, &self.thread_id, &self.token);
    }
}

fn defer_cb_token_revocation(
    state: &AppState,
    thread_id: &str,
    token: &Option<String>,
) -> CbTokenGuard {
    CbTokenGuard::new(state.clone(), thread_id.to_string(), token.clone())
}

/// Deferred thread-auth-token revocation. Symmetric to `CbTokenGuard`:
/// the detached background task installs one of these as its first
/// statement so every exit path (success, error, panic) invalidates
/// the `tat-` token in `ThreadAuthStore`.
///
/// Credential-bearing protocols scope each fresh token to the background task;
/// callback-free protocols install this guard with `None`.
fn revoke_tat_token(state: &AppState, thread_id: &str, token: &Option<String>) {
    if let Some(t) = token {
        state.thread_auth.invalidate(t);
    }
    state.thread_auth.invalidate_for_thread(thread_id);
}

struct TatTokenGuard {
    state: AppState,
    thread_id: String,
    token: Option<String>,
}

impl TatTokenGuard {
    fn new(state: AppState, thread_id: String, token: Option<String>) -> Self {
        Self {
            state,
            thread_id,
            token,
        }
    }
}

impl Drop for TatTokenGuard {
    fn drop(&mut self) {
        revoke_tat_token(&self.state, &self.thread_id, &self.token);
    }
}

fn defer_tat_token_revocation(
    state: &AppState,
    thread_id: &str,
    token: &Option<String>,
) -> TatTokenGuard {
    TatTokenGuard::new(state.clone(), thread_id.to_string(), token.clone())
}

/// Provenance policy for a resume, decided purely from the persisted
/// record so it is unit-testable without an `AppState`.
#[derive(Debug)]
enum ResumeProvenanceDecision<'a> {
    /// Mutable local project authority is reopened directly. The admitted item
    /// itself remains sealed separately; this does not re-resolve a
    /// continuation against changed source bytes.
    LiveProject(&'a std::path::Path),
    /// Projectless work receives a fresh daemon-owned scratch cwd while
    /// retaining `ProjectContext::None` authority.
    Projectless,
    /// Original spawn was a pushed-head root: rebuild the pinned
    /// checkout + snapshot-scoped overlay engine and resume under
    /// `root_pushed_head`.
    PinnedPushedHead(&'a ryeos_app::launch_metadata::OriginalPushedHeadRef),
    /// A live-fs native-resume spawn was pinned before attach. Rebuild a fresh
    /// daemon-owned checkout, but retain live-fs lineage semantics (no pushed
    /// HEAD ownership/foldback).
    PinnedLocalSnapshot {
        snapshot_hash: &'a str,
        original_path: &'a std::path::Path,
    },
    /// The record's project_context carries no working tree and no
    /// pushed-head identity was captured: the overlay engine cannot be
    /// rebuilt. Refuse — never silently fall back to the live tree.
    MissingPushedHeadRef(&'a ProjectContext),
}

fn decide_resume_provenance(resume: &ResumeContext) -> ResumeProvenanceDecision<'_> {
    match &resume.project_authority {
        ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. } => {
            ResumeProvenanceDecision::Projectless
        }
        ryeos_state::objects::ExecutionProjectAuthority::LiveProject { canonical_root, .. } => {
            ResumeProvenanceDecision::LiveProject(canonical_root)
        }
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            snapshot_hash,
            display_path,
            ..
        } => match &resume.original_pushed_head_ref {
            Some(pinned) => ResumeProvenanceDecision::PinnedPushedHead(pinned),
            None => match display_path.as_deref() {
                Some(original_path) => ResumeProvenanceDecision::PinnedLocalSnapshot {
                    snapshot_hash,
                    original_path,
                },
                None => ResumeProvenanceDecision::MissingPushedHeadRef(&resume.project_context),
            },
        },
    }
}

/// A detached child's sealed workspace input is part of its launch authority:
/// recovery re-attaches the exact generation to the rebuilt root, and a launch
/// that cannot carry one (a live or projectless root) is refused rather than
/// run without the data it was admitted with.
fn reattach_resumed_workspace_input(
    provenance: ExecutionProvenance,
    resume: &ResumeContext,
) -> Result<ExecutionProvenance> {
    match &resume.workspace_input {
        Some(input) => provenance
            .with_detached_workspace_input(input.clone())
            .context("resume: re-attach the sealed workspace input"),
        None => Ok(provenance),
    }
}

/// Outcome code of a resumed live-root run whose project root is no longer
/// admitted to the key that launched it.
pub const RESUME_PROJECT_NOT_ADMITTED: &str =
    ryeos_engine::caller_refusal::RESUME_PROJECT_NOT_ADMITTED.code;

/// A resumed run's live project root was refused by the same admission a
/// launch of that path goes through. Carries the code the thread ends with.
#[derive(Debug, thiserror::Error)]
#[error("resume_project_not_admitted: {0}")]
pub struct ResumeProjectNotAdmitted(pub String);

/// Outcome code of a resumed run whose covering authorized-key grant was
/// revoked, removed or replaced while the daemon was stopped.
pub const RESUME_GRANT_REVOKED: &str = "resume_grant_revoked";

/// Outcome code of a resumed run that cannot be rebuilt: its launch record is
/// missing, or names no covering authority to judge.
pub const RESUME_REBUILD_FAILED: &str = "resume_rebuild_failed";

/// Why a resumed run may not continue under its covering authority.
#[derive(Debug, thiserror::Error)]
pub enum ResumeCoveringRefusal {
    /// The run records no launch metadata or no covering authority, so there
    /// is nothing to judge and the run cannot be rebuilt.
    #[error("resume_rebuild_failed: {0}")]
    NotRecorded(String),
    /// The recorded grant is tombstoned, or no longer current on this node.
    #[error("resume_grant_revoked: {0}")]
    Revoked(String),
}

impl ResumeCoveringRefusal {
    /// The outcome code the thread ends with.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotRecorded(_) => RESUME_REBUILD_FAILED,
            Self::Revoked(_) => RESUME_GRANT_REVOKED,
        }
    }

    /// The reason recorded on the thread.
    pub fn reason(&self) -> &str {
        match self {
            Self::NotRecorded(reason) | Self::Revoked(reason) => reason,
        }
    }
}

/// Judge again, before a run resumes, the authorized-key grant that covered
/// its launch. The covering authority is the thread's own, or its chain
/// root's when the thread records none. A run whose caller was not
/// grant-backed resumes; a grant-backed run resumes only while a current
/// grant file with the recorded digest is on the node and no node-signed
/// tombstone names that digest. A lapsed grant still stands: expiry leaves
/// running work alone. A run that records no launch metadata or no covering
/// authority is refused as one that cannot be rebuilt, never treated as a
/// caller that needs no grant.
pub fn recheck_resumed_covering_grant(
    state: &AppState,
    thread_id: &str,
) -> Result<(), ResumeCoveringRefusal> {
    let unrecorded = |reason: String| ResumeCoveringRefusal::NotRecorded(reason);
    let refused = |reason: String| ResumeCoveringRefusal::Revoked(reason);
    let thread_of = |id: &str| {
        state
            .state_store
            .get_thread(id)
            .map_err(|error| unrecorded(format!("read thread {id}: {error:#}")))?
            .ok_or_else(|| unrecorded(format!("thread {id} is not recorded")))
    };
    let covering_of = |thread: &ryeos_app::state_store::ThreadDetail| {
        thread
            .runtime
            .launch_metadata
            .as_ref()
            .and_then(|metadata| metadata.covering_authority.clone())
    };
    let thread = thread_of(thread_id)?;
    let authority = match covering_of(&thread) {
        Some(authority) => Some(authority),
        None if thread.chain_root_id != thread_id => {
            covering_of(&thread_of(&thread.chain_root_id)?)
        }
        None => None,
    };
    let Some(digest) = authority
        .as_ref()
        .and_then(|authority| authority.grant_digest.clone())
    else {
        return judge_resumed_covering_grant(authority.as_ref(), false, false);
    };
    let auth_dir = &state.config.authorized_keys_dir;
    let tombstoned = ryeos_node_runtime::grant_revocation::read_tombstone(
        &ryeos_node_runtime::grant_revocation::revocations_dir(auth_dir),
        &digest,
        &state.identity,
    )
    .map_err(|error| refused(format!("could not read the grant revocations to judge the covering grant (the read failed; the grant is not known to be revoked): {error:#}")))?
    .is_some();
    let current = ryeos_node_runtime::identity::inspect_authorized_keys(auth_dir, &state.identity)
        .map_err(|error| refused(format!("could not read the authorized-key grants to judge the covering grant (the read failed; the grant is not known to be revoked): {error:#}")))?
        .into_iter()
        .any(|entry| {
            matches!(
                &entry.state,
                ryeos_node_runtime::identity::GrantFileState::Current(grant)
                    if grant.source_file_hash == digest
            )
        });
    judge_resumed_covering_grant(authority.as_ref(), tombstoned, current)
}

/// The decision of [`recheck_resumed_covering_grant`] over what it read:
/// no covering authority refuses; a caller that was not grant-backed
/// resumes; a grant-backed run resumes only when its grant is current and
/// not tombstoned.
fn judge_resumed_covering_grant(
    authority: Option<&ryeos_app::launch_metadata::CoveringAuthority>,
    tombstoned: bool,
    current: bool,
) -> Result<(), ResumeCoveringRefusal> {
    let authority = authority.ok_or_else(|| {
        ResumeCoveringRefusal::NotRecorded("the run records no covering authority".to_owned())
    })?;
    let Some(digest) = authority.grant_digest.as_deref() else {
        return Ok(());
    };
    if tombstoned {
        return Err(ResumeCoveringRefusal::Revoked(format!(
            "the grant {digest} that covered this run has been revoked"
        )));
    }
    if !current {
        return Err(ResumeCoveringRefusal::Revoked(format!(
            "the grant {digest} that covered this run is no longer on this node"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod resumed_covering_grant_tests {
    use super::judge_resumed_covering_grant;
    use ryeos_app::launch_metadata::CoveringAuthority;

    fn authority(grant_digest: Option<&str>) -> CoveringAuthority {
        CoveringAuthority {
            principal: format!("fp:{}", "a".repeat(64)),
            grant_digest: grant_digest.map(str::to_owned),
        }
    }

    #[test]
    fn a_run_with_no_covering_authority_is_refused_as_unrebuildable() {
        let refusal = judge_resumed_covering_grant(None, false, true).unwrap_err();
        assert_eq!(refusal.code(), "resume_rebuild_failed", "{refusal}");
        assert!(
            refusal.to_string().starts_with("resume_rebuild_failed:"),
            "{refusal}"
        );
        assert!(
            refusal.reason().contains("no covering authority"),
            "{refusal}"
        );
    }

    #[test]
    fn a_caller_that_was_not_grant_backed_resumes() {
        assert!(judge_resumed_covering_grant(Some(&authority(None)), false, false).is_ok());
    }

    #[test]
    fn a_grant_backed_run_resumes_only_on_a_current_untombstoned_grant() {
        let digest = "b".repeat(64);
        let backed = authority(Some(&digest));
        assert!(judge_resumed_covering_grant(Some(&backed), false, true).is_ok());
        let revoked = judge_resumed_covering_grant(Some(&backed), true, true).unwrap_err();
        assert_eq!(revoked.code(), "resume_grant_revoked");
        assert!(revoked.reason().contains("has been revoked"), "{revoked}");
        let gone = judge_resumed_covering_grant(Some(&backed), false, false).unwrap_err();
        assert_eq!(gone.code(), "resume_grant_revoked");
        assert!(gone.reason().contains("no longer on this node"), "{gone}");
    }
}

/// What a resumed run's re-admission learned about its live root's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeRootIdentity {
    /// The run is not a live-root run: nothing to compare.
    NotApplicable,
    /// Same boot, and the re-admitted directory is the one the run was
    /// launched on.
    Checked,
    /// The recorded and current identities are not comparable, so the resume
    /// checked less. The run continues and its owner is told why.
    Unchecked(lillux::DirectoryIdentityUnchecked),
}

/// Compare the identity recorded when a live-root run was launched with that
/// of the directory re-admitted now. Device and inode are compared only when
/// both boot ids are known and equal; a mismatch there proves the directory
/// at the path is another one. In every other case nothing is concluded from
/// the numbers.
pub fn check_resumed_live_root_identity(
    stored: &lillux::DirectoryIdentity,
    current: &lillux::DirectoryIdentity,
) -> Result<ResumeRootIdentity, ResumeProjectNotAdmitted> {
    match stored.compare(current) {
        lillux::DirectoryIdentityComparison::Same => Ok(ResumeRootIdentity::Checked),
        lillux::DirectoryIdentityComparison::Replaced => Err(ResumeProjectNotAdmitted(
            "the project directory is not the one this run was launched on".to_owned(),
        )),
        lillux::DirectoryIdentityComparison::Unchecked(reason) => {
            Ok(ResumeRootIdentity::Unchecked(reason))
        }
    }
}

/// Admit the live project root of a resumed run again, at the node's time now,
/// for the key that requested the run, then compare the re-admitted
/// directory's identity with the one recorded at launch. A run that is not a
/// live-root run is not judged here. See [`readmit_live_project`] and
/// [`check_resumed_live_root_identity`].
pub fn readmit_resumed_live_project(
    state: &AppState,
    resume: &ResumeContext,
) -> Result<ResumeRootIdentity, ResumeProjectNotAdmitted> {
    match decide_resume_provenance(resume) {
        ResumeProvenanceDecision::LiveProject(project_root) => {
            readmit_resumed_live_admission(state, resume, project_root)
                .map(|(_, identity)| identity)
        }
        _ => Ok(ResumeRootIdentity::NotApplicable),
    }
}

/// The re-admission of a resumed live root, with the admission itself: the
/// resumed run is built on the directory this admission opened, not on a
/// second open of the path.
fn readmit_resumed_live_admission(
    state: &AppState,
    resume: &ResumeContext,
    project_root: &Path,
) -> Result<
    (
        ryeos_app::live_project_path::AdmittedLiveProject,
        ResumeRootIdentity,
    ),
    ResumeProjectNotAdmitted,
> {
    let admitted = readmit_live_admission(
        state,
        &resume.requested_by,
        resume.confined_workspace.as_deref(),
        project_root,
    )?;
    let stored = resume.live_root_identity.as_ref().ok_or_else(|| {
        ResumeProjectNotAdmitted("the run recorded no live root identity".to_owned())
    })?;
    let current = lillux::DirectoryIdentity::of(admitted.directory()).map_err(|error| {
        ResumeProjectNotAdmitted(format!(
            "the re-admitted project directory cannot be identified: {error:#}"
        ))
    })?;
    let identity = check_resumed_live_root_identity(stored, &current)?;
    Ok((admitted, identity))
}

/// Admit a resumed live root the way its launch was admitted. A launch a
/// fixed route confined to a workspace is admitted again by the same confined
/// walk against that workspace, and never by a registration: no registration
/// of the caller ever admitted it. The walk goes below the workspace recorded
/// at launch, not below whatever the route declares now, so re-signing a
/// route with a narrower workspace does not narrow runs already launched.
/// Any other launch goes through the registration admission for the key that
/// requested it.
pub fn readmit_live_admission(
    state: &AppState,
    requested_by: &ryeos_engine::contracts::EffectivePrincipal,
    confined_workspace: Option<&Path>,
    project_root: &Path,
) -> Result<ryeos_app::live_project_path::AdmittedLiveProject, ResumeProjectNotAdmitted> {
    match confined_workspace {
        Some(workspace) => {
            ryeos_app::live_project_path::admit_confined_live_workspace(workspace, project_root)
                .map_err(|refusal| ResumeProjectNotAdmitted(refusal.to_string()))
        }
        None => admit_resumed_live_directory(state, requested_by, project_root),
    }
}

/// Admit `project_root` as a live project for the key `requested_by` acts
/// with, through the same admission a launch of that path goes through. A
/// key whose stored grant holds live project reads at scope any, by the one
/// check, names any directory the node allows; any other key needs a
/// checkout registered to its own identity. A key that has been revoked or
/// retired and a checkout that has been unregistered all refuse.
pub fn readmit_live_project(
    state: &AppState,
    requested_by: &ryeos_engine::contracts::EffectivePrincipal,
    project_root: &Path,
) -> Result<(), ResumeProjectNotAdmitted> {
    admit_resumed_live_directory(state, requested_by, project_root).map(|_| ())
}

fn admit_resumed_live_directory(
    state: &AppState,
    requested_by: &ryeos_engine::contracts::EffectivePrincipal,
    project_root: &Path,
) -> Result<ryeos_app::live_project_path::AdmittedLiveProject, ResumeProjectNotAdmitted> {
    let key = ryeos_app::operator_authority::requesting_key(requested_by);
    let every_owner = ryeos_app::launch_authority::admit_launch(
        state,
        &ryeos_app::launch_authority::LaunchInputs {
            acting_principal: key.to_owned(),
            capabilities: vec![
                ryeos_app::execution_policy::LIVE_PROJECT_READ_CAPABILITY.to_owned(),
            ],
            owner: Ok(ryeos_runtime::grant_check::Owner::NoneDeclared),
            request_facts: None,
        },
    )
    .is_ok();
    ryeos_app::live_project_path::admit_live_project_path(state, key, every_owner, project_root)
        .map_err(|refusal| ResumeProjectNotAdmitted(refusal.to_string()))
}

/// How a resume's pinned snapshot is proven. A resume of a run that has its
/// record names it through that record; a handoff target's snapshot is the one
/// its placement verified; a successor prepared before its own record exists
/// is named back until a record written before the call proves it.
#[derive(Clone, Copy)]
pub enum ResumeSnapshotProof<'a> {
    Recorded(&'a str),
    VerifiedPlacement(&'a str),
    Unrecorded,
}

fn resume_naming(
    proof: ResumeSnapshotProof<'_>,
) -> super::snapshot_reach::PinnedSnapshotNaming<'_> {
    use super::snapshot_reach::PinnedSnapshotNaming;
    match proof {
        ResumeSnapshotProof::Recorded(source_thread_id) => {
            PinnedSnapshotNaming::DerivedFromThread { source_thread_id }
        }
        ResumeSnapshotProof::VerifiedPlacement(snapshot_hash) => {
            PinnedSnapshotNaming::VerifiedPlacement { snapshot_hash }
        }
        ResumeSnapshotProof::Unrecorded => PinnedSnapshotNaming::Pending { piece: 2 },
    }
}

fn execution_provenance_from_resume_context(
    state: &AppState,
    proof: ResumeSnapshotProof<'_>,
    resume: &ResumeContext,
) -> Result<(ExecutionProvenance, ProjectContext)> {
    match decide_resume_provenance(resume) {
        ResumeProvenanceDecision::LiveProject(project_root) => {
            let (admitted, _) = readmit_resumed_live_admission(state, resume, project_root)?;
            let canonical = admitted.canonical().to_path_buf();
            if canonical != project_root || !canonical.is_dir() {
                anyhow::bail!(
                    "resume: live project authority changed identity: expected {}, resolved {}",
                    project_root.display(),
                    canonical.display()
                );
            }
            let provenance = ExecutionProvenance::root_live_fs(
                admitted,
                Arc::clone(&state.engine),
                resume.project_authority.clone(),
            )?
            .with_state_root(resume.state_root.clone());
            let provenance = reattach_resumed_workspace_input(provenance, resume)?;
            Ok((provenance, ProjectContext::LocalPath { path: canonical }))
        }
        ResumeProvenanceDecision::Projectless => {
            let workspace_name = format!(
                "resume-projectless-{}-{:08x}",
                lillux::time::timestamp_millis(),
                rand::random::<u32>()
            );
            let (scratch, lifeline) = ryeos_app::temp_dir_guard::create_projectless_workspace(
                &state.config.runtime_root().cache(),
                &workspace_name,
            )
            .context("create protected projectless resume workspace")?;
            let provenance = ExecutionProvenance::root_projectless(
                scratch,
                Arc::clone(&state.engine),
                lifeline,
                resume.project_authority.clone(),
            )?;
            let provenance = reattach_resumed_workspace_input(provenance, resume)?;
            Ok((provenance, ProjectContext::None))
        }
        ResumeProvenanceDecision::PinnedPushedHead(pinned) => {
            let checkout_id = format!(
                "resume-{}-{:08x}",
                lillux::time::timestamp_millis(),
                rand::random::<u32>()
            );
            let ctx = super::project_source::resolve_pinned_snapshot_context(
                state,
                &pinned.snapshot_hash,
                pinned.original_project_path.clone(),
                &checkout_id,
                super::project_source::pinned_context_realization(&resume.project_authority)?,
                resume_naming(proof),
            )
            .map_err(|e| {
                anyhow::anyhow!(
                    "resume: pinned snapshot {} could not be rebuilt for {}: {e}",
                    pinned.snapshot_hash,
                    resume.item_ref,
                )
            })?;
            let lifeline = ctx.temp_dir.clone().expect(
                "resolve_pinned_snapshot_context must return a request-owned checkout guard",
            );
            let effective_path = ctx.effective_path.clone();
            let provenance = ExecutionProvenance::root_pushed_head(
                pinned.original_project_path.clone(),
                ctx.request_engine,
                lifeline,
                ctx.pinned_materialization.ok_or_else(|| {
                    anyhow::anyhow!(
                        "resume: pinned context has no verified materialization authority"
                    )
                })?,
                resume.project_authority.clone(),
            )?;
            tracing::info!(
                snapshot_hash = %pinned.snapshot_hash,
                effective_path = %effective_path.display(),
                "resume: rebuilt pushed-head checkout + overlay engine"
            );
            let provenance = reattach_resumed_workspace_input(provenance, resume)?;
            Ok((
                provenance,
                ProjectContext::LocalPath {
                    path: effective_path,
                },
            ))
        }
        ResumeProvenanceDecision::PinnedLocalSnapshot {
            snapshot_hash,
            original_path,
        } => {
            let checkout_id = format!(
                "resume-local-{}-{:08x}",
                lillux::time::timestamp_millis(),
                rand::random::<u32>()
            );
            let ctx = super::project_source::resolve_pinned_snapshot_context(
                state,
                snapshot_hash,
                original_path.to_path_buf(),
                &checkout_id,
                super::project_source::pinned_context_realization(&resume.project_authority)?,
                resume_naming(proof),
            )
            .map_err(|error| {
                anyhow::anyhow!(
                    "resume: pinned local snapshot {snapshot_hash} could not be rebuilt for {}: {error}",
                    resume.item_ref,
                )
            })?;
            let lifeline = ctx.temp_dir.clone().expect(
                "resolve_pinned_snapshot_context must return a request-owned checkout guard",
            );
            let effective_path = ctx.effective_path.clone();
            let provenance = ExecutionProvenance::root_pushed_head(
                original_path.to_path_buf(),
                ctx.request_engine,
                lifeline,
                ctx.pinned_materialization.ok_or_else(|| {
                    anyhow::anyhow!(
                        "resume: pinned context has no verified materialization authority"
                    )
                })?,
                resume.project_authority.clone(),
            )?;
            tracing::info!(
                snapshot_hash,
                effective_path = %effective_path.display(),
                "resume: rebuilt pinned local snapshot as a daemon runtime workspace"
            );
            let provenance = reattach_resumed_workspace_input(provenance, resume)?;
            Ok((
                provenance,
                ProjectContext::LocalPath {
                    path: effective_path,
                },
            ))
        }
        ResumeProvenanceDecision::MissingPushedHeadRef(other) => {
            anyhow::bail!(
                "resume: pinned record for {} has project_context {other:?} but no \
                 stable display identity for reconstructing its exact engine; \
                 refusing to substitute a live project or another path",
                resume.item_ref,
            );
        }
    }
}

/// Transfer the original live view to a same-daemon retry claim after all
/// predecessor contacts settle. This is not cold recreation: the original
/// descriptor and its creation identity remain unchanged.
pub(crate) fn handoff_live_workspace_for_retry(
    state: &AppState,
    provenance: &ExecutionProvenance,
    thread_id: &str,
    recovery_launch_owner: &str,
) -> Result<()> {
    let Some(root_lifeline) = provenance.workspace_lifeline() else {
        return Ok(());
    };
    let Some(lifeline) = root_lifeline.owned_workspace_lifeline()? else {
        return Ok(());
    };
    let (workspace_id, view_identity) = lifeline
        .workspace_view_identity()?
        .ok_or_else(|| anyhow::anyhow!("live retry lost its original created workspace view"))?;
    let workspace = state
        .state_store
        .execution_workspace(&workspace_id)?
        .ok_or_else(|| anyhow::anyhow!("live retry workspace journal disappeared"))?;
    if workspace.thread_id.as_deref() != Some(thread_id)
        || workspace.mount_identity.as_deref() != Some(view_identity.as_str())
    {
        anyhow::bail!("live retry cannot substitute another workspace or view");
    }
    let admitted_outputs = provenance.project_authority().workspace_outputs();
    if provenance
        .project_authority()
        .operational_snapshot_projection()
        != Some(workspace.base_snapshot.as_str())
        || workspace.workspace_output_partition_identity.as_deref()
            != admitted_outputs.map(|outputs| outputs.partition.partition_identity.as_str())
        || workspace.base_output_capture_hash.as_deref()
            != admitted_outputs.and_then(|outputs| outputs.capture_hash.as_deref())
    {
        anyhow::bail!("live retry workspace source/output generation changed");
    }
    let frozen_generation = workspace.frozen_generation()?;
    if workspace.state == WorkspaceState::Freezing && frozen_generation.is_none() {
        anyhow::bail!("live retry frozen workspace has no paired result generation");
    }
    if let Some(identity) =
        ryeos_app::dedicated_session_service::workspace_worker_capture_identity(state, &workspace)?
    {
        ryeos_app::process::assert_reaped_process_group_absent(&identity)?;
    }
    if let Some(identity) = workspace.process_identity.as_deref() {
        ryeos_app::process::assert_reaped_process_group_absent(&serde_json::from_str(identity)?)?;
    }
    let previous_owner = workspace
        .launch_owner
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("live retry workspace has no previous owner"))?;
    state
        .state_store
        .handoff_execution_workspace_for_live_retry(
            &workspace_id,
            thread_id,
            previous_owner,
            recovery_launch_owner,
            workspace.state,
            workspace.process_identity.as_deref(),
            &view_identity,
        )?;
    // Transfer only the original view owner. A recovered frozen disposition
    // launches no process and must not acquire an unattachable borrower row.
    // Any actual resumed launch binds at its ordinary before-contact boundary.
    Ok(())
}

/// Cold recovery creates a new operational view over the exact retained
/// backing state only after predecessor-daemon/process settlement. The
/// caller's existing lifecycle owner must cover construction and every
/// fallible reconstruction step before the resumed launcher takes over.
pub(crate) fn retained_workspace_provenance_for_native_resume(
    state: &AppState,
    thread_id: &str,
    recovery_launch_owner: &str,
    resume: &ResumeContext,
    preparation_owner: &mut super::process_attachment::LifecycleOwnerGuard,
) -> Result<Option<ExecutionProvenance>> {
    let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
        snapshot_hash,
        realization: ryeos_state::objects::PinnedProjectRealization::Cow { .. },
        workspace_outputs,
        ..
    } = &resume.project_authority
    else {
        return Ok(None);
    };
    let original_project_path = match decide_resume_provenance(resume) {
        ResumeProvenanceDecision::PinnedPushedHead(pinned) => {
            if pinned.snapshot_hash != *snapshot_hash {
                anyhow::bail!("retained pushed-head identity changed before native resume");
            }
            pinned.original_project_path.clone()
        }
        ResumeProvenanceDecision::PinnedLocalSnapshot {
            snapshot_hash: retained_snapshot,
            original_path,
        } => {
            if retained_snapshot != snapshot_hash {
                anyhow::bail!("retained local snapshot identity changed before native resume");
            }
            original_path.to_path_buf()
        }
        _ => return Ok(None),
    };
    let Some(workspace) = state
        .state_store
        .execution_workspace_for_thread(thread_id)?
    else {
        return Ok(None);
    };
    if workspace.thread_id.as_deref() != Some(thread_id)
        || workspace.base_snapshot != *snapshot_hash
        || workspace.workspace_output_partition_identity.as_deref()
            != workspace_outputs
                .as_ref()
                .map(|outputs| outputs.partition.partition_identity.as_str())
        || workspace.base_output_capture_hash.as_deref()
            != workspace_outputs
                .as_ref()
                .and_then(|outputs| outputs.capture_hash.as_deref())
        || !matches!(
            workspace.state,
            WorkspaceState::Ready | WorkspaceState::Active | WorkspaceState::Freezing
        )
        || workspace.backend_id.is_none()
        || workspace.backend_version.is_none()
        || workspace.pinned_root_identities.is_none()
        || workspace.mount_identity.is_none()
    {
        anyhow::bail!("retained execution workspace journal is incomplete or contradictory");
    }
    // Cold recreation must also settle the existing worker owner. A failed
    // start may have no root member or workspace PID while retaining unknown
    // process contact in its dedicated-session/credential authority.
    if let Some(identity) =
        ryeos_app::dedicated_session_service::workspace_worker_capture_identity(state, &workspace)?
    {
        ryeos_app::process::assert_reaped_process_group_absent(&identity)?;
    }
    let previous_launch_owner = workspace
        .launch_owner
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("retained execution workspace has no launch owner"))?;
    let recorded_process_identity = workspace
        .process_identity
        .as_deref()
        .map(serde_json::from_str::<ryeos_app::process::ExecutionProcessIdentity>)
        .transpose()
        .context("decode retained execution-workspace process identity")?;
    if workspace.state == WorkspaceState::Ready && recorded_process_identity.is_some() {
        anyhow::bail!("ready retained execution workspace still has a process attachment");
    }
    let frozen_generation = workspace.frozen_generation()?;
    if workspace.state == WorkspaceState::Freezing && frozen_generation.is_none() {
        anyhow::bail!("frozen retained execution workspace has no candidate generation");
    }
    if recorded_process_identity.as_ref().is_some_and(|identity| {
        ryeos_app::process::execution_group_liveness(identity)
            != ryeos_app::process::IdentityLiveness::DeadOrStale
    }) {
        anyhow::bail!("retained execution workspace process owner is not proved dead");
    }
    let root = PathBuf::from(&workspace.root_path);
    if root.file_name().and_then(|name| name.to_str()) != Some(workspace.workspace_id.as_str()) {
        anyhow::bail!("retained execution workspace root does not encode its journal identity");
    }
    let layout = super::workspace::WorkspaceLayout::from_root(root.clone());
    let pinned_roots: BTreeMap<String, String> = serde_json::from_str(
        workspace
            .pinned_root_identities
            .as_deref()
            .expect("complete retained workspace has pinned roots"),
    )
    .context("decode retained workspace root identities")?;
    let expected_project_identity = pinned_roots
        .get("project")
        .ok_or_else(|| anyhow::anyhow!("retained workspace journal has no project identity"))?;

    // Build the immutable project engine from a shared read-only realization;
    // mutable workspace bytes are never re-admitted as engine configuration.
    tracing::debug!(
        thread_id,
        recovery_stage = "project-engine-reconstruction",
        "retained workspace recovery stage"
    );
    let resolved = super::project_source::resolve_pinned_snapshot_context(
        state,
        snapshot_hash,
        original_project_path.clone(),
        "retained-native-resume-resolution",
        super::project_source::PinnedContextRealization::ReadOnly,
        super::snapshot_reach::PinnedSnapshotNaming::DerivedFromThread {
            source_thread_id: thread_id,
        },
    )
    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    tracing::debug!(
        thread_id,
        recovery_stage = "project-engine-reconstructed",
        "retained workspace recovery stage"
    );
    let materialization = {
        let authority = super::pinned_state_authority(state)?;
        let cas_guard = authority.acquire_shared_guard()?;
        let closure = ryeos_state::project_materialization::VerifiedProjectSnapshotClosure::load(
            &authority.cas_store()?,
            snapshot_hash,
        )?;
        ryeos_state::PinnedProjectMaterialization::recover_retained_workspace_from_closure(
            &authority,
            &cas_guard,
            &closure,
            &layout.project,
            expected_project_identity,
        )?
    };
    tracing::debug!(
        thread_id,
        recovery_stage = "retained-backing-recovered",
        "retained workspace recovery stage"
    );
    // The materialization now owns its exact pinned root, CAS and loaded tree;
    // it does not borrow the mutation guard. End that guard's fork-sensitive
    // descriptor lease before rebind/Create can spawn the workspace creator.
    // Never carry CAS locking through process preparation or weaken Lillux's
    // fork admission to make cold reconstruction succeed.
    state.state_store.rebind_execution_workspace_for_recovery(
        &workspace.workspace_id,
        thread_id,
        previous_launch_owner,
        recovery_launch_owner,
        workspace.state,
        workspace.process_identity.as_deref(),
    )?;
    let lifeline = Arc::new(TempDirGuard::new_workspace(root, layout.project)?);
    preparation_owner.track_owned_workspace_lifeline(lifeline.clone())?;
    let provenance = ExecutionProvenance::root_pushed_head(
        original_project_path,
        resolved.request_engine,
        lifeline,
        materialization,
        resume.project_authority.clone(),
    )?;
    // Cold rebind owns a NEW construction incarnation. Old root identities
    // are retained only to verify the exact backing state, never as evidence
    // that a vanished daemon descriptor survived restart. Construction is not
    // borrower admission: recovered disposition may only finish a previously
    // frozen result and never launch a target. The resumed launch binds its
    // member separately at the ordinary before-contact boundary.
    tracing::debug!(
        thread_id,
        recovery_stage = "workspace-rebind",
        "retained workspace recovery stage"
    );
    prepare_owned_workspace_after_thread_birth(
        state,
        &provenance,
        thread_id,
        recovery_launch_owner,
        WorkspaceConstructionInput::RetainedBacking(&workspace),
    )?;
    tracing::debug!(
        thread_id,
        recovery_stage = "workspace-rebound",
        "retained workspace recovery stage"
    );
    if workspace.state == WorkspaceState::Freezing {
        let frozen = frozen_generation.as_ref().ok_or_else(|| {
            anyhow::anyhow!("retained frozen disposition has no committed result generation")
        })?;
        let reconstructed = state
            .state_store
            .execution_workspace(&workspace.workspace_id)?
            .ok_or_else(|| anyhow::anyhow!("reconstructed frozen workspace disappeared"))?;
        if reconstructed.frozen_generation()?.as_ref() != Some(frozen) {
            anyhow::bail!("workspace reconstruction changed its committed frozen generation");
        }
        // Create/Ready proves the NEW view exists; restoring the exact prior
        // frozen phase does not admit a writer or infer a freeze from a stale
        // hash on an otherwise Active/Ready workspace.
        state.state_store.transition_execution_workspace_owned(
            &workspace.workspace_id,
            thread_id,
            recovery_launch_owner,
            &[WorkspaceState::Ready],
            WorkspaceState::Freezing,
            None,
        )?;
    }
    tracing::info!(
        thread_id,
        workspace_id = %workspace.workspace_id,
        snapshot_hash,
        "native resume retained the exact unpublished execution workspace"
    );
    Ok(Some(provenance))
}

/// Reconstruct a created root from its exact, already-admitted authority.
///
/// Unlike ordinary crash resume, this path must not resolve an item ref or
/// re-run admission: the slot and launch metadata were durably committed only
/// after the complete verified request was sealed. The resume context remains
/// the independently persisted launch envelope identity and parent authority;
/// every overlapping field must agree before the request can be used.
pub fn execution_params_from_sealed_root_request(
    state: &AppState,
    thread_id: &str,
    resume: &ResumeContext,
    sealed: &SealedRootExecutionRequest,
    provenance_override: Option<ExecutionProvenance>,
) -> Result<ExecutionParams> {
    execution_params_from_sealed_root_request_in(
        state,
        thread_id,
        ResumeSnapshotProof::Recorded(thread_id),
        resume,
        sealed,
        provenance_override,
    )
}

/// The same reconstruction for a successor prepared before its own run record
/// exists. Its pinned snapshot has no record to be proven against yet.
pub fn execution_params_from_sealed_successor_request(
    state: &AppState,
    thread_id: &str,
    proof: ResumeSnapshotProof<'_>,
    resume: &ResumeContext,
    sealed: &SealedRootExecutionRequest,
) -> Result<ExecutionParams> {
    execution_params_from_sealed_root_request_in(state, thread_id, proof, resume, sealed, None)
}

fn execution_params_from_sealed_root_request_in(
    state: &AppState,
    thread_id: &str,
    proof: ResumeSnapshotProof<'_>,
    resume: &ResumeContext,
    sealed: &SealedRootExecutionRequest,
    provenance_override: Option<ExecutionProvenance>,
) -> Result<ExecutionParams> {
    sealed.validate_current_operator_authority(state)?;
    let provenance = match sealed.candidate_evaluation_authority() {
        Some(authority) => {
            candidate_evaluation_provenance_from_resume_context(
                state,
                thread_id,
                resume,
                authority,
                provenance_override,
            )?
            .0
        }
        None => match provenance_override {
            Some(provenance) => provenance,
            None => execution_provenance_from_resume_context(state, proof, resume)?.0,
        },
    };
    if sealed.project_authority() != &resume.project_authority
        || sealed.project_authority() != provenance.project_authority()
        || sealed.project_context() != &resume.project_context
    {
        anyhow::bail!(
            "created-root sealed, resume, and reconstructed provenance identities disagree for {}",
            resume.item_ref
        );
    }
    let carried_workspace_input = match &provenance {
        ExecutionProvenance::RootPinnedGeneration {
            workspace_input, ..
        } => workspace_input.as_ref(),
        _ => None,
    };
    if carried_workspace_input != resume.workspace_input.as_ref() {
        anyhow::bail!(
            "created-root provenance carries a different workspace input than its sealed resume authority for {}",
            resume.item_ref
        );
    }
    let resolved = if sealed.qualification_purpose().is_some_and(|purpose| matches!(
        purpose.subject,
        ryeos_state::external_content::qualification_purpose::QualificationSubject::ActivatedContent { .. }
    )) {
        sealed.restore_for_authoritative_root(
            state, thread_id, provenance.request_engine(),
            &ryeos_app::launch_metadata::daemon_thread_state_dir(&state.config.app_root, thread_id).join("launch-capsule"),
            &provenance,
        )?
    } else { sealed.restore_for_reconstructed_provenance(
        provenance.request_engine(),
        &ryeos_app::launch_metadata::daemon_thread_state_dir(&state.config.app_root, thread_id)
            .join("launch-capsule"),
        &provenance,
    )? };
    resolved
        .root_admission
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("restored sealed root has no admission"))?
        .ensure_matches_provenance(&provenance)?;
    let mut operational_resume = resume.clone();
    operational_resume.project_context = resolved.plan_context.project_context.clone();
    let acting_principal = operational_resume.principal_identifier().to_string();

    if resolved.kind != operational_resume.kind
        || resolved.item_ref != operational_resume.item_ref
        || resolved.launch_mode != operational_resume.launch_mode
        || resolved.parameters != operational_resume.parameters
        || resolved.ref_bindings != operational_resume.ref_bindings
        || resolved.current_site_id != operational_resume.current_site_id
        || resolved.origin_site_id != operational_resume.origin_site_id
        || resolved.requested_by.as_deref() != Some(acting_principal.as_str())
        || resolved.plan_context.requested_by != operational_resume.requested_by
        || resolved.plan_context.project_context != operational_resume.project_context
        || resolved.plan_context.execution_hints != operational_resume.execution_hints
        || resolved.plan_context.scheduled_fire != operational_resume.scheduled_fire
        || operational_resume.executor_ref.as_deref() != Some(sealed.executor_ref())
        || operational_resume.runtime_ref.as_deref() != Some(sealed.runtime_ref())
    {
        anyhow::bail!(
            "created-root launch identity does not match its sealed execution request for {}",
            resume.item_ref
        );
    }

    Ok(ExecutionParams {
        parameters: resolved.parameters.clone(),
        resolved,
        acting_principal,
        handler_context: sealed.handler_context().cloned(),
        pre_minted_thread_id: None,
        initial_facets: Default::default(),
        effective_caps: operational_resume.effective_caps.clone(),
        provenance,
        lifecycle_authority: operational_resume.lifecycle_authority,
        runtime_ref: Some(sealed.runtime_ref().to_string()),
        // The created row already carries any operational parent link. This
        // reconstruction must not try to attach it a second time at launch.
        parent_thread_id: None,
        parent_hook_owned: false,
        effect_authority: None,
        finalized_direct: None,
        host_access: None,
        // A recovered root is not a callback-dispatched tool, so no caller bounds it.
        deadline_end_at_ms: None,
        // The ceiling sealed with the original launch.
        thread_ceiling: operational_resume.thread_ceiling,
        // The origin sealed with the original launch.
        evaluator_origin_chain: operational_resume.evaluator_origin_chain.clone(),
    })
}

/// Reconstruct both immutable legs of a candidate operation after restart.
/// The executable closure is restored from `base_snapshot_hash`; the runtime
/// sees only the separately materialized candidate generation. Neither leg is
/// rebuilt from the live project or current HEAD.
pub(crate) fn candidate_evaluation_provenance_from_resume_context(
    state: &AppState,
    thread_id: &str,
    resume: &ResumeContext,
    authority: &ryeos_app::thread_lifecycle::CandidateEvaluationAuthority,
    retained_candidate_provenance: Option<ExecutionProvenance>,
) -> Result<(ExecutionProvenance, ProjectContext)> {
    use ryeos_state::objects::{
        ChildProjectAuthorityPolicy, EnvironmentAuthority, ExecutionProjectAuthority,
        PinnedProjectRealization, PinnedTerminalPublication,
    };

    authority.validate()?;
    let (
        stable_project_identity,
        original_project_path,
        candidate_base,
        candidate_snapshot,
        candidate_realization,
        candidate_environment,
        candidate_capabilities,
    ) = match &resume.project_authority {
        ExecutionProjectAuthority::PinnedGeneration {
            stable_project_identity,
            display_path: Some(display_path),
            base_snapshot_hash,
            snapshot_hash,
            realization,
            environment,
            capability_ceiling,
            ..
        } => (
            stable_project_identity.clone(),
            display_path.clone(),
            base_snapshot_hash,
            snapshot_hash,
            realization,
            environment,
            capability_ceiling.clone(),
        ),
        _ => anyhow::bail!(
            "candidate operation recovery requires a pinned candidate with stable display identity"
        ),
    };
    let owner = resume.principal_identifier();
    let candidate_mode_ok = match &authority.purpose {
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Evaluate => {
            candidate_base == &authority.candidate_snapshot_hash
                && matches!(
                    candidate_realization,
                    PinnedProjectRealization::ReadOnly
                        | PinnedProjectRealization::Cow {
                            terminal_publication: PinnedTerminalPublication::Discard,
                        }
                )
                && !candidate_capabilities.iter().any(|capability| {
                    capability == ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY
                })
        }
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. } => {
            candidate_base == &authority.base_snapshot_hash
                && matches!(
                    candidate_realization,
                    PinnedProjectRealization::Cow {
                        terminal_publication:
                            PinnedTerminalPublication::RetainCurrentHead {
                                expected_hash,
                                ..
                            },
                    } if expected_hash == &authority.base_snapshot_hash
                )
                && !candidate_capabilities.iter().any(|capability| {
                    capability == ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY
                })
        }
    };
    if owner != authority.owner_principal
        || candidate_snapshot != &authority.candidate_snapshot_hash
        || !candidate_mode_ok
        || candidate_environment != &EnvironmentAuthority::None
    {
        anyhow::bail!("candidate operation resume authority contradicts its sealed coordinate");
    }

    let base_checkout_id = format!(
        "candidate-evaluator-base-{}-{:08x}",
        lillux::time::timestamp_millis(),
        rand::random::<u32>()
    );
    let base = super::project_source::resolve_pinned_snapshot_context(
        state,
        &authority.base_snapshot_hash,
        original_project_path.clone(),
        &base_checkout_id,
        super::project_source::PinnedContextRealization::ReadOnly,
        super::snapshot_reach::PinnedSnapshotNaming::DerivedFromThread {
            source_thread_id: thread_id,
        },
    )
    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let base_lifeline = base.temp_dir.clone().ok_or_else(|| {
        anyhow::anyhow!("candidate operation base materialization has no workspace lifeline")
    })?;
    let base_materialization = base.pinned_materialization.clone().ok_or_else(|| {
        anyhow::anyhow!("candidate operation base materialization has no CAS proof")
    })?;
    let base_authority = ExecutionProjectAuthority::pinned(
        stable_project_identity,
        Some(original_project_path.clone()),
        authority.base_snapshot_hash.clone(),
        PinnedProjectRealization::ReadOnly,
        EnvironmentAuthority::None,
        candidate_capabilities,
    )?
    .with_child_policy(ChildProjectAuthorityPolicy::Inherit)?
    .with_signer_project(resume.project_authority.signer_project())?;
    let base_provenance = ExecutionProvenance::root_pushed_head(
        original_project_path.clone(),
        base.request_engine.clone(),
        base_lifeline,
        base_materialization,
        base_authority,
    )?;
    let base_plan_context = ryeos_engine::contracts::PlanContext {
        logical_project: base_provenance.signer_project(),
        requested_by: resume.requested_by.clone(),
        project_context: ProjectContext::LocalPath {
            path: base.effective_path.clone(),
        },
        subject_resolution_authority: base_provenance.subject_resolution_authority(),
        current_site_id: resume.current_site_id.clone(),
        origin_site_id: resume.origin_site_id.clone(),
        execution_hints: resume.execution_hints.clone(),
        scheduled_fire: resume.scheduled_fire.clone(),
        validate_only: false,
    };
    let base_binding = ryeos_app::thread_lifecycle::AdmittedProjectBinding::from_provenance(
        &base.request_engine,
        &base_plan_context,
        &base_provenance,
    )?;
    let scope = Arc::new(
        ryeos_app::thread_lifecycle::CandidateEvaluationExecutionScope::admit(
            authority.clone(),
            base_plan_context,
            base_binding,
        )?,
    );

    if let Some(retained) = retained_candidate_provenance {
        // Native COW recovery has already re-opened and journal-validated the
        // exact retained candidate workspace. Preserve that path,
        // materialization and authority, but replace its temporary C-derived
        // resolution engine with the independently verified immutable-B
        // engine before attaching the dual-authority scope. Re-materializing C
        // here would overwrite integration output already present in the
        // retained workspace.
        if retained.is_borrowed_child()
            || retained.project_authority() != &resume.project_authority
            || retained.original_project_path() != original_project_path.as_path()
        {
            anyhow::bail!("retained candidate workspace contradicts its sealed resume authority");
        }
        let candidate_lifeline = retained.workspace_lifeline().ok_or_else(|| {
            anyhow::anyhow!("retained candidate workspace has no ownership lifeline")
        })?;
        let candidate_materialization =
            retained.pinned_materialization().cloned().ok_or_else(|| {
                anyhow::anyhow!("retained candidate workspace has no materialization proof")
            })?;
        let effective_path = retained.effective_path().to_path_buf();
        let provenance = ExecutionProvenance::root_pushed_head(
            original_project_path,
            base.request_engine,
            candidate_lifeline,
            candidate_materialization,
            resume.project_authority.clone(),
        )?
        .with_candidate_evaluation_scope(scope)?;
        return Ok((
            provenance,
            ProjectContext::LocalPath {
                path: effective_path,
            },
        ));
    }

    let candidate_checkout_id = format!(
        "candidate-evaluator-workspace-{}-{:08x}",
        lillux::time::timestamp_millis(),
        rand::random::<u32>()
    );
    let candidate = super::project_source::resolve_pinned_snapshot_context(
        state,
        &authority.candidate_snapshot_hash,
        original_project_path.clone(),
        &candidate_checkout_id,
        super::project_source::pinned_context_realization(&resume.project_authority)?,
        super::snapshot_reach::PinnedSnapshotNaming::DerivedFromThread {
            source_thread_id: thread_id,
        },
    )
    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let candidate_lifeline = candidate.temp_dir.clone().ok_or_else(|| {
        anyhow::anyhow!("candidate operation materialization has no workspace lifeline")
    })?;
    let candidate_materialization = candidate
        .pinned_materialization
        .ok_or_else(|| anyhow::anyhow!("candidate operation materialization has no CAS proof"))?;
    let effective_path = candidate.effective_path.clone();
    let provenance = ExecutionProvenance::root_pushed_head(
        original_project_path,
        base.request_engine,
        candidate_lifeline,
        candidate_materialization,
        resume.project_authority.clone(),
    )?
    .with_candidate_evaluation_scope(scope)?;
    Ok((
        provenance,
        ProjectContext::LocalPath {
            path: effective_path,
        },
    ))
}

/// The launch gate for the direct spawn family (fresh waiting and detached
/// roots, and their recoveries).
fn admit_direct_launch(state: &AppState, params: &ExecutionParams) -> Result<()> {
    super::launch::admit_launch_gate(
        state,
        &ryeos_app::launch_authority::LaunchInputs::for_launch(
            state,
            &params.acting_principal,
            params.handler_context.as_ref(),
            Some(&params.resolved.resolved_item.canonical_ref),
            &params.effective_caps,
            &params
                .pre_minted_thread_id
                .iter()
                .chain(params.parent_thread_id.iter())
                .map(String::as_str)
                .collect::<Vec<_>>(),
        ),
        &params.resolved.item_ref,
    )
    .map_err(direct_gate_error)
}

/// A gate refusal as the direct spawn family reports it: the typed
/// launch-policy refusal itself, so its code survives.
fn direct_gate_error(error: super::launch::BuildAndLaunchError) -> anyhow::Error {
    match error {
        super::launch::BuildAndLaunchError::LaunchPreparation(dispatch) => {
            anyhow::Error::new(*dispatch)
        }
        other => anyhow::anyhow!("{other}"),
    }
}

/// End a recovered thread the launch gate refused: its own row is
/// failed with the gate's code, before anything is allocated or spawned for
/// it. Returns the code.
fn end_refused_recovery(guard: &mut ExecutionGuard, error: &anyhow::Error) -> String {
    let code = error
        .downcast_ref::<crate::dispatch_error::DispatchError>()
        .and_then(|dispatch| match dispatch {
            crate::dispatch_error::DispatchError::LaunchPolicyForbidden { code, .. } => {
                Some(code.clone())
            }
            _ => None,
        })
        .unwrap_or_else(|| "launch_authority_unavailable".to_owned());
    guard.fail_thread_with_error(
        &code,
        json!({
            "code": code,
            "message": format!("{error:#}"),
        }),
    );
    guard.cleanup();
    code
}

/// Re-spawn an existing thread under its original `thread_id` after a
/// daemon restart. Used by the reconciler's auto-resume path.
///
/// Mirrors `run_detached` from spawn onward but does NOT call
/// `create_root_thread` — the thread row already exists from the
/// pre-crash spawn. Returns `Enqueued` only after an owned SQLite launch claim
/// has been transferred into the background task; duplicate/settled work is a
/// classified `Skipped`.
///
/// **Bounded-duplicates note:** if the daemon crashes after the
/// subprocess writes a checkpoint but before the next checkpoint
/// flushes, work between the last checkpoint and crash will replay.
/// Resume promises *bounded* duplicates after crash, NOT exactly-once
/// semantics. See `.ryeos/knowledge/ryeos/future/native-resume-snapshot-pinning.md`
/// (Evolution 2 — supervisor side-car) for the trade-off discussion.
#[tracing::instrument(
    name = "thread:resume",
    skip(state, params),
    fields(
        thread_id = %thread_id,
        chain_root_id = %chain_root_id,
        item_ref = %params.resolved.item_ref,
        prior_status = %prior_status,
    )
)]
pub async fn run_existing_detached(
    state: AppState,
    thread_id: String,
    chain_root_id: String,
    params: ExecutionParams,
    prior_status: String,
) -> Result<RecoveryLaunchOutcome, ResumeError> {
    run_existing_recovered_thread(
        state,
        thread_id,
        chain_root_id,
        params,
        prior_status,
        DetachedDispatchKind::NativeResume,
    )
    .await
}

/// Launch a root whose admitted birth committed but whose first process never
/// attached. This uses the same durable ownership and detached supervision as
/// native recovery without injecting checkpoint-resume semantics into a program
/// that has not run yet.
pub async fn run_existing_admitted_root(
    state: AppState,
    thread_id: String,
    chain_root_id: String,
    params: ExecutionParams,
    prior_status: String,
) -> Result<RecoveryLaunchOutcome, ResumeError> {
    run_existing_recovered_thread(
        state,
        thread_id,
        chain_root_id,
        params,
        prior_status,
        DetachedDispatchKind::RecoveredAdmittedRoot,
    )
    .await
}

/// How a recovered direct tool's declared node guarantees stand against
/// this node's current signed capability report.
#[derive(Debug)]
enum RecoveredToolAdmission {
    Admitted,
    /// The report could not be read at this moment and the row's bounded
    /// retry window is still open: leave the row for the next recovery.
    Deferred(anyhow::Error),
    /// The tool declares a guarantee this node does not prove, its
    /// `requires` is invalid, or the report stayed unreadable past the
    /// row's retry window: the recovery is refused.
    Refused(anyhow::Error),
}

/// The failure record of a thread refused for what its node requirements
/// declare. A [`NodeRequirementRefused`] puts its own code and its unmet
/// entries in structured fields beside the message; any other failure keeps
/// the coarse class code and the message alone.
///
/// [`NodeRequirementRefused`]: ryeos_app::node_requirement_admission::NodeRequirementRefused
fn node_requirement_failure_record(error: &anyhow::Error) -> Value {
    let message = format!("{error:#}");
    let Some(refused) = error.chain().find_map(|cause| {
        cause.downcast_ref::<ryeos_app::node_requirement_admission::NodeRequirementRefused>()
    }) else {
        return json!({"code": "node_requirement_refused", "message": message});
    };
    let mut record = json!({"code": refused.code.as_str(), "message": message});
    if let Some(details) = refused.details() {
        record["details"] = details;
    }
    record
}

/// Judge a recovered direct tool's `requires.node` list and declared
/// credential kind's list with the same admission a fresh tool launch
/// applies, bounding how long `row` may meet an unreadable report.
fn admit_recovered_tool_node_requirements(
    node: &impl ryeos_app::node_requirement_admission::NodeCapabilitySource,
    row: &str,
    item_ref: &str,
    requires: Option<&Value>,
) -> RecoveredToolAdmission {
    use ryeos_app::node_requirement_admission::{
        NodeRequirementRefused, NodeRequirementRefusedCode, admit_item_requirements,
        bound_unreadable_report_retries, is_report_unreadable,
    };
    let Some(requires) = requires else {
        return RecoveredToolAdmission::Admitted;
    };
    let requires = match ryeos_bundle::runtime_authority::parse_runtime_requires_block(requires) {
        Ok(requires) => requires,
        Err(reason) => {
            return RecoveredToolAdmission::Refused(anyhow::Error::new(
                NodeRequirementRefused::new(
                    NodeRequirementRefusedCode::DeclarationInvalid,
                    format!("launch refused: {item_ref}: invalid `requires`: {reason}"),
                )
                .with_facts(json!({"item": item_ref, "reason": reason.to_string()})),
            ));
        }
    };
    match bound_unreadable_report_retries(row, admit_item_requirements(node, item_ref, &requires)) {
        Ok(()) => RecoveredToolAdmission::Admitted,
        Err(error) if is_report_unreadable(&error) => RecoveredToolAdmission::Deferred(error),
        Err(error) => RecoveredToolAdmission::Refused(error),
    }
}

async fn run_existing_recovered_thread(
    state: AppState,
    thread_id: String,
    chain_root_id: String,
    mut params: ExecutionParams,
    prior_status: String,
    dispatch_kind: DetachedDispatchKind,
) -> Result<RecoveryLaunchOutcome, ResumeError> {
    // Claim before any fallible pre-spawn work. The claim is moved into the
    // detached background task below, making a successful return a durable
    // claimed-and-enqueued boundary rather than an in-memory scheduling hint.
    let resume_claim = match ThreadLaunchClaim::acquire(&state, &thread_id) {
        Ok(ThreadLaunchClaimOutcome::Claimed(claim)) => *claim,
        Ok(ThreadLaunchClaimOutcome::AlreadyClaimed) => {
            return Ok(RecoveryLaunchOutcome::Skipped("already_claimed"));
        }
        Err(error) if super::launch_claim::is_launch_admission_closed(&error) => {
            tracing::info!(%thread_id, "resume skipped: daemon is shutting down");
            return Ok(RecoveryLaunchOutcome::Skipped("admission_closed"));
        }
        Err(error) => return Err(error.into()),
    };
    let thread = state.threads.get_thread(&thread_id)?.ok_or_else(|| {
        ResumeError::Other(anyhow::anyhow!(
            "resume: thread not found after claiming launch: {thread_id}"
        ))
    })?;
    if thread.chain_root_id != chain_root_id {
        return Err(ResumeError::Other(anyhow::anyhow!(
            "resume: thread {thread_id} belongs to chain {} rather than requested chain {chain_root_id}",
            thread.chain_root_id
        )));
    }
    if ryeos_state::objects::ThreadStatus::from_str_lossy(&thread.status)
        .is_some_and(|status| status.is_terminal())
    {
        return Ok(RecoveryLaunchOutcome::Skipped("terminal"));
    }
    if matches!(dispatch_kind, DetachedDispatchKind::RecoveredAdmittedRoot)
        && (thread.status != ryeos_state::objects::ThreadStatus::Created.as_str()
            || thread.upstream_thread_id.is_some())
    {
        return Ok(RecoveryLaunchOutcome::Skipped("not_fresh_created_root"));
    }
    // Process attach precedes the `created -> running` transition, so liveness
    // is checked for every nonterminal status. A duplicate recovery must never
    // spawn beside an already-attached tool subprocess.
    if thread.runtime.process_identity.is_some() {
        // Only reconciliation owns the liveness proof and compare-clear that
        // retires an attached process. A dead group leader is not proof that
        // the complete process group is absent, so a recovery launcher never
        // deletes input state or replaces the process on its own.
        return Ok(RecoveryLaunchOutcome::Skipped(
            "attached_process_not_reconciled",
        ));
    }
    // The recovered tool is judged against this node's current signed
    // capability report before it is spawned again, as a fresh tool launch
    // is. This runs before the guard tracks the row: a report that cannot be
    // read just now leaves the row exactly as it was for the next recovery
    // sweep, while a refusal finalizes it below.
    let node_refusal = match admit_recovered_tool_node_requirements(
        &state,
        &thread_id,
        &params.resolved.item_ref,
        params.resolved.resolved_item.metadata.extra.get("requires"),
    ) {
        RecoveredToolAdmission::Admitted => None,
        RecoveredToolAdmission::Deferred(error) => {
            tracing::warn!(
                thread_id = %thread_id,
                error = %format!("{error:#}"),
                "direct recovery deferred: the node capability report could not be read"
            );
            return Ok(RecoveryLaunchOutcome::Skipped("node_report_unreadable"));
        }
        RecoveredToolAdmission::Refused(error) => Some(error),
    };
    let mut guard = ExecutionGuard::new(state.clone());
    guard.track_thread(&thread_id);
    let resume_launch_owner = resume_claim.canonical_owner()?;
    guard.track_launch_owner(resume_launch_owner.clone());
    if let Some(error) = node_refusal {
        guard.fail_thread_with_error(
            "node_requirement_refused",
            node_requirement_failure_record(&error),
        );
        guard.cleanup();
        return Err(ResumeError::Other(error));
    }
    // A recovered tool is judged again against the acting key's live grant;
    // a refusal ends the thread with the gate's code before any process
    // contact.
    if let Err(error) = admit_direct_launch(&state, &params) {
        end_refused_recovery(&mut guard, &error);
        return Err(ResumeError::Other(error));
    }

    // The retained endpoint is authoritative before any controller workspace
    // materialization. External recovery must never enter the local spawn path.
    let admitted_capsule = state
        .state_store
        .admitted_launch_capsule(&thread_id)?
        .context("direct recovery has no admitted launch capsule")?;
    validate_recovered_direct_request_authority(&state, &thread_id, &params, &admitted_capsule)?;
    if thread_lifecycle::capsule_requires_external_direct(&admitted_capsule)? {
        let notification = external_direct::spawn(
            state,
            thread_id,
            chain_root_id,
            params,
            external_direct::Entry::Recover,
            resume_claim,
            guard,
            None,
        )?;
        drop(notification);
        return Ok(RecoveryLaunchOutcome::Enqueued);
    }

    // Prepare CAS context.
    let PreparedCasContext {
        mut effective_path,
        pre_tree_hash,
        pre_policy_hash,
        resume_snapshot_hash,
        tree_publication,
    } = match prepare_cas_context(&state, &params.provenance, &thread_id, &mut guard) {
        Ok(ctx) => ctx,
        Err(err) => {
            guard.fail_thread("cas_context_failed");
            guard.cleanup();
            return Err(ResumeError::CasContext(err));
        }
    };
    bind_owned_workspace_after_thread_birth(
        &state,
        &params.provenance,
        &thread_id,
        &resume_launch_owner,
    )
    .map_err(ResumeError::CasContext)?;

    // Successful binding above establishes this fresh launch owner's exact
    // membership. From here until the detached handoff, explicit preparation
    // errors can settle that membership: no spawn task has been scheduled.
    // Earlier recovery refusals do not classify old uncertain contact as safe.
    //
    // Update plan_context to point at the materialized path so the
    // engine resolves item refs from there.
    if matches!(
        params.provenance.project_authority(),
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration { .. }
    ) && effective_path != params.provenance.effective_path()
        && params
            .resolved
            .root_admission
            .as_ref()
            .is_none_or(|admission| admission.qualification_purpose().is_none())
    {
        params.resolved.plan_context.project_context = ProjectContext::LocalPath {
            path: effective_path.clone(),
        };
    }

    // Rebuild the signed protocol environment for the recovered subprocess.
    // Credentials are fresh when declared and absent for callback-free tools;
    // originals, if any, were revoked with the prior background owner.
    // Recovery remints the same root-scoped callback authority sealed at the
    // original launch. It must not pre-project the root into a borrowed child.
    let callback_provenance = params.provenance.clone();
    let engine = params.provenance.request_engine().clone();
    let retained_admission = params.resolved.root_admission.as_ref().ok_or_else(|| {
        guard.fail_before_spawn(anyhow::anyhow!("restored sealed root has no admission"))
    })?;
    let retained_resolution = retained_admission.resolution_output();
    let mut selection_resolution = retained_resolution.clone();
    ryeos_app::external_content::product_composition::admit_root_product_selections(
        &state,
        &params.resolved.current_site_id,
        &engine,
        &engine.resolution_roots(
            retained_admission
                .resolution_workspace()
                .map(std::path::Path::to_path_buf),
            params.provenance.signer_project(),
        ),
        retained_admission.resolution_subject_authority(),
        &mut selection_resolution,
        params.resolved.requested_by.as_deref(),
        params.handler_context.as_ref(),
        &params.resolved.product_selections,
        None,
        true,
    )
    .map_err(|error| guard.fail_before_spawn(error))?;
    ryeos_app::source_closure_admission::recover_source_closure(
        &state,
        &engine,
        retained_resolution,
    )
    .map_err(|error| guard.fail_before_spawn(error))?;
    let cas_root = state
        .state_store
        .cas_root()
        .map_err(|error| guard.fail_before_spawn(error))?;
    let cas_directory = lillux::PinnedDirectory::open(&cas_root)
        .map_err(|error| guard.fail_before_spawn(error))?
        .ok_or_else(|| guard.fail_before_spawn(anyhow::anyhow!("state CAS root is unavailable")))?;
    let cas = lillux::CasStore::from_pinned_root(cas_directory);
    let effective_project_root =
        admitted_direct_project_root(&params).map_err(|error| guard.fail_before_spawn(error))?;
    let mut prepared_plan = thread_lifecycle::PreparedItemPlan::recover_from_execution_closure(
        &admitted_capsule,
        &cas,
        state.isolation.as_ref(),
        effective_project_root,
    )
    .map_err(|error| {
        guard.fail_before_spawn(error.context("admitted_execution_closure_invalid"))
    })?;
    let recovered_private_view_realizations = recovered_direct_protocol(
        &engine,
        &admitted_capsule,
        &params.resolved.resolved_item.kind,
    )
    .map(|protocol| {
        super::persistent_session::tool_supports_private_descriptor_realizations(
            &protocol.descriptor,
            state.isolation.as_ref(),
        )
    })
    .map_err(|error| fail_recovered_protocol_before_spawn(&mut guard, error))?;
    let PreparedProcessInputs {
        path: process_path,
        default_input_cwd,
        lifeline: process_input_lifeline,
        isolation_project_authority: bg_isolation_project_authority,
        isolation_immutable_project: bg_isolation_immutable_project,
        isolation_live_access_authority: bg_isolation_live_access_authority,
        external: bg_external_realizations,
        source: bg_source_closure,
    } = prepare_process_inputs(
        &state,
        state.isolation.as_ref(),
        &params.provenance,
        &thread_id,
        retained_resolution,
        &effective_path,
        super::source_closure::direct_source_placement(
            &prepared_plan,
            state.isolation.is_enforced(),
        ),
        recovered_private_view_realizations,
    )
    .map_err(|error| {
        let code = super::launch_refusal::LaunchPreparationRefusal::retained_code(&error);
        guard.fail_before_spawn_as(
            code,
            classify_prepared_input_error(error).context("recovery_input_materialization_failed"),
        )
    })?;
    if effective_project_root.is_some() {
        prepared_plan
            .relocate_project_for_spawn(effective_project_root, Some(&process_path))
            .map_err(|error| guard.fail_before_spawn(error))?;
    }
    effective_path = process_path;
    if let Some(lifeline) = process_input_lifeline {
        guard.track_process_input_dir(lifeline);
    }
    if matches!(
        &params.resolved.plan_context.project_context,
        ProjectContext::LocalPath { .. }
    ) {
        params.resolved.plan_context.project_context = ProjectContext::LocalPath {
            path: effective_path.clone(),
        };
    }
    // Same runtime-state selection as a fresh direct launch. Recovery creates
    // a fresh private input root and never adopts scratch from the prior
    // process attempt.
    let runtime_state_root = params
        .provenance
        .state_root_override()
        .unwrap_or(params.provenance.effective_path())
        .to_path_buf();
    super::source_closure::bind_prepared_source_members(
        &mut prepared_plan,
        bg_source_closure.as_ref(),
    )
    .map_err(|error| {
        guard.fail_before_spawn(error.context("admitted_execution_closure_invalid"))
    })?;
    if let Some(cwd) = default_input_cwd.as_deref() {
        prepared_plan
            .bind_default_input_cwd_for_spawn(cwd)
            .map_err(|error| guard.fail_before_spawn(error))?;
    }
    super::external_content::bind_prepared_realization_command(
        &mut prepared_plan,
        bg_external_realizations.as_ref(),
        state.isolation.as_ref(),
    )
    .map_err(|error| {
        guard.fail_before_spawn(error.context("admitted_realization_command_invalid"))
    })?;
    if params.provenance.project_source()
        == ryeos_app::execution_provenance::ProjectSourceKind::LiveFs
        && retained_resolution_has_filesystem_bindings(retained_resolution)
            .map_err(|error| guard.fail_before_spawn(error))?
    {
        prepared_plan
            .ensure_no_project_local_interpreter(Path::new(
                ryeos_app::thread_lifecycle::ADMITTED_DIRECT_PROJECT_ROOT,
            ))
            .map_err(|error| guard.fail_before_spawn(error))?;
    }
    let launch_timeout_secs = prepared_plan.timeout_secs;
    let protocol = recovered_direct_protocol(
        &engine,
        &admitted_capsule,
        &params.resolved.resolved_item.kind,
    )
    .map_err(|error| fail_recovered_protocol_before_spawn(&mut guard, error))?;
    crate::dispatch::validate_direct_result_retention(
        &protocol,
        params
            .resolved
            .root_admission
            .as_ref()
            .context("recovered output lacks retained root admission")
            .map_err(|error| guard.fail_before_spawn(error))?
            .resolved_result_policy()
            .retention,
        &params.resolved.resolved_item.kind,
    )
    .map_err(anyhow::Error::new)
    .map_err(|error| guard.fail_before_spawn(error.context("admitted_output_retention_invalid")))?;
    let root_admission = params.resolved.root_admission.as_ref().ok_or_else(|| {
        guard.fail_before_spawn(anyhow::anyhow!(
            "direct recovery has no exact admitted root resolution"
        ))
    })?;
    let primary_resolution = root_admission.resolution_output();
    let current_trust_store = root_admission
        .current_policy_trust_store()
        .map_err(|error| guard.fail_before_spawn(error))?;
    super::admitted_trust::validate_direct_current_trust(
        &engine,
        &state.node_policy,
        &current_trust_store,
        primary_resolution,
        prepared_plan.execution_plan(),
        &admitted_capsule,
    )
    .map_err(|error| {
        guard.fail_before_spawn(error.context("admitted_program_authority_revoked"))
    })?;
    validate_retained_bundle_member_source_trust(
        &engine,
        primary_resolution,
        prepared_plan.execution_plan(),
        &admitted_capsule,
    )
    .map_err(|error| {
        guard.fail_before_spawn(error.context("admitted_bundle_member_source_invalid"))
    })?;

    // Read credentials only after the exact plan, protocol, executor, and
    // executable authority match the CAS-rooted admitted capsule. Secret
    // overlays remain operator input outside immutable project snapshots, but
    // substituted code can never use admission as a credential oracle.
    let recovered_secret_env = {
        let secret_requirements = crate::execution::launch::build_secret_requirements(
            &params.resolved.resolved_item.metadata.required_secrets,
        );
        read_admitted_direct_secrets(&state, &params, SecretReadAdmission::RevalidatedCapsule)
            .map_err(|e| match e {
                ryeos_app::vault::VaultReadError::MissingSecrets { names, .. } => {
                    let missing = crate::execution::launch::missing_secrets_from_requirements(
                        &names,
                        &secret_requirements,
                    );
                    if let Some(first) = missing.first() {
                        let payload = crate::execution::launch::required_secret_missing_payload(
                            &params.resolved.item_ref,
                            first,
                        );
                        guard.fail_thread_with_error("required_secret_missing", payload);
                    } else {
                        guard.fail_thread("vault_read_failed");
                    }
                    ResumeError::VaultRead(
                        guard.fail_before_spawn(
                            ryeos_app::vault::VaultReadError::MissingSecrets {
                                principal: params.acting_principal.clone(),
                                names,
                            }
                            .into(),
                        ),
                    )
                }
                error @ (ryeos_app::vault::VaultReadError::AuthorityViolation(_)
                | ryeos_app::vault::VaultReadError::NameRefused(_)
                | ryeos_app::vault::VaultReadError::PrincipalVaultUnavailable { .. }) => {
                    guard.fail_thread("vault_read_failed");
                    ResumeError::VaultRead(guard.fail_before_spawn(error.into()))
                }
                ryeos_app::vault::VaultReadError::Internal(e) => {
                    guard.fail_thread("vault_read_failed");
                    ResumeError::VaultRead(
                        guard.fail_before_spawn(
                            ryeos_app::vault::VaultReadError::Internal(e).into(),
                        ),
                    )
                }
            })?
    };
    if super::process_attachment::finalize_requested_stop_if_present(&state, &thread_id)
        .map_err(|error| guard.fail_before_spawn(error))?
    {
        fail_settled_unattached_thread(
            &state,
            &thread_id,
            "stopped_before_recovery_spawn",
            &resume_launch_owner,
        )?;
        guard.mark_finalized();
        guard.cleanup();
        return Ok(RecoveryLaunchOutcome::Skipped("stop_requested"));
    }
    let recovered_launch_metadata = state
        .state_store
        .get_launch_metadata(&thread_id)?
        .context("recovered direct root has no retained launch metadata")?;
    let bg_bundle_state_home =
        open_direct_bundle_state_home(&state, &engine, &params.effective_caps)
            .map_err(|error| guard.fail_before_spawn(error))?;
    let ProtocolLaunchEnv {
        bindings: mut protocol_env_bindings,
        callback_token,
        thread_auth_token,
        isolation_daemon_socket_path,
    } = build_protocol_launch_env(
        &state,
        &protocol,
        &thread_id,
        &effective_path,
        &runtime_state_root,
        Some(launch_timeout_secs),
        params.effective_caps.clone(),
        &params.acting_principal,
        params.handler_context.as_ref(),
        &params.resolved.current_site_id,
        &params.resolved.origin_site_id,
        callback_provenance,
        &params.resolved.item_ref,
        params.resolved.root_raw_content_digest.clone(),
        effective_bundle_id_for_request(&params.resolved),
        &resume_launch_owner,
        admitted_scoped_producer_grant(
            &state,
            &recovered_launch_metadata,
            &thread_id,
            &resume_launch_owner,
            &protocol,
        )?,
        admitted_remote_consumer_grant(
            &state,
            &recovered_launch_metadata,
            &thread_id,
            &resume_launch_owner,
            &protocol,
            &params.resolved.root_raw_content_digest,
        )?,
        bg_bundle_state_home.as_ref(),
        params.thread_ceiling,
    )
    .map_err(|error| guard.fail_before_spawn(error.context("protocol_contract_failed")))?;
    if let Some(bound) = bg_external_realizations.as_ref() {
        protocol_env_bindings.extend(
            bound
                .delivery_env_bindings()
                .map_err(|error| guard.fail_before_spawn(error))?,
        );
    }
    if let Some(token) = callback_token {
        guard.track_callback_token(token);
    }
    if let Some(token) = thread_auth_token {
        guard.track_thread_auth_token(token);
    }

    // Carry the already-sealed operational authority unchanged. Effective
    // runtime capabilities remain a separate launch fact and never rewrite
    // project authority after admission.
    let bg_project_authority = params.provenance.project_authority().clone();
    let bg_candidate_operation_authority = params
        .provenance
        .candidate_evaluation_scope()
        .map(|scope| scope.authority().clone());
    let parts = guard.into_detached_parts();
    let bg_state = parts.state;
    let bg_temp_dir = parts.temp_dir;
    let bg_process_input_dir = parts.process_input_dir;
    let bg_cb_token = parts.callback_token;
    let bg_tat_token = parts.thread_auth_token;
    let bg_thread_id = thread_id.clone();
    let bg_chain_root_id = chain_root_id.clone();
    let bg_resolved = params.resolved.clone();
    let bg_prepared_plan = prepared_plan;
    let bg_stdout_shape = protocol.descriptor.stdout.shape;
    // Per-request engine selected from the sealed project authority.
    let bg_engine = engine;
    let bg_secret_env = recovered_secret_env;
    let bg_protocol_env_bindings = protocol_env_bindings;
    let bg_acting_principal = params.acting_principal.clone();
    let bg_pre_tree_hash = pre_tree_hash;
    let bg_pre_policy_hash = pre_policy_hash;
    let bg_resume_snapshot_hash = resume_snapshot_hash;
    let bg_tree_publication = tree_publication;
    let bg_project_path = Some(params.provenance.original_project_path().to_path_buf());
    let bg_skip_resume_snapshot_pin = params.provenance.is_borrowed_child();
    let bg_terminal_publication = params
        .provenance
        .project_authority()
        .terminal_publication()
        .cloned();
    let bg_state_root = params
        .provenance
        .state_root_override()
        .map(std::path::Path::to_path_buf);
    let bg_runtime_state_dir = state.config.app_root.clone();
    let bg_isolation_workspace =
        process_isolation_workspace(process_project_class(&params.provenance), &effective_path);
    // Spawned through the state-task tracker so shutdown joins it. A spawn
    // refused after close drops the future and with it `resume_claim`, which
    // releases the launch claim, so the thread is recovered at the next start.
    if state
        .state_tasks
        .spawn(dispatch_detached_bg_task(
            bg_state,
            bg_thread_id,
            bg_chain_root_id,
            bg_resolved,
            bg_prepared_plan,
            bg_engine,
            bg_secret_env,
            bg_protocol_env_bindings,
            bg_stdout_shape,
            bg_acting_principal,
            bg_pre_tree_hash,
            bg_pre_policy_hash,
            bg_resume_snapshot_hash,
            bg_tree_publication,
            bg_project_path,
            bg_project_authority,
            bg_candidate_operation_authority,
            bg_state_root,
            bg_isolation_workspace,
            bg_isolation_project_authority,
            bg_isolation_immutable_project,
            bg_isolation_live_access_authority,
            bg_bundle_state_home,
            isolation_daemon_socket_path,
            bg_temp_dir,
            bg_process_input_dir,
            bg_skip_resume_snapshot_pin,
            bg_terminal_publication,
            bg_external_realizations,
            bg_source_closure,
            bg_runtime_state_dir,
            None,
            dispatch_kind,
            Some(prior_status),
            bg_cb_token,
            bg_tat_token,
            Some(resume_claim),
            false,
        ))
        .is_err()
    {
        return Ok(RecoveryLaunchOutcome::Skipped("admission_closed"));
    }

    Ok(RecoveryLaunchOutcome::Enqueued)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_app::launch_metadata::OriginalPushedHeadRef;
    use ryeos_engine::contracts::{EffectivePrincipal, ExecutionHints, Principal};

    #[test]
    fn a_recorded_dispatch_to_a_callee_declaring_writes_beyond_its_result_is_refused() {
        use ryeos_state::objects::{
            EnvironmentAuthority, ExecutionProjectAuthority, PinnedProjectRealization,
            PinnedTerminalPublication,
        };
        let pinned = |realization| {
            ExecutionProjectAuthority::pinned(
                "test-project".to_owned(),
                Some(PathBuf::from("/tmp/test-project")),
                "a".repeat(64),
                realization,
                EnvironmentAuthority::None,
                Vec::new(),
            )
            .unwrap()
        };
        let read_only = pinned(PinnedProjectRealization::ReadOnly);
        let execute = vec!["ryeos.execute.tool.test/audit".to_owned()];

        // A callee whose result is its entire effect is admitted.
        refuse_callee_writes_beyond_result("tool:test/audit", &read_only, &execute).unwrap();
        refuse_callee_writes_beyond_result(
            "tool:test/audit",
            &pinned(PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::Discard,
            }),
            &execute,
        )
        .unwrap();
        refuse_callee_writes_beyond_result(
            "tool:test/audit",
            &ExecutionProjectAuthority::PROJECTLESS,
            &execute,
        )
        .unwrap();

        // A callee that retains workspace outputs declares a write beyond its
        // result on the direct path.
        let bounds = ryeos_state::external_content::products::ProductBounds {
            maximum_entries: 8,
            maximum_depth: 4,
            maximum_file_bytes: 1_024,
            maximum_total_bytes: 4_096,
        };
        let mut partition = ryeos_state::objects::WorkspaceOutputPartition {
            schema: ryeos_state::objects::WORKSPACE_OUTPUT_PARTITION_SCHEMA.to_owned(),
            recipe_binding: "product_recipe".to_owned(),
            recipe_ref: "config:test/products".to_owned(),
            recipe_raw_content_digest: "1".repeat(64),
            declarations_hash: "2".repeat(64),
            project_snapshot_policy_hash: "3".repeat(64),
            roots: vec![ryeos_state::objects::WorkspaceOutputRoot {
                name: "runtime".to_owned(),
                path: "products/runtime".to_owned(),
                storage: ryeos_state::external_content::products::ProductStorage::LargeContent,
                declared_bounds: bounds.clone(),
                effective_bounds: bounds,
                effective_blob_file_bytes: 32 * 1024 * 1024,
                effective_manifest_bytes: 1024 * 1024,
            }],
            products: Vec::new(),
            partition_identity: String::new(),
            capture_policy_digest: "4".repeat(64),
        };
        partition.partition_identity = partition.derived_partition_identity().unwrap();
        let output_bearing = pinned(PinnedProjectRealization::Cow {
            terminal_publication: PinnedTerminalPublication::RetainResult,
        })
        .condition_initial_workspace_outputs(partition)
        .unwrap();
        assert!(output_bearing.workspace_outputs().is_some());

        for (authority, caps, expected) in [
            (output_bearing, execute.clone(), "workspace outputs"),
            (
                pinned(PinnedProjectRealization::Cow {
                    terminal_publication: PinnedTerminalPublication::AdvanceHead {
                        head_ref: "main".to_owned(),
                        expected_hash: "b".repeat(64),
                    },
                }),
                execute.clone(),
                "new head",
            ),
            (
                read_only.clone(),
                vec![ryeos_engine::execution_contract::LIVE_PROJECT_WRITE_CAPABILITY.to_owned()],
                "live project writes",
            ),
        ] {
            let error = refuse_callee_writes_beyond_result("tool:test/audit", &authority, &caps)
                .expect_err("a callee writing beyond its result must be refused");
            let message = error.to_string();
            assert!(
                message.starts_with(DURABLE_NODE_CALLEE_WRITES_BEYOND_RESULT),
                "{message}"
            );
            assert!(
                message.contains("a recorded node's result must be its entire effect"),
                "{message}"
            );
            assert!(message.contains(expected), "{message}");
            assert!(message.contains("`tool:test/audit`"), "{message}");
        }
    }

    /// The managed durable path retains declared products as its whole effect,
    /// so it admits them, but a head advance or a live-project write is still a
    /// write beyond the result and is refused with the same code.
    #[test]
    fn a_managed_durable_callee_may_not_advance_the_head_or_write_the_live_project() {
        use ryeos_state::objects::{
            EnvironmentAuthority, ExecutionProjectAuthority, PinnedProjectRealization,
            PinnedTerminalPublication,
        };
        let pinned = |terminal_publication| {
            ExecutionProjectAuthority::pinned(
                "test-project".to_owned(),
                Some(PathBuf::from("/tmp/test-project")),
                "a".repeat(64),
                PinnedProjectRealization::Cow {
                    terminal_publication,
                },
                EnvironmentAuthority::None,
                Vec::new(),
            )
            .unwrap()
        };
        let execute = vec!["ryeos.execute.tool.test/audit".to_owned()];
        refuse_declared_writes(
            "tool:test/audit",
            &pinned(PinnedTerminalPublication::RetainResult),
            &execute,
            true,
        )
        .unwrap();
        let advance = refuse_declared_writes(
            "tool:test/audit",
            &pinned(PinnedTerminalPublication::AdvanceHead {
                head_ref: "main".to_owned(),
                expected_hash: "b".repeat(64),
            }),
            &execute,
            true,
        )
        .expect_err("a managed callee advancing the head is refused");
        assert!(
            advance
                .to_string()
                .starts_with(DURABLE_NODE_CALLEE_WRITES_BEYOND_RESULT),
            "{advance}"
        );
        assert!(advance.to_string().contains("new head"), "{advance}");
        let live = refuse_declared_writes(
            "tool:test/audit",
            &pinned(PinnedTerminalPublication::RetainResult),
            &[ryeos_engine::execution_contract::LIVE_PROJECT_WRITE_CAPABILITY.to_owned()],
            true,
        )
        .expect_err("a managed callee with live-project write authority is refused");
        assert!(
            live.to_string()
                .starts_with(DURABLE_NODE_CALLEE_WRITES_BEYOND_RESULT),
            "{live}"
        );
        assert!(live.to_string().contains("live project writes"), "{live}");
    }

    fn timed_out_completion() -> ExecutionCompletion {
        ExecutionCompletion {
            launch_failure_diagnostic: None,
            status: ryeos_engine::contracts::ThreadTerminalStatus::Killed,
            outcome_code: Some("timeout".to_owned()),
            result: None,
            error: Some(json!({"message": "subprocess timed out", "stderr": "partial"})),
            artifacts: Vec::new(),
            final_cost: None,
            continuation_request: None,
            metadata: None,
        }
    }

    #[test]
    fn a_tool_cut_by_the_deadline_bound_is_recorded_interrupted_with_an_unknown_outcome() {
        let mut completion = timed_out_completion();
        record_deadline_cut(&mut completion, true);
        assert_eq!(
            completion.outcome_code.as_deref(),
            Some("tool_interrupted_at_deadline")
        );
        let error = completion.error.expect("error");
        assert_eq!(error["outcome"], "unknown");
        assert_eq!(error["retryable"], false);
        assert_eq!(error["stderr"], "partial");
        assert!(
            error["message"]
                .as_str()
                .is_some_and(|message| message.contains("side effects may have partially happened"))
        );
    }

    #[test]
    fn a_tool_stopped_while_its_snapshot_write_runs_says_where_the_outcome_will_be() {
        let mut stopped = timed_out_completion();
        record_snapshot_in_progress(&mut stopped, true);
        let error = stopped.error.expect("error");
        assert_eq!(
            error["snapshot_in_progress"]["code"],
            "snapshot_in_progress"
        );
        assert_eq!(error["stderr"], "partial");
        // An error that is not an object is kept under `message`, not dropped.
        let mut text = timed_out_completion();
        text.error = Some(serde_json::json!("plain text"));
        record_snapshot_in_progress(&mut text, true);
        let error = text.error.expect("error");
        assert_eq!(error["message"], "plain text");
        assert_eq!(
            error["snapshot_in_progress"]["code"],
            "snapshot_in_progress"
        );
        // No write running, or a tool that ended on its own, is left alone.
        let mut idle = timed_out_completion();
        record_snapshot_in_progress(&mut idle, false);
        assert!(idle.error.unwrap().get("snapshot_in_progress").is_none());
        let mut exited = timed_out_completion();
        exited.outcome_code = Some("exit:0".to_owned());
        record_snapshot_in_progress(&mut exited, true);
        assert!(exited.error.unwrap().get("snapshot_in_progress").is_none());
    }

    #[test]
    fn a_tools_own_timeout_stays_its_own_timeout() {
        let mut own = timed_out_completion();
        record_deadline_cut(&mut own, false);
        assert_eq!(own.outcome_code.as_deref(), Some("timeout"));
        // A tool that ended some other way is never rewritten as a cut.
        let mut exited = timed_out_completion();
        exited.outcome_code = Some("exit:0".to_owned());
        record_deadline_cut(&mut exited, true);
        assert_eq!(exited.outcome_code.as_deref(), Some("exit:0"));
    }

    #[test]
    fn a_recovered_tool_is_judged_on_this_nodes_report_before_it_is_spawned_again() {
        use lillux::process_control::{HOST_PROVIDER, HostCapabilities, ProofSource};
        use ryeos_app::node_requirement_admission::{
            NodeCapabilityReportReader, NodeRequirementRefused,
        };
        let requires = json!({
            "node": [{"name": "persistence:durable_state", "accept": ["measured", "trusted"]}],
        });
        let node = |read: fn() -> Result<HostCapabilities>| {
            let extensions = ryeos_app::extension_state::ExtensionState::new();
            extensions.insert(Arc::new(NodeCapabilityReportReader::new(read)));
            extensions
        };
        let proving = node(|| {
            let mut view = HostCapabilities::default();
            view.provide(
                "persistence:durable_state",
                ProofSource::Measured,
                HOST_PROVIDER,
                "fixture",
            );
            Ok(view)
        });
        assert!(matches!(
            admit_recovered_tool_node_requirements(
                &proving,
                "T-recovered-proven",
                "tool:fixture/durable",
                Some(&requires),
            ),
            RecoveredToolAdmission::Admitted
        ));
        // A node that no longer proves the guarantee refuses the re-spawn,
        // plainly, naming the unmet entry.
        let lacking = node(|| Ok(HostCapabilities::default()));
        let RecoveredToolAdmission::Refused(error) = admit_recovered_tool_node_requirements(
            &lacking,
            "T-recovered-lacking",
            "tool:fixture/durable",
            Some(&requires),
        ) else {
            panic!("a node without the guarantee admitted the recovered tool");
        };
        let text = &error
            .downcast_ref::<NodeRequirementRefused>()
            .unwrap()
            .message;
        assert!(
            text.contains("requires.node persistence:durable_state"),
            "{text}"
        );
        // A `requires` block that is not a declaration is refused with the
        // item and the parse reason as structured details.
        let bad = json!({"node": "not a list"});
        let RecoveredToolAdmission::Refused(error) = admit_recovered_tool_node_requirements(
            &lacking,
            "T-recovered-bad",
            "tool:fixture/durable",
            Some(&bad),
        ) else {
            panic!("an invalid requires block was admitted");
        };
        let refused = error.downcast_ref::<NodeRequirementRefused>().unwrap();
        assert_eq!(
            refused.code.as_str(),
            "node_requirement_declaration_invalid"
        );
        let details = refused.details().unwrap();
        assert_eq!(details["item"], "tool:fixture/durable");
        assert_eq!(
            details["reason"].as_str().unwrap(),
            ryeos_bundle::runtime_authority::parse_runtime_requires_block(&bad)
                .unwrap_err()
                .to_string()
        );
        assert_eq!(details.as_object().unwrap().len(), 2);
        // The thread's failure record copies the code and the details.
        let record = node_requirement_failure_record(&error);
        assert_eq!(record["code"], "node_requirement_declaration_invalid");
        assert_eq!(record["details"], details);
        // A report that does not stand is a refusal too.
        let stale = node(|| anyhow::bail!("the recorded node capability report is stale"));
        assert!(matches!(
            admit_recovered_tool_node_requirements(
                &stale,
                "T-recovered-stale",
                "tool:fixture/durable",
                Some(&requires),
            ),
            RecoveredToolAdmission::Refused(_)
        ));
        // A report that cannot be read just now defers the row.
        let unreadable = node(|| {
            Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "state directory busy").into())
        });
        assert!(matches!(
            admit_recovered_tool_node_requirements(
                &unreadable,
                "T-recovered-unreadable",
                "tool:fixture/durable",
                Some(&requires),
            ),
            RecoveredToolAdmission::Deferred(_)
        ));
        // A tool that declares nothing is admitted without any report.
        assert!(matches!(
            admit_recovered_tool_node_requirements(
                &ryeos_app::extension_state::ExtensionState::new(),
                "T-recovered-plain",
                "tool:fixture/plain",
                None,
            ),
            RecoveredToolAdmission::Admitted
        ));
    }

    #[test]
    fn fresh_root_without_exact_admission_is_refused() {
        let error = require_fresh_root_admission::<()>(None).unwrap_err();
        assert!(error.to_string().contains("no exact admitted root"));
        assert!(require_fresh_root_admission(Some(&())).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recovery_carries_the_sealed_workspace_input_or_refuses_a_root_that_cannot() {
        let (temp, _store_owner, state) =
            crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture(
            );
        let path = temp.path().to_path_buf();
        let authority = ryeos_app::execution_policy::resolve_offline_local_live_project_authority(
            &path,
            state.isolation.as_ref(),
            ryeos_engine::execution_contract::LiveIntent::Default,
        )
        .unwrap();
        let provenance = ExecutionProvenance::root_live_fs(
            ryeos_app::live_project_path::AdmittedLiveProject::for_test(&path.clone()).unwrap(),
            state.engine.clone(),
            authority,
        )
        .unwrap();
        let mut resume = resume_record(ProjectContext::LocalPath { path }, None);
        // A context that sealed no input rebuilds exactly the root it was given.
        let unchanged = reattach_resumed_workspace_input(provenance.clone(), &resume).unwrap();
        assert_eq!(unchanged.immutable_workspace_input_generation(), None);
        // A context that sealed an input never runs without it: a live root
        // cannot carry one, so recovery refuses rather than drop the data.
        resume.workspace_input = Some(ryeos_state::objects::WorkspaceGenerationPair {
            snapshot_hash: "c".repeat(64),
            output_capture_hash: None,
        });
        assert!(reattach_resumed_workspace_input(provenance, &resume).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn partial_credential_mint_unwind_revokes_exact_pair_and_preserves_error() {
        let (temp, _store_owner, state) =
            crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture(
            );
        let path = temp.path().to_path_buf();
        let authority = ryeos_app::execution_policy::resolve_offline_local_live_project_authority(
            &path,
            state.isolation.as_ref(),
            ryeos_engine::execution_contract::LiveIntent::Default,
        )
        .unwrap();
        let provenance = ExecutionProvenance::root_live_fs(
            ryeos_app::live_project_path::AdmittedLiveProject::for_test(&path.clone()).unwrap(),
            state.engine.clone(),
            authority,
        )
        .unwrap();
        let callback = state.callback_tokens.generate(
            "T-mint-control",
            path,
            lillux::time::Duration::from_secs(60),
            vec![],
            provenance,
            "0".repeat(64),
        );
        let tat = state
            .thread_auth
            .mint(
                "T-mint-control",
                "fp:control".into(),
                vec![],
                None,
                "site:control",
                "site:control",
                lillux::time::Duration::from_secs(60),
            )
            .unwrap();
        let other = state
            .thread_auth
            .mint(
                "T-other-control",
                "fp:control".into(),
                vec![],
                None,
                "site:control",
                "site:control",
                lillux::time::Duration::from_secs(60),
            )
            .unwrap();
        let failure: Result<()> = (|| {
            let _guard = ProtocolCredentialMintGuard {
                state: &state,
                callback: Some(callback.token.clone()),
                thread_auth: Some(tat.token.clone()),
            };
            bail!("initiating context failure")
        })();
        assert_eq!(
            failure.unwrap_err().to_string(),
            "initiating context failure"
        );
        assert!(
            state
                .callback_tokens
                .validate_token_and_thread(&callback.token, "T-mint-control")
                .is_err()
        );
        assert!(
            state
                .thread_auth
                .validate(&tat.token, "T-mint-control")
                .is_err()
        );
        assert!(
            state
                .thread_auth
                .validate(&other.token, "T-other-control")
                .is_ok()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn callback_only_mint_failure_cannot_leave_first_credential_live() {
        let (temp, _store_owner, state) =
            crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture(
            );
        let path = temp.path().to_path_buf();
        let authority = ryeos_app::execution_policy::resolve_offline_local_live_project_authority(
            &path,
            state.isolation.as_ref(),
            ryeos_engine::execution_contract::LiveIntent::Default,
        )
        .unwrap();
        let provenance = ExecutionProvenance::root_live_fs(
            ryeos_app::live_project_path::AdmittedLiveProject::for_test(&path.clone()).unwrap(),
            state.engine.clone(),
            authority,
        )
        .unwrap();
        let callback = state.callback_tokens.generate(
            "T-first-mint",
            path,
            lillux::time::Duration::from_secs(60),
            vec![],
            provenance,
            "0".repeat(64),
        );
        {
            let _guard = ProtocolCredentialMintGuard {
                state: &state,
                callback: Some(callback.token.clone()),
                thread_auth: None,
            };
        }
        assert!(
            state
                .callback_tokens
                .validate_token_and_thread(&callback.token, "T-first-mint")
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detached_unsettled_failure_requests_kill_and_preserves_workspace() {
        let (_temp, _store_owner, state) =
            crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture(
            );
        let store = &state.state_store;
        let child = "T-runtime-child";
        let claim = store.get_launch_claim(child).unwrap().unwrap();
        let workspace_root = tempfile::tempdir().unwrap();
        let workspace_path = workspace_root.path().join("execution");
        std::fs::create_dir(&workspace_path).unwrap();
        let workspace = Arc::new(TempDirGuard::new(workspace_path.clone()));
        let failure = LaunchFailure {
            error: anyhow::anyhow!("release cleanup is unproved"),
            stage: LaunchStage::Release,
            disposition: super::super::process_attachment::PhysicalDisposition::UnsettledCleanup(
                super::super::process_attachment::UnsettledLaunchCleanup::for_test(
                    LaunchOwnerCoordinate::thread(child, &claim.claimed_by),
                ),
            ),
        };
        let mapped = settle_direct_launch_failure(
            &state,
            child,
            &claim.claimed_by,
            "launch_release_after_attachment_failed",
            failure,
        );
        report_detached_launch_failure(&state, child, mapped, Some(workspace));
        // The durable Kill tombstone is the runtime row's stop intent, which
        // live reconcile reads to kill the exact group.
        let runtime = state.threads.get_thread(child).unwrap().unwrap().runtime;
        assert_eq!(
            runtime.stop_intent,
            Some(StopIntent::Kill),
            "no durable Kill tombstone"
        );
        assert!(
            runtime.stop_requested_at_ms.is_some(),
            "no durable Kill tombstone"
        );
        assert!(!is_terminal_status(
            &store.get_thread(child).unwrap().unwrap().status
        ));
        assert!(
            workspace_path.exists(),
            "workspace removed before reconcile killed the process"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unsettled_direct_launch_cleanup_never_finalizes_or_disarms() {
        let (_temp, _store_owner, state) =
            crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture(
            );
        let store = &state.state_store;
        let child = "T-runtime-child";
        let claim = store.get_launch_claim(child).unwrap().unwrap();
        let before = store.get_thread(child).unwrap().unwrap().status;
        let failure = LaunchFailure {
            error: anyhow::anyhow!("release cleanup is unproved"),
            stage: LaunchStage::Release,
            disposition: super::super::process_attachment::PhysicalDisposition::UnsettledCleanup(
                super::super::process_attachment::UnsettledLaunchCleanup::for_test(
                    LaunchOwnerCoordinate::thread(child, &claim.claimed_by),
                ),
            ),
        };
        let mapped = settle_direct_launch_failure(
            &state,
            child,
            &claim.claimed_by,
            "launch_release_after_attachment_failed",
            failure,
        );
        let DirectLaunchFailure::Unsettled(error) = mapped else {
            panic!("unproved cleanup must not reach terminal settlement");
        };
        assert!(super::super::process_attachment::is_unsettled_launch_cleanup(&error));
        let after = store.get_thread(child).unwrap().unwrap().status;
        assert_eq!(after, before);
        assert!(!is_terminal_status(&after));

        let mut guard = ExecutionGuard::new(state.clone());
        guard.track_thread(child);
        guard.track_launch_owner(claim.claimed_by.clone());
        let returned = wait_launch_failure(&mut guard, DirectLaunchFailure::Unsettled(error));
        assert!(super::super::process_attachment::is_unsettled_launch_cleanup(&returned));
        assert!(
            !guard.thread_finalized,
            "unsettled cleanup must leave the owner armed"
        );
        assert!(!is_terminal_status(
            &store.get_thread(child).unwrap().unwrap().status
        ));
        // The armed guard's owner-drop stop is the settlement path; detach it
        // here so this control observes only the mapping.
        guard.thread_id = None;
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_precontact_failure_settles_only_current_child_membership() {
        let (_temp, _store_owner, state) =
            crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture(
            );
        let store = &state.state_store;
        let child = "T-runtime-child";
        let claim = store.get_launch_claim(child).unwrap().unwrap();
        let parent = store.thread_workspace_binding("T-runtime-parent").unwrap();
        let sibling = store.thread_workspace_binding("T-runtime-sibling").unwrap();
        let mut guard = ExecutionGuard::new(state.clone());
        guard.track_thread(child);
        guard.track_launch_owner(claim.claimed_by.clone());
        let error = guard.fail_before_spawn(anyhow::anyhow!("invalid preparation"));
        assert!(error.to_string().contains("invalid preparation"));
        assert!(guard.thread_finalized);
        assert!(is_terminal_status(
            &store.get_thread(child).unwrap().unwrap().status
        ));
        assert!(store.thread_workspace_binding(child).unwrap().is_none());
        assert!(store.is_launch_owner_active(&claim.claimed_by));
        assert_eq!(
            store.thread_workspace_binding("T-runtime-parent").unwrap(),
            parent
        );
        assert_eq!(
            store.thread_workspace_binding("T-runtime-sibling").unwrap(),
            sibling
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_terminal_failure_without_contact_proof_retains_membership() {
        let (_temp, _store_owner, state) =
            crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture(
            );
        let store = &state.state_store;
        let child = "T-runtime-child";
        let claim = store.get_launch_claim(child).unwrap().unwrap();
        let binding = store.thread_workspace_binding(child).unwrap();
        let sibling_owner = store
            .get_launch_claim("T-runtime-sibling")
            .unwrap()
            .unwrap();
        assert!(
            fail_settled_unattached_thread(
                &state,
                child,
                "invalid_owner",
                &sibling_owner.claimed_by
            )
            .is_err()
        );
        assert_eq!(store.thread_workspace_binding(child).unwrap(), binding);
        // The ordinary failure path is also used after task panic and unknown
        // contact. Terminalization alone never retires the borrow.
        let mut guard = ExecutionGuard::new(state.clone());
        guard.track_thread(child);
        guard.track_launch_owner(claim.claimed_by.clone());
        guard.fail_thread("task_panic");
        guard.cleanup();
        assert_eq!(store.thread_workspace_binding(child).unwrap(), binding);
        store
            .release_active_thread_launch_claim(child, &claim.claim_id, &claim.claimed_by)
            .unwrap();
        assert!(
            store
                .settle_thread_workspace_owned(child, binding.as_ref().unwrap())
                .is_err()
        );
        // Quarantine belongs to the workspace owner, not an individual
        // borrower. Its abandoned view must retain the unresolved child.
        let parent = store.get_launch_claim("T-runtime-parent").unwrap().unwrap();
        store
            .release_active_thread_launch_claim(
                "T-runtime-parent",
                &parent.claim_id,
                &parent.claimed_by,
            )
            .unwrap();
        assert!(
            store
                .has_retained_workspace_quarantine("T-runtime-parent")
                .unwrap()
        );
    }

    fn retained_output_workspace(state: WorkspaceState) -> ryeos_app::runtime_db::WorkspaceRecord {
        ryeos_app::runtime_db::WorkspaceRecord {
            workspace_id: "workspace-test".into(),
            thread_id: Some("T-test".into()),
            launch_owner: Some("previous-owner".into()),
            backend_id: Some("native".into()),
            backend_version: Some("1".into()),
            pinned_root_identities: Some("retained-root-proof".into()),
            mount_identity: Some("previous-view".into()),
            base_snapshot: "a".repeat(64),
            workspace_output_partition_identity: Some("b".repeat(64)),
            base_output_capture_hash: Some("c".repeat(64)),
            frozen_snapshot_hash: (state == WorkspaceState::Freezing).then(|| "d".repeat(64)),
            frozen_output_capture_hash: (state == WorkspaceState::Freezing).then(|| "e".repeat(64)),
            root_path: "/private/workspace-test".into(),
            state,
            process_identity: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        }
    }

    #[test]
    fn cold_workspace_reconstruction_preserves_ready_active_and_frozen_contents() {
        for state in [
            WorkspaceState::Ready,
            WorkspaceState::Active,
            WorkspaceState::Freezing,
        ] {
            let previous = retained_output_workspace(state);
            let mut constructing = previous.clone();
            constructing.state = WorkspaceState::Constructing;
            constructing.launch_owner = Some("recovery-owner".into());
            constructing.mount_identity = None;
            let input = WorkspaceConstructionInput::RetainedBacking(&previous);
            // The exact recovery branch must skip baseline content verification
            // and restoration regardless of whether writes are present. It is
            // selected by the admitted journal, never by disk appearance.
            assert!(
                input
                    .preserves_retained_contents(&constructing, "T-test")
                    .unwrap()
            );
            assert!(
                !WorkspaceConstructionInput::PristineSource
                    .preserves_retained_contents(&constructing, "T-test")
                    .unwrap()
            );
            let mut changed = constructing.clone();
            changed.base_output_capture_hash = Some("f".repeat(64));
            assert!(
                input
                    .preserves_retained_contents(&changed, "T-test")
                    .is_err()
            );
            changed = constructing.clone();
            changed.pinned_root_identities = Some("different-root".into());
            assert!(
                input
                    .preserves_retained_contents(&changed, "T-test")
                    .is_err()
            );
            assert!(
                input
                    .preserves_retained_contents(&constructing, "T-other")
                    .is_err()
            );
            if state == WorkspaceState::Freezing {
                changed = constructing.clone();
                changed.frozen_output_capture_hash = Some("f".repeat(64));
                assert!(
                    input
                        .preserves_retained_contents(&changed, "T-test")
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn retained_reconstruction_requires_a_previous_admitted_workspace_view() {
        let mut previous = retained_output_workspace(WorkspaceState::Constructing);
        let mut constructing = previous.clone();
        assert!(
            WorkspaceConstructionInput::RetainedBacking(&previous)
                .preserves_retained_contents(&constructing, "T-test")
                .is_err()
        );
        previous.state = WorkspaceState::Active;
        constructing.state = WorkspaceState::Constructing;
        previous.backend_id = None;
        assert!(
            WorkspaceConstructionInput::RetainedBacking(&previous)
                .preserves_retained_contents(&constructing, "T-test")
                .is_err()
        );
    }

    #[test]
    fn ready_workspace_requires_exact_output_coordinates_in_both_directions() {
        let partition = "a".repeat(64);
        let capture = "b".repeat(64);

        validate_retained_workspace_output_coordinates(
            WorkspaceState::Constructing,
            None,
            None,
            Some(&partition),
            Some(&capture),
        )
        .unwrap();
        validate_retained_workspace_output_coordinates(
            WorkspaceState::Ready,
            Some(&partition),
            Some(&capture),
            Some(&partition),
            Some(&capture),
        )
        .unwrap();
        assert!(
            validate_retained_workspace_output_coordinates(
                WorkspaceState::Ready,
                None,
                None,
                Some(&partition),
                Some(&capture),
            )
            .is_err()
        );
        assert!(
            validate_retained_workspace_output_coordinates(
                WorkspaceState::Ready,
                Some(&partition),
                Some(&capture),
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn terminal_workspace_close_requires_terminal_generation_coherence() {
        use ryeos_state::objects::PinnedTerminalPublication;

        assert_eq!(
            terminal_workspace_close_source(
                &PinnedTerminalPublication::Discard,
                WorkspaceState::Ready,
                None,
                None,
            )
            .unwrap(),
            WorkspaceState::Ready
        );
        assert_eq!(
            terminal_workspace_close_source(
                &PinnedTerminalPublication::Discard,
                WorkspaceState::Active,
                None,
                None,
            )
            .unwrap(),
            WorkspaceState::Active
        );
        assert_eq!(
            terminal_workspace_close_source(
                &PinnedTerminalPublication::Discard,
                WorkspaceState::Freezing,
                Some("ignored"),
                None,
            )
            .unwrap(),
            WorkspaceState::Freezing
        );

        let retained = PinnedTerminalPublication::RetainResult;
        assert!(
            terminal_workspace_close_source(&retained, WorkspaceState::Active, None, None,)
                .unwrap_err()
                .to_string()
                .contains("not frozen")
        );
        assert!(
            terminal_workspace_close_source(
                &retained,
                WorkspaceState::Freezing,
                Some("frozen"),
                Some("other"),
            )
            .unwrap_err()
            .to_string()
            .contains("disagrees")
        );
        assert_eq!(
            terminal_workspace_close_source(
                &retained,
                WorkspaceState::Freezing,
                Some("frozen"),
                Some("frozen"),
            )
            .unwrap(),
            WorkspaceState::Freezing
        );
    }

    #[test]
    fn restartable_node_policy_direct_execution_is_refused_before_metadata_birth() {
        let error = ensure_restart_eligible_artifact(
            ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
            "tool:test/node-policy",
            Some(&ryeos_state::objects::DirectExecutableIdentity::NodePolicy),
        )
        .unwrap_err();
        let eligibility = error
            .downcast_ref::<ExecutionNotRestartEligible>()
            .expect("typed restart eligibility refusal");
        assert_eq!(eligibility.item_ref, "tool:test/node-policy");
    }

    #[test]
    fn verified_and_request_scoped_direct_execution_remain_eligible() {
        let verified = ryeos_state::objects::DirectExecutableIdentity::CapturedContent {
            content_hash: "a".repeat(64),
        };
        ensure_restart_eligible_artifact(
            ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
            "tool:test/verified",
            Some(&verified),
        )
        .unwrap();
        ensure_restart_eligible_artifact(
            ryeos_state::objects::ExecutionLifecycleAuthority::REQUEST_SCOPED,
            "tool:test/node-policy",
            Some(&ryeos_state::objects::DirectExecutableIdentity::NodePolicy),
        )
        .unwrap();
    }

    pub(super) fn resume_record(
        project_context: ProjectContext,
        pushed: Option<OriginalPushedHeadRef>,
    ) -> ResumeContext {
        let stable_project_identity = match &project_context {
            ProjectContext::LocalPath { path } => Some(
                ryeos_app::launch_metadata::StableProjectIdentity::from_path(path, "site:test")
                    .unwrap(),
            ),
            _ => None,
        };
        let project_authority = match (&project_context, pushed.as_ref()) {
            (ProjectContext::None, None) => {
                ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS
            }
            (ProjectContext::LocalPath { path: root }, None) => {
                ryeos_state::objects::ExecutionProjectAuthority::live(
                    root.clone(),
                    format!("local:{}", root.display()),
                    ryeos_state::objects::LiveProjectAccess::ReadWrite,
                    ryeos_state::objects::LiveFilesystemConfinement::standard_fixed_parents(),
                    ryeos_state::objects::EnvironmentAuthority::None,
                    Vec::new(),
                )
                .unwrap()
            }
            (ProjectContext::LocalPath { path }, Some(pushed)) => {
                ryeos_state::objects::ExecutionProjectAuthority::pinned(
                    format!("local:{}", path.display()),
                    Some(path.clone()),
                    pushed.snapshot_hash.clone(),
                    ryeos_state::objects::PinnedProjectRealization::Cow {
                        terminal_publication:
                            ryeos_state::objects::PinnedTerminalPublication::Discard,
                    },
                    ryeos_state::objects::EnvironmentAuthority::None,
                    Vec::new(),
                )
                .unwrap()
            }
            (ProjectContext::SnapshotHash { hash }, None) => {
                ryeos_state::objects::ExecutionProjectAuthority::pinned(
                    format!("snapshot:{hash}"),
                    None,
                    hash.clone(),
                    ryeos_state::objects::PinnedProjectRealization::Cow {
                        terminal_publication:
                            ryeos_state::objects::PinnedTerminalPublication::Discard,
                    },
                    ryeos_state::objects::EnvironmentAuthority::None,
                    Vec::new(),
                )
                .unwrap()
            }
            (context, pushed) => panic!(
                "resume fixture requires an explicit authority for context {context:?} and pushed head {pushed:?}"
            ),
        };
        let live_root_identity = matches!(
            &project_authority,
            ryeos_state::objects::ExecutionProjectAuthority::LiveProject { .. }
        )
        .then(|| lillux::DirectoryIdentity {
            boot_id: None,
            dev: 1,
            ino: 1,
        });
        ResumeContext {
            kind: "graph".into(),
            item_ref: "graph:test/item".into(),
            ref_bindings: std::collections::BTreeMap::new(),
            product_selections: Vec::new(),
            launch_mode: "detached".into(),
            parameters: json!({}),
            project_context,
            project_authority,
            lifecycle_authority:
                ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
            stable_project_identity,
            local_overlay_root: None,
            original_snapshot_hash: None,
            original_pushed_head_ref: pushed,
            state_root: None,
            current_site_id: "site:test".into(),
            origin_site_id: "site:test".into(),
            requested_by: EffectivePrincipal::Local(Principal {
                fingerprint: "fp:test".into(),
                scopes: vec!["execute".into()],
            }),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            effective_caps: Vec::new(),
            parent_delegation_caps: None,
            thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            workspace_input: None,
            evaluator_origin_chain: None,
            executor_ref: None,
            runtime_ref: None,
            live_root_identity,
            confined_workspace: None,
        }
    }

    #[test]
    fn pushed_head_record_selects_pinned_rebuild_over_stale_checkout_path() {
        // Realistic pushed-head record shape: project_context is the
        // (ephemeral, long-gone) LocalPath checkout the spawn ran in,
        // and the pin identity lives in `original_pushed_head_ref`. The
        // pin must win — resolution must never target the stale path.
        let stale_checkout = tempfile::tempdir().unwrap();
        let stale_checkout_path = stale_checkout.path().to_path_buf();
        let snapshot_hash = "c".repeat(64);
        let resume = resume_record(
            ProjectContext::LocalPath {
                path: stale_checkout_path,
            },
            Some(OriginalPushedHeadRef {
                snapshot_hash: snapshot_hash.clone(),
                original_project_path: PathBuf::from("/laptop/proj"),
            }),
        );
        drop(stale_checkout);
        match decide_resume_provenance(&resume) {
            ResumeProvenanceDecision::PinnedPushedHead(pinned) => {
                assert_eq!(pinned.snapshot_hash, snapshot_hash);
                assert_eq!(pinned.original_project_path, PathBuf::from("/laptop/proj"));
            }
            other => panic!("expected PinnedPushedHead, got {other:?}"),
        }
    }

    #[test]
    fn live_localpath_record_selects_live_authority_without_snapshot_hints() {
        let project = tempfile::tempdir().unwrap();
        let project_path = project.path().to_path_buf();
        let resume = resume_record(
            ProjectContext::LocalPath {
                path: project_path.clone(),
            },
            None,
        );
        match decide_resume_provenance(&resume) {
            ResumeProvenanceDecision::LiveProject(path) => {
                assert_eq!(path, project_path);
            }
            other => panic!("expected LiveProject, got {other:?}"),
        }
    }

    #[test]
    fn pinned_localpath_record_selects_a_fresh_snapshot_checkout() {
        let project = tempfile::tempdir().unwrap();
        let project_path = project.path().to_path_buf();
        let mut resume = resume_record(
            ProjectContext::LocalPath {
                path: project_path.clone(),
            },
            None,
        );
        resume.project_authority = ryeos_state::objects::ExecutionProjectAuthority::pinned(
            format!("local:{}", project_path.display()),
            Some(project_path.clone()),
            "a".repeat(64),
            ryeos_state::objects::PinnedProjectRealization::Cow {
                terminal_publication: ryeos_state::objects::PinnedTerminalPublication::Discard,
            },
            ryeos_state::objects::EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        resume.original_snapshot_hash = Some("non_authoritative_hint_must_not_win".into());

        match decide_resume_provenance(&resume) {
            ResumeProvenanceDecision::PinnedLocalSnapshot {
                snapshot_hash,
                original_path,
            } => {
                assert_eq!(snapshot_hash, "a".repeat(64));
                assert_eq!(original_path, project_path);
            }
            other => panic!("expected PinnedLocalSnapshot, got {other:?}"),
        }
    }

    #[test]
    fn snapshot_scoped_record_without_pushed_ref_is_refused() {
        // No working tree + no pushed-head identity ⇒ the overlay cannot
        // be rebuilt; the decision must be a refusal, never a live-fs
        // fallback.
        let contexts = [
            ProjectContext::SnapshotHash {
                hash: "snap-xyz".into(),
            },
            ProjectContext::ProjectRef {
                principal: "fp:test".into(),
                ref_name: "head".into(),
            },
            ProjectContext::None,
        ];
        for pc in contexts {
            let mut resume = resume_record(ProjectContext::None, None);
            resume.project_context = pc.clone();
            resume.project_authority = ryeos_state::objects::ExecutionProjectAuthority::pinned(
                "snapshot:unattributed".to_string(),
                None,
                "b".repeat(64),
                ryeos_state::objects::PinnedProjectRealization::Cow {
                    terminal_publication: ryeos_state::objects::PinnedTerminalPublication::Discard,
                },
                ryeos_state::objects::EnvironmentAuthority::None,
                Vec::new(),
            )
            .unwrap();
            match decide_resume_provenance(&resume) {
                ResumeProvenanceDecision::MissingPushedHeadRef(_) => {}
                other => panic!("expected MissingPushedHeadRef for {pc:?}, got {other:?}"),
            }
        }
    }

    fn identity(boot: Option<&str>, dev: u64, ino: u64) -> lillux::DirectoryIdentity {
        lillux::DirectoryIdentity {
            boot_id: boot.map(str::to_owned),
            dev,
            ino,
        }
    }

    #[test]
    fn a_live_root_replaced_within_one_boot_is_refused_as_not_admitted() {
        let stored = identity(Some("boot-a"), 7, 100);
        assert_eq!(
            check_resumed_live_root_identity(&stored, &identity(Some("boot-a"), 7, 100)).unwrap(),
            ResumeRootIdentity::Checked
        );
        let refusal = check_resumed_live_root_identity(&stored, &identity(Some("boot-a"), 7, 101))
            .unwrap_err();
        assert!(
            refusal.to_string().starts_with(RESUME_PROJECT_NOT_ADMITTED),
            "{refusal}"
        );
    }

    #[test]
    fn a_live_root_identity_from_another_boot_or_without_a_boot_id_is_not_compared() {
        use lillux::DirectoryIdentityUnchecked::{BootIdUnavailable, DifferentBoot};
        let stored = identity(Some("boot-a"), 7, 100);
        // The numbers differ, and still nothing is refused: across boots they
        // prove nothing.
        assert_eq!(
            check_resumed_live_root_identity(&stored, &identity(Some("boot-b"), 8, 999)).unwrap(),
            ResumeRootIdentity::Unchecked(DifferentBoot)
        );
        assert_eq!(
            check_resumed_live_root_identity(&stored, &identity(None, 8, 999)).unwrap(),
            ResumeRootIdentity::Unchecked(BootIdUnavailable)
        );
        assert_eq!(
            check_resumed_live_root_identity(&identity(None, 7, 100), &identity(None, 7, 100))
                .unwrap(),
            ResumeRootIdentity::Unchecked(BootIdUnavailable)
        );
    }
}

#[cfg(test)]
mod member_recovery_tests {
    use super::*;

    /// A recovered job whose chain carries no owner stamp: the key holds the
    /// launched item's capability, and the recovery is still refused typed,
    /// never judged as owned by the key that acts.
    #[test]
    fn a_recovery_of_an_unstamped_thread_is_refused_typed() {
        use base64::Engine as _;
        let root = tempfile::tempdir().unwrap();
        let (_store, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let mut record =
            crate::augmentations::compose_context_positions::tests::augmentation_child_record(
                "T-unstamped",
            );
        let launched = ryeos_engine::canonical_ref::CanonicalRef::parse(&record.item_ref).unwrap();
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[73; 32]);
        let fingerprint = lillux::signature::compute_fingerprint(&key.public_key());
        std::fs::create_dir_all(&state.config.authorized_keys_dir).unwrap();
        ryeos_node_runtime::identity::create_authorized_key_toml(
            &state.config.authorized_keys_dir,
            &fingerprint,
            &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
            &ryeos_node_runtime::identity::GrantContent::for_tests(
                "recovering key",
                &[ryeos_runtime::authorizer::canonical_cap(
                    &launched.kind,
                    &launched.bare_id,
                    "execute",
                )],
            ),
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
            state.identity.signing_key(),
        )
        .unwrap();
        record.requested_by = Some(format!("fp:{fingerprint}"));
        // A chain born before stamping: its root names no owner.
        record.owner = None;
        ryeos_app::state_store::with_legacy_unstamped_roots(|| {
            state.state_store.create_thread_for_test(&record).unwrap()
        });
        let error = super::super::launch::admit_launch_gate(
            &state,
            &ryeos_app::launch_authority::LaunchInputs::for_launch(
                &state,
                record.requested_by.as_deref().unwrap(),
                None,
                Some(&launched),
                &[],
                &["T-unstamped"],
            ),
            &record.item_ref,
        )
        .map_err(direct_gate_error)
        .expect_err("an unstamped thread's recovery is refused");
        match error.downcast_ref::<crate::dispatch_error::DispatchError>() {
            Some(crate::dispatch_error::DispatchError::LaunchPolicyForbidden { code, .. }) => {
                assert_eq!(code, "thread_owner_missing")
            }
            _ => panic!("not a typed launch refusal: {error:#}"),
        }
    }

    /// A recovered job whose key's grant was revoked: the recovery claims
    /// its own row, the gate refuses the key the row records, and the row
    /// ends failed with the gate's code, with no scope reserved and no other
    /// row written.
    #[test]
    fn a_refused_recovery_ends_its_own_row_with_the_gate_code() {
        let root = tempfile::tempdir().unwrap();
        let (_store, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let member = ryeos_app::test_support_grants::register_granted_key(
            &state,
            72,
            &["ryeos.fetch.item.*".to_owned()],
        );
        let mut record =
            crate::augmentations::compose_context_positions::tests::augmentation_child_record(
                "T-recovered-member",
            );
        record.requested_by = Some(member.clone());
        state.state_store.create_thread_for_test(&record).unwrap();
        ryeos_app::test_support_grants::revoke_grant(&state, &member);

        let ThreadLaunchClaimOutcome::Claimed(claim) =
            ThreadLaunchClaim::acquire(&state, "T-recovered-member").unwrap()
        else {
            panic!("fixture row was already claimed");
        };
        let mut guard = ExecutionGuard::new(state.clone());
        guard.track_thread("T-recovered-member");
        let row = state
            .threads
            .get_thread("T-recovered-member")
            .unwrap()
            .unwrap();
        let launched = ryeos_engine::canonical_ref::CanonicalRef::parse(&row.item_ref).unwrap();
        let error = super::super::launch::admit_launch_gate(
            &state,
            &ryeos_app::launch_authority::LaunchInputs::for_launch(
                &state,
                row.requested_by.as_deref().unwrap(),
                None,
                Some(&launched),
                &[],
                &["T-recovered-member"],
            ),
            &row.item_ref,
        )
        .map_err(direct_gate_error)
        .expect_err("a revoked key's recovery is refused");
        assert_eq!(end_refused_recovery(&mut guard, &error), "grant_revoked");
        drop(guard);
        drop(claim);

        let ended = state
            .state_store
            .get_thread("T-recovered-member")
            .unwrap()
            .unwrap();
        assert_eq!(ended.status, "failed");
        assert!(
            state
                .state_store
                .list_thread_children("T-recovered-member")
                .unwrap()
                .is_empty()
        );
        assert_eq!(state.state_store.list_threads(10).unwrap().len(), 1);
        assert!(
            state
                .state_store
                .thread_process_scope_reservations()
                .unwrap()
                .is_empty()
        );
    }
}

/// Birth a direct tool run as a chain root. A run that has a parent is
/// admitted under it: its row, its link and the parent's lineage event are
/// written in one step, so a parent that cannot admit a child leaves no row
/// and no link, and the run is refused. Returns the born thread and a stop the
/// child inherited from its parent, when it did.
fn birth_direct_root(
    state: &AppState,
    thread_id: &str,
    parent_thread_id: Option<&str>,
    hook_owned: bool,
    request: &ryeos_app::thread_lifecycle::ResolvedExecutionRequest,
    project_authority: ryeos_state::objects::ExecutionProjectAuthority,
    initial_events: Vec<ryeos_app::state_store::NewEventRecord>,
    launch_metadata: &ryeos_app::launch_metadata::RuntimeLaunchMetadata,
) -> Result<(
    ryeos_app::state_store::ThreadDetail,
    Option<ryeos_app::state_store::StopIntent>,
)> {
    let Some(parent_thread_id) = parent_thread_id else {
        let created = state
            .threads
            .create_root_thread_with_events_and_launch_metadata(
                thread_id,
                request,
                project_authority,
                initial_events,
                Some(launch_metadata),
            )?;
        return Ok((created, None));
    };
    let birth = ryeos_app::thread_lifecycle::ManagedChildBirth {
        request,
        project_authority,
        initial_events,
        launch_metadata: Some(launch_metadata),
    };
    // A child the parent's callback reserved is born with its link and the
    // parent's lineage event in one step. A hook's own dispatch, declared by
    // its callback, is born with its link and no event. Any other child of a
    // parent is refused: it has no caller to author the event.
    let admitted = if hook_owned {
        state
            .threads
            .admit_hook_child(parent_thread_id, thread_id, birth, false)
    } else {
        state.threads.admit_dispatch_child(thread_id, birth, false)
    }
    .inspect_err(|error| {
        crate::dispatch::settle_child_after_failed_admission(state, thread_id, error)
    })?
    .ok_or_else(|| {
        anyhow::anyhow!("parent {parent_thread_id} could not admit a child before tool launch")
    })?;
    let created = state
        .threads
        .get_thread(thread_id)?
        .ok_or_else(|| anyhow::anyhow!("admitted child {thread_id} is missing after its birth"))?;
    Ok((created, admitted.inherited_stop))
}

#[cfg(test)]
mod recording_depth_recovery_tests {
    use super::*;

    const PROTOCOL_REF: &str = "protocol:ryeos/core/depth_fixture";

    fn depth_body(depth: &str) -> String {
        format!(
            "kind: protocol\nname: depth_fixture\ncategory: ryeos/core\nabi_version: v1\n\
stdin: {{ shape: opaque }}\nstdout: {{ shape: opaque_bytes, mode: terminal }}\n\
env_injections: []\ncapabilities:\n  allows_pushed_head: false\n  allows_target_site: false\n  \
allows_detached: false\nlifecycle: {{ mode: managed }}\ncallback_channel: none\n\
recording_depth: {depth}\n"
        )
    }

    /// A direct-item capsule whose retained protocol document is signed by
    /// `key` and requires `required`, retaining `depths` as the executor's
    /// declarations. Only the fields recovery reads for the protocol are real.
    fn direct_capsule(
        key: &lillux::crypto::Ed25519SigningKey,
        required: &str,
        depths: &[(&str, &str)],
    ) -> ryeos_state::objects::AdmittedLaunchCapsule {
        use ryeos_state::objects::{
            AdmittedDirectCommandClosure, AdmittedExecutionClosure, AdmittedLaunchArtifactIdentity,
            DirectExecutableIdentity, DirectRootSourceIdentity, DirectRuntimeIdentity,
            DirectRuntimeSourceSpace,
        };
        let body = depth_body(required);
        let document = lillux::signature::sign_content(&body, key, "#", None);
        let fingerprint = lillux::signature::compute_fingerprint(&key.public_key());
        ryeos_state::objects::AdmittedLaunchCapsule {
            schema: ryeos_state::objects::ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION,
            kind: "admitted_launch_capsule".to_owned(),
            exact_program: json!({}),
            exact_program_hash: "a".repeat(64),
            sealed_invocation: json!({}),
            project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            lifecycle_authority:
                ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
            launch_driver: ryeos_state::objects::ExecutionLaunchDriver::DirectItemExecutor,
            artifact_identity: AdmittedLaunchArtifactIdentity::DirectItemExecutor {
                executor_ref: "tool:test/executor".to_owned(),
                root_subject_source_content_digest: "b".repeat(64),
                root_subject_signer_fingerprint: None,
                root_subject_source_identity: DirectRootSourceIdentity::Project,
                protocol_ref: PROTOCOL_REF.to_owned(),
                protocol_content_hash: lillux::signature::content_hash(&body),
                protocol_signer_fingerprint: fingerprint.clone(),
                execution_plan_hash: "c".repeat(64),
                executable_identity: DirectExecutableIdentity::NodePolicy,
                runtime_identity: DirectRuntimeIdentity {
                    runtime_ref: "tool:test/runtime".to_owned(),
                    runtime_source_space: DirectRuntimeSourceSpace::Project,
                    runtime_content_hash: "d".repeat(64),
                    runtime_signer_fingerprint: fingerprint,
                    runtime_bundle_manifest_hash: None,
                    runtime_bundle_signer_fingerprint: None,
                },
            },
            execution_closure: AdmittedExecutionClosure::DirectItemExecutor {
                execution_plan: json!({}),
                protocol_descriptor_document: document,
                command: AdmittedDirectCommandClosure::NodePolicy,
                admitted_project_root: None,
                recording_depths: depths
                    .iter()
                    .map(
                        |(protocol, depth)| ryeos_state::objects::AdmittedRecordingDepth {
                            protocol: (*protocol).to_owned(),
                            depth: (*depth).to_owned(),
                        },
                    )
                    .collect(),
            },
            execution_realization_hash: "e".repeat(64),
            source_binding_hash: None,
            accounting_scope: None,
            thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            workspace_input: None,
            evaluator_origin_chain: None,
            effective_caps: Vec::new(),
            parent_delegation_caps: None,
            runtime_ref: "tool:test/runtime".to_owned(),
            executor_ref: "tool:test/executor".to_owned(),
        }
    }

    fn engine_trusting(
        state: &AppState,
        key: Option<&lillux::crypto::Ed25519SigningKey>,
    ) -> ryeos_engine::engine::Engine {
        let signers = key
            .map(|key| ryeos_engine::trust::TrustedSigner {
                fingerprint: lillux::signature::compute_fingerprint(&key.public_key()),
                verifying_key: key.public_key(),
                label: None,
            })
            .into_iter()
            .collect();
        (*state.engine)
            .clone()
            .with_node_trust_store(ryeos_engine::trust::TrustStore::from_signers(signers))
    }

    fn is_depth_refusal(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| {
            matches!(
                cause.downcast_ref::<crate::dispatch_error::DispatchError>(),
                Some(crate::dispatch_error::DispatchError::RecordingDepthUnavailable { .. })
            )
        })
    }

    /// A recovered direct item whose signed protocol requires a depth the
    /// retained executor declarations do not cover ends its own row with the
    /// typed code, before any process is attached; a covering declaration
    /// passes the same judgement; and the signer refusals still come first.
    #[test]
    fn a_recovered_direct_item_without_the_required_depth_ends_with_the_typed_code() {
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[91u8; 32]);
        let root = tempfile::tempdir().unwrap();
        let (_store, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let engine = engine_trusting(&state, Some(&key));

        let uncovered: [&[(&str, &str)]; 3] = [
            &[],
            &[("protocol:ryeos/core/other", "structured")],
            &[(PROTOCOL_REF, "captured")],
        ];
        for (index, depths) in uncovered.into_iter().enumerate() {
            let thread_id = format!("T-recovered-depth-{index}");
            state
                .state_store
                .create_thread_for_test(
                    &crate::augmentations::compose_context_positions::tests::augmentation_child_record(
                        &thread_id,
                    ),
                )
                .unwrap();
            let ThreadLaunchClaimOutcome::Claimed(claim) =
                ThreadLaunchClaim::acquire(&state, &thread_id).unwrap()
            else {
                panic!("fixture row was already claimed");
            };
            let owner = state
                .state_store
                .get_launch_claim(&thread_id)
                .unwrap()
                .unwrap()
                .claimed_by;
            let mut guard = ExecutionGuard::new(state.clone());
            guard.track_thread(&thread_id);
            guard.track_launch_owner(owner);

            let capsule = direct_capsule(&key, "structured", depths);
            let refused = recovered_direct_protocol(&engine, &capsule, "tool")
                .expect_err("an uncovered depth was admitted");
            assert!(is_depth_refusal(&refused), "{refused:#}");
            let error = fail_recovered_protocol_before_spawn(&mut guard, refused);
            assert!(is_depth_refusal(&error), "{error:#}");
            assert!(guard.thread_finalized);
            drop(guard);
            drop(claim);

            let ended = state.threads.get_thread(&thread_id).unwrap().unwrap();
            assert_eq!(ended.status, "failed");
            let terminal = state
                .threads
                .get_thread_terminal_authority(&thread_id)
                .unwrap()
                .unwrap();
            assert_eq!(
                terminal
                    .error
                    .as_ref()
                    .and_then(|error| error.get("code"))
                    .and_then(serde_json::Value::as_str),
                Some("recording_depth_unavailable")
            );
            // Nothing was attached or spawned for the refused row.
            assert!(
                state
                    .state_store
                    .thread_process_scope_reservations()
                    .unwrap()
                    .is_empty()
            );
        }

        // The covering declaration passes the depth judgement; whatever the
        // fixture then fails on is not the depth.
        let covered = direct_capsule(&key, "structured", &[(PROTOCOL_REF, "structured")]);
        if let Err(error) = recovered_direct_protocol(&engine, &covered, "tool") {
            assert!(!is_depth_refusal(&error), "{error:#}");
        }
        // Opaque needs no declaration at all.
        let opaque = direct_capsule(&key, "opaque", &[]);
        if let Err(error) = recovered_direct_protocol(&engine, &opaque, "tool") {
            assert!(!is_depth_refusal(&error), "{error:#}");
        }

        // The trust refusal precedes the depth judgement: an untrusted signer
        // on an uncovered capsule is not reported as a missing depth.
        let distrusting = engine_trusting(&state, None);
        let error = recovered_direct_protocol(
            &distrusting,
            &direct_capsule(&key, "structured", &[]),
            "tool",
        )
        .expect_err("an untrusted protocol signer was admitted");
        assert!(!is_depth_refusal(&error), "{error:#}");
        assert!(error.to_string().contains("no longer trusted"), "{error:#}");
    }

    /// A launcher refusal after the target pid, translated by the engine's
    /// real `translate_result`, reaches `finalize_completion` as
    /// `engine_error`/`spawn` with the diagnostic as the operator-side reason. The thread's stored terminal and its read carry the
    /// code and step only; the reason is only in the failure diagnostics.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_refusal_after_the_pid_finalizes_as_spawn_failure_with_the_reason_only_in_diagnostics() {
        use crate::augmentations::compose_context_positions::tests::{
            augmentation_child_record, lifecycle_test_state,
        };
        let (_temp, _store_owner, state) = lifecycle_test_state();
        let thread_id = "T-00000000-0000-4000-8000-000000000064";
        state
            .state_store
            .create_thread_for_test(&augmentation_child_record(thread_id))
            .unwrap();
        let ThreadLaunchClaimOutcome::Claimed(claim) =
            ThreadLaunchClaim::acquire(&state, thread_id).unwrap()
        else {
            panic!("fixture row was already claimed");
        };
        let owner = state
            .state_store
            .get_launch_claim(thread_id)
            .unwrap()
            .unwrap()
            .claimed_by;
        let diagnostic = r#"{"code":"launch_refused","message":"sandbox setup failed","details":{"stage":"after_target_pid"}}"#;
        // The real translation of a finished subprocess whose launcher
        // refused the launch after the target pid, with an exit status and
        // stderr that say nothing of it.
        let result = lillux::SubprocessResult {
            success: false,
            stdout: String::new(),
            stderr: "all well".into(),
            exit_code: 0,
            signal: None,
            duration_ms: 1.0,
            pid: 4242,
            timed_out: false,
            launcher_refusal: Some(diagnostic.to_owned()),
            aborted_before_attachment: None,
            target_not_executed: None,
            output_limit_exceeded: None,
            stdout_truncated: false,
            stderr_truncated: false,
            process_creation_busy: None,
        };
        let completion = ryeos_engine::dispatch::translate_result_for_tests(result);
        assert_eq!(completion.outcome_code.as_deref(), Some("engine_error"));
        let finalized = finalize_completion(&state, thread_id, completion, None, &owner);
        assert!(finalized.is_ok(), "the refusal completion finalizes");
        drop(claim);

        let ended = state.threads.get_thread(thread_id).unwrap().unwrap();
        assert_eq!(ended.status, "failed");
        let terminal = state
            .threads
            .get_thread_terminal_authority(thread_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            terminal.error,
            Some(serde_json::json!({"code": "engine_error", "step": "spawn"}))
        );
        for rendered in [
            serde_json::to_string(&ended).unwrap(),
            format!("{terminal:?}"),
        ] {
            assert!(!rendered.contains("sandbox setup failed"), "{rendered}");
        }
        let recorded = state
            .state_store
            .read_thread_failure_diagnostics(thread_id)
            .unwrap()
            .expect("the reason is recorded for the operator");
        assert_eq!(recorded.step, "spawn");
        assert!(
            recorded.reason.contains("after_target_pid"),
            "{}",
            recorded.reason
        );
        assert!(
            recorded.reason.contains("sandbox setup failed"),
            "{}",
            recorded.reason
        );
    }
}
