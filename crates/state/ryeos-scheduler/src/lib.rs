//! ryeos-scheduler — internal timer module for ryeosd.
//!
//! Owns exactly one problem: *when to fire*. Schedule specs are signed
//! node-config YAML at `.ryeos/node/schedules/`. Fire history is append-only
//! JSONL at `.ryeos/state/schedules/`. The projection DB (`scheduler.sqlite3`)
//! is rebuildable from CAS.
//!
//! The scheduler receives everything it needs from the daemon through the
//! [`SchedulerContext`] trait. The daemon's `AppState` implements this trait.
//! The scheduler never imports `ryeosd`.

pub mod crontab;
pub mod db;
pub mod misfire;
pub mod overlap;
pub mod planning;
pub mod projection;
pub mod reconcile;
pub mod result_outcome;
#[cfg(any(test, feature = "test-support"))]
pub mod test_native;
pub mod timer;
pub mod types;

// Re-export primary types
pub use db::SchedulerDb;
pub use result_outcome::{
    ThreadResultOutcome, classify_result_payload, completed_fire_outcome,
    fire_outcome_for_terminal, fire_status_for_thread_status, thread_status_is_terminal,
};
pub use types::{
    FireRecord, PendingFire, ReloadSignal, RunNowOutcome, RunNowRequest, ScheduleSpecRecord,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledDispatchReceipt {
    pub thread_id: String,
    pub admitted_capsule_hash: String,
}

/// A selected authority and its temporary CAS reachability. Pinned selection
/// keeps the ordinary staged-root publication alive until the fire journal and
/// projection durably take ownership; no CAS guard crosses the async handoff.
pub struct ScheduledProjectBinding {
    pub authority: ryeos_state::objects::ExecutionProjectAuthority,
    pub pending_publication: Option<ryeos_state::PendingCasPublication>,
}

use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use ryeos_engine::trust::TrustStore;
use tokio::sync::RwLock;

/// The daemon refused to admit one more detached dispatch because shutdown
/// has closed its task tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchClosed;

impl std::fmt::Display for DispatchClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("scheduler dispatch refused: the daemon is shutting down")
    }
}

impl std::error::Error for DispatchClosed {}

/// A place the daemon holds for one detached dispatch. Shutdown waits for a
/// held place before the scheduler database closes, so a dispatch never
/// outlives the database it settles into.
pub struct DispatchTask {
    start: Box<dyn FnOnce(std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>) + Send>,
}

impl DispatchTask {
    /// A place whose `start` runs the dispatch inside the daemon's own task
    /// tracker.
    pub fn new<S>(start: S) -> Self
    where
        S: FnOnce(std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>) + Send + 'static,
    {
        Self {
            start: Box::new(start),
        }
    }

    /// Run `dispatch` in the held place.
    pub fn spawn(self, dispatch: impl std::future::Future<Output = ()> + Send + 'static) {
        (self.start)(Box::pin(dispatch));
    }
}

/// Trait that the daemon's `AppState` implements.
///
/// The scheduler defines what it needs; the daemon satisfies the interface.
/// Uses generic parameters (not `dyn`) for zero-cost abstraction.
pub trait SchedulerContext: Send + Sync + 'static {
    /// The app rootectory (`.ryeos` lives here).
    fn app_root(&self) -> &Path;

    /// The scheduler projection database.
    fn scheduler_db(&self) -> Arc<db::SchedulerDb>;

    /// Runtime gate that prevents dispatch while schedule/project deploy
    /// mutations are in progress.
    fn scheduler_runtime_gate(&self) -> Arc<RwLock<()>>;

    /// Refuse dispatch while an in-process project schedule transaction has
    /// unresolved partial state. Startup recovery must clear this condition
    /// before the timer or recovered fires are released.
    fn ensure_dispatch_available(&self) -> Result<()> {
        Ok(())
    }

    /// The trust store for schedule signature verification.
    fn schedule_trust_store(&self) -> &TrustStore;

    /// The node key fingerprint: the only signer a schedule source may have.
    fn schedule_signer_fingerprint(&self) -> &str;

    /// Check a thread's status. Returns `None` if thread doesn't exist.
    fn get_thread_status(&self, thread_id: &str) -> Result<Option<String>>;

    /// Classify a terminal thread's captured result payload, if available.
    ///
    /// Scheduler repair/reconcile uses this to avoid reporting a completed
    /// runtime as a successful fire when the tool result follows the
    /// `{ "success": false }` convention. Implementations should return
    /// `Ok(None)` when no result row exists.
    fn get_thread_result_outcome(&self, _thread_id: &str) -> Result<Option<ThreadResultOutcome>> {
        Ok(None)
    }

    /// Return the authoritative admitted capsule hash for an existing root.
    /// Recovery uses this to close the crash window after thread birth but
    /// before the scheduler recorded its dispatch handoff.
    fn get_admitted_capsule_hash(&self, _thread_id: &str) -> Result<Option<String>> {
        Ok(None)
    }

    /// Submit a cancel command for a thread.
    fn submit_cancel(&self, thread_id: &str) -> Result<()>;

    /// Hold startup-recovered execution behind the daemon's final readiness
    /// boundary. False means startup was cancelled and this detached dispatch
    /// must stop; contexts without a startup coordinator proceed immediately.
    fn wait_for_recovery_execution_release(
        &self,
    ) -> impl std::future::Future<Output = bool> + Send {
        async { true }
    }

    /// Revalidate retained delegation and bind this fire to one immutable
    /// project authority before any root is born. Any selected immutable
    /// generations must remain rooted by the returned pending publication
    /// until the scheduler has persisted the fire's authority binding.
    fn bind_scheduled_project_authority(
        &self,
        spec: &ScheduleSpecRecord,
        fire: &ryeos_engine::scheduled_fire_context::ScheduledFireContext,
        thread_id: &str,
    ) -> impl std::future::Future<Output = Result<ScheduledProjectBinding>> + Send;

    /// Check, without claiming anything, that this schedule's retained
    /// authority still holds. A manual "run now" calls it before it claims a
    /// fire, so an authority that cannot hold is refused with no fire row and
    /// no auto-pause. The default accepts; the daemon revalidates the retained
    /// delegation and the execution policy.
    fn precheck_scheduled_authority(
        &self,
        _spec: &ScheduleSpecRecord,
    ) -> impl std::future::Future<Output = Result<()>> + Send {
        async { Ok(()) }
    }

    /// Pause one schedule by itself, through the same signed pause write an
    /// operator's `scheduler.pause` uses, recording `reason` in the signed
    /// source. The implementation takes the scheduler mutation gate, so the
    /// caller must not hold the runtime gate.
    ///
    /// Returns `false` without writing when the schedule is gone, already
    /// paused, or no longer the generation `expected_spec_hash` names: a
    /// schedule its owner changed after the triggering observation is judged
    /// again on its own next pass instead of being paused for a stale reason.
    fn auto_pause_schedule(
        &self,
        schedule_id: &str,
        expected_spec_hash: &str,
        reason: ryeos_scheduler_contract::ScheduleAutoPauseReason,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    /// Take a place for one detached dispatch before its fire is written.
    /// The daemon's shutdown joins every held place before it closes the
    /// scheduler database; once shutdown has begun this refuses, and the
    /// caller writes nothing.
    fn reserve_dispatch_task(&self) -> std::result::Result<DispatchTask, DispatchClosed>;

    /// Dispatch a scheduled item from an already-durable project binding.
    ///
    /// The daemon constructs the `DispatchRequest` and `ExecutionContext`,
    /// then calls `dispatch::dispatch()`. The scheduler doesn't know about
    /// those types.
    fn dispatch_scheduled_item(
        &self,
        spec: &ScheduleSpecRecord,
        fire: &ryeos_engine::scheduled_fire_context::ScheduledFireContext,
        thread_id: &str,
        project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
    ) -> impl std::future::Future<Output = Result<ScheduledDispatchReceipt>> + Send;
}

// Blanket impl: Arc<T> where T: SchedulerContext delegates to T.
// Needed because timer::run takes Arc<Ctx> and passes &ctx to functions
// that expect &Ctx.
impl<T: SchedulerContext> SchedulerContext for Arc<T> {
    fn app_root(&self) -> &Path {
        (**self).app_root()
    }

    fn scheduler_db(&self) -> Arc<db::SchedulerDb> {
        (**self).scheduler_db()
    }

    fn scheduler_runtime_gate(&self) -> Arc<RwLock<()>> {
        (**self).scheduler_runtime_gate()
    }

    fn schedule_trust_store(&self) -> &TrustStore {
        (**self).schedule_trust_store()
    }

    fn schedule_signer_fingerprint(&self) -> &str {
        (**self).schedule_signer_fingerprint()
    }

    fn get_thread_status(&self, thread_id: &str) -> Result<Option<String>> {
        (**self).get_thread_status(thread_id)
    }

    fn get_thread_result_outcome(&self, thread_id: &str) -> Result<Option<ThreadResultOutcome>> {
        (**self).get_thread_result_outcome(thread_id)
    }

    fn get_admitted_capsule_hash(&self, thread_id: &str) -> Result<Option<String>> {
        (**self).get_admitted_capsule_hash(thread_id)
    }

    fn submit_cancel(&self, thread_id: &str) -> Result<()> {
        (**self).submit_cancel(thread_id)
    }

    fn reserve_dispatch_task(&self) -> std::result::Result<DispatchTask, DispatchClosed> {
        (**self).reserve_dispatch_task()
    }

    async fn wait_for_recovery_execution_release(&self) -> bool {
        (**self).wait_for_recovery_execution_release().await
    }

    async fn dispatch_scheduled_item(
        &self,
        spec: &ScheduleSpecRecord,
        fire: &ryeos_engine::scheduled_fire_context::ScheduledFireContext,
        thread_id: &str,
        project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
    ) -> Result<ScheduledDispatchReceipt> {
        (**self)
            .dispatch_scheduled_item(spec, fire, thread_id, project_authority)
            .await
    }

    async fn bind_scheduled_project_authority(
        &self,
        spec: &ScheduleSpecRecord,
        fire: &ryeos_engine::scheduled_fire_context::ScheduledFireContext,
        thread_id: &str,
    ) -> Result<ScheduledProjectBinding> {
        (**self)
            .bind_scheduled_project_authority(spec, fire, thread_id)
            .await
    }

    async fn precheck_scheduled_authority(&self, spec: &ScheduleSpecRecord) -> Result<()> {
        (**self).precheck_scheduled_authority(spec).await
    }

    async fn auto_pause_schedule(
        &self,
        schedule_id: &str,
        expected_spec_hash: &str,
        reason: ryeos_scheduler_contract::ScheduleAutoPauseReason,
    ) -> Result<bool> {
        (**self)
            .auto_pause_schedule(schedule_id, expected_spec_hash, reason)
            .await
    }
}
