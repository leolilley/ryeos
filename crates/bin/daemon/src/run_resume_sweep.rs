//! The resume sweep for runs parked before a step their owner's grant no
//! longer holds.
//!
//! Each recovery pass reads the parked-run index. A wait still on a stopped
//! thread that has since continued moves to its successor, and one whose
//! thread settled any other way goes. A wait on a prepared, unlaunched
//! successor is judged again with the refused step's own capabilities: when
//! the owner holds them, `run_resumed` is written, the successor launches
//! and only then does the wait go, so a failed launch is retried by the next
//! pass; otherwise it stays parked. A wait whose `run_stopped`
//! its chain does not hold is a fault: the successor is settled as failed
//! with that reason, never launched.

use anyhow::Result;
use ryeos_app::run_stop::{ResumeOutcome, SettledWait, resume_ready, settle_unready};
use ryeos_app::state::AppState;

/// The outcome code a parked run's successor settles with when its stop is
/// not on its chain.
pub const STOP_RECORD_MISSING: &str = "run_stop_record_missing";

/// What one pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepReport {
    pub resumed: Vec<String>,
    pub still_waiting: usize,
    pub moved: usize,
    pub cleared: usize,
    pub faults: Vec<String>,
}

/// One pass over every parked run. A failure on one wait is logged and the
/// pass goes on; the next pass retries it.
pub fn sweep(state: &AppState) -> Result<SweepReport> {
    let mut report = SweepReport::default();
    for wait in state.state_store.run_authority_waits()? {
        if let Err(error) = sweep_one(state, &wait, &mut report) {
            tracing::warn!(
                thread_id = %wait.thread_id,
                error = %format!("{error:#}"),
                "parked run sweep failed for one wait; the next pass retries"
            );
        }
    }
    Ok(report)
}

fn sweep_one(
    state: &AppState,
    wait: &ryeos_app::runtime_db::RunAuthorityWait,
    report: &mut SweepReport,
) -> Result<()> {
    let launchable = wait.successor_ready
        && state
            .state_store
            .get_thread(&wait.thread_id)?
            .is_some_and(|thread| thread.status == "created");
    if !launchable {
        match settle_unready(state, wait)? {
            SettledWait::Moved(_) => report.moved += 1,
            SettledWait::Cleared => report.cleared += 1,
            SettledWait::Kept => {}
        }
        return Ok(());
    }
    match resume_ready(state, wait)? {
        ResumeOutcome::Resumed => {
            let outcome = ryeos_executor::execution::launch::prepare_and_spawn_successor_recovery(
                state.clone(),
                &wait.thread_id,
            )
            .map_err(anyhow::Error::new)?;
            use ryeos_executor::execution::launch::RecoveryLaunchOutcome;
            // The wait goes only once a launcher owns the successor: this
            // pass's own claim, now in its launch task, or a claim another
            // launcher already holds. A claim refused (the daemon is closing),
            // or a failure above, keeps the wait, so the next pass, or the
            // next start's sweep, launches it. A launch task that fails after
            // taking the claim releases it with no wait left, so the
            // successor is then an ordinary stranded machine successor, and
            // the same periodic pass's live reconcile
            // (`reconcile::reconcile_live_threads`) launches it.
            let owned = matches!(
                outcome,
                RecoveryLaunchOutcome::Enqueued | RecoveryLaunchOutcome::Skipped("already_claimed")
            );
            if !owned {
                tracing::info!(
                    thread_id = %wait.thread_id,
                    ?outcome,
                    "parked run resumed but not launched; the next pass retries"
                );
                report.still_waiting += 1;
                return Ok(());
            }
            state
                .state_store
                .clear_run_authority_wait(&wait.thread_id)?;
            tracing::info!(
                thread_id = %wait.thread_id,
                stopped_thread_id = %wait.stopped_thread_id,
                ?outcome,
                "parked run resumed: its owner holds the step again"
            );
            report.resumed.push(wait.thread_id.clone());
        }
        ResumeOutcome::StillWaiting(why) => {
            tracing::debug!(thread_id = %wait.thread_id, why, "parked run still waits");
            report.still_waiting += 1;
        }
        ResumeOutcome::StopRecordMissing => {
            tracing::error!(
                thread_id = %wait.thread_id,
                stopped_thread_id = %wait.stopped_thread_id,
                stopped_event_chain_seq = wait.stopped_event_chain_seq,
                "parked run names a stop its chain does not hold; failing it, never resuming"
            );
            let outcome = ryeos_executor::execution::launch::settle_recovery_preparation_refusal(
                state,
                &wait.thread_id,
                STOP_RECORD_MISSING,
                "run_resume",
                "the parked run's run_stopped event is not on its chain",
            )?;
            tracing::warn!(thread_id = %wait.thread_id, ?outcome, "parked run fault settled");
            report.faults.push(wait.thread_id.clone());
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "run_resume_sweep_tests.rs"]
mod tests;
