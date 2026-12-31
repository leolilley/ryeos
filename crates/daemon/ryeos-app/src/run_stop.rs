//! The one stop-and-resume mechanism for a running thread.
//!
//! [`stop_at_step`] stops a run before the step it was refused for: it writes
//! a `run_stopped` event to the run's own chain, naming why, what the step
//! needed and the authority-log head the daemon saw, and only then records the
//! parked-run index row that event names. The run's chain is the record; the
//! row is what the resume sweep reads. [`resume_ready`] is that sweep's step
//! for one parked run whose successor is prepared: it judges the step's
//! capabilities again and, when they hold, writes `run_resumed` once; the
//! sweep launches the successor and only then lets the row go. A row whose `run_stopped` event cannot
//! be found is a fault, never resumed.

use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};

use crate::launch_authority::LaunchRefusal;
use crate::run_live_authority::judge_running_thread;
use crate::runtime_db::RunAuthorityWait;
use crate::state::AppState;
use crate::state_store::NewEventRecord;

const SCHEMA: &str = "ryeos.run_stop.v1";

/// Why a run stops before a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// The owner's grant no longer holds what the step needs.
    OwnerGrantNarrowed,
}

impl StopReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OwnerGrantNarrowed => "owner_grant_narrowed",
        }
    }
}

/// The step a run is stopped before.
#[derive(Debug, Clone, Copy)]
pub struct StoppedStep<'a> {
    pub thread_id: &'a str,
    pub item_ref: Option<&'a str>,
    /// What the step needs beyond the thread's own item.
    pub step_capabilities: &'a [String],
    /// The one check's own refusal code and words.
    pub refused_code: &'a str,
    pub message: &'a str,
}

/// Stop the run of `step.thread_id` before `step`: write `run_stopped` to its
/// chain, then record the parked-run row naming it. A thread already stopped
/// keeps its first stop, and the call returns it. The machine failing to
/// record the stop is [`LaunchRefusal::Unavailable`], so the step fails
/// closed rather than running.
pub fn stop_at_step(
    state: &AppState,
    step: StoppedStep<'_>,
    reason: StopReason,
) -> Result<RunAuthorityWait, LaunchRefusal> {
    stop(state, step, reason).map_err(|error| {
        LaunchRefusal::Unavailable(format!("record the stop of {}: {error:#}", step.thread_id))
    })
}

fn stop(state: &AppState, step: StoppedStep<'_>, reason: StopReason) -> Result<RunAuthorityWait> {
    let store = &state.state_store;
    if let Some(wait) = store.run_authority_wait(step.thread_id)? {
        return Ok(wait);
    }
    let thread = store
        .get_thread(step.thread_id)?
        .ok_or_else(|| anyhow!("thread {} is not recorded", step.thread_id))?;
    let (seen_log_seq, seen_log_hash) = seen_log_head(state)?;
    let payload = json!({
        "schema": SCHEMA,
        "reason": reason.as_str(),
        "capability": step.step_capabilities.first().map(String::as_str).or(step.item_ref),
        "item_ref": step.item_ref,
        "step_capabilities": step.step_capabilities,
        "refused_code": step.refused_code,
        "message": step.message,
        "seen_log_seq": seen_log_seq,
        "seen_log_hash": seen_log_hash,
    });
    let stopped_event_chain_seq = append_one(
        state,
        &thread.chain_root_id,
        step.thread_id,
        ryeos_state::event_types::RUN_STOPPED,
        payload,
    )?;
    let wait = RunAuthorityWait {
        thread_id: step.thread_id.to_owned(),
        chain_root_id: thread.chain_root_id.clone(),
        stopped_thread_id: step.thread_id.to_owned(),
        stopped_event_chain_seq,
        item_ref: step.item_ref.map(str::to_owned),
        step_capabilities: step.step_capabilities.to_vec(),
        refused_code: step.refused_code.to_owned(),
        stopped_at_ms: now_ms(),
        seen_log_seq,
        seen_log_hash,
        successor_ready: false,
    };
    store.record_run_authority_wait(&wait)?;
    Ok(wait)
}

/// What one sweep pass did with one parked run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeOutcome {
    /// The owner holds the step again: `run_resumed` is written, once. The
    /// caller launches the successor and only then lets the row go, so a
    /// launch that fails leaves the run parked for the next pass.
    Resumed,
    /// The owner still lacks what the step needs, or the machine could not
    /// judge: the run stays parked.
    StillWaiting(String),
    /// The row names a `run_stopped` its chain does not hold. It is reported
    /// and never resumed.
    StopRecordMissing,
}

/// Judge one ready parked run again, and resume it if its owner holds the
/// step's capabilities. The thread judged is the successor the row now names,
/// with the refused step's own capabilities, not only the thread's item.
pub fn resume_ready(state: &AppState, wait: &RunAuthorityWait) -> Result<ResumeOutcome> {
    if !stop_recorded(state, wait)? {
        return Ok(ResumeOutcome::StopRecordMissing);
    }
    match judge_running_thread(
        state,
        &wait.thread_id,
        wait.item_ref.as_deref(),
        &wait.step_capabilities,
    ) {
        Ok(()) => {}
        Err(LaunchRefusal::Refused { code, message }) => {
            return Ok(ResumeOutcome::StillWaiting(format!("{code}: {message}")));
        }
        Err(LaunchRefusal::Unavailable(detail)) => {
            return Ok(ResumeOutcome::StillWaiting(format!(
                "unavailable: {detail}"
            )));
        }
    }
    if resume_recorded(state, wait)? {
        return Ok(ResumeOutcome::Resumed);
    }
    let (seen_log_seq, seen_log_hash) = seen_log_head(state)?;
    append_one(
        state,
        &wait.chain_root_id,
        &wait.thread_id,
        ryeos_state::event_types::RUN_RESUMED,
        json!({
            "schema": SCHEMA,
            "stopped_thread_id": wait.stopped_thread_id,
            "stopped_event_chain_seq": wait.stopped_event_chain_seq,
            "capability": wait.step_capabilities.first().or(wait.item_ref.as_ref()),
            "step_capabilities": wait.step_capabilities,
            "seen_log_seq": seen_log_seq,
            "seen_log_hash": seen_log_hash,
        }),
    )?;
    Ok(ResumeOutcome::Resumed)
}

/// Whether the successor `wait` names already holds the `run_resumed` that
/// ends its stop: a pass that wrote it and then could not launch is retried
/// without writing it twice.
fn resume_recorded(state: &AppState, wait: &RunAuthorityWait) -> Result<bool> {
    let wanted = [ryeos_state::event_types::RUN_RESUMED.to_owned()];
    let page = state
        .state_store
        .replay_events_of_types(
            &wait.chain_root_id,
            Some(&wait.thread_id),
            Some(wait.stopped_event_chain_seq),
            200,
            1 << 20,
            Some(&wanted),
        )
        .context("read a parked run's resume")?;
    Ok(page.events.iter().any(|event| {
        event.payload["stopped_event_chain_seq"].as_i64() == Some(wait.stopped_event_chain_seq)
    }))
}

/// Whether the unlaunched successor `successor_thread_id` of
/// `source_thread_id` is a parked run the sweep owns, so no other path may
/// launch it. A wait still on the source, left by a stop whose continuation
/// committed before the wait moved, is moved to the successor here.
pub fn successor_is_parked(
    state: &AppState,
    source_thread_id: &str,
    successor_thread_id: &str,
) -> Result<bool> {
    let store = &state.state_store;
    if store.run_authority_wait(successor_thread_id)?.is_some() {
        return Ok(true);
    }
    if store.run_authority_wait(source_thread_id)?.is_none() {
        return Ok(false);
    }
    store.move_run_authority_wait(source_thread_id, successor_thread_id)?;
    Ok(true)
}

/// What the sweep does with a wait whose thread no longer runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettledWait {
    /// The thread continued: the wait moved to its successor.
    Moved(String),
    /// The thread settled without continuing: the wait went with it.
    Cleared,
    /// The thread still runs or is unlaunched: nothing to do.
    Kept,
}

/// Tidy one not-yet-ready wait: a stopped thread that continued hands it to
/// its successor, and one that settled any other way lets it go. This is
/// the sweep's retry for a move or clear the continuation or the settle could
/// not make.
pub fn settle_unready(state: &AppState, wait: &RunAuthorityWait) -> Result<SettledWait> {
    let store = &state.state_store;
    let Some(thread) = store.get_thread(&wait.thread_id)? else {
        store.clear_run_authority_wait(&wait.thread_id)?;
        return Ok(SettledWait::Cleared);
    };
    if thread.status == "continued" {
        let Some(successor) = thread.successor_thread_id else {
            return Ok(SettledWait::Kept);
        };
        store.move_run_authority_wait(&wait.thread_id, &successor)?;
        return Ok(SettledWait::Moved(successor));
    }
    if crate::state_store::is_terminal_status(&thread.status) {
        store.clear_run_authority_wait(&wait.thread_id)?;
        return Ok(SettledWait::Cleared);
    }
    Ok(SettledWait::Kept)
}

/// Whether the chain holds the `run_stopped` event `wait` names.
pub fn stop_recorded(state: &AppState, wait: &RunAuthorityWait) -> Result<bool> {
    let wanted = [ryeos_state::event_types::RUN_STOPPED.to_owned()];
    let page = state
        .state_store
        .replay_events_of_types(
            &wait.chain_root_id,
            Some(&wait.stopped_thread_id),
            Some(wait.stopped_event_chain_seq - 1),
            1,
            1 << 20,
            Some(&wanted),
        )
        .context("read a parked run's stop")?;
    Ok(page
        .events
        .first()
        .is_some_and(|event| event.chain_seq == wait.stopped_event_chain_seq))
}

fn seen_log_head(state: &AppState) -> Result<(Option<i64>, Option<String>)> {
    let log = ryeos_node_runtime::authority_log::AuthorityLog::open_read(
        &state.config.app_root,
        state.identity.verifying_key(),
    )
    .context("open the authority log")?;
    Ok(match log.head() {
        Some(head) => (
            Some(i64::try_from(head.body.seq).context("authority-log seq overflows")?),
            Some(head.body.envelope_hash.clone()),
        ),
        None => (None, None),
    })
}

fn append_one(
    state: &AppState,
    chain_root_id: &str,
    thread_id: &str,
    event_type: &str,
    payload: Value,
) -> Result<i64> {
    state
        .state_store
        .append_events(
            chain_root_id,
            thread_id,
            &[NewEventRecord {
                event_type: event_type.to_owned(),
                storage_class: "indexed".to_owned(),
                payload,
            }],
        )?
        .first()
        .map(|event| event.chain_seq)
        .ok_or_else(|| anyhow!("an event append returned no event"))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

#[cfg(test)]
#[path = "run_stop_tests.rs"]
mod tests;
