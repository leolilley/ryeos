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
    /// The run asked a person for input and waits for the answer.
    AwaitingInput,
}

impl StopReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OwnerGrantNarrowed => "owner_grant_narrowed",
            Self::AwaitingInput => "awaiting_input",
        }
    }
}

/// When a stopped run stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopWhen {
    /// Before the refused step: the run is parked, indexed for the resume
    /// sweep, and resumes at that step once its owner holds it again.
    BeforeStep,
    /// At once: the caller cancels the run; nothing resumes it.
    Now,
}

impl StopWhen {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BeforeStep => "before_step",
            Self::Now => "now",
        }
    }
}

/// The step a run is stopped before.
#[derive(Debug, Clone, Copy)]
pub struct StoppedStep<'a> {
    pub thread_id: &'a str,
    pub when: StopWhen,
    pub item_ref: Option<&'a str>,
    /// What the step needs beyond the thread's own item.
    pub step_capabilities: &'a [String],
    /// The one check's own refusal code and words.
    pub refused_code: &'a str,
    pub message: &'a str,
}

/// A recorded stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// The chain sequence of the thread's `run_stopped`.
    pub stopped_event_chain_seq: i64,
    /// The parked-run row, for a stop [`StopWhen::BeforeStep`].
    pub wait: Option<RunAuthorityWait>,
}

/// The one stop of a running thread. It writes `run_stopped` to the thread's
/// chain, naming `reason`, when it stops, what the step needed, the one
/// check's code and the authority-log head seen. A stop
/// [`StopWhen::BeforeStep`] then records the parked-run row naming that
/// event; a stop [`StopWhen::Now`] records no row, since its caller cancels
/// the run. A thread already stopped the same way keeps its first stop, and
/// the call returns it. The machine failing to record the stop is
/// [`LaunchRefusal::Unavailable`], so the step fails closed rather than
/// running.
pub fn stop_at_step(
    state: &AppState,
    step: StoppedStep<'_>,
    reason: StopReason,
) -> Result<Stopped, LaunchRefusal> {
    stop(state, step, reason, None).map_err(|error| {
        LaunchRefusal::Unavailable(format!("record the stop of {}: {error:#}", step.thread_id))
    })
}

/// The refused code of a parked run that waits for an answer, not for a
/// capability: the resume sweep leaves it until the answer has resumed it.
pub const AWAITING_INPUT_CODE: &str = "awaiting_input";

/// Stop `thread_id` before its next step to wait for the answer to ask
/// `ask_id`: the one stop of [`stop_at_step`], with reason
/// [`StopReason::AwaitingInput`], the ask named on `run_stopped`, and a
/// parked-run row that resumes when the answer is recorded.
pub fn stop_awaiting_input(
    state: &AppState,
    thread_id: &str,
    item_ref: Option<&str>,
    ask_id: &str,
    request_event_chain_seq: i64,
) -> Result<Stopped, LaunchRefusal> {
    let step = StoppedStep {
        thread_id,
        when: StopWhen::BeforeStep,
        item_ref,
        step_capabilities: &[],
        refused_code: AWAITING_INPUT_CODE,
        message: "the run waits for an answer to its request for input",
    };
    stop(
        state,
        step,
        StopReason::AwaitingInput,
        Some((ask_id, request_event_chain_seq)),
    )
    .map_err(|error| {
        LaunchRefusal::Unavailable(format!("record the stop of {thread_id}: {error:#}"))
    })
}

fn stop(
    state: &AppState,
    step: StoppedStep<'_>,
    reason: StopReason,
    ask: Option<(&str, i64)>,
) -> Result<Stopped> {
    let store = &state.state_store;
    match step.when {
        StopWhen::BeforeStep => {
            if let Some(wait) = store.run_authority_wait(step.thread_id)? {
                return Ok(Stopped {
                    stopped_event_chain_seq: wait.stopped_event_chain_seq,
                    wait: Some(wait),
                });
            }
        }
        StopWhen::Now => {
            if let Some(stopped_event_chain_seq) = stopped_now(state, step.thread_id)? {
                return Ok(Stopped {
                    stopped_event_chain_seq,
                    wait: None,
                });
            }
        }
    }
    let thread = store
        .get_thread(step.thread_id)?
        .ok_or_else(|| anyhow!("thread {} is not recorded", step.thread_id))?;
    let (seen_log_seq, seen_log_hash) = seen_log_head(state)?;
    let mut payload = json!({
        "schema": SCHEMA,
        "reason": reason.as_str(),
        "when": step.when.as_str(),
        "capability": step.step_capabilities.first().map(String::as_str).or(step.item_ref),
        "item_ref": step.item_ref,
        "step_capabilities": step.step_capabilities,
        "refused_code": step.refused_code,
        "message": step.message,
        "seen_log_seq": seen_log_seq,
        "seen_log_hash": seen_log_hash,
    });
    if let (Some((ask_id, request_seq)), Some(map)) = (ask, payload.as_object_mut()) {
        map.insert("ask_id".to_owned(), json!(ask_id));
        map.insert("request_event_chain_seq".to_owned(), json!(request_seq));
    }
    let stopped_event_chain_seq = append_one(
        state,
        &thread.chain_root_id,
        step.thread_id,
        ryeos_state::event_types::RUN_STOPPED,
        payload,
    )?;
    if step.when == StopWhen::Now {
        return Ok(Stopped {
            stopped_event_chain_seq,
            wait: None,
        });
    }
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
    Ok(Stopped {
        stopped_event_chain_seq,
        wait: Some(wait),
    })
}

/// The chain sequence of `thread_id`'s own `run_stopped` at once, if any.
fn stopped_now(state: &AppState, thread_id: &str) -> Result<Option<i64>> {
    let Some(thread) = state.state_store.get_thread(thread_id)? else {
        return Ok(None);
    };
    let wanted = [ryeos_state::event_types::RUN_STOPPED.to_owned()];
    let page = state
        .state_store
        .replay_events_of_types(
            &thread.chain_root_id,
            Some(thread_id),
            None,
            200,
            1 << 20,
            Some(&wanted),
        )
        .context("read a run's stops")?;
    Ok(page
        .events
        .iter()
        .find(|event| event.payload["when"] == StopWhen::Now.as_str())
        .map(|event| event.chain_seq))
}

/// One running thread its owner's grant no longer admits, stopped at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoppedNow {
    pub thread_id: String,
    /// The chain sequence of the thread's `run_stopped` this stop follows.
    pub stopped_event_chain_seq: i64,
    pub refused_code: String,
}

/// Under the node's `at_once` policy, judge every running thread against
/// its owner's live grant, with every capability the run was admitted with
/// (its item and its admitted effective capabilities, as the launch gate
/// judged them), and stop each one it no longer admits: write its
/// `run_stopped` [`StopWhen::Now`] and return it for the caller to cancel.
/// Every running thread is judged, not only those of the key an act named,
/// so a change that narrows many owners at once (a role or a policy edit)
/// reaches each of them. Under `next_step`, or when the policy cannot be
/// read, nothing is stopped here: a run stops at its next step instead. A
/// thread the machine cannot judge is skipped and judged again next pass.
pub fn runs_to_stop_at_once(state: &AppState) -> Result<Vec<StoppedNow>> {
    use ryeos_node_runtime::node_policy::sections::authority_change::{
        AuthorityChangePolicy, RunOnGrantNarrowing,
    };
    match state.node_policy.require::<AuthorityChangePolicy>() {
        Ok(policy) if policy.run_on_grant_narrowing == RunOnGrantNarrowing::AtOnce => {}
        _ => return Ok(Vec::new()),
    }
    let mut stopped = Vec::new();
    for thread in state.state_store.list_threads_by_status(&["running"])? {
        let admitted = state
            .state_store
            .get_launch_metadata(&thread.thread_id)?
            .and_then(|metadata| metadata.resume_context)
            .map(|resume| resume.effective_caps)
            .unwrap_or_default();
        let refusal =
            match judge_running_thread(state, &thread.thread_id, Some(&thread.item_ref), &admitted)
            {
                Ok(()) | Err(LaunchRefusal::Unavailable(_)) => continue,
                Err(LaunchRefusal::Refused { code, message }) => (code, message),
            };
        let recorded = stop_at_step(
            state,
            StoppedStep {
                thread_id: &thread.thread_id,
                when: StopWhen::Now,
                item_ref: Some(&thread.item_ref),
                step_capabilities: &admitted,
                refused_code: refusal.0,
                message: &refusal.1,
            },
            StopReason::OwnerGrantNarrowed,
        )
        .map_err(|refusal| anyhow!("{refusal}"))?;
        stopped.push(StoppedNow {
            thread_id: thread.thread_id,
            stopped_event_chain_seq: recorded.stopped_event_chain_seq,
            refused_code: refusal.0.to_owned(),
        });
    }
    Ok(stopped)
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
    // A stop recorded on the parked run closes its fence: nothing resumes or
    // launches under it.
    if state
        .state_store
        .thread_stop_origin(&wait.thread_id)?
        .is_some()
    {
        return Ok(ResumeOutcome::StillWaiting(
            "the parked run holds a stop".to_owned(),
        ));
    }
    // A run that waits for an answer resumes when the answer has been
    // recorded (`run_resumed` written by the answer), not when a capability
    // holds: the sweep never writes that resume itself.
    if wait.refused_code == AWAITING_INPUT_CODE {
        return Ok(if resume_recorded(state, wait)? {
            ResumeOutcome::Resumed
        } else {
            ResumeOutcome::StillWaiting("awaiting an answer".to_owned())
        });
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
    write_resumed(state, wait, None)?;
    Ok(ResumeOutcome::Resumed)
}

/// Write the `run_resumed` that ends `wait`'s stop. `cause` is the typed
/// reason it resumes, for a stop whose resume is not a capability held again
/// (an answered request for input); a capability resume carries none.
pub(crate) fn write_resumed(
    state: &AppState,
    wait: &RunAuthorityWait,
    cause: Option<Value>,
) -> Result<()> {
    let (seen_log_seq, seen_log_hash) = seen_log_head(state)?;
    let mut payload = json!({
        "schema": SCHEMA,
        "stopped_thread_id": wait.stopped_thread_id,
        "stopped_event_chain_seq": wait.stopped_event_chain_seq,
        "capability": wait.step_capabilities.first().or(wait.item_ref.as_ref()),
        "step_capabilities": wait.step_capabilities,
        "seen_log_seq": seen_log_seq,
        "seen_log_hash": seen_log_hash,
    });
    if let (Some(cause), Some(map)) = (cause, payload.as_object_mut()) {
        map.insert("cause".to_owned(), cause);
    }
    append_one(
        state,
        &wait.chain_root_id,
        &wait.thread_id,
        ryeos_state::event_types::RUN_RESUMED,
        payload,
    )?;
    Ok(())
}

/// Whether the successor `wait` names already holds the `run_resumed` that
/// ends its stop: a pass that wrote it and then could not launch is retried
/// without writing it twice.
pub(crate) fn resume_recorded(state: &AppState, wait: &RunAuthorityWait) -> Result<bool> {
    // The resume sits on the thread the wait named when it was written, which
    // may be the stopped thread or its successor: the stop it ends names it.
    find_chain_event(
        &state.state_store,
        &wait.chain_root_id,
        ryeos_state::event_types::RUN_RESUMED,
        Some(wait.stopped_event_chain_seq),
        |event| {
            event.payload["stopped_event_chain_seq"].as_i64() == Some(wait.stopped_event_chain_seq)
                && event.payload["stopped_thread_id"].as_str()
                    == Some(wait.stopped_thread_id.as_str())
        },
    )
    .context("read a parked run's resume")
    .map(|found| found.is_some())
}

/// The first event of `event_type` on the chain, after `after_seq`, that
/// `keep` accepts. It reads every page to the end, so a busy run cannot push
/// the event it looks for past what was read.
pub(crate) fn find_chain_event(
    store: &crate::state_store::StateStore,
    chain_root_id: &str,
    event_type: &str,
    after_seq: Option<i64>,
    keep: impl Fn(&crate::state_store::PersistedEventRecord) -> bool,
) -> Result<Option<crate::state_store::PersistedEventRecord>> {
    let wanted = [event_type.to_owned()];
    let mut after = after_seq;
    loop {
        let page = store.replay_events_of_types(
            chain_root_id,
            None,
            after,
            200,
            1 << 20,
            Some(&wanted),
        )?;
        if let Some(found) = page.events.iter().find(|event| keep(event)) {
            return Ok(Some(found.clone()));
        }
        let Some(last) = page.events.last() else {
            return Ok(None);
        };
        if !page.has_more {
            return Ok(None);
        }
        if after.is_some_and(|seen| last.chain_seq <= seen) {
            anyhow::bail!("the chain's event pages do not advance");
        }
        after = Some(last.chain_seq);
    }
}

/// The launch gate's refusal codes that mean the owner's live grant no
/// longer holds what the launch needs: the narrowings a parked run waits out.
/// A parked run's continuation is refused with one of these when its
/// successor is prepared, so the successor is recorded unprepared and waits
/// too. Any other refusal (node policy, spend, project admission, a store
/// that cannot be read) fails the continuation as it would any run.
pub const GRANT_NARROWING_CODES: &[&str] = &[
    "capability_missing",
    "scope_outside",
    "resource_outside",
    "condition_unmet",
    "launch_grant_missing",
    "grant_expired",
    "grant_ended",
    "grant_revoked",
];

/// Whether a parked run's continuation refused with `code` waits for its
/// owner rather than failing: only a grant narrowing does.
pub fn continuation_waits_on_grant(code: &str) -> bool {
    GRANT_NARROWING_CODES.contains(&code)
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

pub(crate) fn append_one(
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
