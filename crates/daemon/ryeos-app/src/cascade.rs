//! Cancel/kill cascade: signal a thread's live descendants so a cancelled or
//! killed parent cannot keep running work through a child it spawned (the
//! clobber where a "cancelled" parent keeps authoring via a live inline child).
//!
//! Lineage comes from the runtime child-link table
//! ([`StateStore::descendant_thread_ids`]); each descendant's current durable
//! process identity is resolved from `thread_runtime` at stop time. A
//! descendant without an attached identity is skipped. Each stop is proven
//! (signal, grace, group kill, group observed empty); a killed child's own
//! launcher, blocked waiting on the subprocess, observes the exit and
//! finalizes the row. Only [`settle_stopped_descendants`] finalizes a row on
//! its behalf, and only after the stop is proven.

use std::collections::BTreeSet;

use std::time::Duration;

use anyhow::Context as _;
use serde_json::{Value, json};

use ryeos_engine::contracts::CancellationMode;

use crate::process::{ShutdownAction, resolve_shutdown_action};
use crate::state::AppState;
use crate::state_store::{StateStore, StopIntent, StopRequest, StopRequestOrigin, StopRequester};
use crate::thread_lifecycle::ThreadFinalizeParams;

/// How hard to stop a thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CascadeMode {
    /// SIGKILL immediately (a `kill`).
    Hard,
    /// SIGTERM, the launch's grace, then SIGKILL of the group — a `cancel`.
    Graceful,
}

/// The shutdown for `mode`. Every stop is proven: the target is signalled, a
/// graceful stop gets the launch's grace so the runtime can cancel
/// cooperatively at its own boundary, and the pinned process group (the target's
/// tools and helpers) is then killed; the stop counts only once the group is
/// observed empty. `kill` is SIGKILL at once, as is a `cancel` whose recorded
/// stop policy is `Hard`.
pub(crate) fn stop_action(
    mode: CascadeMode,
    cancellation_mode: Option<CancellationMode>,
) -> ShutdownAction {
    match mode {
        CascadeMode::Hard => ShutdownAction::Hard,
        CascadeMode::Graceful => resolve_shutdown_action(cancellation_mode),
    }
}

/// Signal every live descendant of `root_thread_id` per `mode`, resolving each
/// child's current durable process identity at signal time. Returns a per-child report for the
/// caller's response/log. A store error on the descendant walk propagates; a
/// single child's missing pgid or failed signal is recorded in the report, not
/// raised — one unreachable child must not abort the cascade.
pub fn cascade_descendants(
    state: &AppState,
    root_thread_id: &str,
    mode: CascadeMode,
) -> anyhow::Result<Vec<Value>> {
    const MAX_FIXED_POINT_PASSES: usize = 16;
    let mut seen = BTreeSet::new();
    let mut report = Vec::new();
    for _ in 0..MAX_FIXED_POINT_PASSES {
        let descendants = state.state_store.descendant_thread_ids(root_thread_id)?;
        let new_children = descendants
            .into_iter()
            .filter(|child| seen.insert(child.clone()))
            .collect::<Vec<_>>();
        if new_children.is_empty() {
            if report.iter().any(descendant_stop_unproven) {
                anyhow::bail!("descendant stop or scoped-child settlement unproven: {report:?}");
            }
            return Ok(report);
        }
        // Descendants stop in parallel, so the wait is the longest grace, not
        // their sum.
        let pass = std::thread::scope(|scope| {
            let handles = new_children
                .iter()
                .map(|child| {
                    scope.spawn(move || signal_descendant(state, root_thread_id, child, mode))
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .zip(&new_children)
                .map(|(handle, child)| {
                    handle.join().unwrap_or_else(|_| {
                        json!({ "thread_id": child, "result": STOP_UNPROVEN, "error": "stop worker panicked" })
                    })
                })
                .collect::<Vec<_>>()
        });
        report.extend(pass);
    }
    anyhow::bail!(
        "descendant stop did not reach a fixed point after {MAX_FIXED_POINT_PASSES} passes for {root_thread_id}: {report:?}"
    )
}

/// Result marker for a stop whose process group was not proved gone.
const STOP_UNPROVEN: &str = "unproven";

/// Every thread of `thread_id`'s chain (continuation segments), including
/// `thread_id` itself. A follow child is linked to whichever segment suspended
/// when it was admitted, so the whole run's lineage is the union of these
/// segments' descendants.
pub fn chain_segment_ids(state: &AppState, thread_id: &str) -> anyhow::Result<Vec<String>> {
    chain_segment_ids_in(&state.state_store, thread_id)
}

/// [`chain_segment_ids`] over a bare store, for callers that hold no
/// `AppState`.
fn chain_segment_ids_in(store: &StateStore, thread_id: &str) -> anyhow::Result<Vec<String>> {
    let Some(thread) = store.get_thread(thread_id)? else {
        return Ok(vec![thread_id.to_string()]);
    };
    let mut ids: Vec<String> = store
        .list_chain_threads(&thread.chain_root_id)?
        .into_iter()
        .map(|segment| segment.thread_id)
        .collect();
    if !ids.iter().any(|id| id == thread_id) {
        ids.push(thread_id.to_string());
    }
    Ok(ids)
}

/// Wait until every descendant of `root_thread_id` has a terminal row. A
/// descendant whose process is already proven gone (the caller ran a settled
/// cascade) but whose launcher has not finalized it within `wait` is finalized
/// here with the stop intent's status, so no row outlives its stop. A
/// descendant that cannot be finalized fails the call.
pub fn settle_stopped_descendants(
    state: &AppState,
    root_thread_id: &str,
    mode: CascadeMode,
    wait: Duration,
) -> anyhow::Result<()> {
    let status = match mode {
        CascadeMode::Graceful => "cancelled",
        CascadeMode::Hard => "killed",
    };
    let deadline = std::time::Instant::now() + wait;
    loop {
        let mut pending = Vec::new();
        for id in state.state_store.descendant_thread_ids(root_thread_id)? {
            if let Some(thread) = state.state_store.get_thread(&id)?
                && !crate::state_store::is_terminal_status(&thread.status)
            {
                pending.push(thread);
            }
        }
        if pending.is_empty() {
            return Ok(());
        }
        if std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        for thread in pending {
            let finalized = state.threads.finalize_thread(&ThreadFinalizeParams {
                thread_id: thread.thread_id.clone(),
                status: status.to_string(),
                outcome_code: Some(status.to_string()),
                result: None,
                error: Some(json!({"reason": "ancestor_stopped"})),
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            });
            if let Err(error) = finalized {
                let terminal = state
                    .state_store
                    .get_thread(&thread.thread_id)?
                    .is_some_and(|current| crate::state_store::is_terminal_status(&current.status));
                if !terminal {
                    return Err(error).with_context(|| {
                        format!("settle stopped descendant {}", thread.thread_id)
                    });
                }
            }
        }
        return Ok(());
    }
}

fn scoped_child_settlement_failed(report: &Value) -> bool {
    report
        .get("scoped_child_settlement")
        .and_then(Value::as_str)
        == Some("failed")
}

fn descendant_stop_unproven(report: &Value) -> bool {
    scoped_child_settlement_failed(report)
        || report.get("result").and_then(Value::as_str) == Some(STOP_UNPROVEN)
        || matches!(
            report.get("skipped").and_then(Value::as_str),
            Some(
                "stop_tombstone_failed"
                    | "read_error"
                    | "no_thread_row"
                    | "in_process_handler_running"
            )
        )
}

/// Cancel durable descendants that have not yet been admitted. Membership is
/// tombstoned as one store operation before lifecycle finalization, preventing
/// admission across crashes (and deliberately admitting no replacements).
pub fn cancel_queued_descendants(
    state: &AppState,
    root_thread_id: &str,
) -> anyhow::Result<Vec<String>> {
    let descendants = state.state_store.descendant_thread_ids(root_thread_id)?;
    // Admission is only a durable marker, not proof of a spawn. Include admitted
    // members only while the authoritative row is still created and unattached.
    let mut cancellable = Vec::new();
    for root in descendants {
        let Some(thread) = state.state_store.get_thread(&root)? else {
            continue;
        };
        // A durable process identity proves the launch crossed attachment,
        // even if its target has exited while Lillux still owns the retained
        // wrapper/group cleanup. Never reclassify such a row as unspawned.
        if thread.status == "created" && thread.runtime.process_identity.is_none() {
            cancellable.push(root);
        }
    }
    let removed = state
        .state_store
        .launch_window_cancel_members(&cancellable, lillux::time::timestamp_millis())?;
    for chain_root in &removed {
        let Some(thread) = state.state_store.get_thread(chain_root)? else {
            state.state_store.discard_window_member(chain_root)?;
            continue;
        };
        let launch_in_flight = state
            .state_store
            .get_launch_claim(&thread.thread_id)?
            .is_some_and(|claim| claim.lease_expires_at_ms > lillux::time::timestamp_millis());
        if launch_in_flight {
            // The launcher owns the sole spawn authorization. Keep the tombstone
            // durable and let attach_process observe it; never finalize a row
            // while that launcher may be between spawn and ledger attachment.
            continue;
        }
        if !crate::state_store::is_terminal_status(&thread.status) {
            let (outcome_code, reason) = unlaunched_cancel_outcome(state, &thread.thread_id)?;
            state.threads.finalize_thread(&ThreadFinalizeParams {
                thread_id: thread.thread_id,
                status: "cancelled".to_string(),
                outcome_code: Some(outcome_code.to_string()),
                result: None,
                error: Some(json!({ "reason": reason })),
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            })?;
        }
        state.state_store.discard_window_member(chain_root)?;
    }
    Ok(removed)
}

/// Outcome code of a window member that never launched because a sibling's
/// provider-attempt reservation was refused by the shared spend budget.
pub const BUDGET_EXHAUSTED_OUTCOME_CODE: &str = "budget_exhausted";

const BUDGET_EXHAUSTED_SUMMARY: &str = "cancelled before launch: the shared spend budget was \
     exhausted when a sibling's provider-attempt reservation was refused; zero provider requests";

/// Runtime failure code of a provider-attempt reservation refused by the
/// shared daemon spend ledger.
const SHARED_BUDGET_REFUSAL_CODE: &str = "budget_exceeded";

/// Bound on the chains walked up a member's launch lineage when looking for a
/// stop. A cycle in the links never resolves and fails closed.
const LINEAGE_STOP_WALK_MAX_DEPTH: usize = 64;

/// The thread at which a chain has settled for good: walk `continued` links
/// to the tip and return it when it is a HARD terminal. `continued` itself
/// never counts — the chain lives on in its successor — and a `continued` tip
/// with no recorded successor is a handoff in flight, not an end.
pub fn chain_hard_terminal_tip(
    state: &AppState,
    chain_root_id: &str,
) -> anyhow::Result<Option<crate::state_store::ThreadDetail>> {
    use ryeos_state::objects::ThreadStatus;
    let mut cursor = chain_root_id.to_string();
    for _ in 0..1024 {
        let Some(t) = state.state_store.get_thread(&cursor)? else {
            return Ok(None);
        };
        if t.status == ThreadStatus::Continued.as_str() {
            match t.successor_thread_id {
                Some(next) => {
                    cursor = next;
                    continue;
                }
                None => return Ok(None),
            }
        }
        let terminal = ThreadStatus::from_str_lossy(&t.status).is_some_and(|s| s.is_terminal());
        return Ok(terminal.then_some(t));
    }
    Ok(None)
}

/// Whether a settled chain tip failed because the execution budget its cohort
/// shares refused its provider-attempt reservation. The tip's signed terminal
/// record must carry the typed runtime failure naming the tip with the ledger
/// refusal code, and the ledger must record the refusal against the execution
/// budget. A member stopped by its own directive budget, or by its runtime's
/// local spend check, never matches.
pub fn tip_refused_by_shared_budget(
    state: &AppState,
    tip: &crate::state_store::ThreadDetail,
) -> anyhow::Result<bool> {
    if tip.status != ryeos_state::objects::ThreadStatus::Failed.as_str() {
        return Ok(false);
    }
    let Some(record) = state.state_store.get_thread_result_authoritative(
        &tip.chain_root_id,
        &tip.thread_id,
        &tip.status,
    )?
    else {
        return Ok(false);
    };
    let Some(error) = record.error else {
        return Ok(false);
    };
    let Ok(failure) = serde_json::from_value::<ryeos_runtime::RuntimeFailure>(error) else {
        return Ok(false);
    };
    if failure.validate().is_err()
        || failure.diagnostic_locator.thread_id != tip.thread_id
        || failure.code != SHARED_BUDGET_REFUSAL_CODE
    {
        return Ok(false);
    }
    // The runtime's code says a ledger refused the reservation, not which
    // budget did. The ledger records that: only a refusal by the execution
    // budget, which every sibling of the cohort draws from, halts the window.
    // A refusal by the member's own narrower directive budget does not.
    let Some(accounting) = state.accounting.as_ref() else {
        return Ok(false);
    };
    accounting.thread_refused_by_execution_budget(&tip.thread_id)
}

/// Why a launch-window member was tombstoned before it launched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TombstoneCause {
    /// A sibling of the same follow cohort was refused by the execution
    /// budget the cohort shares, which halted the cohort's window.
    BudgetExhausted,
    /// An ancestor of the member was stopped (or nothing proves a budget
    /// halt): the plain cancel-before-launch outcome.
    AncestorCancelled,
}

/// Why `member`'s launch-window row was tombstoned. The tombstone itself does
/// not say, so the cause is read back from durable facts: it is
/// [`TombstoneCause::BudgetExhausted`] only when another member of the same
/// follow cohort has a settled chain tip refused by the shared execution
/// budget, and no chain in the member's launch lineage (its own included)
/// carries a stop. A stop always wins, so an ancestor cancel racing a budget
/// halt keeps the cancel outcome.
pub fn tombstone_cause(
    state: &AppState,
    member: &crate::state_store::ThreadDetail,
) -> anyhow::Result<TombstoneCause> {
    tombstone_cause_judged_by(state, member, &tip_refused_by_shared_budget)
}

/// [`tombstone_cause`] with the shared-budget refusal judged by `refused`, so
/// a test can seed the cohort and lineage facts without a spend ledger.
#[cfg(any(test, feature = "test-support"))]
pub fn tombstone_cause_with_refusal_judge(
    state: &AppState,
    member: &crate::state_store::ThreadDetail,
    refused: &dyn Fn(&AppState, &crate::state_store::ThreadDetail) -> anyhow::Result<bool>,
) -> anyhow::Result<TombstoneCause> {
    tombstone_cause_judged_by(state, member, refused)
}

fn tombstone_cause_judged_by(
    state: &AppState,
    member: &crate::state_store::ThreadDetail,
    refused: &dyn Fn(&AppState, &crate::state_store::ThreadDetail) -> anyhow::Result<bool>,
) -> anyhow::Result<TombstoneCause> {
    if launch_lineage_stopped(state, member)? {
        return Ok(TombstoneCause::AncestorCancelled);
    }
    let Some(waiter) = state
        .state_store
        .get_follow_waiter_by_child_chain(&member.chain_root_id)?
    else {
        return Ok(TombstoneCause::AncestorCancelled);
    };
    for sibling in &waiter.children {
        if sibling.child_chain_root_id == member.chain_root_id {
            continue;
        }
        if let Some(tip) = chain_hard_terminal_tip(state, &sibling.child_chain_root_id)?
            && refused(state, &tip)?
        {
            return Ok(TombstoneCause::BudgetExhausted);
        }
    }
    Ok(TombstoneCause::AncestorCancelled)
}

/// Whether any thread of `member`'s chain, or of a chain above it in its
/// launch lineage, carries a durable stop. The walk goes up one chain per
/// step through each segment's child link; it is bounded and fails closed.
fn launch_lineage_stopped(
    state: &AppState,
    member: &crate::state_store::ThreadDetail,
) -> anyhow::Result<bool> {
    if member.runtime.stop_intent.is_some() {
        return Ok(true);
    }
    let mut seen = BTreeSet::new();
    let mut frontier = vec![member.chain_root_id.clone()];
    for _ in 0..LINEAGE_STOP_WALK_MAX_DEPTH {
        let mut next = Vec::new();
        for chain in frontier {
            if !seen.insert(chain.clone()) {
                continue;
            }
            for segment in state.state_store.list_chain_threads(&chain)? {
                if segment.runtime.stop_intent.is_some() {
                    return Ok(true);
                }
                if let Some((parent, _relation)) = state
                    .state_store
                    .child_link_parent_and_relation(&segment.thread_id)?
                {
                    let parent_chain = match state.state_store.get_thread(&parent)? {
                        Some(parent_thread) => {
                            if parent_thread.runtime.stop_intent.is_some() {
                                return Ok(true);
                            }
                            parent_thread.chain_root_id
                        }
                        None => parent,
                    };
                    next.push(parent_chain);
                }
            }
        }
        if next.is_empty() {
            return Ok(false);
        }
        frontier = next;
    }
    anyhow::bail!(
        "launch lineage of {} is unresolved after {LINEAGE_STOP_WALK_MAX_DEPTH} chains",
        member.thread_id
    )
}

/// Finalize a never-launched member as halted by the shared spend budget:
/// `cancelled` with outcome [`BUDGET_EXHAUSTED_OUTCOME_CODE`] and a typed
/// runtime failure carrying the same code and naming the thread, so a
/// following graph reads why the member did not run. `launch_owner` is the
/// claim the caller holds, when it holds one. The one finalization every path
/// that settles a budget-halted member goes through.
pub fn finalize_budget_exhausted(
    state: &AppState,
    thread_id: &str,
    launch_owner: Option<&str>,
) -> anyhow::Result<()> {
    let failure = ryeos_runtime::RuntimeFailure::platform(
        thread_id,
        BUDGET_EXHAUSTED_OUTCOME_CODE,
        BUDGET_EXHAUSTED_OUTCOME_CODE,
        BUDGET_EXHAUSTED_SUMMARY,
        false,
    );
    let params = ThreadFinalizeParams {
        thread_id: thread_id.to_string(),
        status: "cancelled".to_string(),
        outcome_code: Some(BUDGET_EXHAUSTED_OUTCOME_CODE.to_string()),
        result: None,
        error: Some(serde_json::to_value(failure).context("encode budget halt failure")?),
        metadata: None,
        artifacts: Vec::new(),
        final_cost: None,
        summary_json: None,
    };
    match launch_owner {
        Some(owner) => state.threads.finalize_thread_owned(&params, owner)?,
        None => state.threads.finalize_thread(&params)?,
    };
    Ok(())
}

/// Finalize a tombstoned member from inside its own launch, after the launcher
/// took the claim and observed the tombstone. A budget halt finalizes through
/// [`finalize_budget_exhausted`]; any other cause keeps the launcher's plain
/// cancel-before-launch outcome. The caller discards the window row and wakes
/// the follow chain.
pub fn finalize_tombstoned_launch(
    state: &AppState,
    thread_id: &str,
    launch_owner: &str,
    cause: TombstoneCause,
) -> anyhow::Result<()> {
    match cause {
        TombstoneCause::BudgetExhausted => {
            finalize_budget_exhausted(state, thread_id, Some(launch_owner))
        }
        TombstoneCause::AncestorCancelled => {
            state.threads.finalize_thread_owned(
                &ThreadFinalizeParams {
                    thread_id: thread_id.to_string(),
                    status: "cancelled".into(),
                    outcome_code: Some("cancelled".into()),
                    result: None,
                    error: Some(json!({"reason": "ancestor_cancelled_before_launch"})),
                    metadata: None,
                    artifacts: Vec::new(),
                    final_cost: None,
                    summary_json: None,
                },
                launch_owner,
            )?;
            Ok(())
        }
    }
}

/// Settle the members a halting launch-window release tombstoned. Each
/// never-launched member is finalized through [`finalize_budget_exhausted`]
/// and its window row is discarded once the thread is settled. A member whose
/// launch claim is still live is left to its launcher, which observes the
/// tombstone after claiming and finalizes it with the same cause. Returns the
/// chain roots that were settled here.
pub fn settle_budget_halted_members(
    state: &AppState,
    chain_roots: &[String],
) -> anyhow::Result<Vec<String>> {
    let mut settled = Vec::new();
    for chain_root in chain_roots {
        let Some(thread) = state.state_store.get_thread(chain_root)? else {
            state.state_store.discard_window_member(chain_root)?;
            continue;
        };
        if launch_claim_live(state, &thread.thread_id)? {
            continue;
        }
        let terminal = crate::state_store::is_terminal_status(&thread.status);
        // Only a row that provably never crossed attachment is settled here; a
        // process-bearing row stays on its own launcher's path.
        if !terminal && (thread.status != "created" || thread.runtime.process_identity.is_some()) {
            continue;
        }
        if !terminal {
            finalize_budget_exhausted(state, &thread.thread_id, None)?;
            settled.push(chain_root.clone());
        }
        state.state_store.discard_window_member(chain_root)?;
    }
    Ok(settled)
}

fn launch_claim_live(state: &AppState, thread_id: &str) -> anyhow::Result<bool> {
    Ok(state
        .state_store
        .get_launch_claim(thread_id)?
        .is_some_and(|claim| claim.lease_expires_at_ms > lillux::time::timestamp_millis()))
}

/// The outcome code and error reason for cancelling a never-launched
/// descendant because an ancestor was cancelled. A flagged `dispatch` child is
/// cancelled because its session ended, and says so; any other descendant keeps
/// the plain cancel outcome.
fn unlaunched_cancel_outcome(
    state: &AppState,
    thread_id: &str,
) -> anyhow::Result<(&'static str, &'static str)> {
    Ok(
        if state
            .state_store
            .flagged_dispatch_parent(thread_id)?
            .is_some()
        {
            (PARENT_END_OUTCOME_CODE, PARENT_END_REASON)
        } else {
            ("cancelled", "ancestor_cancelled_before_launch")
        },
    )
}

/// Settle one tombstoned launch-window member that no launcher owns, with the
/// cause [`tombstone_cause`] reads back: a budget halt finalizes through
/// [`finalize_budget_exhausted`], anything else with the ancestor-cancel
/// outcome. Only a `created` row with no process identity and no live launch
/// claim is finalized; a process-bearing row stays on the signal cascade and
/// its launcher's path, and a claimed row is finalized by its launcher. The
/// window row is discarded once the thread is terminal or provably never
/// launched. Returns the cause when this call finalized the thread; the
/// caller wakes the member's follow chain (or leaves that to follow
/// reconciliation).
pub fn settle_tombstoned_member(
    state: &AppState,
    chain_root: &str,
) -> anyhow::Result<Option<TombstoneCause>> {
    let Some(thread) = state.state_store.get_thread(chain_root)? else {
        state.state_store.discard_window_member(chain_root)?;
        return Ok(None);
    };
    let terminal = crate::state_store::is_terminal_status(&thread.status);
    if !terminal && launch_claim_live(state, &thread.thread_id)? {
        return Ok(None);
    }
    let mut finalized = None;
    if !terminal && thread.status == "created" && thread.runtime.process_identity.is_none() {
        let cause = tombstone_cause(state, &thread)?;
        match cause {
            TombstoneCause::BudgetExhausted => {
                finalize_budget_exhausted(state, &thread.thread_id, None)?;
            }
            TombstoneCause::AncestorCancelled => {
                let (outcome_code, reason) = unlaunched_cancel_outcome(state, &thread.thread_id)?;
                state.threads.finalize_thread(&ThreadFinalizeParams {
                    thread_id: thread.thread_id.clone(),
                    status: "cancelled".into(),
                    outcome_code: Some(outcome_code.to_string()),
                    result: None,
                    error: Some(json!({ "reason": reason })),
                    metadata: None,
                    artifacts: Vec::new(),
                    final_cost: None,
                    summary_json: None,
                })?;
            }
        }
        finalized = Some(cause);
    }
    if terminal || thread.status == "created" {
        state.state_store.discard_window_member(chain_root)?;
    }
    Ok(finalized)
}

/// Settle every tombstoned launch-window member no launcher owns, through
/// [`settle_tombstoned_member`]. Startup runs it before follow
/// reconciliation, and the periodic recovery pass runs it again, so a member
/// left `created` by a crash between a window halt and its settlement, or by
/// a settlement that failed on a live daemon, is retried and settled with the
/// cause the durable facts give, never stranded.
pub fn repair_cancelled_window_members(state: &AppState) -> anyhow::Result<()> {
    for root in state.state_store.list_cancelled_window_members()? {
        settle_tombstoned_member(state, &root)?;
    }
    Ok(())
}

/// The intent a cascade mode asks for.
fn mode_intent(mode: CascadeMode) -> StopIntent {
    match mode {
        CascadeMode::Graceful => StopIntent::Cancel,
        CascadeMode::Hard => StopIntent::Kill,
    }
}

/// Signal one thread's verified execution identity per `mode`, resolving it at
/// signal time. Returns a report value and NEVER errors: a missing/unreadable
/// row or an absent/incomplete identity yields a skip marker, so one unreachable
/// thread never aborts a wider cascade. The stop goes through the one recorded
/// stop ([`crate::thread_stop::stop_thread`]): its request is recorded as
/// `request` states it, with the intent `mode` asks for, and the stop intent
/// is tombstoned before the identity decision, closing the created→attach race
/// for every caller.
///
/// A terminal row is still signalled when it retains an attached identity: a
/// managed runtime may self-finalize before the outer owned wrapper has exited.
pub fn signal_thread(
    state: &AppState,
    thread_id: &str,
    mode: CascadeMode,
    request: &StopRequest,
) -> Value {
    let store = &state.state_store;
    let thread = match store.get_thread(thread_id) {
        Ok(Some(thread)) => thread,
        Ok(None) => return json!({ "thread_id": thread_id, "skipped": "no_thread_row" }),
        Err(e) => {
            return json!({ "thread_id": thread_id, "skipped": "read_error", "error": format!("{e:#}") });
        }
    };
    let request = request.with_intent(mode_intent(mode));
    let outcome = match crate::thread_stop::stop_thread(state, thread_id, &request) {
        Ok(outcome) => outcome,
        Err(error) => {
            return json!({
                "thread_id": thread_id,
                "skipped": "stop_tombstone_failed",
                "error": format!("{error:#}"),
            });
        }
    };
    let runtime = &outcome.runtime;
    let mut report = if let Some(stopped) = outcome.kill.as_ref() {
        json!({
            "thread_id": thread_id,
            "pgid": stopped.pgid,
            "action": format!("{:?}", stopped.action),
            "method": stopped.result.method,
            "result": if stopped.result.success { "stopped" } else { STOP_UNPROVEN },
        })
    } else if crate::state_store::is_terminal_status(&thread.status)
        && runtime.process_identity.is_none()
    {
        json!({ "thread_id": thread_id, "skipped": "terminal", "status": thread.status })
    } else if let Some(pgid) = runtime.pgid.filter(|pgid| *pgid > 0) {
        json!({ "thread_id": thread_id, "pgid": pgid, "skipped": "no_process_identity" })
    } else {
        json!({
            "thread_id": thread_id,
            "skipped": if runtime.pgid.is_some() { "invalid_pgid" } else { "no_pgid" },
        })
    };
    match crate::scoped_producer_stop::stop_scoped_producer_for_root(
        state,
        thread_id,
        Duration::from_secs(60),
    ) {
        Ok(()) => report["scoped_child_settlement"] = json!("settled"),
        Err(error) => {
            report["scoped_child_settlement"] = json!("failed");
            report["scoped_child_error"] = json!(format!("{error:#}"));
        }
    }
    report
}

/// Signal one descendant of a cascade. An inline in-process child is a
/// descendant like any other thread in its parent's chain, but its handler is
/// a daemon-owned task with no cancellation contract, so the store refuses a
/// stop request on its row and there is nothing to signal. Its stop is
/// reported from its own row instead: a terminal handler is a proven stop, a
/// running one is not. A direct stop of such a thread as the cascade target
/// still goes through `signal_thread` and keeps the store's refusal.
fn signal_descendant(
    state: &AppState,
    root_thread_id: &str,
    thread_id: &str,
    mode: CascadeMode,
) -> Value {
    let thread = match state.state_store.get_thread(thread_id) {
        Ok(Some(thread)) => thread,
        Ok(None) => return json!({ "thread_id": thread_id, "skipped": "no_thread_row" }),
        Err(e) => {
            return json!({ "thread_id": thread_id, "skipped": "read_error", "error": format!("{e:#}") });
        }
    };
    let in_process_handler = thread
        .runtime
        .launch_metadata
        .as_ref()
        .and_then(|metadata| metadata.launch_driver)
        == Some(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler);
    if !in_process_handler {
        // A flagged child reached by a cascade is stopped because the session
        // above it is being stopped: the same parent-end stop the sweep
        // writes, asked by its parent. Any other descendant is stopped by the
        // cascade from the thread whose stop reached it.
        let request = match state.state_store.flagged_dispatch_parent(thread_id) {
            Ok(Some(parent)) => StopRequest::new(
                mode_intent(mode),
                StopRequestOrigin::ParentEnd,
                StopRequester::Thread(parent),
            ),
            Ok(None) | Err(_) => StopRequest::new(
                mode_intent(mode),
                StopRequestOrigin::Cascade,
                StopRequester::Thread(root_thread_id.to_owned()),
            ),
        };
        return signal_thread(state, thread_id, mode, &request);
    }
    in_process_descendant_report(thread_id, &thread.status)
}

/// The cascade report for an in-process handler descendant at `status`.
/// Terminal: the stop is proven by the row itself. Not terminal: the
/// handler is still running with no cancellation contract, so the stop is
/// unproven and the cascade says so.
fn in_process_descendant_report(thread_id: &str, status: &str) -> Value {
    if crate::state_store::is_terminal_status(status) {
        json!({
            "thread_id": thread_id,
            "in_process_handler": "terminal",
            "status": status,
        })
    } else {
        json!({
            "thread_id": thread_id,
            "skipped": "in_process_handler_running",
            "status": status,
        })
    }
}

/// Stop a thread and its live descendants: signal the target per `mode`, then
/// cascade to every live descendant. `cancel` → graceful (SIGTERM, which both
/// runtimes now honour cooperatively); `kill` → hard SIGKILL. The single shared
/// entry point for `commands.submit` and `runtime.submit_command`, so both the
/// operator and runtime control paths stop the target itself — not only its
/// children. `request` records who asked for the target's stop and why; the
/// parent-end sweep is the only caller that states
/// [`StopRequestOrigin::ParentEnd`] for a target, and descendants take theirs
/// from their own link.
pub fn stop_thread_and_descendants(
    state: &AppState,
    thread_id: &str,
    mode: CascadeMode,
    request: &StopRequest,
) -> anyhow::Result<(Value, Vec<String>)> {
    let queued = cancel_queued_descendants(state, thread_id)?;
    let target = signal_thread(state, thread_id, mode, request);
    let descendants = cascade_descendants(state, thread_id, mode)?;
    if descendant_stop_unproven(&target) {
        anyhow::bail!("target stop or scoped-child settlement unproven for {thread_id}: {target}");
    }
    Ok((
        json!({ "target": target, "descendants": descendants, "queued": queued }),
        queued,
    ))
}

/// Outcome code of a child stopped because the session that spawned it ended.
/// The child finalizes as stopped (cancelled or killed per its stop intent),
/// never as failed, whether the stop was graceful or forced.
pub const PARENT_END_OUTCOME_CODE: &str = "cancelled_by_parent_end";

/// Error reason recorded on a child stopped because its session ended.
pub const PARENT_END_REASON: &str = "parent_session_ended";

/// Grace a flagged child gets to stop cooperatively before it is forced, when
/// the node does not state one.
pub const PARENT_END_GRACE_DEFAULT: Duration = Duration::from_secs(30);

/// Hard ceiling on the grace; a larger configured value is clamped to it.
pub const PARENT_END_GRACE_MAX: Duration = Duration::from_secs(300);

/// The grace to apply for a configured value: the default when none is
/// configured, otherwise the value clamped to [`PARENT_END_GRACE_MAX`].
pub fn parent_end_grace(configured: Option<Duration>) -> Duration {
    configured.map_or(PARENT_END_GRACE_DEFAULT, |grace| {
        grace.min(PARENT_END_GRACE_MAX)
    })
}

/// How long a stopped child's row is given to reach a terminal on its own
/// before it is finalized on its behalf: the grace, at most this long.
const PARENT_END_SETTLE_WAIT_MAX: Duration = Duration::from_secs(5);

/// Poll interval while waiting for a stopped child to reach a terminal.
const PARENT_END_POLL: Duration = Duration::from_millis(50);

/// Links read per page when sweeping for children of ended parents.
const PARENT_END_SWEEP_BATCH: usize = 256;

/// What a parent-end stop did, per flagged child.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ParentEndStopReport {
    /// Ended parents the report covers (a sweep may cover several).
    pub parents: usize,
    /// Children this call saw reach a stopped terminal.
    pub stopped: Vec<String>,
    /// Children that were already terminal and were left untouched.
    pub already_terminal: Vec<String>,
    /// Children that could not be stopped, with the reason. Each stays
    /// non-terminal (or unproven) and is retried by the next sweep.
    pub failed: Vec<(String, String)>,
}

impl ParentEndStopReport {
    fn absorb(&mut self, other: ParentEndStopReport) {
        self.parents += other.parents;
        self.stopped.extend(other.stopped);
        self.already_terminal.extend(other.already_terminal);
        self.failed.extend(other.failed);
    }
}

/// Whether the session chain `thread_id` belongs to has ended: every segment
/// is terminal and at least one is not a `continued` hand-off, so the tail
/// segment is over and has no successor. A chain whose tail is still live, or
/// whose last segment is `continued` with no successor yet, has not ended. A
/// thread with no row is not an ended session.
pub fn session_chain_has_ended(store: &StateStore, thread_id: &str) -> anyhow::Result<bool> {
    if store.get_thread(thread_id)?.is_none() {
        return Ok(false);
    }
    let mut tail_ended = false;
    for segment in chain_segment_ids_in(store, thread_id)? {
        let Some(row) = store.get_thread(&segment)? else {
            continue;
        };
        if !crate::state_store::is_terminal_status(&row.status) {
            return Ok(false);
        }
        if row.status != ryeos_state::objects::ThreadStatus::Continued.as_str() {
            tail_ended = true;
        }
    }
    Ok(tail_ended)
}

/// The flagged `dispatch` children of every segment of the session chain
/// `thread_id` belongs to, in segment order then spawn order. A session that
/// continued keeps its flagged children linked to the segment that launched
/// them; the session they belong to is the whole chain.
pub fn session_flagged_dispatch_children(
    store: &StateStore,
    thread_id: &str,
) -> anyhow::Result<Vec<String>> {
    let mut children = Vec::new();
    for segment in chain_segment_ids_in(store, thread_id)? {
        children.extend(store.flagged_dispatch_children(&segment)?);
    }
    Ok(children)
}

/// Stop the flagged `dispatch` children of an ended session. Unflagged
/// children and children of any other relation are never touched.
///
/// `parent_thread_id` names any segment of the session's chain. The session
/// ends with its TAIL: the flagged children of every segment are stopped when
/// the chain has ended (see [`session_chain_has_ended`]), never at a
/// `continued` hand-off, and nothing is stopped while the chain is live. The
/// session chain is resolved from the daemon's own thread records, the same
/// chain root the session's spend draws are keyed by.
///
/// Each live child is stopped gracefully (its descendants with it); one still
/// not terminal after `grace` (clamped to [`PARENT_END_GRACE_MAX`]) is forced.
/// Either way it finalizes as stopped with outcome
/// [`PARENT_END_OUTCOME_CODE`], never failed. A zero grace forces at once.
///
/// This takes no hosted-operation gate and holds no store lock across a wait,
/// so it is safe to run while the parent is still terminalizing. A child that
/// cannot be stopped is recorded in the report and does not affect the others;
/// only failing to list the parent's children is an error.
pub fn stop_flagged_children_on_parent_end(
    state: &AppState,
    parent_thread_id: &str,
    grace: Duration,
) -> anyhow::Result<ParentEndStopReport> {
    let grace = grace.min(PARENT_END_GRACE_MAX);
    let mut report = ParentEndStopReport {
        parents: 1,
        ..ParentEndStopReport::default()
    };
    if !session_chain_has_ended(&state.state_store, parent_thread_id)
        .with_context(|| format!("resolve the session chain of {parent_thread_id}"))?
    {
        return Ok(ParentEndStopReport::default());
    }
    let mut live = Vec::new();
    for child in session_flagged_dispatch_children(&state.state_store, parent_thread_id)
        .with_context(|| format!("list the flagged children of {parent_thread_id}"))?
    {
        match state.state_store.get_thread(&child) {
            Ok(Some(thread)) if crate::state_store::is_terminal_status(&thread.status) => {
                report.already_terminal.push(child);
            }
            Ok(Some(_)) => live.push(child),
            Ok(None) => report.failed.push((child, "no thread row".to_string())),
            Err(error) => report.failed.push((child, format!("{error:#}"))),
        }
    }
    // Children stop in parallel, so the wait is the longest grace, not their
    // sum, and one child's failure never holds up another.
    let results = std::thread::scope(|scope| {
        let handles = live
            .iter()
            .map(|child| scope.spawn(move || stop_flagged_child(state, child, grace)))
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .zip(&live)
            .map(|(handle, child)| {
                let result = handle
                    .join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("stop worker panicked")));
                (child.clone(), result)
            })
            .collect::<Vec<_>>()
    });
    for (child, result) in results {
        match result {
            Ok(()) => report.stopped.push(child),
            Err(error) => {
                tracing::warn!(
                    parent_thread_id,
                    child_thread_id = %child,
                    error = %format!("{error:#}"),
                    "failed to stop a flagged child at the end of its session; the next sweep retries"
                );
                report.failed.push((child, format!("{error:#}")));
            }
        }
    }
    Ok(report)
}

/// Stop the flagged children of every ended parent that still has one live:
/// the children found by walking the unsettled child links, grouped by parent,
/// and stopped with [`stop_flagged_children_on_parent_end`]. A parent counts as
/// ended when its whole session chain has ended (see [`session_chain_has_ended`]),
/// not when it is merely a continued segment. Pages through
/// the links in bounded batches; idempotent, and the repair for a parent that
/// ended without its own stop running (a crash between its terminal commit and
/// the stop, or a child linked after the parent ended).
pub fn stop_flagged_children_of_ended_parents(
    state: &AppState,
    grace: Duration,
) -> anyhow::Result<ParentEndStopReport> {
    // One entry per session chain, keyed by chain root.
    let mut parents = std::collections::BTreeMap::new();
    let mut after = String::new();
    loop {
        let page = state
            .state_store
            .unsettled_child_links(&after, PARENT_END_SWEEP_BATCH)?;
        let Some(last) = page.last() else {
            break;
        };
        after.clone_from(last);
        let full_page = page.len() == PARENT_END_SWEEP_BATCH;
        for child in &page {
            let Some(parent_id) = state.state_store.flagged_dispatch_parent(child)? else {
                continue;
            };
            let Some(thread) = state.state_store.get_thread(child)? else {
                continue;
            };
            if crate::state_store::is_terminal_status(&thread.status) {
                continue;
            }
            if let Some(parent) = state.state_store.get_thread(&parent_id)?
                && session_chain_has_ended(&state.state_store, &parent_id)?
            {
                parents.insert(parent.chain_root_id, parent_id);
            }
        }
        if !full_page {
            break;
        }
    }
    let mut report = ParentEndStopReport::default();
    for parent in parents.values() {
        report.absorb(stop_flagged_children_on_parent_end(state, parent, grace)?);
    }
    Ok(report)
}

fn child_is_terminal(state: &AppState, child: &str) -> anyhow::Result<bool> {
    let thread = state
        .state_store
        .get_thread(child)?
        .ok_or_else(|| anyhow::anyhow!("thread row missing for {child}"))?;
    Ok(crate::state_store::is_terminal_status(&thread.status))
}

/// How long to wait for a stopped child's row before finalizing it on its
/// behalf.
fn parent_end_settle_wait(grace: Duration) -> Duration {
    grace.min(PARENT_END_SETTLE_WAIT_MAX)
}

/// Wait until `child` is terminal or the grace runs out; `true` means it ran
/// out. Once the graceful stop has returned (the process group is proven gone)
/// the remaining wait shrinks to the settle wait: only the child's own
/// launcher can still be finalizing it.
fn wait_for_child_terminal(
    state: &AppState,
    child: &str,
    grace: Duration,
    graceful: &std::thread::ScopedJoinHandle<'_, anyhow::Result<()>>,
) -> anyhow::Result<bool> {
    let mut deadline = std::time::Instant::now() + grace;
    let mut graceful_returned = false;
    loop {
        if child_is_terminal(state, child)? {
            return Ok(false);
        }
        let now = std::time::Instant::now();
        if !graceful_returned && graceful.is_finished() {
            graceful_returned = true;
            deadline = deadline.min(now + parent_end_settle_wait(grace));
        }
        if now >= deadline {
            return Ok(true);
        }
        std::thread::sleep(PARENT_END_POLL.min(deadline - now));
    }
}

/// Stop one flagged child and its descendants and see it terminal.
fn stop_flagged_child(state: &AppState, child: &str, grace: Duration) -> anyhow::Result<()> {
    let request = parent_end_request(state, child, StopIntent::Cancel)?;
    stop_flagged_child_with(state, child, grace, || {
        stop_thread_and_descendants(state, child, CascadeMode::Graceful, &request).map(|_| ())
    })
}

/// The stop request of a flagged child whose session ended: a parent-end stop
/// asked by its flagged parent.
fn parent_end_request(
    state: &AppState,
    child: &str,
    intent: StopIntent,
) -> anyhow::Result<StopRequest> {
    let parent = state
        .state_store
        .flagged_dispatch_parent(child)?
        .ok_or_else(|| anyhow::anyhow!("flagged child {child} has no flagged parent"))?;
    Ok(StopRequest::new(
        intent,
        StopRequestOrigin::ParentEnd,
        StopRequester::Thread(parent),
    ))
}

/// [`stop_flagged_child`] with the graceful stop supplied by the caller, so a
/// test can stand in for a launch that ignores the graceful stop and never
/// finalizes. Production always passes the real graceful stop.
#[doc(hidden)]
pub fn stop_flagged_child_with<G>(
    state: &AppState,
    child: &str,
    grace: Duration,
    graceful_stop: G,
) -> anyhow::Result<()>
where
    G: FnOnce() -> anyhow::Result<()> + Send,
{
    if grace.is_zero() {
        return force_flagged_child(state, child, grace);
    }
    std::thread::scope(|scope| {
        let graceful = scope.spawn(graceful_stop);
        let timed_out = match wait_for_child_terminal(state, child, grace, &graceful) {
            Ok(timed_out) => timed_out,
            Err(error) => {
                let _ = graceful.join();
                return Err(error);
            }
        };
        if !timed_out {
            // Terminal: the graceful stop returns once its group is gone.
            return graceful
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("graceful stop worker panicked")));
        }
        if graceful.is_finished() {
            // Stopped and proven, but nothing finalized the row: settle it on
            // its behalf as a graceful stop.
            graceful
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("graceful stop worker panicked")))?;
            return settle_flagged_child(state, child, CascadeMode::Graceful, grace);
        }
        // The grace ran out with the graceful stop still working: force it.
        // The hard stop makes the graceful one return.
        let forced = force_flagged_child(state, child, grace);
        let _ = graceful.join();
        forced
    })
}

/// Force-stop one flagged child and its descendants and settle it.
fn force_flagged_child(state: &AppState, child: &str, grace: Duration) -> anyhow::Result<()> {
    let request = parent_end_request(state, child, StopIntent::Kill)?;
    stop_thread_and_descendants(state, child, CascadeMode::Hard, &request)
        .with_context(|| format!("force-stop flagged child {child}"))?;
    settle_flagged_child(state, child, CascadeMode::Hard, grace)
}

/// After a proven stop, give the child's own launcher the settle wait to
/// finalize its row, then finalize it on its behalf as stopped. The durable
/// stop intent decides cancelled or killed and the parent-end outcome code;
/// the values passed here only name the intended shape.
fn settle_flagged_child(
    state: &AppState,
    child: &str,
    mode: CascadeMode,
    grace: Duration,
) -> anyhow::Result<()> {
    let wait = parent_end_settle_wait(grace);
    settle_stopped_descendants(state, child, mode, wait)?;
    let deadline = std::time::Instant::now() + wait;
    while !child_is_terminal(state, child)? {
        if std::time::Instant::now() >= deadline {
            let status = match mode {
                CascadeMode::Graceful => "cancelled",
                CascadeMode::Hard => "killed",
            };
            let finalized = state.threads.finalize_thread(&ThreadFinalizeParams {
                thread_id: child.to_string(),
                status: status.to_string(),
                outcome_code: Some(PARENT_END_OUTCOME_CODE.to_string()),
                result: None,
                error: Some(json!({ "reason": PARENT_END_REASON })),
                metadata: None,
                artifacts: Vec::new(),
                final_cost: None,
                summary_json: None,
            });
            if let Err(error) = finalized
                && !child_is_terminal(state, child)?
            {
                return Err(error).with_context(|| format!("settle stopped flagged child {child}"));
            }
            return Ok(());
        }
        std::thread::sleep(PARENT_END_POLL);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_end_grace_defaults_to_thirty_seconds_and_clamps_to_three_hundred() {
        assert_eq!(parent_end_grace(None), Duration::from_secs(30));
        assert_eq!(
            parent_end_grace(Some(Duration::from_secs(45))),
            Duration::from_secs(45)
        );
        assert_eq!(
            parent_end_grace(Some(Duration::from_secs(300))),
            Duration::from_secs(300)
        );
        assert_eq!(
            parent_end_grace(Some(Duration::from_secs(301))),
            Duration::from_secs(300)
        );
        assert_eq!(
            parent_end_grace(Some(Duration::from_secs(86_400))),
            Duration::from_secs(300)
        );
        assert_eq!(parent_end_grace(Some(Duration::ZERO)), Duration::ZERO);
    }

    #[test]
    fn parent_end_outcome_is_stopped_never_failed() {
        assert!(!ryeos_state::event_types::outcome_code_is_failure(
            PARENT_END_OUTCOME_CODE
        ));
    }

    #[test]
    fn hard_mode_always_kills_ignoring_declared_mode() {
        // Even a thread that declared a graceful mode is SIGKILLed under Hard.
        assert_eq!(
            stop_action(
                CascadeMode::Hard,
                Some(CancellationMode::Graceful { grace_secs: 30 })
            ),
            ShutdownAction::Hard
        );
        assert_eq!(stop_action(CascadeMode::Hard, None), ShutdownAction::Hard);
    }

    #[test]
    fn graceful_cancel_escalates_to_a_group_kill_after_its_grace() {
        // Every cancel is a proven stop: SIGTERM, grace, then the group kill,
        // never a signal with nothing awaited.
        assert!(matches!(
            stop_action(CascadeMode::Graceful, None),
            ShutdownAction::Graceful(_)
        ));
        assert_eq!(
            stop_action(
                CascadeMode::Graceful,
                Some(CancellationMode::Graceful { grace_secs: 2 })
            ),
            ShutdownAction::Graceful(Duration::from_secs(2))
        );
        // A launch that declared it can only be hard-stopped is killed at once.
        assert_eq!(
            stop_action(CascadeMode::Graceful, Some(CancellationMode::Hard)),
            ShutdownAction::Hard
        );
    }

    #[test]
    fn descendant_failure_cannot_be_reported_as_a_clean_cascade() {
        for skipped in ["stop_tombstone_failed", "read_error", "no_thread_row"] {
            assert!(descendant_stop_unproven(&json!({ "skipped": skipped })));
        }
        assert!(descendant_stop_unproven(
            &json!({ "scoped_child_settlement": "failed" })
        ));
        assert!(descendant_stop_unproven(
            &json!({ "result": STOP_UNPROVEN, "method": "sigkill_delivered_unsettled" })
        ));
        assert!(!descendant_stop_unproven(
            &json!({ "result": "stopped", "method": "already_dead" })
        ));
        assert!(!descendant_stop_unproven(&json!({
            "signal": "SIGTERM",
            "result": "sent",
            "scoped_child_settlement": "settled"
        })));
    }

    #[test]
    fn in_process_descendant_stop_is_proven_only_by_its_terminal() {
        for status in ["running", "created"] {
            let report = in_process_descendant_report("T-in-process-child", status);
            assert_eq!(report["skipped"], "in_process_handler_running");
            assert!(
                descendant_stop_unproven(&report),
                "a {status} in-process descendant must not count as stopped"
            );
        }
        for status in ["cancelled", "killed", "completed", "failed"] {
            let report = in_process_descendant_report("T-in-process-child", status);
            assert_eq!(report["in_process_handler"], "terminal");
            assert_eq!(report["status"], status);
            assert!(
                !descendant_stop_unproven(&report),
                "a {status} in-process descendant is a proven stop"
            );
        }
    }
}
