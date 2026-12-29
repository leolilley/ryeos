//! A follow-up, interrupt or decline that is queued for a running thread has a
//! durable record on the thread's chain and exactly one outcome.
//!
//! The record is an `act_queued` event written when the act is admitted: who
//! acted, the act, the grant the act was admitted on (its file digest and the
//! authority-log position that holds it) and the thread's owner at that time.
//! The act is judged again by the one check when it is delivered, and the
//! answer is an `act_outcome` event. An adapter hands the act on only from
//! [`deliver_queued_act`]'s `Delivered` return, which comes after the outcome
//! is appended. The in-memory live-input queue is staging only.

use std::sync::Mutex;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::launch_authority::{LaunchInputs, LaunchRefusal, admit_launch};
use crate::state::AppState;
use crate::state_store::{NewEventRecord, StateStore};

/// Serializes judging and the outcome append, so a queued act gets one outcome
/// even when two boundaries reach it together.
static JUDGING: Mutex<()> = Mutex::new(());

const SCHEMA: &str = "ryeos.thread.queued_act.v1";
/// The code of an outcome for an act whose staging was lost.
pub const ACT_QUEUE_LOST: &str = "act_queue_lost";
/// The code of an outcome for an act whose grant's recorded position no longer holds.
pub const ACT_GRANT_POSITION_LOST: &str = "act_grant_position_lost";
/// The code of an outcome for an act whose thread changed owner after it was queued.
pub const ACT_OWNER_CHANGED: &str = "act_owner_changed";
/// A read the node needs to judge failed; nothing was written and a later
/// boundary may try again.
pub const AUTHORITY_UNAVAILABLE: &str = "authority_unavailable";

/// The acts a thread queues.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueuedActKind {
    Followup,
    Interrupt,
    Decline,
}

impl QueuedActKind {
    /// The capability the act is judged by.
    pub fn capability(self) -> &'static str {
        match self {
            Self::Followup => "ryeos.act.thread.followup",
            Self::Interrupt => "ryeos.act.thread.interrupt",
            Self::Decline => "ryeos.act.thread.decline",
        }
    }
}

/// What an `act_queued` event holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueuedAct {
    pub schema: String,
    pub act: QueuedActKind,
    /// The principal that acted: the act is an event of this identity.
    pub acting_principal: String,
    /// The digest of the grant file the act was admitted on.
    pub grant_digest: String,
    /// Where the authority log holds that grant: the entry's sequence and its
    /// envelope hash.
    pub log_seq: u64,
    pub log_envelope_hash: String,
    /// The thread's owner when the act was queued.
    pub owner_at_queue: String,
}

/// What became of a queued act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judgement {
    /// Judged and handed on: the outcome is on the chain.
    Delivered,
    /// Judged and refused, with the typed code: the outcome is on the chain.
    Refused(String),
    /// The node could not read what it needs; nothing was written.
    Unavailable(String),
}

/// What reading the grant's recorded position found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PositionRead {
    /// The log holds the position and its digest.
    Holds,
    /// The log was read and the position does not hold: a refusal.
    Lost,
    /// The log could not be read: nothing is judged.
    Unreadable(String),
}

/// What reading the thread's owner found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerRead {
    Known(String),
    /// The read worked and the thread has no owner now.
    Absent,
    /// The read failed: nothing is judged.
    Unreadable(String),
}

/// What the node reads to judge a queued act again.
pub struct Held {
    /// The grant's recorded position, read from the authority log.
    pub position: PositionRead,
    /// The thread's owner now.
    pub owner_now: OwnerRead,
    /// The one check's answer for the stored principal and capability.
    pub check: Result<(), LaunchRefusal>,
}

/// Judge `queued` against `held`. Pure: the reads were already made. A read
/// that failed is `Unavailable` whatever else was read; only a read that
/// answered can refuse.
pub fn judge(queued: &QueuedAct, held: Held) -> Judgement {
    if let OwnerRead::Unreadable(reason) = &held.owner_now {
        return Judgement::Unavailable(reason.clone());
    }
    if let PositionRead::Unreadable(reason) = &held.position {
        return Judgement::Unavailable(reason.clone());
    }
    if let Err(LaunchRefusal::Unavailable(reason)) = &held.check {
        return Judgement::Unavailable(reason.clone());
    }
    if held.position == PositionRead::Lost {
        return Judgement::Refused(ACT_GRANT_POSITION_LOST.to_owned());
    }
    if held.owner_now != OwnerRead::Known(queued.owner_at_queue.clone()) {
        return Judgement::Refused(ACT_OWNER_CHANGED.to_owned());
    }
    match held.check {
        Ok(()) => Judgement::Delivered,
        Err(refusal) => Judgement::Refused(refusal.code().to_owned()),
    }
}

fn outcome_payload(queued_chain_seq: i64, act: QueuedActKind, judgement: &Judgement) -> Value {
    let (result, code) = match judgement {
        Judgement::Delivered => ("delivered", None),
        Judgement::Refused(code) => ("refused", Some(code.as_str())),
        Judgement::Unavailable(_) => unreachable!("an unavailable judgement writes no outcome"),
    };
    json!({
        "schema": SCHEMA,
        "queued_chain_seq": queued_chain_seq,
        "act": act,
        "result": result,
        "code": code,
    })
}

/// The queued acts of a chain with their outcome, if any, oldest first.
fn read_chain(
    store: &StateStore,
    chain_root_id: &str,
) -> Result<Vec<(i64, QueuedAct, Option<Value>)>> {
    let wanted = [
        ryeos_state::event_types::ACT_QUEUED.to_owned(),
        ryeos_state::event_types::ACT_OUTCOME.to_owned(),
    ];
    let mut queued: Vec<(i64, QueuedAct, Option<Value>)> = Vec::new();
    let mut outcomes: Vec<(i64, Value)> = Vec::new();
    let mut after = None;
    loop {
        let page = store
            .replay_events_of_types(chain_root_id, None, after, 200, 1 << 20, Some(&wanted))
            .context("read the chain's queued acts")?;
        if page.events.is_empty() {
            break;
        }
        for event in &page.events {
            after = Some(event.chain_seq);
            if event.event_type == ryeos_state::event_types::ACT_QUEUED {
                let act: QueuedAct = serde_json::from_value(event.payload.clone())
                    .context("a queued act's record is malformed")?;
                queued.push((event.chain_seq, act, None));
            } else if let Some(seq) = event.payload["queued_chain_seq"].as_i64() {
                outcomes.push((seq, event.payload.clone()));
            }
        }
        if !page.has_more {
            break;
        }
    }
    for (seq, outcome) in outcomes {
        if let Some(entry) = queued.iter_mut().find(|entry| entry.0 == seq) {
            // The first outcome written is the one outcome.
            entry.2.get_or_insert(outcome);
        }
    }
    Ok(queued)
}

fn append(
    store: &StateStore,
    chain_root_id: &str,
    thread_id: &str,
    event_type: &str,
    payload: Value,
) -> Result<i64> {
    let persisted = store.append_events(
        chain_root_id,
        thread_id,
        &[NewEventRecord {
            event_type: event_type.to_owned(),
            storage_class: "indexed".to_owned(),
            payload,
        }],
    )?;
    persisted
        .first()
        .map(|event| event.chain_seq)
        .ok_or_else(|| anyhow!("an event append returned no event"))
}

/// Record that `acting_principal` queued `act` on `thread_id`: pin the grant
/// it is admitted on by digest and log position, and the thread's owner now.
/// Returns the queued event's chain sequence, the act's identity.
pub fn record_queued(
    state: &AppState,
    chain_root_id: &str,
    thread_id: &str,
    acting_principal: &str,
    act: QueuedActKind,
) -> Result<i64> {
    let inputs = LaunchInputs::for_launch(
        state,
        acting_principal,
        None,
        None,
        &[act.capability().to_owned()],
        &[thread_id],
    );
    let owner = match owner_read(&inputs) {
        OwnerRead::Known(owner) => owner,
        OwnerRead::Absent => bail!("the thread has no owner to queue an act for"),
        OwnerRead::Unreadable(reason) => bail!("read the thread's owner: {reason}"),
    };
    let (grant_digest, log_seq, log_envelope_hash) = pinned_grant(state, acting_principal)?;
    let queued = QueuedAct {
        schema: SCHEMA.to_owned(),
        act,
        acting_principal: acting_principal.to_owned(),
        grant_digest,
        log_seq,
        log_envelope_hash,
        owner_at_queue: owner,
    };
    append(
        &state.state_store,
        chain_root_id,
        thread_id,
        ryeos_state::event_types::ACT_QUEUED,
        serde_json::to_value(&queued)?,
    )
}

/// The thread's owner as `inputs` read it: a read that answered (with an owner
/// or with none) is told apart from one that failed.
fn owner_read(inputs: &LaunchInputs) -> OwnerRead {
    match &inputs.owner {
        Ok(ryeos_runtime::grant_check::Owner::Known(principal)) => {
            OwnerRead::Known(principal.to_string())
        }
        Ok(_) => OwnerRead::Absent,
        Err(LaunchRefusal::Refused { .. }) => OwnerRead::Absent,
        Err(LaunchRefusal::Unavailable(reason)) => OwnerRead::Unreadable(reason.clone()),
    }
}

/// Code of the refusal for an acting key whose grant file is valid but absent
/// from the node's authority log: the node was set up before the log, or the
/// log lost it.
pub const QUEUED_ACT_GRANT_UNRECORDED: &str = "queued_act_grant_unrecorded";

/// Code of the refusal for an acting key that holds no current grant when its
/// act is recorded (revoked or ended between its admission and the record).
pub const QUEUED_ACT_NO_GRANT: &str = "queued_act_no_grant";

/// Code of the refusal when the node cannot read what it needs to pin the
/// grant. Nothing is written.
pub const QUEUED_ACT_AUTHORITY_UNAVAILABLE: &str = "authority_unavailable";

fn unavailable(what: &str, error: impl std::fmt::Display) -> anyhow::Error {
    typed(
        QUEUED_ACT_AUTHORITY_UNAVAILABLE,
        503,
        format!("{what}: {error:#}"),
    )
}

fn typed(code: &str, status: u16, message: String) -> anyhow::Error {
    crate::handler_error::typed_refusal(code, status, message).into()
}

/// The digest, log sequence and envelope hash of the acting key's grant. A log
/// that cannot be read is `authority_unavailable`; a log that reads and holds
/// no entry for the grant refuses `queued_act_grant_unrecorded`.
fn pinned_grant(state: &AppState, acting_principal: &str) -> Result<(String, u64, String)> {
    let fingerprint = acting_principal
        .strip_prefix("fp:")
        .unwrap_or(acting_principal);
    let digest = grant_digest(state, fingerprint)
        .map_err(|error| unavailable("read the acting key's grant", error))?
        .ok_or_else(|| {
            typed(
                QUEUED_ACT_NO_GRANT,
                409,
                "the acting key holds no current grant to queue an act on: it was revoked, \
                 ended or never issued"
                    .to_owned(),
            )
        })?;
    let log = authority_log(state).map_err(|error| unavailable("open the authority log", error))?;
    let (seq, hash) = log
        .grant_position(&digest)
        .map_err(|error| unavailable("read the authority log", error))?
        .ok_or_else(|| {
            typed(
                QUEUED_ACT_GRANT_UNRECORDED,
                409,
                format!(
                    "the acting key's grant {digest} is not in the node's authority log, so an act \
                     cannot be queued on it; the node was set up before the log or the log lost it. \
                     Re-run `ryeos init` as the holder to record it"
                ),
            )
        })?;
    Ok((digest, seq, hash))
}

fn authority_log(state: &AppState) -> Result<ryeos_node_runtime::authority_log::AuthorityLog> {
    ryeos_node_runtime::authority_log::AuthorityLog::open_read(
        &state.config.app_root,
        state.identity.verifying_key(),
    )
}

fn grant_digest(state: &AppState, fingerprint: &str) -> Result<Option<String>> {
    for inspection in ryeos_node_runtime::identity::inspect_authorized_keys(
        &state.config.authorized_keys_dir,
        &state.identity,
    )? {
        if inspection.name != fingerprint {
            continue;
        }
        if let ryeos_node_runtime::identity::GrantFileState::Current(grant) = inspection.state {
            return Ok(Some(grant.source_file_hash.clone()));
        }
    }
    Ok(None)
}

/// Judge the queued act at `queued_chain_seq` again and answer whether it is
/// handed on. This is the only path that hands a queued act on, and it answers
/// `Delivered` only after the `act_outcome` is on the chain.
///
/// An act that already has an outcome answers that outcome and is not judged
/// again. A failed read answers `Unavailable` and writes nothing, so the act
/// stays queued for the next boundary. A crash between judging and the append
/// leaves no outcome: the act is still queued and is judged again.
pub fn deliver_queued_act(
    state: &AppState,
    chain_root_id: &str,
    thread_id: &str,
    queued_chain_seq: i64,
) -> Result<Judgement> {
    let _one_at_a_time = JUDGING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let chain = read_chain(&state.state_store, chain_root_id)?;
    let (_, queued, outcome) = chain
        .into_iter()
        .find(|entry| entry.0 == queued_chain_seq)
        .ok_or_else(|| anyhow!("no queued act at chain sequence {queued_chain_seq}"))?;
    if let Some(outcome) = outcome {
        return Ok(match outcome["result"].as_str() {
            Some("delivered") => Judgement::Delivered,
            _ => Judgement::Refused(outcome["code"].as_str().unwrap_or("act_refused").to_owned()),
        });
    }
    let inputs = LaunchInputs::for_launch(
        state,
        &queued.acting_principal,
        None,
        None,
        &[queued.act.capability().to_owned()],
        &[thread_id],
    );
    let held = Held {
        position: match authority_log(state) {
            Ok(log) => match log.position_holds(
                queued.log_seq,
                &queued.log_envelope_hash,
                &queued.grant_digest,
            ) {
                Ok(()) => PositionRead::Holds,
                Err(_) => PositionRead::Lost,
            },
            Err(error) => PositionRead::Unreadable(format!("read the authority log: {error:#}")),
        },
        owner_now: owner_read(&inputs),
        check: admit_launch(state, &inputs),
    };
    let judgement = judge(&queued, held);
    if matches!(judgement, Judgement::Unavailable(_)) {
        return Ok(judgement);
    }
    // The outcome is appended before the act is handed on: a failed append is
    // an error, never a delivery.
    append(
        &state.state_store,
        chain_root_id,
        thread_id,
        ryeos_state::event_types::ACT_OUTCOME,
        outcome_payload(queued_chain_seq, queued.act, &judgement),
    )?;
    Ok(judgement)
}

/// Refuse the queued act at `queued_chain_seq` with `code` when it was never
/// staged (the queue was full, closed or too small). Does nothing for an act
/// that already has an outcome.
pub fn refuse_unstaged(
    state: &AppState,
    chain_root_id: &str,
    thread_id: &str,
    queued_chain_seq: i64,
    code: &str,
) -> Result<()> {
    let _one_at_a_time = JUDGING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for (seq, queued, outcome) in read_chain(&state.state_store, chain_root_id)? {
        if seq == queued_chain_seq && outcome.is_none() {
            append(
                &state.state_store,
                chain_root_id,
                thread_id,
                ryeos_state::event_types::ACT_OUTCOME,
                outcome_payload(seq, queued.act, &Judgement::Refused(code.to_owned())),
            )?;
        }
    }
    Ok(())
}

/// Close every queued act of `chain_root_id` that has no outcome with a typed
/// `act_queue_lost` refusal: the staging that would deliver it is gone (the
/// thread ended, or the node restarted). Nothing is delivered. Returns how many
/// acts were closed.
pub fn close_unjudged(store: &StateStore, chain_root_id: &str, thread_id: &str) -> Result<usize> {
    let _one_at_a_time = JUDGING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut closed = 0;
    for (seq, queued, outcome) in read_chain(store, chain_root_id)? {
        if outcome.is_some() {
            continue;
        }
        append(
            store,
            chain_root_id,
            thread_id,
            ryeos_state::event_types::ACT_OUTCOME,
            outcome_payload(
                seq,
                queued.act,
                &Judgement::Refused(ACT_QUEUE_LOST.to_owned()),
            ),
        )?;
        closed += 1;
    }
    Ok(closed)
}

#[cfg(test)]
mod tests;
