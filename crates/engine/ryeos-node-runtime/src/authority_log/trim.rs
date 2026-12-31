//! Retention: bodies past the body window are removed (their envelopes stay,
//! so the chain still verifies), and envelopes past the envelope window are
//! dropped behind a checkpoint entry. Nothing inside either window is ever
//! dropped: a log still over its size bound after both is reported, and it
//! keeps taking appends.

use anyhow::Result;
use lillux::crypto::Ed25519SigningKey;
use serde::{Deserialize, Serialize};

use super::grant_keep::grants_in_force;
use super::store::newest_checkpoint;
use super::{AuthorityLog, Body, CHECKPOINT_KIND, Checkpoint};
use crate::grant_body::PrincipalId;
use crate::state_lock::HeldStateLock;

/// The retention a node's policy declares, in seconds and bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retention {
    pub body_retention_secs: u64,
    pub envelope_retention_secs: u64,
    pub max_bytes: u64,
}

/// What one trim did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrimReport {
    pub bodies_removed: u64,
    /// The checkpoint's act, when envelopes were dropped.
    pub checkpoint: Option<Checkpoint>,
    /// `authority_log_over_size`: still over `max_bytes` with nothing left
    /// outside the windows.
    pub over_size: bool,
}

#[cfg(test)]
thread_local! {
    /// A test's pause in a trim on this thread, run once between the trim's
    /// read of the entries and its rewrite of the log.
    pub(crate) static MID_TRIM: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

impl AuthorityLog {
    /// Apply `retention` at `now`. `node` is the node's identity, the actor
    /// of a checkpoint.
    pub fn trim(
        &mut self,
        held: &dyn HeldStateLock,
        node_key: &Ed25519SigningKey,
        node: &PrincipalId,
        retention: Retention,
        now: u64,
    ) -> Result<TrimReport> {
        self.ensure_held(held)?;
        let mut entries = self.entries().to_vec();
        // The newest entry of every grant in force keeps its body, and when
        // its envelope goes the checkpoint names it, so a holder's grant
        // stays findable however old it is.
        let carried = newest_checkpoint(&entries)
            .map(|checkpoint| checkpoint.retained)
            .unwrap_or_default();
        let kept = grants_in_force(&carried, &entries)?;
        let mut bodies_removed = 0;
        for entry in &mut entries {
            if entry.envelope.kind != CHECKPOINT_KIND
                && !kept.values().any(|item| item.seq == entry.envelope.seq)
                && entry.body.is_some()
                && entry
                    .envelope
                    .time
                    .saturating_add(retention.body_retention_secs)
                    < now
            {
                entry.body = None;
                bodies_removed += 1;
            }
        }
        // The prefix past the envelope window, never the newest entry.
        let past = entries
            .iter()
            .take(entries.len().saturating_sub(1))
            .take_while(|entry| {
                entry
                    .envelope
                    .time
                    .saturating_add(retention.envelope_retention_secs)
                    < now
            })
            .count();
        let mut checkpoint = None;
        if past > 0 {
            let dropped = &entries[..past];
            let last = &dropped[past - 1].envelope;
            let act = Checkpoint {
                trimmed_through: last.seq,
                trimmed_hash: last.hash()?,
                trimmed_count: past as u64,
                trimmed_from_time: dropped[0].envelope.time,
                trimmed_to_time: last.time,
                envelope_window_secs: retention.envelope_retention_secs,
                retained: kept
                    .values()
                    .filter(|item| item.seq <= last.seq)
                    .cloned()
                    .collect(),
            };
            let entry = self.next_entry(
                now,
                CHECKPOINT_KIND,
                Body {
                    actor: node.clone(),
                    subject: None,
                    act: serde_json::to_value(&act)?,
                    before: None,
                    after: None,
                },
            )?;
            entries = entries.split_off(past);
            entries.push(entry);
            checkpoint = Some(act);
        }
        #[cfg(test)]
        MID_TRIM.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        if bodies_removed > 0 || checkpoint.is_some() {
            self.rewrite(node_key, entries, retention.envelope_retention_secs, now)?;
        }
        Ok(TrimReport {
            bodies_removed,
            checkpoint,
            over_size: self.stored_bytes()? > retention.max_bytes,
        })
    }
}
