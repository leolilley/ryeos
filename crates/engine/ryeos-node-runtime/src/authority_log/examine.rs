//! The stopped node's check of its own authority log: where the chain first
//! breaks, which entries before it verify and are kept, and what a repair
//! would drop, byte for byte and act by act. It reads the log once through
//! the scan the log's open uses, and writes nothing.

use std::path::Path;

use anyhow::Result;
use lillux::crypto::PublicKey;
use serde::Serialize;

use super::authority_log_dir;
use super::dropped::{DroppedAct, dropped_act};
use crate::act_applier::GENESIS_GRANT_KIND;

/// What the stored head says, judged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeadState {
    pub seq: u64,
    /// The head's signature holds under the node key.
    pub verifies: bool,
    /// The head stands at or past the break: the node signed as current
    /// entries a repair drops, so their bytes changed after it signed them.
    pub covers_dropped: bool,
}

/// The bytes a repair drops: from the break line's first byte to the end of
/// the log's complete lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DroppedBytes {
    pub offset: u64,
    pub length: u64,
    pub digest: String,
    pub lines: usize,
}

/// Where the chain breaks and what a repair would make of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BreakReport {
    /// The position of the breaking line: a repair truncates there.
    pub truncate_at: u64,
    pub reason: String,
    /// The last kept entry's sequence and envelope hash, or none when the
    /// break is at the first entry.
    pub kept_through: Option<u64>,
    pub kept_hash: Option<String>,
    pub dropped: DroppedBytes,
    pub acts: Vec<DroppedAct>,
    /// Why no repair can be made, each typed; empty when one can.
    pub no_repair: Vec<&'static str>,
    /// What the operator should know, in words.
    pub notes: Vec<String>,
}

/// The check's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Examination {
    /// The last sound entry, when there is one.
    pub verifies_through: Option<u64>,
    pub head: Option<HeadState>,
    /// Why the stored head could not be read, when it could not.
    pub head_unreadable: Option<String>,
    /// Bytes after the last newline: an append a crash cut short, which the
    /// next open drops and no head covered.
    pub partial_tail: u64,
    /// The break, when the chain has one.
    pub broken: Option<BreakReport>,
}

impl Examination {
    /// The check's typed result: sound, a break a repair can mend, or a
    /// break it cannot.
    pub fn code(&self) -> &'static str {
        match &self.broken {
            None => "authority_log_sound",
            Some(broken) if broken.no_repair.is_empty() => "authority_log_chain_broken",
            Some(_) => "authority_log_chain_broken_no_repair",
        }
    }
}

/// Examine the log of the node at `app_root` under `node_key`.
pub fn examine(app_root: &Path, node_key: &PublicKey) -> Result<Examination> {
    let scan = super::scan::scan(&authority_log_dir(app_root))?;
    let last_kept = scan.kept.last();
    let verifies_through = last_kept.map(|entry| entry.envelope.seq);
    let break_at = scan.broken.as_ref().map(|broken| broken.seq);
    let head_unreadable = scan.head.as_ref().err().cloned();
    let head = scan
        .head
        .as_ref()
        .ok()
        .and_then(Option::as_ref)
        .map(|head| HeadState {
            seq: head.body.seq,
            verifies: head.verify(node_key).is_ok(),
            covers_dropped: break_at.is_some_and(|at| head.body.seq >= at),
        });
    let broken = match (&scan.broken, scan.dropped_range(), scan.dropped_digest()) {
        (Some(broken), Some((offset, length)), Some(digest)) => {
            let acts: Vec<DroppedAct> = scan
                .dropped
                .iter()
                .map(|line| dropped_act(line.offset, line.entry.as_ref()))
                .collect();
            let mut no_repair: Vec<&'static str> = acts
                .iter()
                .flat_map(|act| act.effects.iter().filter_map(|effect| effect.no_repair))
                .collect();
            if scan
                .kept
                .iter()
                .all(|entry| entry.envelope.kind == GENESIS_GRANT_KIND)
            {
                no_repair.push("authority_log_break_in_genesis");
            }
            no_repair.sort_unstable();
            no_repair.dedup();
            let mut notes = Vec::new();
            if let Some(head) = head.as_ref().filter(|head| head.covers_dropped) {
                notes.push(format!(
                    "the head the node signed stands at {}, at or past the break at {}: entries the node had signed as current are dropped, so their bytes changed after it signed them; this is not a tail a crash tore. A client that pinned a head at or past {} reports authority_log_rollback or authority_log_fork at its next check",
                    head.seq, broken.seq, broken.seq
                ));
            }
            Some(BreakReport {
                truncate_at: broken.seq,
                reason: broken.reason.clone(),
                kept_through: verifies_through,
                kept_hash: last_kept.map(|entry| entry.envelope.hash()).transpose()?,
                dropped: DroppedBytes {
                    offset,
                    length,
                    digest,
                    lines: scan.dropped.len(),
                },
                acts,
                no_repair,
                notes,
            })
        }
        _ => None,
    };
    Ok(Examination {
        verifies_through,
        head,
        head_unreadable,
        partial_tail: scan.partial_tail,
        broken,
    })
}

#[cfg(test)]
#[path = "examine_tests.rs"]
mod tests;
