//! One reading of the stored log: every rule that makes a chain sound, run
//! entry by entry, stopping at the first entry that breaks one. Opening the
//! log refuses any break; the stopped node's check reports where it is, what
//! before it verifies and what after it a repair would drop. Both read the
//! log through this one function, so the two cannot disagree.

use std::path::Path;

use anyhow::{Context as _, Result};

use super::{CHECKPOINT_KIND, Checkpoint, Entry, GENESIS_PREV, LogError, SignedHead};

/// Where the chain first breaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Break {
    /// The position of the breaking line: the sequence after the last sound
    /// entry (the first entry's own when the first breaks).
    pub seq: u64,
    pub reason: String,
    /// Where the breaking line starts in the log file.
    pub offset: u64,
}

impl Break {
    pub fn error(&self) -> LogError {
        LogError::ChainBroken {
            seq: self.seq,
            reason: self.reason.clone(),
        }
    }
}

/// One stored line past the break.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedLine {
    pub offset: u64,
    pub len: u64,
    /// The entry the line holds, when it parses.
    pub entry: Option<Entry>,
}

/// The log file and its head as stored, read once.
#[derive(Debug, Clone)]
pub struct Scan {
    /// The entries before the break: all of them when there is none.
    pub kept: Vec<Entry>,
    pub broken: Option<Break>,
    /// Every complete line from the break on, in file order.
    pub dropped: Vec<DroppedLine>,
    /// The complete lines' bytes: the part of the file the chain is read from.
    pub complete: Vec<u8>,
    /// The bytes after the last newline: an append a crash cut short, never
    /// covered by a head.
    pub partial_tail: u64,
    /// The stored head, read but not judged, or why it could not be read.
    /// A head that does not read never hides the chain's own state.
    pub head: Result<Option<SignedHead>, String>,
}

impl Scan {
    /// The bytes from the break line's first byte to the end of the complete
    /// lines, as `(offset, length)`: what a repair drops.
    pub fn dropped_range(&self) -> Option<(u64, u64)> {
        let broken = self.broken.as_ref()?;
        Some((broken.offset, self.complete.len() as u64 - broken.offset))
    }

    /// The digest of the dropped bytes.
    pub fn dropped_digest(&self) -> Option<String> {
        let (offset, len) = self.dropped_range()?;
        let start = offset as usize;
        Some(lillux::cas::sha256_hex(
            &self.complete[start..start + len as usize],
        ))
    }
}

/// Read and scan the log in `dir`. An I/O error reading the log is an error;
/// a line or link that does not hold is a [`Break`], not an error; a head that
/// cannot be read is kept as its cause beside the chain's state.
pub(super) fn scan(dir: &Path) -> Result<Scan> {
    let log_path = dir.join(super::store::LOG_FILE);
    let text = match std::fs::read(&log_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", log_path.display()));
        }
    };
    let complete_len = match text.iter().rposition(|byte| *byte == b'\n') {
        Some(last) => last + 1,
        None => 0,
    };
    let partial_tail = (text.len() - complete_len) as u64;
    let mut complete = text;
    complete.truncate(complete_len);
    let lines = lines_of(&complete);
    let mut parsed: Vec<(u64, u64, Entry)> = Vec::new();
    let mut unparsed: Option<Break> = None;
    for (offset, line) in &lines {
        match serde_json::from_slice::<Entry>(line) {
            Ok(entry) => parsed.push((*offset, line.len() as u64, entry)),
            Err(error) => {
                unparsed = Some(Break {
                    seq: parsed.last().map_or(0, |(_, _, entry)| entry.envelope.seq) + 1,
                    reason: format!("an entry does not parse: {error}"),
                    offset: *offset,
                });
                break;
            }
        }
    }
    let entries: Vec<Entry> = parsed.iter().map(|(_, _, entry)| entry.clone()).collect();
    let broken = match first_break(&entries) {
        Some((index, reason)) => Some(Break {
            seq: position_of(&entries, index),
            reason,
            offset: parsed[index].0,
        }),
        None => unparsed,
    };
    let cut = broken
        .as_ref()
        .map_or(complete.len() as u64, |broken| broken.offset);
    let kept = parsed
        .iter()
        .filter(|(offset, ..)| *offset < cut)
        .map(|(_, _, entry)| entry.clone())
        .collect();
    let dropped = lines
        .iter()
        .filter(|(offset, _)| *offset >= cut)
        .map(|(offset, line)| DroppedLine {
            offset: *offset,
            len: line.len() as u64 + 1,
            entry: serde_json::from_slice(line).ok(),
        })
        .collect();
    let head = super::store::read_head(dir).map_err(|error| format!("{error:#}"));
    Ok(Scan {
        kept,
        broken,
        dropped,
        complete,
        partial_tail,
        head,
    })
}

/// The position the entry at `index` should stand at: the one after the entry
/// before it, or its own for the first, so an entry that names a wrong
/// sequence is placed where it lies.
pub(super) fn position_of(entries: &[Entry], index: usize) -> u64 {
    match index {
        0 => entries[0].envelope.seq,
        _ => entries[index - 1].envelope.seq + 1,
    }
}

/// The complete lines of `complete`, each with its byte offset, empty lines
/// left out.
fn lines_of(complete: &[u8]) -> Vec<(u64, &[u8])> {
    let mut lines = Vec::new();
    let mut offset = 0u64;
    for line in complete.split(|byte| *byte == b'\n') {
        if !line.is_empty() {
            lines.push((offset, line));
        }
        offset += line.len() as u64 + 1;
    }
    lines
}

/// The index of the first entry of `entries` that breaks the chain, and why.
///
/// Each entry must follow the one before it (the next sequence, and a link
/// to its envelope hash), hold the body its envelope names when it holds one,
/// and, when it is a checkpoint, keep its body. The first entry starts the
/// chain at seq 1, or a checkpoint among the entries before the first link
/// that breaks names what was trimmed before it; otherwise the break is at
/// the first entry.
pub(super) fn first_break(entries: &[Entry]) -> Option<(usize, String)> {
    let first = entries.first()?;
    let mut link_break = None;
    for index in 0..entries.len() {
        if let Some(reason) = entry_break(entries, index) {
            link_break = Some((index, reason.to_owned()));
            break;
        }
    }
    let sound = link_break
        .as_ref()
        .map_or(entries.len(), |(index, _)| *index);
    if first.envelope.seq == 1 {
        if first.envelope.prev != GENESIS_PREV {
            return Some((0, "the first entry does not start the chain".to_owned()));
        }
    } else {
        let named = entries[..sound]
            .iter()
            .filter(|entry| entry.envelope.kind == CHECKPOINT_KIND)
            .filter_map(|entry| {
                serde_json::from_value::<Checkpoint>(entry.body.as_ref()?.act.clone()).ok()
            })
            .any(|checkpoint| {
                checkpoint.trimmed_through + 1 == first.envelope.seq
                    && checkpoint.trimmed_hash == first.envelope.prev
            });
        if !named {
            return Some((
                0,
                "the log starts past seq 1 and no checkpoint names what it trimmed".to_owned(),
            ));
        }
    }
    link_break
}

/// Why the entry at `index` does not follow the one before it, if it does not.
fn entry_break(entries: &[Entry], index: usize) -> Option<&'static str> {
    let entry = &entries[index];
    let seq = entry.envelope.seq;
    if index > 0 {
        let before = &entries[index - 1].envelope;
        if seq != before.seq + 1 {
            return Some("a sequence number is skipped or repeated");
        }
        let Ok(hash) = before.hash() else {
            return Some("the previous envelope has no hash");
        };
        if entry.envelope.prev != hash {
            return Some("the link to the previous envelope differs");
        }
    }
    if let Some(body) = &entry.body {
        let Ok(digest) = body.digest() else {
            return Some("the body has no digest");
        };
        if digest != entry.envelope.entry_digest {
            return Some("the body is not the one its envelope names");
        }
    }
    if entry.envelope.kind == CHECKPOINT_KIND && entry.body.is_none() {
        return Some("a checkpoint's body is never removed");
    }
    None
}

#[cfg(test)]
#[path = "scan_tests.rs"]
mod tests;
