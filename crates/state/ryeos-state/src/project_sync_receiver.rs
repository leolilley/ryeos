//! The receiving node's sync table as a sender reads it.
//!
//! A receiver composes its table from its own installed bundles. A sender
//! fetches it before a push, drops the roots of its own table the receiver
//! would refuse, and reports each one, so the push never fails at the
//! receiver for a root the sender could have named up front.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::project_sync::{
    ProjectAiPathClass, SyncInclude, SyncIncludeEntry, SyncIncludeShape, classify_project_ai_path,
    validate_sync_include_entry,
};

/// Schema of the wire form of a node's sync table.
pub const SYNC_TABLE_SCHEMA: u32 = 1;

/// One root of a node's table as it travels: the path and what it is. Whether
/// the node materializes it into a checkout is its own business.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncTableEntry {
    pub root: String,
    pub shape: SyncIncludeShape,
}

/// A node's sync table on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncTableWire {
    pub schema: u32,
    pub entries: Vec<SyncTableEntry>,
}

impl SyncTableWire {
    /// The wire form of `table`.
    pub fn from_table(table: &SyncInclude) -> Self {
        Self {
            schema: SYNC_TABLE_SCHEMA,
            entries: table
                .entries()
                .iter()
                .map(|entry| SyncTableEntry {
                    root: entry.root.clone(),
                    shape: entry.shape,
                })
                .collect(),
        }
    }

    /// The table this answer describes, after checking it as data from
    /// another node: the schema, at most `max_entries` entries, and every
    /// root well formed and clear of the floors, with no two overlapping.
    pub fn into_table(self, max_entries: usize) -> Result<SyncInclude> {
        if self.schema != SYNC_TABLE_SCHEMA {
            bail!(
                "sync table schema {} is not the supported {SYNC_TABLE_SCHEMA}",
                self.schema
            );
        }
        if self.entries.len() > max_entries {
            bail!(
                "sync table has {} entries, more than the {max_entries} allowed",
                self.entries.len()
            );
        }
        let entries = self
            .entries
            .into_iter()
            .map(|entry| SyncIncludeEntry {
                root: entry.root,
                shape: entry.shape,
                materialize_to_project: false,
            })
            .collect::<Vec<_>>();
        for entry in &entries {
            validate_sync_include_entry(entry)?;
        }
        SyncInclude::new(entries)
    }
}

/// Why a root of the sender's table is not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DroppedRootReason {
    /// The receiver has no root that covers it.
    ReceiverLacksRoot,
    /// The receiver has the root as another shape.
    ReceiverRootShapeDiffers,
}

impl DroppedRootReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReceiverLacksRoot => "receiver_lacks_root",
            Self::ReceiverRootShapeDiffers => "receiver_root_shape_differs",
        }
    }
}

/// One root of the sender's table the receiver would refuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedRoot {
    pub root: String,
    pub reason: DroppedRootReason,
}

fn contains(outer: &str, inner: &str) -> bool {
    inner == outer
        || inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether `receiver` admits everything under `entry`: it names the same root
/// as the same shape, or a directory root above it.
fn receiver_admits(
    receiver: &SyncInclude,
    entry: &SyncIncludeEntry,
) -> Result<(), DroppedRootReason> {
    let mut shape_differs = false;
    for theirs in receiver.entries() {
        if theirs.root == entry.root {
            if theirs.shape == entry.shape {
                return Ok(());
            }
            shape_differs = true;
        } else if theirs.shape == SyncIncludeShape::Directory && contains(&theirs.root, &entry.root)
        {
            return Ok(());
        }
    }
    Err(if shape_differs {
        DroppedRootReason::ReceiverRootShapeDiffers
    } else {
        DroppedRootReason::ReceiverLacksRoot
    })
}

/// `sender` narrowed to what `receiver` admits, and the roots dropped, in the
/// sender's order. The narrowed table keeps the sender's own entries.
pub fn narrow_to_receiver(
    sender: &SyncInclude,
    receiver: &SyncInclude,
) -> Result<(SyncInclude, Vec<DroppedRoot>)> {
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for entry in sender.entries() {
        match receiver_admits(receiver, entry) {
            Ok(()) => kept.push(entry.clone()),
            Err(reason) => dropped.push(DroppedRoot {
                root: entry.root.clone(),
                reason,
            }),
        }
    }
    Ok((SyncInclude::new(kept)?, dropped))
}

/// The roots a stored AI-only head holds that `table` no longer has, sorted,
/// each named once. A path under `.ryeos` that no root of the table covers
/// names the shortest directory above it that is not itself a parent of some
/// root of the table (or the path itself when it sits directly under
/// `.ryeos`). Paths the floors, the ignore rules or the table already settle
/// are not counted. The stored tree is read as evidence, so nothing here
/// refuses it.
pub fn roots_the_table_lost<'a>(
    paths: impl IntoIterator<Item = &'a str>,
    ignore: Option<&crate::ignore::IgnoreMatcher>,
    table: &SyncInclude,
) -> Vec<String> {
    let mut lost = std::collections::BTreeSet::new();
    for path in paths {
        if classify_project_ai_path(path, ignore, table) != ProjectAiPathClass::UnknownAiPath {
            continue;
        }
        let segments: Vec<&str> = path.split('/').collect();
        let mut root = path.to_owned();
        for depth in 2..segments.len() {
            let prefix = segments[..depth].join("/");
            if !table.is_ancestor_of_a_root(&prefix) {
                root = prefix;
                break;
            }
        }
        lost.insert(root);
    }
    lost.into_iter().collect()
}

#[cfg(test)]
#[path = "project_sync_receiver_tests.rs"]
mod tests;
