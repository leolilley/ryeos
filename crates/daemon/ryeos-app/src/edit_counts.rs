//! What a run changed in its project: files touched, lines added and lines
//! removed, counted from the project snapshot the run started on against the
//! snapshot it retained at settle. Both are immutable, so the count is the
//! same on every read and is never a tool's own claim.
//!
//! Counting is bounded. A changed file is always counted as touched, so
//! `files_touched` is exact; the line counts read at most
//! [`MAX_FILES_READ`] changed files, [`MAX_BLOB_BYTES`] of each side and
//! [`MAX_TOTAL_BYTES`] in all, and a file whose edit distance passes
//! [`MAX_EDIT_DISTANCE`] is counted as wholly replaced. Anything left
//! uncounted or approximated sets `truncated`.

use std::collections::BTreeMap;

use anyhow::Result;
use ryeos_state::objects::ProjectFile;
use ryeos_state::project_materialization::VerifiedProjectSnapshotClosure;
use serde::Serialize;

/// Changed files whose lines are read; further changed files count as touched.
pub const MAX_FILES_READ: usize = 500;
/// A side of one file larger than this is counted as touched, lines unread.
pub const MAX_BLOB_BYTES: u64 = 1024 * 1024;
/// Bytes read across all files.
pub const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
/// A file needing more than this many line edits is counted as replaced.
pub const MAX_EDIT_DISTANCE: usize = 2000;

/// The measure of one turn's edit. `binary_files` are counted in
/// `files_touched` and add nothing to the line counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EditCounts {
    pub files_touched: u64,
    pub lines_added: u64,
    pub lines_removed: u64,
    pub binary_files: u64,
    /// True when a bound stopped some line counts from being exact.
    pub truncated: bool,
    /// Which bounds fired, as value-free codes in a fixed order: `files`,
    /// `blob_bytes`, `total_bytes`, `edit_distance`. Empty exactly when
    /// `truncated` is false.
    pub truncated_by: Vec<&'static str>,
}

/// More than [`MAX_FILES_READ`] changed files.
pub const CUT_FILES: &str = "files";
/// A side larger than [`MAX_BLOB_BYTES`].
pub const CUT_BLOB_BYTES: &str = "blob_bytes";
/// More than [`MAX_TOTAL_BYTES`] to read in all.
pub const CUT_TOTAL_BYTES: &str = "total_bytes";
/// A file needing more than [`MAX_EDIT_DISTANCE`] line edits.
pub const CUT_EDIT_DISTANCE: &str = "edit_distance";
const CUT_ORDER: [&str; 4] = [
    CUT_FILES,
    CUT_BLOB_BYTES,
    CUT_TOTAL_BYTES,
    CUT_EDIT_DISTANCE,
];

impl EditCounts {
    fn none() -> Self {
        Self {
            files_touched: 0,
            lines_added: 0,
            lines_removed: 0,
            binary_files: 0,
            truncated: false,
            truncated_by: Vec::new(),
        }
    }

    fn cut(&mut self, code: &'static str) {
        self.truncated = true;
        if !self.truncated_by.contains(&code) {
            self.truncated_by.push(code);
            self.truncated_by
                .sort_by_key(|c| CUT_ORDER.iter().position(|o| o == c));
        }
    }
}

/// Why a thread has no edit counts to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditCountsUnavailable {
    /// No pinned project: projectless, or a live checkout, which keeps no
    /// start snapshot.
    NotPinned,
    /// The thread has not settled.
    NotSettled,
    /// It settled without retaining a result snapshot.
    NoResultSnapshot,
    /// A retained snapshot could no longer be read.
    SnapshotUnavailable,
}

impl EditCountsUnavailable {
    pub fn code(self) -> &'static str {
        match self {
            Self::NotPinned => "not_pinned",
            Self::NotSettled => "not_settled",
            Self::NoResultSnapshot => "no_result_snapshot",
            Self::SnapshotUnavailable => "snapshot_unavailable",
        }
    }
}

/// Count the edit between two retained project snapshots.
pub fn edit_counts_between(
    cas: &lillux::CasStore,
    base_snapshot_hash: &str,
    result_snapshot_hash: &str,
) -> Result<EditCounts> {
    if base_snapshot_hash == result_snapshot_hash {
        return Ok(EditCounts::none());
    }
    let base = VerifiedProjectSnapshotClosure::load(cas, base_snapshot_hash)?;
    let result = VerifiedProjectSnapshotClosure::load(cas, result_snapshot_hash)?;
    count_files(cas, base.tree().files(), result.tree().files())
}

/// The edit a settled thread made to its pinned project, or the reason there
/// is nothing to read. Identical start and result snapshots are an edit of
/// zeros.
pub fn edit_counts_for_thread(
    cas: &lillux::CasStore,
    authority: Option<&ryeos_state::objects::ExecutionProjectAuthority>,
    status: &str,
    result_snapshot_hash: Option<&str>,
) -> Result<std::result::Result<EditCounts, EditCountsUnavailable>> {
    let Some(ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
        snapshot_hash,
        ..
    }) = authority
    else {
        return Ok(Err(EditCountsUnavailable::NotPinned));
    };
    if !crate::state_store::is_terminal_status(status) {
        return Ok(Err(EditCountsUnavailable::NotSettled));
    }
    let Some(result_hash) = result_snapshot_hash else {
        return Ok(Err(EditCountsUnavailable::NoResultSnapshot));
    };
    edit_counts_between(cas, snapshot_hash, result_hash).map(Ok)
}

fn count_files(
    cas: &lillux::CasStore,
    base: &BTreeMap<String, ProjectFile>,
    result: &BTreeMap<String, ProjectFile>,
) -> Result<EditCounts> {
    let mut counts = EditCounts::none();
    let mut files_read = 0usize;
    let mut bytes_read = 0u64;
    let paths = base
        .keys()
        .chain(result.keys().filter(|p| !base.contains_key(*p)));
    for path in paths {
        let (old, new) = (base.get(path), result.get(path));
        if old == new {
            continue;
        }
        counts.files_touched += 1;
        if old.map(|f| &f.blob_hash) == new.map(|f| &f.blob_hash) {
            continue; // mode change only
        }
        let sizes = old.map_or(0, |f| f.size).max(new.map_or(0, |f| f.size));
        let spent = old.map_or(0, |f| f.size) + new.map_or(0, |f| f.size);
        let cut = if files_read >= MAX_FILES_READ {
            Some(CUT_FILES)
        } else if sizes > MAX_BLOB_BYTES {
            Some(CUT_BLOB_BYTES)
        } else if bytes_read.saturating_add(spent) > MAX_TOTAL_BYTES {
            Some(CUT_TOTAL_BYTES)
        } else {
            None
        };
        if let Some(cut) = cut {
            counts.cut(cut);
            continue;
        }
        files_read += 1;
        bytes_read += spent;
        let old_bytes = read_side(cas, old)?;
        let new_bytes = read_side(cas, new)?;
        if is_binary(&old_bytes) || is_binary(&new_bytes) {
            counts.binary_files += 1;
            continue;
        }
        let (added, removed, exact) = line_edit(&old_bytes, &new_bytes);
        counts.lines_added += added;
        counts.lines_removed += removed;
        if !exact {
            counts.cut(CUT_EDIT_DISTANCE);
        }
    }
    Ok(counts)
}

fn read_side(cas: &lillux::CasStore, file: Option<&ProjectFile>) -> Result<Vec<u8>> {
    let Some(file) = file else {
        return Ok(Vec::new());
    };
    cas.get_blob_bounded(&file.blob_hash, MAX_BLOB_BYTES)?
        .ok_or_else(|| anyhow::anyhow!("project blob {} not found", file.blob_hash))
}

/// A NUL byte in the first 8 KiB makes a file binary, as in git.
fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|b| *b == 0)
}

/// Lines added, lines removed, and whether both are exact.
fn line_edit(old: &[u8], new: &[u8]) -> (u64, u64, bool) {
    let old: Vec<&[u8]> = old.split_inclusive(|b| *b == b'\n').collect();
    let new: Vec<&[u8]> = new.split_inclusive(|b| *b == b'\n').collect();
    let prefix = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let (old, new) = (
        &old[prefix..old.len() - suffix],
        &new[prefix..new.len() - suffix],
    );
    match edit_distance(old, new) {
        Some(d) => {
            // d = added + removed and added - removed = new.len() - old.len().
            let delta = new.len() as i64 - old.len() as i64;
            (
                ((d as i64 + delta) / 2) as u64,
                ((d as i64 - delta) / 2) as u64,
                true,
            )
        }
        None => (new.len() as u64, old.len() as u64, false),
    }
}

/// Myers' shortest edit script length (insertions plus deletions), or `None`
/// past [`MAX_EDIT_DISTANCE`].
fn edit_distance(a: &[&[u8]], b: &[&[u8]]) -> Option<usize> {
    let (n, m) = (a.len() as isize, b.len() as isize);
    if n == 0 || m == 0 {
        return Some((n + m) as usize);
    }
    let max_d = MAX_EDIT_DISTANCE.min((n + m) as usize) as isize;
    let offset = max_d + 1;
    let mut v = vec![0isize; (2 * max_d + 3) as usize];
    for d in 0..=max_d {
        let mut k = -d;
        while k <= d {
            let at = |k: isize| (offset + k) as usize;
            let mut x = if k == -d || (k != d && v[at(k - 1)] < v[at(k + 1)]) {
                v[at(k + 1)]
            } else {
                v[at(k - 1)] + 1
            };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[at(k)] = x;
            if x >= n && y >= m {
                return Some(d as usize);
            }
            k += 2;
        }
    }
    None
}

#[cfg(test)]
#[path = "edit_counts_tests.rs"]
mod tests;
