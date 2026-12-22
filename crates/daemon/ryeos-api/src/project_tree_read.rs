//! Reading one project head's captured tree: one directory at a time, and one
//! file by its path.
//!
//! The tree is the set the capture kept, so a read lists exactly that set. No
//! ignore rule is applied here: a file that was left out at capture time is not
//! in the tree, and a file in the tree is never hidden on the way out.
//!
//! Both reads are bounded by numbers the caller passes in (the service item's
//! own limits), never by a constant in this module.

use std::ops::Bound;

use lillux::CasStore;
use ryeos_state::objects::{ProjectFile, ProjectTree, validate_canonical_project_relative_path};
use ryeos_state::project_materialization::{
    load_project_snapshot_bounded, load_project_tree_bounded,
};

/// Why a tree read could not answer.
#[derive(Debug)]
pub enum TreeReadError {
    /// The path is not a canonical project-relative path.
    InvalidPath(String),
    /// The head's tree holds no entry under this directory.
    NoSuchDirectory(String),
    /// The head's tree holds no file at this path.
    NoSuchFile(String),
    /// The store lacks, or cannot read, an object the head names.
    Store(anyhow::Error),
}

impl std::fmt::Display for TreeReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath(why) => write!(f, "{why}"),
            Self::NoSuchDirectory(path) => {
                write!(f, "the project head holds no directory `{path}`")
            }
            Self::NoSuchFile(path) => write!(f, "the project head holds no file `{path}`"),
            Self::Store(error) => write!(f, "{error:#}"),
        }
    }
}

impl From<anyhow::Error> for TreeReadError {
    fn from(error: anyhow::Error) -> Self {
        Self::Store(error)
    }
}

/// What one directory entry is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    Directory,
    File { size: u64, mode: u32 },
}

/// One entry of a directory: its own name, not its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub kind: EntryKind,
}

/// One directory's entries, and whether more were left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub entries: Vec<Entry>,
    pub truncated: bool,
}

/// The tree of the snapshot `snapshot_hash`.
pub fn tree_of_snapshot(cas: &CasStore, snapshot_hash: &str) -> Result<ProjectTree, TreeReadError> {
    let snapshot = load_project_snapshot_bounded(cas, snapshot_hash)?.ok_or_else(|| {
        TreeReadError::Store(anyhow::anyhow!(
            "the project head names snapshot {snapshot_hash}, which this node does not hold"
        ))
    })?;
    load_project_tree_bounded(cas, &snapshot.project_tree_hash)?.ok_or_else(|| {
        TreeReadError::Store(anyhow::anyhow!(
            "snapshot {snapshot_hash} names tree {}, which this node does not hold",
            snapshot.project_tree_hash
        ))
    })
}

fn file_facts(cas: &CasStore, file_hash: &str) -> Result<ProjectFile, TreeReadError> {
    let value = cas.get_object(file_hash)?.ok_or_else(|| {
        TreeReadError::Store(anyhow::anyhow!(
            "the tree names file object {file_hash}, which this node does not hold"
        ))
    })?;
    Ok(ProjectFile::from_value(&value)?)
}

fn check_path(path: &str) -> Result<(), TreeReadError> {
    validate_canonical_project_relative_path(path)
        .map_err(|error| TreeReadError::InvalidPath(format!("{error:#}")))
}

/// The entries directly under `dir` (empty for the root), in path order, at
/// most `max_items` of them. `truncated` says an entry was left out.
pub fn list_directory(
    cas: &CasStore,
    tree: &ProjectTree,
    dir: &str,
    max_items: usize,
) -> Result<Listing, TreeReadError> {
    if !dir.is_empty() {
        check_path(dir)?;
    }
    let prefix = if dir.is_empty() {
        String::new()
    } else {
        format!("{dir}/")
    };
    let mut entries = Vec::new();
    let mut truncated = false;
    let mut cursor = Bound::Included(prefix.clone());
    let mut seen_any = false;
    loop {
        let Some((key, file_hash)) = tree
            .files
            .range::<String, _>((cursor.clone(), Bound::Unbounded))
            .next()
        else {
            break;
        };
        let Some(rest) = key.strip_prefix(&prefix) else {
            break;
        };
        seen_any = true;
        let (name, is_directory) = match rest.split_once('/') {
            Some((name, _)) => (name, true),
            None => (rest, false),
        };
        if entries.len() >= max_items {
            truncated = true;
            break;
        }
        let kind = if is_directory {
            EntryKind::Directory
        } else {
            let file = file_facts(cas, file_hash)?;
            EntryKind::File {
                size: file.size,
                mode: file.normalized_mode,
            }
        };
        cursor = if is_directory {
            // Every key under `<name>/` sorts before `<name>0`: '0' is the
            // byte after '/'.
            Bound::Included(format!("{prefix}{name}0"))
        } else {
            Bound::Excluded(key.clone())
        };
        entries.push(Entry {
            name: name.to_owned(),
            kind,
        });
    }
    if !seen_any && !dir.is_empty() {
        return Err(TreeReadError::NoSuchDirectory(dir.to_owned()));
    }
    Ok(Listing { entries, truncated })
}

/// The file at `path`, found by its one key; nothing else in the tree is read.
pub fn file_at(
    cas: &CasStore,
    tree: &ProjectTree,
    path: &str,
) -> Result<ProjectFile, TreeReadError> {
    check_path(path)?;
    let file_hash = tree
        .files
        .get(path)
        .ok_or_else(|| TreeReadError::NoSuchFile(path.to_owned()))?;
    file_facts(cas, file_hash)
}

#[cfg(test)]
#[path = "project_tree_read_tests.rs"]
mod tests;
