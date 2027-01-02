//! The identity of a bundle tree: the digest of its bundle name and every
//! file's path, content hash, size and mode. A stage's signed record carries
//! it, and the bundle store names each installed folder by it.

use serde::Serialize;
use serde_json::json;
use std::path::Path;

/// Why a tree walk did not yield a digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeRefusal {
    /// The tree's own content is not acceptable: the reason names the entry.
    Invalid(String),
    /// The tree could not be read.
    Fault(String),
}

impl TreeRefusal {
    fn fault(error: impl std::fmt::Display) -> Self {
        Self::Fault(format!("{error:#}"))
    }
}

impl std::fmt::Display for TreeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(reason) | Self::Fault(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for TreeRefusal {}

/// One verified file of a bundle tree, as the digest sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TreeFile {
    pub path: String,
    pub hash: String,
    pub size: u64,
    pub mode: u32,
}

/// The digest of a bundle's verified file list: the bundle name and every
/// path with its content hash, size and mode, in path order. Two stages share
/// a digest exactly when they hold the same bundle's same bytes.
pub fn tree_digest(bundle_name: &str, files: &[TreeFile]) -> Result<String, TreeRefusal> {
    let mut sorted: Vec<&TreeFile> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let canonical = lillux::canonical_json(&json!({
        "schema": "ryeos.bundle-tree/v1",
        "bundle_name": bundle_name,
        "files": sorted,
    }))
    .map_err(TreeRefusal::fault)?;
    Ok(lillux::sha256_hex(canonical.as_bytes()))
}

/// Bounds on a tree walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeLimits {
    pub max_files: usize,
    pub max_bytes: u64,
}

/// The bounds on an installed or exported bundle tree: the export, the
/// stage and the install all walk a bundle under these, so they agree.
pub const BUNDLE_TREE_LIMITS: TreeLimits = TreeLimits {
    max_files: 10_000,
    max_bytes: 256 * 1024 * 1024,
};

/// Deepest directory nesting a tree walk accepts.
pub const MAX_TREE_DEPTH: usize = 64;

/// What a tree walk found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeSummary {
    pub digest: String,
    pub file_count: u64,
    pub total_bytes: u64,
}

/// Compute the tree digest of `bundle_name` from a directory on disk, with the
/// same definition as [`tree_digest`] over a file list. Stage, apply and the
/// bundle store all call this and compare the result with the digest they
/// expect.
///
/// The walk uses `lstat` and never follows a link. Only regular files and
/// non-empty directories are accepted: a symlink, device, fifo, socket or empty
/// directory is refused, so no entry exists that the digest does not cover.
/// Every entry must be owned by the node's effective user and no directory may
/// be group- or other-writable. Each file is hashed as a stream, its exact
/// permission bits are part of the digest input, and the file count, total size
/// and depth are bounded. The walk reads the tree alone: a file nobody named
/// simply changes the digest.
pub fn tree_digest_from_dir(
    bundle_name: &str,
    tree: &Path,
    limits: &TreeLimits,
) -> Result<TreeSummary, TreeRefusal> {
    use sha2::{Digest as _, Sha256};
    use std::io::Read as _;

    let invalid = TreeRefusal::Invalid;
    let uid = lillux::effective_uid().map_err(TreeRefusal::fault)?;
    let observe =
        |path: &Path| lillux::observe_tree_entry_no_follow(path).map_err(TreeRefusal::fault);
    let mut files: Vec<TreeFile> = Vec::new();
    let mut total_bytes = 0_u64;
    let mut pending = vec![(tree.to_path_buf(), String::new(), 0_usize)];
    while let Some((dir, prefix, depth)) = pending.pop() {
        if depth > MAX_TREE_DEPTH {
            return Err(invalid(format!(
                "nests deeper than {MAX_TREE_DEPTH} directories"
            )));
        }
        let observed = observe(&dir)?;
        if observed.kind != lillux::TreeEntryKind::Directory {
            return Err(invalid(format!("{} is not a directory", dir.display())));
        }
        if observed.owner != uid {
            return Err(invalid(format!(
                "{} is not owned by the node's user",
                dir.display()
            )));
        }
        if observed.group_or_other_writable() {
            return Err(invalid(format!(
                "{} is group- or other-writable",
                dir.display()
            )));
        }
        let mut entries = 0_usize;
        for entry in std::fs::read_dir(&dir).map_err(TreeRefusal::fault)? {
            let entry = entry.map_err(TreeRefusal::fault)?;
            entries += 1;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| invalid("has a file name that is not UTF-8".to_owned()))?;
            let relative = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let path = entry.path();
            match observe(&path)?.kind {
                lillux::TreeEntryKind::Directory => pending.push((path, relative, depth + 1)),
                lillux::TreeEntryKind::RegularFile => {
                    if files.len() >= limits.max_files {
                        return Err(invalid(format!(
                            "holds more than {} files",
                            limits.max_files
                        )));
                    }
                    let (mut file, opened) = lillux::open_tree_regular_file_no_follow(&path)
                        .map_err(|e| invalid(format!("{e:#}")))?;
                    if opened.owner != uid {
                        return Err(invalid(format!(
                            "{relative} is not owned by the node's user"
                        )));
                    }
                    total_bytes = total_bytes.saturating_add(opened.size);
                    if total_bytes > limits.max_bytes {
                        return Err(invalid(format!(
                            "holds more than {} bytes",
                            limits.max_bytes
                        )));
                    }
                    let mut hasher = Sha256::new();
                    let mut read_total = 0_u64;
                    let mut buffer = vec![0_u8; 64 * 1024];
                    loop {
                        let read = file.read(&mut buffer).map_err(TreeRefusal::fault)?;
                        if read == 0 {
                            break;
                        }
                        read_total = read_total.saturating_add(read as u64);
                        if read_total > opened.size {
                            break;
                        }
                        hasher.update(&buffer[..read]);
                    }
                    if read_total != opened.size {
                        return Err(invalid(format!("{relative} changed while it was hashed")));
                    }
                    files.push(TreeFile {
                        path: relative,
                        hash: format!("{:x}", hasher.finalize()),
                        size: opened.size,
                        mode: opened.mode,
                    });
                }
                lillux::TreeEntryKind::Other => {
                    return Err(invalid(format!(
                        "{relative} is a link or special file, which a bundle may not hold"
                    )));
                }
            }
        }
        if entries == 0 {
            return Err(invalid(format!("{} is an empty directory", dir.display())));
        }
    }
    Ok(TreeSummary {
        digest: tree_digest(bundle_name, &files)?,
        file_count: files.len() as u64,
        total_bytes,
    })
}
