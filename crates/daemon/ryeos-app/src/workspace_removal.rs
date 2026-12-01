//! The one remover every execution-workspace delete goes through.
//!
//! An `execution_workspace` row names a root directory. For a runtime
//! workspace that root is a daemon-created directory directly beneath the
//! node's own workspace root (`<runtime cache>/executions`). For a live worker
//! session it is the operator's own checkout, which RyeOS must never remove,
//! discard, freeze or destroy.
//!
//! Two independent refusals protect the checkout:
//!
//! 1. The row: only a `runtime` row that is `removable` may be removed.
//! 2. The path: the root must be a direct child of the node's workspace root,
//!    and it is opened from that root by descriptor, one component at a time,
//!    never following a link. A checkout always lies outside that root, so a
//!    row whose flags were wrong still cannot reach it.
//!
//! Every remover (the root runner's close, reconcile of abandoned and closing
//! workspaces) calls a function here, before any backend destroy and before
//! any directory is deleted. A static test pins that no other workspace
//! journal file deletes a directory.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use anyhow::{Result, anyhow, bail};

use crate::runtime_db::{WorkspaceKind, WorkspaceRecord};

/// The name of the node's workspace root beneath the runtime cache.
pub const NODE_WORKSPACE_ROOT_NAME: &str = "executions";

/// Typed refusal text prefix of a remove that the row or the path refuses.
pub const WORKSPACE_REMOVAL_REFUSED: &str = "workspace_removal_refused";

/// The node's workspace root for a runtime cache.
pub fn node_workspace_root(runtime_cache_root: &Path) -> PathBuf {
    runtime_cache_root.join(NODE_WORKSPACE_ROOT_NAME)
}

fn refused(why: impl std::fmt::Display) -> anyhow::Error {
    anyhow!("{WORKSPACE_REMOVAL_REFUSED}: {why}")
}

/// The leaf name of a row's root when, and only when, the row may be removed
/// and its root is lexically a direct child of the node's workspace root.
fn removable_leaf<'a>(runtime_cache_root: &Path, record: &'a WorkspaceRecord) -> Result<&'a str> {
    if record.kind != WorkspaceKind::Runtime || !record.removable {
        return Err(refused(format!(
            "workspace {} is a {} root and is never removed",
            record.workspace_id,
            record.kind.as_str()
        )));
    }
    let root = Path::new(&record.root_path);
    if !root.is_absolute()
        || root
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(refused(format!(
            "workspace {} root is not a plain absolute path",
            record.workspace_id
        )));
    }
    if root.parent() != Some(node_workspace_root(runtime_cache_root).as_path()) {
        return Err(refused(format!(
            "workspace {} root {} is not under the node's own workspace root {}",
            record.workspace_id,
            root.display(),
            node_workspace_root(runtime_cache_root).display()
        )));
    }
    let leaf = root
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| refused("workspace root has no UTF-8 final component"))?;
    if leaf != record.workspace_id {
        return Err(refused(format!(
            "workspace {} root names another workspace",
            record.workspace_id
        )));
    }
    ryeos_engine::execution_workspace::validate_workspace_id(leaf).map_err(refused)?;
    Ok(leaf)
}

/// Refuse unless `record` may be removed: a removable runtime row whose root
/// is a direct child of the node's workspace root, opened from that root
/// without following a link. Called before a backend destroy, a freeze or a
/// capture touches the root, so a live checkout is refused before anything
/// happens to it. Returns `false` when the root is already absent.
pub fn require_removable_node_workspace(
    runtime_cache_root: &Path,
    record: &WorkspaceRecord,
) -> Result<bool> {
    let leaf = removable_leaf(runtime_cache_root, record)?;
    let Some(cache) = lillux::PinnedDirectory::open(runtime_cache_root)? else {
        return Ok(false);
    };
    let Some(executions) = cache.open_child_directory(OsStr::new(NODE_WORKSPACE_ROOT_NAME))? else {
        return Ok(false);
    };
    Ok(executions.open_child_directory(OsStr::new(leaf))?.is_some())
}

/// Remove a removable runtime workspace's root, opened by descriptor from the
/// node's workspace root (never by the row's path), after the row and path
/// checks of [`require_removable_node_workspace`]. Returns whether a root was
/// removed; an absent root is `false`.
pub fn remove_node_workspace_root(
    runtime_cache_root: &Path,
    record: &WorkspaceRecord,
) -> Result<bool> {
    let leaf = removable_leaf(runtime_cache_root, record)?;
    let Some(cache) = lillux::PinnedDirectory::open(runtime_cache_root)? else {
        return Ok(false);
    };
    let Some(executions) = cache.open_child_directory(OsStr::new(NODE_WORKSPACE_ROOT_NAME))? else {
        return Ok(false);
    };
    executions.ensure_path_binding()?;
    let name = OsStr::new(leaf);
    let Some(root) = executions.open_child_directory(name)? else {
        return Ok(false);
    };
    root.remove_contents_recursive()?;
    if !executions
        .remove_empty_child_if_same(name, &root)
        .map(|receipt| receipt.is_some())?
    {
        bail!("workspace root remained non-empty");
    }
    Ok(true)
}

/// Remove a removable runtime workspace through its original owning guard,
/// after the same row and path checks. The guard must own exactly the row's
/// root. A live checkout's lifeline owns no removal at all, so even a guard
/// passed here by mistake removes nothing.
pub fn remove_node_workspace_through_guard(
    runtime_cache_root: &Path,
    record: &WorkspaceRecord,
    guard: &crate::temp_dir_guard::TempDirGuard,
) -> Result<()> {
    removable_leaf(runtime_cache_root, record)?;
    if guard.path().as_deref() != Some(Path::new(&record.root_path)) {
        return Err(refused(format!(
            "workspace {} guard does not own the row's root",
            record.workspace_id
        )));
    }
    guard.remove_now()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_db::WorkspaceState;

    fn record(kind: WorkspaceKind, removable: bool, root: &Path, id: &str) -> WorkspaceRecord {
        WorkspaceRecord {
            workspace_id: id.to_owned(),
            thread_id: Some("T-root".to_owned()),
            launch_owner: Some("owner".to_owned()),
            backend_id: None,
            backend_version: None,
            pinned_root_identities: None,
            mount_identity: None,
            base_snapshot: "a".repeat(64),
            workspace_output_partition_identity: None,
            base_output_capture_hash: None,
            frozen_snapshot_hash: None,
            frozen_output_capture_hash: None,
            root_path: root.to_str().unwrap().to_owned(),
            state: WorkspaceState::Closing,
            process_identity: None,
            created_at_ms: 0,
            updated_at_ms: 0,
            kind,
            removable,
        }
    }

    struct Planted {
        _cache: tempfile::TempDir,
        _outside: tempfile::TempDir,
        cache: PathBuf,
        checkout: PathBuf,
    }

    fn planted() -> Planted {
        let cache = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cache.path().join(NODE_WORKSPACE_ROOT_NAME)).unwrap();
        let checkout = outside.path().join("checkout");
        std::fs::create_dir_all(checkout.join(".ryeos")).unwrap();
        std::fs::write(checkout.join("work.txt"), "the person's work").unwrap();
        Planted {
            cache: cache.path().to_path_buf(),
            checkout,
            _cache: cache,
            _outside: outside,
        }
    }

    fn intact(planted: &Planted) {
        assert_eq!(
            std::fs::read_to_string(planted.checkout.join("work.txt")).unwrap(),
            "the person's work"
        );
        assert!(planted.checkout.join(".ryeos").is_dir());
    }

    #[test]
    fn a_live_checkout_row_is_refused_by_every_remover() {
        let planted = planted();
        let live = record(
            WorkspaceKind::LiveCheckout,
            false,
            &planted.checkout,
            "live-session",
        );
        for error in [
            require_removable_node_workspace(&planted.cache, &live).unwrap_err(),
            remove_node_workspace_root(&planted.cache, &live).unwrap_err(),
            remove_node_workspace_through_guard(
                &planted.cache,
                &live,
                &crate::temp_dir_guard::TempDirGuard::new_live_checkout(planted.checkout.clone()),
            )
            .unwrap_err(),
        ] {
            assert!(
                error.to_string().contains(WORKSPACE_REMOVAL_REFUSED),
                "{error:#}"
            );
        }
        intact(&planted);
    }

    #[test]
    fn a_row_with_wrong_flags_still_cannot_reach_a_checkout_outside_the_node_root() {
        let planted = planted();
        // A row that claims to be a removable runtime workspace but names the
        // checkout: the path check refuses it.
        let lying = record(WorkspaceKind::Runtime, true, &planted.checkout, "checkout");
        assert!(require_removable_node_workspace(&planted.cache, &lying).is_err());
        assert!(remove_node_workspace_root(&planted.cache, &lying).is_err());
        // A row that names a dotted path climbing out of the node root.
        let climbing = record(
            WorkspaceKind::Runtime,
            true,
            &planted
                .cache
                .join(NODE_WORKSPACE_ROOT_NAME)
                .join("..")
                .join("..")
                .join("checkout"),
            "checkout",
        );
        assert!(remove_node_workspace_root(&planted.cache, &climbing).is_err());
        intact(&planted);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_inside_the_node_root_is_never_followed_to_a_checkout() {
        let planted = planted();
        let link = planted.cache.join(NODE_WORKSPACE_ROOT_NAME).join("linked");
        std::os::unix::fs::symlink(&planted.checkout, &link).unwrap();
        let row = record(WorkspaceKind::Runtime, true, &link, "linked");
        let _ = remove_node_workspace_root(&planted.cache, &row);
        intact(&planted);
    }

    #[test]
    fn a_removable_runtime_workspace_under_the_node_root_is_removed() {
        let planted = planted();
        let root = planted.cache.join(NODE_WORKSPACE_ROOT_NAME).join("W-one");
        std::fs::create_dir_all(root.join("project")).unwrap();
        std::fs::write(root.join("project/file"), "scratch").unwrap();
        let row = record(WorkspaceKind::Runtime, true, &root, "W-one");
        assert!(require_removable_node_workspace(&planted.cache, &row).unwrap());
        assert!(remove_node_workspace_root(&planted.cache, &row).unwrap());
        assert!(!root.exists());
        assert!(!remove_node_workspace_root(&planted.cache, &row).unwrap());
    }

    #[test]
    fn a_live_checkout_lifeline_owns_no_removal() {
        let planted = planted();
        let lifeline =
            crate::temp_dir_guard::TempDirGuard::new_live_checkout(planted.checkout.clone());
        assert!(lifeline.owns_effective_path(&planted.checkout));
        assert!(lifeline.remove_now().is_err());
        drop(lifeline);
        intact(&planted);
    }
}
