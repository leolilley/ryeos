//! The rollback journal of a first initialization.
//!
//! A first initialization writes a good deal before it can fail: the layout,
//! the substrate identity, the bootstrap configuration, the operator and node
//! keys. When it fails after the first write, the app root must not be left
//! holding an operator key with nothing else, because the next run would then
//! meet a half-made node. The journal records which paths existed when the
//! run began and, on failure, removes every path the run created, deepest
//! first. Both the record and the removal go through one pinned descriptor of
//! the tree (`lillux::pinned_tree::PinnedTree`), so no component below it is
//! ever looked up by path or followed through a link, and nothing is created.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use lillux::pinned_tree::PinnedTree;

pub(super) struct FirstInitJournal {
    tree: Option<PinnedTree>,
    before: BTreeSet<PathBuf>,
}

impl FirstInitJournal {
    /// Pin `root` and record every path under it as it is now.
    pub(super) fn begin(root: &Path) -> Result<Self> {
        let tree = PinnedTree::open(root)
            .with_context(|| format!("pin {} before first initialization", root.display()))?;
        let before = match &tree {
            Some(tree) => tree
                .list()
                .context("record the app root before first initialization")?
                .into_iter()
                .collect(),
            None => BTreeSet::new(),
        };
        Ok(Self { tree, before })
    }

    /// Remove every path created since `begin`, continuing past a failure.
    /// Returns the paths removed, or an error naming every one left in place.
    pub(super) fn roll_back(self) -> Result<Vec<PathBuf>> {
        let Some(tree) = self.tree else {
            return Ok(Vec::new());
        };
        let now: BTreeSet<PathBuf> = tree
            .list()
            .context("list the app root to roll back first initialization")?
            .into_iter()
            .collect();
        let mut created: Vec<PathBuf> = now.difference(&self.before).cloned().collect();
        // Deepest first, so a directory is emptied before it is removed.
        created.sort_by(|a, b| {
            b.components()
                .count()
                .cmp(&a.components().count())
                .then_with(|| b.cmp(a))
        });
        let mut removed = Vec::new();
        let mut failed = Vec::new();
        for relative in created {
            match tree.remove(&relative) {
                Ok(()) => removed.push(relative),
                Err(error) => failed.push(format!("{}: {error}", relative.display())),
            }
        }
        ensure!(
            failed.is_empty(),
            "rollback left {} created path(s) in place: {}",
            failed.len(),
            failed.join("; ")
        );
        Ok(removed)
    }
}

/// Every path under `root`, relative to it, for tests that compare two states.
#[cfg(test)]
pub(super) fn tree_paths(root: &Path) -> BTreeSet<PathBuf> {
    match PinnedTree::open(root).unwrap() {
        Some(tree) => tree.list().unwrap().into_iter().collect(),
        None => BTreeSet::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rolls_back_only_what_the_run_created() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join(".ryeos/state")).unwrap();
        fs::write(root.join(".ryeos/state/operator.lock"), b"").unwrap();
        let journal = FirstInitJournal::begin(root).unwrap();
        fs::create_dir_all(root.join(".ryeos/node/identity")).unwrap();
        fs::write(root.join(".ryeos/node/identity/operator.pem"), b"k").unwrap();
        fs::write(root.join(".ryeos/state/new.json"), b"{}").unwrap();
        let removed = journal.roll_back().unwrap();
        assert!(!removed.is_empty());
        assert!(root.join(".ryeos/state/operator.lock").exists());
        assert!(!root.join(".ryeos/node").exists());
        assert!(!root.join(".ryeos/state/new.json").exists());
    }

    #[test]
    fn a_created_link_is_removed_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("keep"), b"x").unwrap();
        let journal = FirstInitJournal::begin(dir.path()).unwrap();
        lillux::PinnedDirectory::open(dir.path())
            .unwrap()
            .unwrap()
            .create_symlink(
                std::ffi::OsStr::new("link"),
                outside.path().as_os_str().as_encoded_bytes(),
            )
            .unwrap();
        journal.roll_back().unwrap();
        assert!(!dir.path().join("link").exists());
        assert!(outside.path().join("keep").exists());
    }

    #[test]
    fn a_failure_is_reported_and_the_rest_still_removed() {
        let dir = tempfile::tempdir().unwrap();
        let journal = FirstInitJournal::begin(dir.path()).unwrap();
        fs::create_dir(dir.path().join("a")).unwrap();
        fs::write(dir.path().join("a/f"), b"1").unwrap();
        fs::write(dir.path().join("z"), b"2").unwrap();
        // A file made under `a` after the listing cannot be removed with the
        // directory: the directory's removal fails and says so.
        let tree = PinnedTree::open(dir.path()).unwrap().unwrap();
        assert!(tree.remove(Path::new("a")).is_err());
        let removed = journal.roll_back().unwrap();
        assert!(removed.contains(&PathBuf::from("z")));
        assert!(!dir.path().join("a").exists());
    }
}
