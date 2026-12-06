//! The rollback journal of a first initialization.
//!
//! A first initialization writes a good deal before it can fail: the layout,
//! the substrate identity, the bootstrap configuration, the operator and node
//! keys. When it fails after the first write, the app root must not be left
//! holding an operator key with nothing else, because the next run would then
//! meet a half-made node. The journal records which paths existed when the
//! run began and, on failure, removes every path the run created, deepest
//! first, without following links.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

pub(super) struct FirstInitJournal {
    root: PathBuf,
    before: BTreeSet<PathBuf>,
}

impl FirstInitJournal {
    /// Record every path under `root` as it is now.
    pub(super) fn begin(root: &Path) -> Result<Self> {
        let mut before = BTreeSet::new();
        walk(root, root, &mut before)
            .with_context(|| "record the app root before first initialization")?;
        Ok(Self {
            root: root.to_path_buf(),
            before,
        })
    }

    /// Remove every path created since `begin`. Returns the paths removed.
    pub(super) fn roll_back(self) -> Result<Vec<PathBuf>> {
        let mut now = BTreeSet::new();
        walk(&self.root, &self.root, &mut now)
            .context("list the app root to roll back first initialization")?;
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
            let path = self.root.join(&relative);
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    failed.push(format!("{}: {error}", relative.display()));
                    continue;
                }
            };
            // A link is unlinked, never followed; a directory goes only once
            // it is empty. A failure is recorded and the rest still removed.
            let result = if metadata.is_dir() {
                lillux::remove_empty_dir_durable(&path)
            } else {
                lillux::remove_file_durable(&path)
            };
            match result {
                Ok(()) => removed.push(relative),
                Err(error) => failed.push(format!("{}: {error}", relative.display())),
            }
        }
        anyhow::ensure!(
            failed.is_empty(),
            "rollback left {} created path(s) in place: {}",
            failed.len(),
            failed.join("; ")
        );
        Ok(removed)
    }
}

/// Collect every path under `dir` relative to `root`, never following a link.
pub(super) fn walk(root: &Path, dir: &Path, into: &mut BTreeSet<PathBuf>) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .expect("an entry of a directory under the root is under the root")
            .to_path_buf();
        let is_dir = entry.file_type()?.is_dir();
        into.insert(relative);
        if is_dir {
            walk(root, &path, into)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
