//! The files of an installed bundle tree and their content digests.
//!
//! A bundle registration names the SHA-256 of every regular file under the
//! bundle root. The install paths record those digests from the installed
//! tree; boot and resolve compare against them, so a file nobody registered,
//! or whose bytes changed, is refused whoever signed it.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};

/// A file under a registered bundle root that no registration names.
pub const BUNDLE_TREE_FILE_UNREGISTERED: &str = "bundle_tree_file_unregistered";
/// A file a registration names that is not under the bundle root.
pub const BUNDLE_TREE_FILE_MISSING: &str = "bundle_tree_file_missing";
/// A file under the bundle root whose bytes differ from its registered digest.
pub const BUNDLE_TREE_FILE_CHANGED: &str = "bundle_tree_file_changed";
/// A bundle tree with more files than a registration may name.
pub const BUNDLE_TREE_TOO_LARGE: &str = "bundle_tree_too_large";

/// The most files a registration names. A tree over it is refused at install.
pub const MAX_REGISTERED_FILES: usize = 10_000;

/// Deepest directory nesting a tree walk accepts.
const MAX_DEPTH: usize = 64;

/// The registered path of the bundle manifest.
pub const MANIFEST_PATH: &str = ".ryeos/manifest.yaml";

/// A disagreement between a registration's digests and the tree on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeMismatch {
    pub code: &'static str,
    pub path: String,
}

impl std::fmt::Display for TreeMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.path)
    }
}

impl std::error::Error for TreeMismatch {}

/// Path (relative to `root`, `/`-separated) to SHA-256 of every regular file
/// under `root`, in path order.
///
/// The walk uses `lstat` and never follows a link: a symlink, device, fifo or
/// socket is refused, so no entry exists that the digests do not cover. The
/// file count and the nesting are bounded.
pub fn tree_file_digests(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    let mut pending = vec![(root.to_path_buf(), String::new(), 0_usize)];
    while let Some((dir, prefix, depth)) = pending.pop() {
        if depth > MAX_DEPTH {
            anyhow::bail!(
                "bundle tree {} nests deeper than {MAX_DEPTH} directories",
                root.display()
            );
        }
        let entries = std::fs::read_dir(&dir)
            .with_context(|| format!("read bundle directory {}", dir.display()))?;
        for entry in entries {
            let entry =
                entry.with_context(|| format!("read bundle directory {}", dir.display()))?;
            let name = entry.file_name();
            let name = name.to_str().with_context(|| {
                format!("bundle path {} is not valid UTF-8", entry.path().display())
            })?;
            let path = entry.path();
            let relative = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            let observed = lillux::observe_tree_entry_no_follow(&path)?;
            match observed.kind {
                lillux::TreeEntryKind::Directory => pending.push((path, relative, depth + 1)),
                lillux::TreeEntryKind::RegularFile => {
                    if files.len() >= MAX_REGISTERED_FILES {
                        return Err(anyhow::Error::new(TreeMismatch {
                            code: BUNDLE_TREE_TOO_LARGE,
                            path: relative,
                        }));
                    }
                    let bytes = std::fs::read(&path)
                        .with_context(|| format!("read bundle file {}", path.display()))?;
                    files.insert(relative, lillux::sha256_hex(&bytes));
                }
                lillux::TreeEntryKind::Other => anyhow::bail!(
                    "bundle path {} is not a regular file or directory",
                    path.display()
                ),
            }
        }
    }
    Ok(files)
}

/// Compare the registered digests with the tree's, and name the first
/// disagreement in path order: a file nobody registered, a registered file
/// that is gone, or one whose bytes changed. The walked map comes from
/// [`tree_file_digests`].
pub fn compare_tree(
    registered: &BTreeMap<String, String>,
    walked: &BTreeMap<String, String>,
) -> Result<(), TreeMismatch> {
    let mut paths: Vec<&String> = registered.keys().chain(walked.keys()).collect();
    paths.sort();
    paths.dedup();
    for path in paths {
        let code = match (registered.get(path), walked.get(path)) {
            (Some(want), Some(have)) if want == have => continue,
            (Some(_), Some(_)) => BUNDLE_TREE_FILE_CHANGED,
            (Some(_), None) => BUNDLE_TREE_FILE_MISSING,
            (None, Some(_)) => BUNDLE_TREE_FILE_UNREGISTERED,
            (None, None) => continue,
        };
        return Err(TreeMismatch {
            code,
            path: path.clone(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".ryeos/tools")).unwrap();
        std::fs::create_dir_all(root.path().join("bin")).unwrap();
        std::fs::write(root.path().join(MANIFEST_PATH), b"manifest").unwrap();
        std::fs::write(root.path().join(".ryeos/tools/a.py"), b"a").unwrap();
        std::fs::write(root.path().join("bin/x"), b"x").unwrap();
        root
    }

    #[test]
    fn every_regular_file_is_named_by_path_with_its_digest() {
        let root = tree();
        let files = tree_file_digests(root.path()).unwrap();
        let paths: Vec<&str> = files.keys().map(String::as_str).collect();
        assert_eq!(
            paths,
            [".ryeos/manifest.yaml", ".ryeos/tools/a.py", "bin/x"]
        );
        assert_eq!(files["bin/x"], lillux::sha256_hex(b"x"));
        assert!(compare_tree(&files, &tree_file_digests(root.path()).unwrap()).is_ok());
    }

    #[test]
    fn a_planted_a_removed_and_a_changed_file_are_each_named() {
        let root = tree();
        let registered = tree_file_digests(root.path()).unwrap();

        std::fs::write(root.path().join(".ryeos/tools/planted.py"), b"p").unwrap();
        let mismatch =
            compare_tree(&registered, &tree_file_digests(root.path()).unwrap()).unwrap_err();
        assert_eq!(mismatch.code, BUNDLE_TREE_FILE_UNREGISTERED);
        assert_eq!(mismatch.path, ".ryeos/tools/planted.py");
        std::fs::remove_file(root.path().join(".ryeos/tools/planted.py")).unwrap();

        std::fs::write(root.path().join("bin/x"), b"changed").unwrap();
        let mismatch =
            compare_tree(&registered, &tree_file_digests(root.path()).unwrap()).unwrap_err();
        assert_eq!(mismatch.code, BUNDLE_TREE_FILE_CHANGED);
        assert_eq!(mismatch.path, "bin/x");
        std::fs::write(root.path().join("bin/x"), b"x").unwrap();

        std::fs::remove_file(root.path().join(".ryeos/tools/a.py")).unwrap();
        let mismatch =
            compare_tree(&registered, &tree_file_digests(root.path()).unwrap()).unwrap_err();
        assert_eq!(mismatch.code, BUNDLE_TREE_FILE_MISSING);
        assert_eq!(mismatch.path, ".ryeos/tools/a.py");
    }

    #[test]
    fn the_first_disagreement_in_path_order_is_the_one_named() {
        let registered = BTreeMap::from([("b".to_owned(), "1".to_owned())]);
        let walked = BTreeMap::from([("a".to_owned(), "9".to_owned())]);
        let mismatch = compare_tree(&registered, &walked).unwrap_err();
        assert_eq!(mismatch.code, BUNDLE_TREE_FILE_UNREGISTERED);
        assert_eq!(mismatch.path, "a");
    }
}
