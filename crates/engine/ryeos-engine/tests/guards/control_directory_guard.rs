//! No file names the superseded control directory.
//!
//! The control directory is `.ryeos`. Its old name may be
//! resolved by nothing: not Rust, Python or shell helpers, not bundle tool or
//! service code, not YAML or JSON in bundles and profiles, not workflows. This
//! guard reads every file under the repository whole (generated bundle
//! outputs included, since CI populates them before tests) and fails on the
//! old name anywhere it is not part of a longer word: a domain such as
//! `openrouter.ai` or an identifier such as `.ai_root` is not the directory.
//!
//! Binaries are checked too, for the path form only. `ryeosd` and the CLI
//! carry the old name once, on purpose, to refuse a root that has only it, so
//! a built binary may hold the bare name but never a path through it.
//!
//! Blind spots: symlinks are not followed (a link's target is not read, and
//! a linked directory is not walked), and compressed or packed content
//! (archives, compressed bundle payloads) is scanned only as its raw bytes,
//! so a path inside it is not seen.

use std::path::{Path, PathBuf};

/// The only files that may spell the old name: the module that refuses it,
/// and this guard.
const EXEMPT: &[&str] = &[
    // The one operation that moves a node's registrations from the old name to
    // the new one, so it must say what it reads and what it writes.
    "crates/daemon/ryeos-node/src/registrations_reissue.rs",
    "crates/daemon/ryeos-node/src/registrations_reissue_tests.rs",
    "crates/bin/cli/src/reissue_registrations_command.rs",
    // Its end-to-end test sets up a node renamed by hand.
    "crates/bin/daemon/tests/node_misc/reissue_registrations_e2e.rs",
    // The init end-to-end test sets up a node renamed by hand, and its note
    // tells an owner to rename the old directory by hand.
    "crates/bin/daemon/tests/node_misc/init_superseded_root_e2e.rs",
    "release-notes/pending/X-71-init.md",
    // Its note tells an owner to rename the old directory by hand.
    "release-notes/pending/X-71.md",
    "crates/engine/ryeos-engine/src/control_directory.rs",
    "crates/engine/ryeos-engine/tests/guards/control_directory_guard.rs",
];

/// Directories that are not the repository's sources or its build outputs.
const SKIPPED_DIRECTORIES: &[&str] = &["target", ".git", "node_modules", ".tmp", ".dev-keys"];

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("repository root above crates/engine/ryeos-engine")
        .to_path_buf()
}

fn files(directory: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            let name = entry.file_name();
            if !SKIPPED_DIRECTORIES.iter().any(|skipped| name == *skipped) {
                files(&path, found);
            }
        } else if file_type.is_file() {
            found.push(path);
        }
    }
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

const OLD: &[u8] = b".ai";

/// Offsets where the old name stands on its own: not preceded or followed by
/// a letter, digit or underscore. With `path_form`, it must also be followed
/// by `/`.
fn occurrences(bytes: &[u8], path_form: bool) -> Vec<usize> {
    let mut found = Vec::new();
    let mut start = 0;
    while let Some(offset) = bytes[start..]
        .windows(OLD.len())
        .position(|window| window == OLD)
    {
        let at = start + offset;
        let before = at.checked_sub(1).map(|index| bytes[index]);
        let after = bytes.get(at + OLD.len()).copied();
        let standalone = !before.is_some_and(is_word) && !after.is_some_and(is_word);
        if standalone && (!path_form || after == Some(b'/')) {
            found.push(at);
        }
        start = at + 1;
    }
    found
}

fn line_of(bytes: &[u8], offset: usize) -> usize {
    bytes[..offset]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
        + 1
}

#[test]
fn the_matcher_finds_the_directory_and_not_longer_words() {
    assert_eq!(occurrences(b"root/.ai/node", false).len(), 1);
    assert_eq!(occurrences(b"join(\".ai\")", false).len(), 1);
    assert_eq!(occurrences(b"`.ai`", false).len(), 1);
    assert_eq!(occurrences(br"bundles/[^/]+/\.ai/", false).len(), 1);
    assert!(occurrences(b"https://openrouter.ai/api", false).is_empty());
    assert!(occurrences(b"self.ai_root", false).is_empty());
    assert!(occurrences(b".ryeos/node", false).is_empty());
    assert!(occurrences(b"const X: &str = \".ai\";", true).is_empty());
    assert_eq!(occurrences(b"\0bundle has no .ai/ dir", true).len(), 1);
}

#[test]
fn no_file_names_the_superseded_control_directory() {
    let root = repository_root();
    let mut all = Vec::new();
    files(&root, &mut all);
    assert!(all.len() > 1000, "the scan found the repository");
    let mut violations = Vec::new();
    for path in &all {
        let relative = path
            .strip_prefix(&root)
            .expect("file under the repository")
            .to_string_lossy()
            .replace('\\', "/");
        if EXEMPT.contains(&relative.as_str()) {
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let binary = bytes.iter().take(8192).any(|byte| *byte == 0);
        for offset in occurrences(&bytes, binary) {
            if binary {
                violations.push(format!("{relative}: byte {offset} (a path in a binary)"));
            } else {
                violations.push(format!("{relative}:{}", line_of(&bytes, offset)));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "the control directory is .ryeos; these name the superseded one:\n{}",
        violations.join("\n")
    );
}
