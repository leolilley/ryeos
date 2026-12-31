//! Only the settle path writes a thread snapshot's `recording_depth`.
//!
//! The record is written once, with the terminal status, by
//! `finalize_thread_with_rows`. This guard counts every `recording_depth` token
//! (the whole identifier, so `recording_depths` and `recording_depth_*` do not
//! count) on the non-comment, non-inline-test lines of the state, application,
//! API and daemon crates, per file, and compares each count with the table
//! below, where every occurrence is classified: the one write, the `None`
//! constructors, the declarations, the copies and the readers. A new
//! occurrence of any shape (shorthand, a value expression, a mutating method, a
//! `&mut` borrow) changes a count and turns the guard red until it is
//! classified here.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const ROOTS: &[&str] = &[
    "crates/state/ryeos-state/src",
    "crates/daemon/ryeos-app/src",
    "crates/daemon/ryeos-api/src",
    "crates/bin/daemon/src",
];

const TOKEN: &str = "recording_depth";

/// Occurrences per file. Each entry lists what its occurrences are.
fn expected() -> BTreeMap<&'static str, (usize, &'static str)> {
    BTreeMap::from([
        (
            "crates/daemon/ryeos-app/src/state_store/thread_finalize.rs",
            (
                3,
                "the one write (`updated_snapshot.recording_depth =`), the require_unrecorded check that precedes it, and the declared depth read from the admitted descriptor",
            ),
        ),
        (
            "crates/daemon/ryeos-app/src/state_store/thread_create.rs",
            (1, "a new thread's snapshot: `recording_depth: None`"),
        ),
        (
            "crates/state/ryeos-state/src/objects/thread_snapshot.rs",
            (
                5,
                "the public field, the builder's field, `ThreadSnapshot::new` (None) and the builder's two copies of the field (`recording_depth: self.recording_depth`)",
            ),
        ),
        (
            "crates/daemon/ryeos-app/src/state_store/thread_queries.rs",
            (
                8,
                "readers and views: the snapshot-to-view copy (2), the detail read (3), and three list and tree rows built from the runtime projection that set None",
            ),
        ),
        (
            "crates/daemon/ryeos-app/src/state_store/types.rs",
            (1, "the view type's field declaration"),
        ),
        (
            "crates/daemon/ryeos-app/src/state_store/tests/birth_tests.rs",
            (
                3,
                "test-only file: the second-settle test reads the field before and after",
            ),
        ),
        (
            "crates/daemon/ryeos-app/src/persistent_session_admission/factory_controls.rs",
            (
                1,
                "test-only file: a protocol document's own `recording_depth: opaque` key, not a snapshot field",
            ),
        ),
    ])
}

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("repository root")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

/// The lines outside inline test modules: a `#[cfg(test)]` (with attributes
/// after it) on a `mod name {` line, closed by the next line that is exactly
/// `}`. Source is rustfmt-formatted, so an inline module closes at column zero.
fn non_test_lines(text: &str) -> Vec<&str> {
    let mut kept = Vec::new();
    let mut pending = false;
    let mut in_test = false;
    for line in text.lines() {
        if in_test {
            if line == "}" {
                in_test = false;
            }
            continue;
        }
        if line == "#[cfg(test)]" {
            pending = true;
            continue;
        }
        if pending && line.starts_with("#[") {
            continue;
        }
        if pending && line.starts_with("mod ") && line.trim_end().ends_with('{') {
            in_test = true;
            pending = false;
            continue;
        }
        pending = false;
        kept.push(line);
    }
    kept
}

#[test]
fn only_the_settle_path_writes_a_snapshots_recording_depth() {
    let root = repository();
    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    for scanned in ROOTS {
        let mut files = Vec::new();
        rust_files(&root.join(scanned), &mut files);
        for file in files {
            let relative = file
                .strip_prefix(&root)
                .expect("under the repository")
                .to_string_lossy()
                .into_owned();
            let text = std::fs::read_to_string(&file).expect("read source");
            for line in non_test_lines(&text) {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                let count = identifier_occurrences(line, TOKEN);
                if count > 0 {
                    *found.entry(relative.clone()).or_default() += count;
                }
            }
        }
    }
    let expected: BTreeMap<String, usize> = expected()
        .into_iter()
        .map(|(file, (count, _))| (file.to_owned(), count))
        .collect();
    assert_eq!(
        found, expected,
        "an occurrence of a snapshot's recording_depth was added or removed; classify it in `expected`"
    );
}

/// Occurrences of `token` as a whole identifier in `line`.
fn identifier_occurrences(line: &str, token: &str) -> usize {
    let is_identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut count = 0;
    let mut rest = line;
    let mut before: Option<char> = None;
    while let Some(index) = rest.find(token) {
        let preceding = rest[..index].chars().next_back().or(before);
        let following = rest[index + token.len()..].chars().next();
        if !preceding.is_some_and(is_identifier) && !following.is_some_and(is_identifier) {
            count += 1;
        }
        before = rest[..index + token.len()].chars().next_back();
        rest = &rest[index + token.len()..];
    }
    count
}

#[test]
fn identifier_matching_ignores_longer_names() {
    assert_eq!(identifier_occurrences("recording_depth,", TOKEN), 1);
    assert_eq!(identifier_occurrences("x.recording_depth.take()", TOKEN), 1);
    assert_eq!(identifier_occurrences("recording_depths: []", TOKEN), 0);
    assert_eq!(identifier_occurrences("admit_recording_depth(", TOKEN), 0);
    assert_eq!(
        identifier_occurrences("recording_depth_judged_by", TOKEN),
        0
    );
    assert_eq!(
        identifier_occurrences("a.recording_depth = b.recording_depth", TOKEN),
        2
    );
}
