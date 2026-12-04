//! Only the settle path writes a thread snapshot's `recording_depth`.
//!
//! The record is written once, with the terminal status, by
//! `finalize_thread_with_rows`. Every other place that builds a snapshot or a
//! view row sets it to `None` (a run that has not settled records nothing) or
//! copies what a snapshot already holds. This guard reads the non-test source
//! of the state, application, API and daemon crates and fails when an
//! assignment or a `Some` value appears anywhere else, or when a constructor
//! that must set `None` is added or removed without being classified here.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const ROOTS: &[&str] = &[
    "crates/state/ryeos-state/src",
    "crates/daemon/ryeos-app/src",
    "crates/daemon/ryeos-api/src",
    "crates/bin/daemon/src",
];

const PATTERNS: &[&str] = &[
    ".recording_depth =",
    "recording_depth: Some(",
    "recording_depth: None,",
];

fn expected() -> BTreeMap<(&'static str, &'static str), (usize, &'static str)> {
    BTreeMap::from([
        (
            (
                "crates/daemon/ryeos-app/src/state_store/thread_finalize.rs",
                ".recording_depth =",
            ),
            (
                1,
                "the one write, at terminal settle, after require_unrecorded",
            ),
        ),
        (
            (
                "crates/daemon/ryeos-app/src/state_store/thread_create.rs",
                "recording_depth: None,",
            ),
            (1, "a new thread's snapshot has not settled"),
        ),
        (
            (
                "crates/state/ryeos-state/src/objects/thread_snapshot.rs",
                "recording_depth: None,",
            ),
            (1, "ThreadSnapshot::new"),
        ),
        (
            (
                "crates/daemon/ryeos-app/src/state_store/thread_queries.rs",
                "recording_depth: None,",
            ),
            (
                3,
                "list and tree rows built from the runtime projection, which holds no snapshot record",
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
    let mut found: BTreeMap<(String, &'static str), usize> = BTreeMap::new();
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
                for pattern in PATTERNS {
                    if line.contains(pattern) {
                        *found.entry((relative.clone(), pattern)).or_default() += 1;
                    }
                }
            }
        }
    }
    let expected: BTreeMap<(String, &'static str), usize> = expected()
        .into_iter()
        .map(|((file, pattern), (count, _))| ((file.to_owned(), pattern), count))
        .collect();
    assert_eq!(
        found, expected,
        "a write or constructor of a snapshot's recording_depth was added or removed; classify it in `expected`"
    );
}
