//! Every place a run starts or continues judges the depth its protocol
//! requires.
//!
//! The recording depth a protocol declares is admitted against the resolved
//! executor's own declarations before anything is spawned. This guard reads
//! the non-test source of the engine, the executor, the application crate and
//! the daemon binary, counts each call to an admission function, and compares
//! the counts with the table below, where every site is classified with the
//! launch path it judges. A new call, or one removed, fails until the table is
//! updated, so a path cannot start or continue a run unjudged without this
//! file being touched.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const PATTERNS: &[&str] = &[
    "admit_recording_depth(",
    "admit_runtime_recording_depth(",
    "admit_delegated_worker_recording_depth(",
    "admit_prepared_worker_depth(",
    "admit_item_recording_depth(",
    "composed_recording_depths(",
    "item_recording_depths(",
    "read_item_depths(",
    "\"recording_depths\"",
    "admit_retained_recording_depth(",
];

const ROOTS: &[&str] = &[
    "crates/engine/ryeos-engine/src",
    "crates/engine/ryeos-executor/src",
    "crates/daemon/ryeos-app/src",
    "crates/bin/daemon/src",
];

fn expected() -> BTreeMap<(&'static str, &'static str), (usize, &'static str)> {
    BTreeMap::from([
        (
            (
                "crates/engine/ryeos-engine/src/authority/protocols/registry.rs",
                "admit_recording_depth(",
            ),
            (
                3,
                "the two bodies of admit_runtime_recording_depth and the delegated worker judgement",
            ),
        ),
        (
            (
                "crates/engine/ryeos-engine/src/authority/protocols/registry.rs",
                "composed_recording_depths(",
            ),
            (
                1,
                "the one raw read of an item's recording_depths, inside item_recording_depths, which refuses an entry for a protocol the item does not name",
            ),
        ),
        (
            (
                "crates/engine/ryeos-engine/src/authority/protocols/registry.rs",
                "\"recording_depths\"",
            ),
            (1, "the key read, inside composed_recording_depths"),
        ),
        (
            (
                "crates/engine/ryeos-engine/src/authority/protocols/registry.rs",
                "read_item_depths(",
            ),
            (
                2,
                "item_recording_depths (kind-fixed and named protocols) and admit_delegated_worker_recording_depth (the worker's named protocols)",
            ),
        ),
        (
            (
                "crates/engine/ryeos-engine/src/installed_recording_depths.rs",
                "item_recording_depths(",
            ),
            (
                1,
                "the display listing of what installed items declare, computed on demand; admits nothing",
            ),
        ),
        (
            (
                "crates/engine/ryeos-engine/src/authority/protocols/selection.rs",
                "item_recording_depths(",
            ),
            (1, "admit_item_recording_depth: every item launch"),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/dispatch.rs",
                "item_recording_depths(",
            ),
            (1, "direct-fresh preflight"),
        ),
        (
            (
                "crates/daemon/ryeos-app/src/thread_lifecycle/direct_execution.rs",
                "item_recording_depths(",
            ),
            (1, "the declarations retained into the admitted closure"),
        ),
        (
            (
                "crates/engine/ryeos-engine/src/authority/protocols/selection.rs",
                "admit_item_recording_depth(",
            ),
            (
                2,
                "fresh direct items and persistent-session starts: both the scalar and the listed protocol of select_subprocess_protocol",
            ),
        ),
        (
            (
                "crates/engine/ryeos-engine/src/authority/protocols/selection.rs",
                "admit_recording_depth(",
            ),
            (1, "admit_item_recording_depth's body"),
        ),
        (
            (
                "crates/daemon/ryeos-app/src/thread_lifecycle/managed_runtime_identity.rs",
                "admit_recording_depth(",
            ),
            (
                1,
                "fresh managed runtime: a runtime that judges its own depth",
            ),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/execution/launch.rs",
                "admit_recording_depth(",
            ),
            (
                1,
                "managed recovery, resume, continuation, rebind and child relaunch from the retained capsule",
            ),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/execution/launch.rs",
                "admit_prepared_worker_depth(",
            ),
            (
                1,
                "the same retained-capsule branch, for a runtime that delegates to its worker",
            ),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/execution/launch_preparation.rs",
                "admit_prepared_worker_depth(",
            ),
            (1, "every fresh and rebound managed preparation"),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/execution/launch_preparation.rs",
                "admit_delegated_worker_recording_depth(",
            ),
            (
                1,
                "admit_worker_depth: the launched worker judged under its own execution protocol",
            ),
        ),
        (
            (
                "crates/daemon/ryeos-app/src/persistent_session_admission.rs",
                "admit_recording_depth(",
            ),
            (1, "admit_retained_recording_depth's body"),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/execution/runner.rs",
                "admit_retained_recording_depth(",
            ),
            (
                1,
                "recovery of a direct item, from the declarations its capsule retained",
            ),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/execution/persistent_session.rs",
                "admit_retained_recording_depth(",
            ),
            (
                1,
                "restore of a persistent session, from the declarations its capsule retained",
            ),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/dispatch.rs",
                "admit_recording_depth(",
            ),
            (1, "direct-fresh preflight, before the spawn"),
        ),
        (
            (
                "crates/engine/ryeos-executor/src/dispatch.rs",
                "admit_runtime_recording_depth(",
            ),
            (1, "method threads, against the method runtime"),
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

/// The lines outside inline test modules: a `#[cfg(test)]` (with any
/// attributes after it) on a `mod name {` line, closed by the next line that is
/// exactly `}`. A `mod name;` that points at a file is not skipped. Source is
/// rustfmt-formatted, so an inline module closes at column zero.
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
fn every_admission_call_site_is_classified() {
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
                let trimmed = line.trim_start();
                let is_definition = trimmed.starts_with("fn ")
                    || trimmed.starts_with("pub fn ")
                    || trimmed.starts_with("pub(crate) fn ")
                    || trimmed.starts_with("async fn ");
                if trimmed.starts_with("//") || is_definition {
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
        "a recording-depth admission call was added or removed; classify it in `expected`"
    );
}
