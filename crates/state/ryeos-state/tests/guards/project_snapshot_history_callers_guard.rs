//! Only the history walkers read a project snapshot head as history.
//!
//! `ProjectSnapshotHistory` reads a head of the superseded layout as well as
//! the current one, for its links only. If a launch, apply, transfer or
//! capture path called it, a head the layout cut supersedes could reach a
//! run. This guard reads every Rust file in the workspace whole, tests
//! included, and fails when a file outside the reviewed list names the
//! reader.

use std::path::{Path, PathBuf};

/// The files that may read a project snapshot head as history: its own
/// definition and the history walkers (compaction and the object-closure
/// contract).
const HISTORY_READERS: &[&str] = &[
    "crates/state/ryeos-state/src/gc/compact.rs",
    "crates/state/ryeos-state/src/object_closure/contracts.rs",
    "crates/state/ryeos-state/src/objects/mod.rs",
    "crates/state/ryeos-state/src/objects/project_snapshot.rs",
    "crates/state/ryeos-state/tests/guards/project_snapshot_history_callers_guard.rs",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("workspace root above crates/state/ryeos-state")
        .to_path_buf()
}

fn rust_sources(directory: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if name == "target" || name.to_string_lossy().starts_with('.') {
            continue;
        }
        if path.is_dir() {
            rust_sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn only_the_history_walkers_read_a_project_snapshot_as_history() {
    let root = workspace_root();
    let mut files = Vec::new();
    rust_sources(&root.join("crates"), &mut files);
    rust_sources(&root.join("tests"), &mut files);
    assert!(files.len() > 100, "the scan found the workspace sources");
    let needle = concat!("ProjectSnapshot", "History");
    let mut readers: Vec<String> = files
        .iter()
        .filter(|path| {
            std::fs::read_to_string(path)
                .map(|text| text.contains(needle))
                .unwrap_or(false)
        })
        .map(|path| {
            path.strip_prefix(&root)
                .expect("source under the workspace")
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    readers.sort();
    let mut allowed: Vec<String> = HISTORY_READERS
        .iter()
        .map(|path| (*path).to_owned())
        .collect();
    allowed.sort();
    assert_eq!(
        readers, allowed,
        "a file outside the history walkers reads a project snapshot as history; \
         launch, apply, transfer and capture paths must use ProjectSnapshot::from_value, \
         which refuses a superseded-layout head"
    );
}
