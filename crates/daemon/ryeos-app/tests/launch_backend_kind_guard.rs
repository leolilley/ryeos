//! Every thread a launch births names its backend kind: the `thread_created`
//! event carries the launch driver the launch chose. A launch path builds its
//! launch metadata with `with_launch_driver(`, and the thread record it is
//! born with takes `backend_kind` from that metadata's driver. This guard pins
//! both in the production text of the crates that launch: the sites that
//! choose a driver, and the sites that build a thread record from a driver. A
//! new launch path fails here until it is listed, and the new path's author
//! must stamp `backend_kind` on the record it creates.
//!
//! Production text is read with the shared helper, so code under
//! `#[cfg(test)]` does not count.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// (file, `with_launch_driver(` occurrences in production text). The builder's
/// own definition is one of them. The `continuation.rs` site is a test-support
/// fixture.
const DRIVER_SITES: &[(&str, usize)] = &[
    ("crates/daemon/ryeos-app/src/launch_metadata.rs", 1),
    ("crates/daemon/ryeos-app/src/state_store/continuation.rs", 1),
    ("crates/engine/ryeos-executor/src/execution/launch.rs", 2),
    ("crates/engine/ryeos-executor/src/execution/runner.rs", 1),
    (
        "crates/engine/ryeos-executor/src/execution/spawn_detached_child.rs",
        1,
    ),
    (
        "crates/engine/ryeos-executor/src/execution/spawn_follow_child.rs",
        1,
    ),
    ("crates/engine/ryeos-executor/src/executor.rs", 1),
];

/// (file, lines in production text that set `backend_kind` from a launch
/// driver). The thread-lifecycle service builds the record for every managed,
/// direct, in-process (recorded service) and continuation launch from the
/// launch metadata it is given.
const STAMP_SITES: &[(&str, usize)] = &[
    ("crates/daemon/ryeos-api/src/handlers/threads_input.rs", 1),
    ("crates/daemon/ryeos-app/src/thread_lifecycle.rs", 6),
    (
        "crates/engine/ryeos-executor/src/execution/spawn_follow_child.rs",
        1,
    ),
];

/// (file, `RuntimeLaunchMetadata::admitted(` occurrences in production text).
/// Launch metadata has no `Default` outside test builds: every production
/// value is built with `admitted(generation)`, naming the node policy
/// generation. The first five files below are the launch paths that choose a
/// driver; the rest build an attach attempt or a placeholder and name the
/// node's current generation because every metadata value names one.
const GENERATION_SITES: &[(&str, usize)] = &[
    ("crates/bin/daemon/src/uds/server.rs", 1),
    (
        "crates/daemon/ryeos-app/src/state_store/launch_planning.rs",
        1,
    ),
    (
        "crates/daemon/ryeos-app/src/thread_lifecycle/direct_execution.rs",
        1,
    ),
    ("crates/engine/ryeos-executor/src/execution/launch.rs", 2),
    (
        "crates/engine/ryeos-executor/src/execution/launch/runtime_request.rs",
        1,
    ),
    (
        "crates/engine/ryeos-executor/src/execution/process_attachment.rs",
        1,
    ),
    ("crates/engine/ryeos-executor/src/execution/runner.rs", 1),
    (
        "crates/engine/ryeos-executor/src/execution/spawn_detached_child.rs",
        1,
    ),
    (
        "crates/engine/ryeos-executor/src/execution/spawn_follow_child.rs",
        1,
    ),
    ("crates/engine/ryeos-executor/src/executor.rs", 1),
];

/// Driver sites that do not build launch metadata with `admitted(`: the
/// builder's own definition and a test-support fixture that starts from the
/// fixture digest.
const DRIVER_SITES_WITHOUT_ADMITTED: &[&str] = &[
    "crates/daemon/ryeos-app/src/launch_metadata.rs",
    "crates/daemon/ryeos-app/src/state_store/continuation.rs",
];

const SWEPT: &[&str] = &[
    "crates/daemon",
    "crates/engine/ryeos-executor",
    "crates/bin/daemon",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("workspace root above crates/daemon/ryeos-app")
        .to_path_buf()
}

fn production_sources(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if kind.is_dir() {
            if matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                continue;
            }
            production_sources(&path, out);
        } else if kind.is_file()
            && path.extension().is_some_and(|ext| ext == "rs")
            && !name.ends_with("tests.rs")
            && !name.contains("test_support")
        {
            out.push(path);
        }
    }
}

fn counts(count_in: impl Fn(&str) -> usize) -> std::collections::BTreeMap<String, usize> {
    let root = workspace_root();
    let mut files = Vec::new();
    for crate_dir in SWEPT {
        production_sources(&root.join(crate_dir), &mut files);
    }
    assert!(files.len() > 300, "the sweep found {} files", files.len());
    let mut found = std::collections::BTreeMap::new();
    for file in &files {
        let relative = file
            .strip_prefix(&root)
            .expect("source under the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        let production = rust_source_text::production_text(&relative, &text);
        let count = count_in(&production);
        if count > 0 {
            found.insert(relative, count);
        }
    }
    found
}

fn expected(table: &[(&str, usize)]) -> std::collections::BTreeMap<String, usize> {
    table
        .iter()
        .map(|(path, count)| ((*path).to_owned(), *count))
        .collect()
}

#[test]
fn every_site_that_chooses_a_launch_driver_is_pinned() {
    let found = counts(|text| text.matches("with_launch_driver(").count());
    assert_eq!(
        found,
        expected(DRIVER_SITES),
        "a launch path that chooses a driver appeared, moved or went: the thread record it is \
         born with must stamp `backend_kind` from that driver, and the site is listed here"
    );
}

#[test]
fn every_site_that_stamps_a_backend_kind_from_a_driver_is_pinned() {
    let found = counts(|text| {
        text.lines()
            .filter(|line| line.contains("backend_kind:") && line.contains(".launch_driver"))
            .count()
    });
    assert_eq!(
        found,
        expected(STAMP_SITES),
        "a thread record built from launch metadata changed: it must stamp `backend_kind` from \
         the launch driver of the metadata it is born with, and the site is listed here"
    );
}

#[test]
fn every_launch_that_chooses_a_driver_also_records_its_admitted_policy_generation() {
    let found = counts(|text| text.matches("RuntimeLaunchMetadata::admitted(").count());
    assert_eq!(
        found,
        expected(GENERATION_SITES),
        "a place that builds launch metadata appeared, moved or went: production metadata is \
         built with `RuntimeLaunchMetadata::admitted(generation)`, naming the node policy \
         generation, and the site is listed here"
    );
    let drivers = counts(|text| text.matches("with_launch_driver(").count());
    for (file, driver_sites) in &drivers {
        if DRIVER_SITES_WITHOUT_ADMITTED.contains(&file.as_str()) {
            continue;
        }
        let admitted = found.get(file).copied().unwrap_or(0);
        assert!(
            admitted >= *driver_sites,
            "{file} chooses a launch driver {driver_sites} time(s) but builds its metadata with \
             `admitted(` only {admitted} time(s): a launch path that sets a driver must also \
             record the generation it was admitted under"
        );
    }
}
