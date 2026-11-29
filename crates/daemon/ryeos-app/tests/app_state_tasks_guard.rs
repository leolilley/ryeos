//! A detached task that holds the application state keeps a clone of the live
//! Store alive until it returns, and the Store's close refuses while a clone
//! lives. Tasks that hold the state are therefore spawned through
//! `AppState::state_tasks`, which shutdown joins. This guard pins every raw
//! `tokio::spawn(` in the production text of the crates that hold or build the
//! application state: the one tracker itself is the only allowed raw spawn,
//! and every other site is listed with its count under X-39 part 2b, which
//! tracks each of them or shows it holds neither the Store nor the scheduler
//! gate at close, and removes its line here. A new raw spawn fails here until
//! it is routed through the tracker or classified.
//!
//! Production text is read with the shared helper, so code under
//! `#[cfg(test)]` does not count.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// The tracker's own spawn: the only raw spawn the guard allows for good.
const TRACKER: &str = "crates/daemon/ryeos-app/src/app_state_tasks.rs";

/// (file, raw `tokio::spawn(` lines in production text, why none needs the
/// tracker). Each is a spawn the X-39 part 2b audit read and found to need no
/// tracking: it captures no application state, Store or scheduler gate, or
/// shutdown already stops and awaits it before the join, or it ends at once.
const SAFE_SITES: &[(&str, usize, &str)] = &[
    (
        "crates/bin/daemon/src/main.rs",
        8,
        "latch watcher, native-work ticker (no state); uds, http, progress, scheduler-timer and drain tasks (settled or awaited before the drain and the join); accounting publisher (stopped and awaited before native shutdown)",
    ),
    (
        "crates/bin/daemon/src/scheduler_impl.rs",
        1,
        "a log watcher over the dispatch JoinHandle: holds no state",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/offline_operations.rs",
        1,
        "a 500 ms sleep then a stop request: holds no application state",
    ),
    (
        "crates/daemon/ryeos-api/src/routes/invokers/launch_invocation.rs",
        1,
        "a log watcher over the launch task's JoinHandle: holds no state",
    ),
    (
        "crates/daemon/ryeos-api/src/routes/launch.rs",
        2,
        "the abort reaper and the temp-dir keeper: each holds a JoinHandle and no application state",
    ),
];

/// (file, raw `tokio::spawn(` lines in production text). Every line is an X-39
/// part 2b site still to do: a detached task that may hold the application
/// state, not yet tracked, or not yet judged (product_qualification_launch.rs
/// holds a PinnedStateAuthority and is put to Review-A). 2b removes a line as
/// it routes the site through the tracker or moves it to SAFE_SITES with its
/// reason.
const PART_2B_SITES: &[(&str, usize)] = &[
    ("crates/daemon/ryeos-api/src/handlers/bundle_release.rs", 1),
    (
        "crates/daemon/ryeos-api/src/handlers/bundle_release_execution.rs",
        2,
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/external_content_activate.rs",
        1,
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/product_qualification_launch.rs",
        1,
    ),
    ("crates/daemon/ryeos-api/src/routes/dispatcher.rs", 1),
    ("crates/daemon/ryeos-api/src/routes/launch.rs", 1),
    ("crates/engine/ryeos-executor/src/dispatch.rs", 1),
    ("crates/engine/ryeos-executor/src/execution/runner.rs", 1),
    (
        "crates/engine/ryeos-executor/src/execution/spawn_follow_child.rs",
        1,
    ),
    ("crates/engine/ryeos-executor/src/executor.rs", 1),
];

/// The crates that hold or build the application state.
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

/// A `test_support` directory or file is skipped: every such module is
/// feature-gated out of the production build, so a spawn there never holds the
/// state of a running node.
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
            if matches!(
                name.as_str(),
                "tests" | "target" | "benches" | "examples" | "test_support"
            ) {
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

#[test]
fn every_raw_spawn_in_the_state_holding_crates_is_the_tracker_or_a_pinned_part_2b_site() {
    let root = workspace_root();
    let mut files = Vec::new();
    for crate_dir in SWEPT {
        production_sources(&root.join(crate_dir), &mut files);
    }
    assert!(files.len() > 300, "the sweep found {} files", files.len());
    let mut found: Vec<(String, usize)> = Vec::new();
    let mut tracker_lines = 0;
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
        let lines = production
            .lines()
            .filter(|line| line.contains("tokio::spawn("))
            .count();
        if relative == TRACKER {
            tracker_lines = lines;
        } else if lines > 0 {
            found.push((relative, lines));
        }
    }
    assert_eq!(
        tracker_lines, 1,
        "the tracker spawns its admitted tasks in exactly one place"
    );
    found.sort();
    // A file in both lists (routes/launch.rs) counts its safe and its open
    // spawns together.
    let mut totals: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (path, lines, _reason) in SAFE_SITES {
        *totals.entry((*path).to_owned()).or_default() += lines;
    }
    for (path, lines) in PART_2B_SITES {
        *totals.entry((*path).to_owned()).or_default() += lines;
    }
    let expected: Vec<(String, usize)> = totals.into_iter().collect();
    assert_eq!(
        found, expected,
        "a raw tokio::spawn appeared, moved or went in a crate that holds the application state: route it through AppState::state_tasks, or (part 2b) classify it here"
    );
}

#[test]
fn the_launch_and_continuation_spawns_go_through_the_tracker() {
    let root = workspace_root();
    for (relative, needle, count) in [
        (
            "crates/engine/ryeos-executor/src/execution/launch.rs",
            "state_tasks.spawn(",
            5,
        ),
        (
            "crates/bin/daemon/src/uds/server.rs",
            "state_tasks.spawn(",
            1,
        ),
        (
            "crates/bin/daemon/src/uds/server/transport.rs",
            "state_tasks().spawn(",
            1,
        ),
    ] {
        let text = std::fs::read_to_string(root.join(relative)).expect("read source");
        let production = rust_source_text::production_text(relative, &text);
        let compact: String = production.split_whitespace().collect();
        let needle: String = needle.split_whitespace().collect();
        assert_eq!(
            compact.matches(&needle).count(),
            count,
            "{relative} routes {count} spawn(s) through the tracker"
        );
    }
}

#[test]
fn shutdown_joins_the_tracker_after_the_drain_and_before_the_scheduler_database_closes() {
    let root = workspace_root();
    let relative = "crates/bin/daemon/src/main.rs";
    let text = std::fs::read_to_string(root.join(relative)).expect("read the daemon main");
    let main = rust_source_text::production_text(relative, &text);
    let drain = main
        .find("drop(custody);")
        .expect("the running-thread drain settles before the join");
    let join = main[drain..]
        .find("join_state_tasks(")
        .map(|at| at + drain)
        .expect("shutdown joins the state tasks after the drain");
    assert!(
        main[join..].contains("close_after_shutdown_drain("),
        "the scheduler database close must follow the join of the state tasks"
    );
}
