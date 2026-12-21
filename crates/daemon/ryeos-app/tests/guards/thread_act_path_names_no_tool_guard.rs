//! The act path judges a thread by what its item signed, never by the name of
//! the tool behind it. The files that gate an interrupt, a follow-up and a
//! decline must not carry the name of a worker tool: a name there would be a
//! second, closed list of which tool takes which act, and the item's own
//! signed `thread_acts` is the only place a tool's acts are declared.
//!
//! The names come from the shipped bundles, not from a list here: every
//! directory under a bundle's `.ryeos/worker-executions/` is a tool. The
//! production text of each act-path file is scanned (code under `#[cfg(test)]`
//! does not count), and a plant shows the scan finds a name.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::rust_source_text;

/// The files that gate or deliver an act on a worker thread.
const ACT_PATH: &[&str] = &[
    "crates/daemon/ryeos-app/src/command_service.rs",
    "crates/daemon/ryeos-app/src/kind_profiles.rs",
    "crates/daemon/ryeos-app/src/thread_acts.rs",
    "crates/daemon/ryeos-app/src/thread_lifecycle.rs",
    "crates/daemon/ryeos-api/src/handlers/commands_submit.rs",
    "crates/daemon/ryeos-api/src/handlers/threads_input.rs",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("workspace root")
        .to_path_buf()
}

/// Every tool a shipped bundle declares a worker execution for, as written in
/// its directory name and with `-` read as `_`.
fn tool_names(root: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let bundles = std::fs::read_dir(root.join("bundles")).expect("read bundles");
    for bundle in bundles.flatten() {
        let executions = bundle.path().join(".ryeos/worker-executions");
        let Ok(entries) = std::fs::read_dir(&executions) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                let name = entry.file_name().to_string_lossy().into_owned();
                names.insert(name.replace('-', "_"));
                names.insert(name);
            }
        }
    }
    names
}

/// The tool names found in `text`, case-folded.
fn names_in(text: &str, names: &BTreeSet<String>) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    names
        .iter()
        .filter(|name| lower.contains(name.as_str()))
        .cloned()
        .collect()
}

#[test]
fn the_shipped_bundles_name_the_tools_the_guard_looks_for() {
    let names = tool_names(&workspace_root());
    for expected in ["claude-code", "codex", "opencode"] {
        assert!(
            names.contains(expected),
            "no worker execution dir {expected}: {names:?}"
        );
    }
}

#[test]
fn no_act_path_file_names_a_worker_tool() {
    let root = workspace_root();
    let names = tool_names(&root);
    for file in ACT_PATH {
        let source = std::fs::read_to_string(root.join(file))
            .unwrap_or_else(|error| panic!("read {file}: {error}"));
        let production = rust_source_text::production_text(file, &source);
        let found = names_in(&production, &names);
        assert!(
            found.is_empty(),
            "{file} names a worker tool {found:?}: the act path reads what the item signed, never a tool name"
        );
    }
}

/// The plant: a gate that branches on a tool's name is found.
#[test]
fn a_planted_tool_name_in_the_act_path_is_found() {
    let names = tool_names(&workspace_root());
    let planted =
        "fn takes_interrupt(item: &str) -> bool { item.starts_with(\"worker_execution:codex/\") }";
    assert_eq!(names_in(planted, &names), vec!["codex".to_string()]);
    let hyphenated = "if item_ref.contains(\"claude-code\") { return true; }";
    assert!(names_in(hyphenated, &names).contains(&"claude-code".to_string()));
}
