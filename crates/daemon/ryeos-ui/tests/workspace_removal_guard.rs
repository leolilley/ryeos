// Every execution-workspace delete goes through the one guarded remover in
// crates/daemon/ryeos-app/src/workspace_removal.rs, which refuses a
// live-checkout row and any root outside the node's own workspace root
// (opened by descriptor, never following a link). This guard fails on a
// workspace-deleting call in any file not named here with its reason, and on
// a workspace-journal remover that stops calling the guarded checks.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// What counts as a workspace-deleting call.
const DELETE_MARKERS: &[&str] = &[
    ".remove_now()",
    "remove_uncreated_workspace_now()",
    "WorkspaceLifecycleOperation::Destroy",
    "remove_abandoned_admitted_input_workspace(",
    "remove_node_workspace_root(",
    "remove_node_workspace_through_guard(",
];

/// Files that may name a workspace-deleting call, each with why it cannot
/// reach a journal row's root (and so cannot reach a live checkout).
const ALLOWED: &[(&str, &str)] = &[
    (
        "crates/daemon/ryeos-app/src/workspace_removal.rs",
        "the one guarded remover: row kind and removable flag, then a descriptor walk from the node's workspace root",
    ),
    (
        "crates/daemon/ryeos-app/src/temp_dir_guard.rs",
        "the guard primitives themselves; a live checkout lifeline owns no removal",
    ),
    (
        "crates/engine/ryeos-executor/src/execution/runner.rs",
        "root runner close: require_removable_node_workspace before the backend Destroy, removal through remove_node_workspace_through_guard",
    ),
    (
        "crates/bin/daemon/src/reconcile.rs",
        "reconcile of closing and abandoned workspaces: require_removable_node_workspace before the backend Destroy, removal through remove_node_workspace_root; live checkout rows take a separate branch that touches nothing on disk; admitted-input roots are named under the node root by thread id",
    ),
    (
        "crates/daemon/ryeos-app/src/external_qualification_guest_scratch.rs",
        "qualification guest scratch: an original guard created pinned under the node root; no journal path",
    ),
    (
        "crates/daemon/ryeos-app/src/external_qualification_local.rs",
        "qualification local worker scratch: an original uncreated guard pinned under the node root",
    ),
    (
        "crates/daemon/ryeos-app/src/runtime_db/external_execution/qualification_guest_scratch.rs",
        "qualification guest scratch custody: an original guard pinned under the node root",
    ),
    (
        "crates/daemon/ryeos-app/src/state_store/external_qualification.rs",
        "qualification workspace custody: an original uncreated guard pinned under the node root",
    ),
    (
        "crates/daemon/ryeos-app/src/state_store/process_resources.rs",
        "resource-owned scratch: opened from the node's runtime cache `executions` directory by descriptor with its recorded identity",
    ),
    (
        "crates/engine/ryeos-engine/src/authority/isolation.rs",
        "the isolation backend's lifecycle protocol; it acts only on the project path a guarded daemon caller passes",
    ),
    (
        "crates/engine/ryeos-isolation-protocol/src/lib.rs",
        "the lifecycle protocol definition",
    ),
    (
        "crates/tools/lillux-isolation-adapter/src/main.rs",
        "the isolation adapter's lifecycle handler, reached only through the guarded daemon callers",
    ),
];

/// The journal removers that delete a row's root, and the guarded check each
/// must call before any backend destroy or deletion.
const JOURNAL_REMOVERS: &[&str] = &[
    "crates/engine/ryeos-executor/src/execution/runner.rs",
    "crates/bin/daemon/src/reconcile.rs",
];

fn sources(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                continue;
            }
            sources(root, &path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && !name.ends_with("tests.rs")
            && !name.contains("test_support")
        {
            out.push(path.strip_prefix(root).unwrap().to_owned());
        }
    }
}

#[test]
fn every_workspace_delete_goes_through_the_guarded_remover() {
    let root = ryeos_engine::test_support::workspace_root();
    let mut files = Vec::new();
    sources(&root, &root.join("crates"), &mut files);
    assert!(files.len() > 500, "the sweep found {} files", files.len());
    let mut unexpected = Vec::new();
    for file in &files {
        let name = file.to_string_lossy().replace('\\', "/");
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let body = rust_source_text::production_text(&name, &text);
        let found: Vec<&str> = DELETE_MARKERS
            .iter()
            .copied()
            .filter(|marker| body.contains(marker))
            .collect();
        if !found.is_empty() && !ALLOWED.iter().any(|(path, _)| *path == name) {
            unexpected.push(format!(
                "{name}: deletes a workspace ({found:?}) outside the guarded remover; route it through workspace_removal or name it in ALLOWED with why it cannot reach a journal root"
            ));
        }
    }
    for path in JOURNAL_REMOVERS {
        let text = std::fs::read_to_string(root.join(path)).unwrap();
        let body = rust_source_text::production_text(path, &text);
        if !body.contains("require_removable_node_workspace(") {
            unexpected.push(format!(
                "{path}: removes journal workspace roots but no longer calls require_removable_node_workspace"
            ));
        }
        for direct in [".remove_now()", "remove_contents_recursive("] {
            if body.contains(direct) {
                unexpected.push(format!(
                    "{path}: deletes directly with {direct} instead of through workspace_removal"
                ));
            }
        }
    }
    assert!(
        ALLOWED.iter().all(|(_, why)| !why.trim().is_empty()),
        "every allowed file states why"
    );
    assert!(unexpected.is_empty(), "{}", unexpected.join("\n"));
}
