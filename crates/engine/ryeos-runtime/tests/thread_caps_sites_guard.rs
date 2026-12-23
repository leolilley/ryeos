//! A thread's minted capability list is read back from the thread's own
//! record at a fixed set of sites. `ThreadCaps::from_minted` takes a bare
//! list, so this guard keeps it out of every other file: a request path must
//! not build a scope-any grant from a list the caller supplied.

use std::path::{Path, PathBuf};

/// Every non-test file allowed to call `ThreadCaps::from_minted`, relative to
/// the `crates` directory. Each reads a list sealed with the thread, callback
/// token or browser session it acts for; none builds one from a request.
const SITES: &[&str] = &[
    "bin/daemon/src/uds/server/dedicated_sessions.rs",
    "bin/daemon/src/uds/server/workload_client.rs",
    "daemon/ryeos-app/src/bundle_event_service.rs",
    // A route invoker's capability list, sealed by its signed route.
    "daemon/ryeos-app/src/launch_authority.rs",
    "daemon/ryeos-app/src/runtime_item_author_service.rs",
    "daemon/ryeos-app/src/runtime_project_snapshot_service.rs",
    "daemon/ryeos-app/src/runtime_vault_service.rs",
    "daemon/ryeos-ui/src/compiled_binding.rs",
    "engine/ryeos-executor/src/execution/runtime_dispatch.rs",
    "engine/ryeos-executor/src/execution/spawn_follow_child.rs",
    // The stop's one exact-rule helper: it reads the scopes of a verified
    // caller's grant, a forwarder's grant or a stored delegation, never a list
    // a request supplied, and answers only whether the exact stop is named.
    "engine/ryeos-node-runtime/src/identity.rs",
    // A stored delegation's lent list, sealed when the delegation was stored.
    "engine/ryeos-node-runtime/src/remote_delegation.rs",
];

/// Whether `source` builds a `ThreadCaps` from a bare list. The whole file is
/// read: a test item early in a file does not hide a later call.
fn builds_thread_caps(source: &str) -> bool {
    source.contains("ThreadCaps::from_minted(") && !source.contains("fn from_minted(")
}

fn source_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("read source directory") {
        let path = entry.expect("directory entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name != "tests" && name != "target" {
                source_files(&path, files);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            files.push(path);
        }
    }
}

#[test]
fn a_thread_caps_list_is_built_only_at_the_thread_record_sites() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    source_files(&crates, &mut files);
    let mut found: Vec<String> = Vec::new();
    for path in files {
        let source = std::fs::read_to_string(&path).expect("read source");
        if builds_thread_caps(&source) {
            let relative = path
                .strip_prefix(&crates)
                .expect("under crates")
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            found.push(relative);
        }
    }
    found.sort();
    let expected: Vec<String> = SITES.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(found, expected);
}

#[test]
fn a_call_after_an_early_test_item_is_still_seen() {
    let source = "#[cfg(test)]\nfn helper() {}\n\nfn site(c: &[String]) {\n    let _ = ThreadCaps::from_minted(c);\n}\n";
    assert!(builds_thread_caps(source));
    assert!(!builds_thread_caps("fn other() {}\n"));
}
