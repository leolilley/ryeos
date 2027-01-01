//! Every place a running thread's minted capabilities are judged is also
//! judged against its owner's live grant.
//!
//! A thread's callback carries the capabilities minted at launch, and they do
//! not change when the owner's grant is narrowed or withdrawn. This guard
//! counts every non-test `ThreadCaps::from_minted(` call in the engine, daemon
//! and binary crates and compares the counts with the table below. A site a
//! running thread reaches names the callback methods that reach it, and each
//! of those must be in the list the callback server judges live before the
//! method's body runs. A site no running thread reaches says why. A new site,
//! or one more call at a known one, fails until it is classified here.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::launch_gate_guard::{function_body, production_source};

const PATTERN: &str = "ThreadCaps::from_minted(";

const ROOTS: &[&str] = &["crates/engine", "crates/daemon", "crates/bin"];

const LIST_FILE: &str = "crates/daemon/ryeos-app/src/run_live_authority.rs";
const SERVER_FILE: &str = "crates/bin/daemon/src/uds/server.rs";
const SERVER_ENTRY: &str = "pub(crate) async fn dispatch_runtime_method_with_publication(";

enum Site {
    /// The callback methods through which a running thread reaches the site.
    Run(&'static [&'static str]),
    /// Why no running thread's callback reaches the site.
    NotRun(&'static str),
}

fn expected() -> BTreeMap<&'static str, (usize, Site)> {
    BTreeMap::from([
        (
            "crates/bin/daemon/src/uds/server/dedicated_sessions.rs",
            (
                3,
                Site::Run(&[
                    "runtime.start_dedicated_session",
                    "runtime.dedicated_session_command",
                    "runtime.terminate_dedicated_session",
                ]),
            ),
        ),
        (
            "crates/bin/daemon/src/uds/server/workload_client.rs",
            (1, Site::Run(&["runtime.start_dedicated_session"])),
        ),
        (
            "crates/daemon/ryeos-app/src/bundle_event_service.rs",
            (
                1,
                Site::Run(&[
                    "runtime.bundle_events_append",
                    "runtime.bundle_events_materialize_attachment",
                    "runtime.bundle_events_read_chain",
                    "runtime.bundle_events_scan",
                ]),
            ),
        ),
        (
            "crates/daemon/ryeos-app/src/input_request_callback.rs",
            (1, Site::Run(&["runtime.request_input"])),
        ),
        (
            "crates/daemon/ryeos-app/src/runtime_item_author_service.rs",
            (2, Site::Run(&["runtime.author_item"])),
        ),
        (
            "crates/daemon/ryeos-app/src/runtime_project_snapshot_service.rs",
            (2, Site::Run(&["runtime.project_snapshot"])),
        ),
        (
            "crates/daemon/ryeos-app/src/runtime_vault_service.rs",
            (
                1,
                Site::Run(&[
                    "runtime.vault_delete",
                    "runtime.vault_get",
                    "runtime.vault_list",
                    "runtime.vault_put",
                ]),
            ),
        ),
        (
            "crates/engine/ryeos-executor/src/execution/runtime_dispatch.rs",
            (
                1,
                Site::Run(&["runtime.dispatch_action", "runtime.spawn_follow_child"]),
            ),
        ),
        (
            "crates/daemon/ryeos-app/src/launch_authority.rs",
            (
                1,
                Site::NotRun(
                    "a route invoker's capabilities judged against the list its signed route sealed, at launch",
                ),
            ),
        ),
        (
            "crates/daemon/ryeos-ui/src/compiled_binding.rs",
            (
                1,
                Site::NotRun(
                    "a browser session's own sealed list; the service gate judges the caller's live grant when the bound service runs",
                ),
            ),
        ),
        (
            "crates/engine/ryeos-node-runtime/src/identity.rs",
            (
                1,
                Site::NotRun(
                    "the exact-name rule over a forwarding node's grant or a delegation's lent list, never a thread's",
                ),
            ),
        ),
        (
            "crates/engine/ryeos-node-runtime/src/remote_delegation.rs",
            (
                1,
                Site::NotRun("the lent list of a stored delegation, never a thread's"),
            ),
        ),
    ])
}

/// The repository root: this guard reads the whole workspace's source.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("the repository root above crates/engine/ryeos-executor")
        .to_path_buf()
}

fn scanned_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack: Vec<PathBuf> = ROOTS.iter().map(|relative| root.join(relative)).collect();
    while let Some(directory) = stack.pop() {
        for entry in std::fs::read_dir(&directory).expect("read a scanned directory") {
            let path = entry.expect("read a directory entry").path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if path.is_dir() {
                if !matches!(name, "tests" | "test_support" | "benches" | "target") {
                    stack.push(path);
                }
            } else if name.ends_with(".rs")
                && !name.ends_with("tests.rs")
                && !name.ends_with("_test.rs")
            {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

fn read(root: &Path, relative: &str) -> String {
    std::fs::read_to_string(root.join(relative))
        .unwrap_or_else(|error| panic!("read {relative}: {error}"))
}

/// The quoted method names in the `OWNER_JUDGED_RUNTIME_METHODS` list.
fn judged_methods(source: &str) -> Vec<String> {
    let start = source
        .find("pub const OWNER_JUDGED_RUNTIME_METHODS")
        .expect("the judged-method list is declared");
    let end = start + source[start..].find("];").expect("the list ends");
    source[start..end]
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

#[test]
fn every_minted_capability_site_is_classified() {
    let root = repo_root();
    let mut observed = BTreeMap::new();
    for path in scanned_files(&root) {
        let source =
            production_source(&std::fs::read_to_string(&path).expect("read a source file"));
        let count = source.matches(PATTERN).count();
        if count > 0 {
            let relative = path
                .strip_prefix(&root)
                .expect("a scanned file is under the root")
                .to_string_lossy()
                .replace('\\', "/");
            observed.insert(relative, count);
        }
    }
    let expected: BTreeMap<String, usize> = expected()
        .into_iter()
        .map(|(file, (count, site))| {
            if let Site::NotRun(reason) = site {
                assert!(!reason.is_empty(), "{file}: a site no run reaches says why");
            }
            (file.to_owned(), count)
        })
        .collect();
    assert_eq!(
        observed, expected,
        "a `{PATTERN}` site changed: classify it in this guard's table"
    );
}

#[test]
fn every_method_that_reaches_a_run_site_is_judged_live() {
    let root = repo_root();
    let judged = judged_methods(&read(&root, LIST_FILE));
    let mut reached: Vec<String> = expected()
        .into_values()
        .filter_map(|(_, site)| match site {
            Site::Run(methods) => Some(methods.iter().map(|m| (*m).to_owned())),
            Site::NotRun(_) => None,
        })
        .flatten()
        .collect();
    reached.sort();
    reached.dedup();
    assert_eq!(
        judged, reached,
        "the methods judged against the owner's live grant must be exactly those that reach a run site"
    );
}

#[test]
fn the_callback_server_judges_the_owner_before_any_method_body() {
    let root = repo_root();
    let source = production_source(&read(&root, SERVER_FILE));
    let body = function_body(&source, SERVER_ENTRY).expect("the callback server entry exists");
    let judged = body
        .find("run_live_authority::judge_running_act(")
        .expect("the callback server judges a running thread's act live");
    let listed = body
        .find("run_live_authority::is_owner_judged_runtime_method(method)")
        .expect("the callback server reads the judged-method list");
    let bodies = body.find("match method {").expect("the method dispatch");
    assert!(
        listed < judged && judged < bodies,
        "the live judgement must come before any method body"
    );
}
