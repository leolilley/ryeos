//! A sourced tool's discarded writes are refused under enforced isolation.
//!
//! The same refusal the ordinary suite checks without isolation
//! (`launch/live_project_sourced_runtime_e2e.rs`), judged here with the tool
//! running inside the isolation backend. These tests run only under
//! `RYEOS_TEST_REQUIRE_PROCESS_SCOPES=1`, as an administrator on a host that
//! can enforce isolation; the ordinary fast fixture runs with isolation
//! disabled, so it cannot show this case.

use ryeosd::test_support as common;

use common::DaemonHarness;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::json;

const WRITER_TOOL: &str = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "enforcedwrite"
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "writes into the project it was given"

import os, sys

project = sys.argv[sys.argv.index("--project-path") + 1]
with open(os.path.join(project, "written-by-tool.txt"), "w") as handle:
    handle.write("hello")
print("done")
"#;

/// Whether this run is in the real process-scope mode; without it the suite
/// has nothing to judge and a run passes without starting a node.
fn real_scopes() -> bool {
    if common::process_scopes::required() {
        return true;
    }
    eprintln!(
        "not run: needs {}=1 and an administrator on a host that can enforce isolation",
        common::process_scopes::REQUIRE_PROCESS_SCOPES_ENV
    );
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sourced_tool_that_writes_into_its_private_root_fails_naming_the_path_under_enforced_isolation()
 {
    if !real_scopes() {
        return;
    }
    let (h, fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {})
        .await
        .expect("start a node under real process scopes");
    let mode = common::fast_fixture::node_isolation_mode(&h.state_path)
        .expect("read the node's isolation mode");
    assert_eq!(
        mode, "enforce",
        "this test judges the enforced case; the node's isolation mode is {mode}"
    );

    let project = common::process_scopes::tempdir().expect("project tempdir");
    let dir = project.path().join(".ryeos/tools/enforcedwrite");
    std::fs::create_dir_all(&dir).expect("create tools dir");
    std::fs::write(
        dir.join("writer.py"),
        lillux::signature::sign_content(WRITER_TOOL, &fixture.user, "#", None),
    )
    .expect("write tool");

    let (status, body) = h
        .post_json(
            "/execute",
            json!({
                "item_ref": "tool:enforcedwrite/writer",
                "ref_bindings": {},
                "project_path": project.path(),
                "parameters": {},
                "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
            }),
        )
        .await
        .expect("post /execute");
    let text = body.to_string();
    assert!(
        text.contains("sourced_run_discarded_writes"),
        "the run must end with the discarded-writes code ({status}): {body:#}"
    );
    assert_ne!(
        body.pointer("/thread/status"),
        Some(&json!("completed")),
        "{body:#}"
    );
    assert!(
        text.contains("written-by-tool.txt"),
        "the refusal must name the path written: {body:#}"
    );
    assert!(
        !project.path().join("written-by-tool.txt").exists(),
        "the write never reaches the live project"
    );
}
