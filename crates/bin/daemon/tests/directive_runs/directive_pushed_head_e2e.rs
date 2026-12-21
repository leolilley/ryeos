//! A directive and a graph run on the caller's current pushed head, end to
//! end against the scripted chat stub. The head holds a file the live project
//! no longer has, and the live project gains a file the head never had: each
//! run's tool reads the head's file and does not see the live one.
//!
//! These need the bundle bins, so run them with a bundle state that matches
//! the branch.

use crate::stub_rig;

use std::path::Path;
use std::time::Duration;

use ryeos_app::execution_policy::{
    ChildProjectPolicy, ExecutionPolicy, ExecutionResponse, PinnedRealization, PinnedSource,
    ProjectExecutionPolicy,
};
use serde_json::{Value, json};
use stub_rig::{
    DIRECTIVE_REF, RigOptions, TERMINAL, launch_item_with_policy, start_rig, status_of,
    thread_detail, wait_terminal,
};

const MAX_WAIT: Duration = Duration::from_secs(150);

/// The name the project declares, so its pushed head is keyed by it.
const PROJECT_NAME: &str = "headed";
/// Present when the head is pushed, removed from the live project after.
const IN_HEAD: &str = "only-in-head.txt";
const HEAD_TEXT: &str = "HEAD_FILE_TEXT";
/// Written to the live project after the head is pushed.
const LIVE_ONLY: &str = "only-in-live.txt";

/// `tool:snap/read`: reports the head-only file's text, and `LIVE_SEEN` or
/// `LIVE_HIDDEN` for the live-only file, from its project root.
fn plant_reading_tool(project: &Path, signer: &lillux::crypto::Ed25519SigningKey) {
    let dir = project.join(".ryeos/tools/snap");
    std::fs::create_dir_all(&dir).expect("tool dir");
    let body = format!(
        r#"# ryeos-tool:
#   category: snap
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "reads the project root"

import json
import pathlib
import sys

root = pathlib.Path(sys.argv[sys.argv.index("--project-path") + 1])
head = root / "{IN_HEAD}"
print(json.dumps({{
    "seen": head.read_text(encoding="utf-8").strip() if head.exists() else "absent",
    "live": "LIVE_SEEN" if (root / "{LIVE_ONLY}").exists() else "LIVE_HIDDEN",
}}))
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("read.py"), signed).expect("plant tool");
}

/// `graph:snap_graph`: one action node running `tool:snap/read`.
fn plant_reading_graph(project: &Path, signer: &lillux::crypto::Ed25519SigningKey) {
    let dir = project.join(".ryeos/graphs");
    std::fs::create_dir_all(&dir).expect("graph dir");
    let body = r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.tool.snap/read
config:
  start: read
  nodes:
    read:
      action:
        item_id: "tool:snap/read"
        ref_bindings: {}
        params: {}
      assign:
        seen: "${result.seen}"
        live: "${result.live}"
      next:
        type: unconditional
        to: done
    done:
      node_type: return
      output:
        seen: "${state.seen}"
        live: "${state.live}"
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join("snap_graph.yaml"), signed).expect("plant graph");
}

/// `graph:children`: follows `graph:snap_graph`, then detaches `tool:snap/read`.
fn plant_children_graph(project: &Path, signer: &lillux::crypto::Ed25519SigningKey) {
    let dir = project.join(".ryeos/graphs");
    std::fs::create_dir_all(&dir).expect("graph dir");
    let body = r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.graph.snap_graph
      - ryeos.execute.tool.snap/read
config:
  start: followed
  nodes:
    followed:
      node_type: action
      follow: true
      action:
        item_id: "graph:snap_graph"
        ref_bindings: {}
        params: {}
      next: { type: unconditional, to: detached }
    detached:
      node_type: action
      detach: true
      action:
        item_id: "tool:snap/read"
        ref_bindings: {}
        params: {}
      next: { type: unconditional, to: done }
    done:
      node_type: return
      output:
        ok: "done"
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join("children.yaml"), signed).expect("plant graph");
}

/// Declare the project, plant the reader and the head-only file, push the
/// head through the ordinary snapshot tool, then change the live tree.
async fn push_head(rig: &stub_rig::Rig) {
    let project = rig.project.path();
    let ai = project.join(ryeos_engine::AI_DIR);
    std::fs::create_dir_all(&ai).expect("project dir");
    std::fs::write(ai.join("manifest.yaml"), format!("name: {PROJECT_NAME}\n"))
        .expect("declare project");
    plant_reading_tool(project, &rig.publisher);
    plant_reading_graph(project, &rig.publisher);
    plant_children_graph(project, &rig.publisher);
    std::fs::write(project.join(IN_HEAD), format!("{HEAD_TEXT}\n")).expect("head file");

    let (status, body) = tokio::time::timeout(
        MAX_WAIT,
        rig.h.post_json(
            "/execute",
            json!({
                "item_ref": "tool:core/snapshot-create",
                "ref_bindings": {},
                "project_path": project,
                "parameters": {"project_path": project, "message": "pushed head", "allow_empty": true},
                "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
            }),
        ),
    )
    .await
    .expect("snapshot-create timed out")
    .expect("snapshot-create");
    assert!(
        status.is_success() && body.pointer("/thread/status") == Some(&json!("completed")),
        "snapshot-create did not complete: {status}: {body:#}"
    );
    let snapshot = &body["result"]["result"];
    assert_eq!(
        snapshot["snapshot_hash"], snapshot["head_snapshot_hash"],
        "{snapshot:#}"
    );

    std::fs::remove_file(project.join(IN_HEAD)).expect("remove head file");
    std::fs::write(project.join(LIVE_ONLY), "live\n").expect("live file");
}

/// Read-only from the caller's own current head of `project`.
fn current_head_policy(project: &str) -> Value {
    let policy = ExecutionPolicy {
        project: ProjectExecutionPolicy::Pinned {
            source: PinnedSource::CurrentHead {
                project: ryeos_state::project_identity::PushedProject::test_named(project),
            },
            realization: PinnedRealization::ReadOnly,
            child_policy: ChildProjectPolicy::Inherit,
        },
        ..ExecutionPolicy::local_live(ExecutionResponse::Accepted)
    };
    policy.validate().expect("valid pinned policy");
    json!(policy)
}

async fn launch_with(
    rig: &stub_rig::Rig,
    project: &str,
    item_ref: &str,
    ref_bindings: Value,
    parameters: Value,
) -> anyhow::Result<String> {
    launch_item_with_policy(
        rig.h.bind,
        rig.h.user_key.as_ref().expect("user key"),
        rig.h.node_key.as_ref().expect("node key"),
        &rig.project_str(),
        item_ref,
        ref_bindings,
        parameters,
        current_head_policy(project),
    )
    .await
}

async fn launch(
    rig: &stub_rig::Rig,
    item_ref: &str,
    ref_bindings: Value,
    parameters: Value,
) -> String {
    launch_with(rig, PROJECT_NAME, item_ref, ref_bindings, parameters)
        .await
        .expect("launch on the current head")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directive_on_the_current_head_reads_the_heads_files() {
    let script = "steps:\n  - tool_calls:\n      - { id: \"call_read\", name: snap_read, arguments: {} }\n  - text: \"done\"\n";
    let rig = start_rig(script, RigOptions::default())
        .await
        .expect("start rig");
    push_head(&rig).await;

    let thread_id = launch(
        &rig,
        DIRECTIVE_REF,
        json!({ "model": DIRECTIVE_REF }),
        json!({"name": "probe"}),
    )
    .await;
    let (status, _) = wait_terminal(&rig.h, &thread_id, MAX_WAIT).await;
    assert_eq!(
        status,
        "completed",
        "{}",
        thread_detail(&rig.h, &thread_id, 4000).await
    );

    let bodies = rig.stub.request_bodies().await;
    assert_eq!(bodies.len(), 2);
    let result = bodies[1]["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .find(|message| message["tool_call_id"] == "call_read")
        .and_then(|message| message["content"].as_str())
        .unwrap_or_default()
        .to_string();
    assert!(
        result.contains(HEAD_TEXT),
        "the tool read the head's file: {result}"
    );
    assert!(
        result.contains("LIVE_HIDDEN") && !result.contains("LIVE_SEEN"),
        "the live tree's file is not visible: {result}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_graph_on_the_current_head_reads_the_heads_files() {
    let rig = start_rig(
        "steps:\n  - text: \"unused\"\n",
        RigOptions {
            graph_vault: true,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    push_head(&rig).await;

    let thread_id = launch(&rig, "graph:snap_graph", json!({}), json!({})).await;
    let give_up = std::time::Instant::now() + MAX_WAIT;
    let mut status = status_of(&rig.h, &thread_id).await;
    while !TERMINAL.contains(&status.as_str()) && std::time::Instant::now() < give_up {
        tokio::time::sleep(Duration::from_millis(250)).await;
        status = status_of(&rig.h, &thread_id).await;
    }
    let detail = thread_detail(&rig.h, &thread_id, 6000).await;
    assert_eq!(status, "completed", "{detail}");
    assert!(
        detail.contains(HEAD_TEXT),
        "the graph's tool read the head's file: {detail}"
    );
    assert!(
        detail.contains("LIVE_HIDDEN") && !detail.contains("LIVE_SEEN"),
        "the live tree's file is not visible: {detail}"
    );
}

/// The head is the caller's own: a project the caller never pushed has no
/// current head for it, so the launch is refused and never falls back to the
/// live tree.
#[tokio::test(flavor = "multi_thread")]
async fn a_project_the_caller_never_pushed_is_refused() {
    let script = "steps:\n  - text: \"never served\"\n";
    let rig = start_rig(script, RigOptions::default())
        .await
        .expect("start rig");
    push_head(&rig).await;

    let refused = launch_with(
        &rig,
        "never-pushed",
        DIRECTIVE_REF,
        json!({ "model": DIRECTIVE_REF }),
        json!({"name": "probe"}),
    )
    .await
    .expect_err("a project the caller never pushed has no head to run on");
    let refused = format!("{refused:#}");
    assert!(refused.contains("409"), "{refused}");
    assert!(refused.contains("project_source_push_first"), "{refused}");
    assert!(
        refused.contains("no pushed HEAD for project 'never-pushed'"),
        "{refused}"
    );
    assert!(
        rig.stub.requests().await.is_empty(),
        "no model request on a refused source"
    );
}

/// A pushed-head run's follow child and detached child keep the parent's
/// snapshot: each reads the head's file and never the live tree's.
#[tokio::test(flavor = "multi_thread")]
async fn a_follow_child_and_a_detached_child_keep_the_pushed_head() {
    let rig = start_rig(
        "steps:\n  - text: \"unused\"\n",
        RigOptions {
            graph_vault: true,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    push_head(&rig).await;

    // A follow suspends the run and resumes it as a successor, which a
    // read-only head cannot do, so the run takes its head copy-on-write.
    let policy = ExecutionPolicy::local_pinned_current_head(
        ExecutionResponse::Accepted,
        ryeos_state::project_identity::PushedProject::test_named(PROJECT_NAME),
    );
    let root = launch_item_with_policy(
        rig.h.bind,
        rig.h.user_key.as_ref().expect("user key"),
        rig.h.node_key.as_ref().expect("node key"),
        &rig.project_str(),
        "graph:children",
        json!({}),
        json!({}),
        json!(policy),
    )
    .await
    .expect("launch on the current head");
    let give_up = std::time::Instant::now() + MAX_WAIT;
    let (followed, detached) = loop {
        let listed = rig.h.list_threads(2000).await.unwrap_or_default();
        let done = |item: &str| {
            listed
                .iter()
                .find(|t| t.item_ref == item && TERMINAL.contains(&t.status.as_str()))
                .map(|t| t.thread_id.clone())
        };
        if let (Some(followed), Some(detached)) = (done("graph:snap_graph"), done("tool:snap/read"))
        {
            break (followed, detached);
        }
        assert!(
            std::time::Instant::now() < give_up,
            "the children never finished under {root}: {:?} {}",
            listed
                .iter()
                .map(|t| (&t.item_ref, &t.status))
                .collect::<Vec<_>>(),
            thread_detail(&rig.h, &root, 3000).await
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    for (name, thread) in [("follow child", followed), ("detached child", detached)] {
        let detail = thread_detail(&rig.h, &thread, 6000).await;
        assert!(detail.contains(HEAD_TEXT), "{name} read the head: {detail}");
        assert!(
            detail.contains("LIVE_HIDDEN") && !detail.contains("LIVE_SEEN"),
            "{name} never sees the live tree: {detail}"
        );
    }
}
