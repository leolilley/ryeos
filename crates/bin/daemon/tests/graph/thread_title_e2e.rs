//! A thread's title through a real daemon: a thread carries a title read by
//! its owner, the owner renames it, and a caller whose scope does not reach it
//! sees neither the thread nor its title; a caller without the rename
//! capability is refused naming it.
//!
//! - the owner runs a tool; the thread's title is the one derived from its item
//!   ref, read through `threads.get` (the list tier carries the thread, not its title);
//! - the owner renames it through `threads.set_facet` and reads the new title;
//! - a key holding the thread services at its own scope only gets not found on
//!   the thread, finds neither the thread nor its title in the list, and cannot
//!   rename it;
//! - a key without `threads/set_facet` is refused naming that capability;
//! - a finished thread is not renamed, and the refusal is typed (409);
//! - a graph launch and a service launch store a title derived from their item
//!   ref (the tool path above; the directive path is checked in
//!   `directive_runtime_e2e`).

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_workflow_bundles, write_authorized_key_with_capabilities,
};
use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::grant_body::{GrantCapability, GrantScope};
use serde_json::{Value, json};

const GET: &str = "threads/get";
const LIST: &str = "threads/list";
const SET_FACET: &str = "threads/set_facet";
const TOOL: &str = "tool:titled/weekly_review";
const REFUSAL_CODE: &str = "missing_required_capability";

fn scoped_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x51_u8; 32])
}

fn no_rename_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x52_u8; 32])
}

fn capability(service: &str, scope: GrantScope) -> GrantCapability {
    let mut capability = GrantCapability::any(format!("ryeos.execute.service.{service}"));
    capability.scope = scope;
    capability
}

/// The file whose presence lets the planted tool end. A test writes it once the thread has
/// been renamed (or, for a test that never renames, before it runs the tool).
const RELEASE_FILE: &str = "release-title-tool";

fn release_tool(project_dir: &Path) {
    std::fs::write(project_dir.join(RELEASE_FILE), b"").expect("release the planted tool");
}

fn plant_title_tool(project_dir: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let tool_dir = project_dir.join(".ryeos").join("tools").join("titled");
    std::fs::create_dir_all(&tool_dir)?;
    let release = project_dir.join(RELEASE_FILE);
    let body = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: titled
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "print one json object"

import json
import os
import time

# Held open until the test says it has renamed the thread: a finished thread
# takes no more events, and a fixed sleep let a slow runner end the thread
# before the rename. The bound only stops a test that failed first from
# leaving the tool running for ever.
RELEASE = "@RELEASE@"
deadline = time.time() + 120
while not os.path.exists(RELEASE) and time.time() < deadline:
    time.sleep(0.05)
print(json.dumps({"msg": "ok"}))
"#
    .replace("@RELEASE@", release.to_str().expect("utf-8 project path"));
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(tool_dir.join("weekly_review.py"), signed)?;
    Ok(())
}

async fn start_node() -> (DaemonHarness, FastFixture, tempfile::TempDir) {
    let scoped = scoped_key();
    let no_rename = no_rename_key();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            write_authorized_key_with_capabilities(
                state_path,
                &scoped,
                &fixture.node,
                &[
                    capability(GET, GrantScope::Own),
                    capability(LIST, GrantScope::Own),
                    capability(SET_FACET, GrantScope::Own),
                    GrantCapability::any("ryeos.execute.tool.titled/weekly_review"),
                    GrantCapability::any("ryeos.use.vault.operator"),
                    GrantCapability::any("ryeos.write.project.live"),
                ],
            )?;
            write_authorized_key_with_capabilities(
                state_path,
                &no_rename,
                &fixture.node,
                &[capability(GET, GrantScope::Any)],
            )
        };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with the workflow bundles");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_title_tool(project.path(), &fixture.publisher).expect("plant the tool");
    (h, fixture, project)
}

async fn call_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    service: &str,
    parameters: Value,
) -> (reqwest::StatusCode, Value) {
    let body = json!({
        "item_ref": format!("service:{service}"),
        "ref_bindings": {},
        "parameters": parameters,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait
        ),
    });
    signed_post(h, key, body).await
}

/// Run a planted tool as `key`, waiting for it, in the project at `project`.
async fn run_tool_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    project: &Path,
) -> (reqwest::StatusCode, Value) {
    // No rename here: the tool may end as soon as it starts.
    release_tool(project);
    let body = json!({
        "item_ref": TOOL,
        "ref_bindings": {},
        "project_path": project.to_str().expect("utf-8 project path"),
        "parameters": {},
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
            ryeos_app::execution_policy::ExecutionResponse::Wait
        ),
    });
    signed_post(h, key, body).await
}

async fn signed_post(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    body: Value,
) -> (reqwest::StatusCode, Value) {
    let path = "/execute";
    let bytes = serde_json::to_vec(&body).expect("encode request");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{path}", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in common::build_signed_headers_for_bytes(key, node_key, "POST", path, &bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(60), request.send())
        .await
        .expect("request timed out")
        .expect("request failed to send");
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

async fn owner_service(h: &DaemonHarness, service: &str, parameters: Value) -> Value {
    let (status, body) = h
        .post_execute(&format!("service:{service}"), ".", parameters)
        .await
        .unwrap_or_else(|error| panic!("{service}: {error:#}"));
    assert!(
        status.is_success(),
        "{service}: {status} {body:#}\ndaemon stderr:\n{}",
        h.stderr_tail(40)
    );
    body["result"].clone()
}

/// Start the planted tool as the node's operator and rename it while it runs
/// (a finished thread takes no more events). Returns the thread id.
async fn run_and_rename(
    h: &DaemonHarness,
    project: &Path,
    rename_to: Option<&str>,
) -> (String, Option<String>) {
    let run = async {
        // Not asserted here: when the rename fails, the run's own answer is
        // what says how the thread ended, so it is reported with that failure.
        h.post_execute(TOOL, project.to_str().unwrap(), json!({}))
            .await
            .expect("run the tool")
    };
    let while_running = async {
        let mut thread_id = None;
        for _ in 0..300 {
            let listed = owner_service(h, LIST, json!({})).await;
            thread_id = listed["rows"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|row| row["item_ref"] == TOOL)
                .and_then(|row| row["thread_id"].as_str().map(str::to_owned));
            if thread_id.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let thread_id = thread_id.expect("the running thread shows in the owner's list");
        // The title derived at start reads back through the exact read (the
        // list tier carries the thread; list-built details carry no title).
        let got = owner_service(h, GET, json!({"thread_id": thread_id})).await;
        assert_eq!(got["thread"]["title"], "weekly_review", "{got:#}");
        let mut rename_thread = None;
        let mut rename_failure = None;
        if let Some(title) = rename_to {
            let (status, renamed) = h
                .post_execute(
                    &format!("service:{SET_FACET}"),
                    ".",
                    json!({"thread_id": thread_id, "key": "title", "value": title}),
                )
                .await
                .expect("rename");
            if status.is_success() {
                rename_thread = renamed["thread"]["thread_id"].as_str().map(str::to_owned);
            } else {
                // The thread's own record at this moment says whether it had
                // ended, and how.
                let record = h
                    .post_execute(
                        &format!("service:{GET}"),
                        ".",
                        json!({"thread_id": thread_id}),
                    )
                    .await
                    .map_or_else(
                        |error| format!("not read: {error:#}"),
                        |(record_status, record)| format!("{record_status} {record:#}"),
                    );
                // The thread's own events say how the tool ended (its exit,
                // its error), and its result says what it answered.
                let mut reads = String::new();
                for service in ["events/replay", "threads/result"] {
                    let read = h
                        .post_execute(
                            &format!("service:{service}"),
                            ".",
                            json!({"thread_id": thread_id}),
                        )
                        .await
                        .map_or_else(
                            |error| format!("not read: {error:#}"),
                            |(read_status, read)| format!("{read_status} {read:#}"),
                        );
                    reads.push_str(&format!("{service} when the rename failed: {read}\n"));
                }
                rename_failure = Some(format!(
                    "rename: {status} {renamed:#}\nthe thread's record when the rename failed: {record}\n{reads}{}",
                    h.stderr_tail(40)
                ));
            }
        }
        // The rename is answered: the tool may end now.
        release_tool(project);
        (thread_id, rename_thread, rename_failure)
    };
    let ((run_status, run), (thread_id, rename_thread, rename_failure)) =
        tokio::join!(run, while_running);
    if let Some(failure) = rename_failure {
        panic!("{failure}\nthe run's own answer: {run_status} {run:#}");
    }
    assert!(run_status.is_success(), "run: {run_status} {run:#}");
    assert_eq!(run["thread"]["thread_id"], thread_id.as_str(), "{run:#}");
    (thread_id, rename_thread)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_thread_title_is_read_and_renamed_by_its_owner() {
    let (h, _fixture, project) = start_node().await;
    let (thread_id, _) = run_and_rename(&h, project.path(), Some("  Packing list ")).await;
    let got = owner_service(&h, GET, json!({"thread_id": thread_id})).await;
    assert_eq!(got["thread"]["title"], "Packing list", "{got:#}");

    // A holder of the read capability who is not the operator reads the title.
    let (status, read) = call_as(&h, &no_rename_key(), GET, json!({"thread_id": thread_id})).await;
    assert!(status.is_success(), "non-operator read: {status} {read:#}");
    assert_eq!(
        read["result"]["thread"]["title"], "Packing list",
        "{read:#}"
    );

    // A key without the rename capability is refused naming it.
    let (status, refused) = call_as(
        &h,
        &no_rename_key(),
        SET_FACET,
        json!({"thread_id": thread_id, "key": "title", "value": "Mine now"}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{refused:#}");
    assert_eq!(refused["error_code"], REFUSAL_CODE, "{refused:#}");
    assert_eq!(
        refused["required_capability"],
        format!("ryeos.execute.service.{SET_FACET}"),
        "{refused:#}"
    );

    // The run has finished by now: a finished thread is not renamed, and the
    // refusal is typed, not a 500.
    let (status, refused) = h
        .post_execute(
            &format!("service:{SET_FACET}"),
            ".",
            json!({"thread_id": thread_id, "key": "title", "value": "Too late"}),
        )
        .await
        .expect("rename a finished thread");
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{refused:#}");
    assert_eq!(refused["error_code"], "thread_terminal", "{refused:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_non_operator_owner_reads_the_title_of_their_own_thread() {
    let (h, _fixture, project) = start_node().await;
    let owner = scoped_key();
    let (status, run) = run_tool_as(&h, &owner, project.path()).await;
    assert!(status.is_success(), "own-scope run: {status} {run:#}");
    let thread_id = run["thread"]["thread_id"]
        .as_str()
        .expect("the run's thread id")
        .to_owned();
    let (status, read) = call_as(&h, &owner, GET, json!({"thread_id": thread_id})).await;
    assert!(status.is_success(), "owner read: {status} {read:#}");
    assert_eq!(
        read["result"]["thread"]["title"], "weekly_review",
        "{read:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_sees_neither_the_thread_nor_its_title_in_the_list_tier() {
    let (h, _fixture, project) = start_node().await;
    let (thread_id, _) = run_and_rename(&h, project.path(), Some("Packing list")).await;

    // A key whose scope is its own reaches neither the thread nor its title.
    let stranger = scoped_key();
    let (status, refused) = call_as(&h, &stranger, GET, json!({"thread_id": thread_id})).await;
    assert!(!status.is_success(), "stranger read: {status} {refused:#}");
    assert!(
        !refused.to_string().contains("Packing list"),
        "the refusal leaks the title: {refused:#}"
    );
    let (status, list) = call_as(&h, &stranger, LIST, json!({})).await;
    assert!(status.is_success(), "stranger list: {status} {list:#}");
    assert!(
        !list.to_string().contains(&thread_id) && !list.to_string().contains("Packing list"),
        "a stranger's list shows the thread or its title: {list:#}"
    );
    let (status, refused) = call_as(
        &h,
        &stranger,
        SET_FACET,
        json!({"thread_id": thread_id, "key": "title", "value": "Mine now"}),
    )
    .await;
    assert!(
        !status.is_success(),
        "stranger rename: {status} {refused:#}"
    );
    let got = owner_service(&h, GET, json!({"thread_id": thread_id})).await;
    assert_eq!(got["thread"]["title"], "Packing list", "{got:#}");
}

/// A graph launch with no stated title stores one derived from its item ref.
#[tokio::test(flavor = "multi_thread")]
async fn a_graph_launch_stores_a_title_derived_from_its_item_ref() {
    let (h, fixture, project) = start_node().await;
    let dir = project.path().join(".ryeos/graphs");
    std::fs::create_dir_all(&dir).expect("graphs dir");
    let body = "category: test\nversion: \"1.0.0\"\nconfig:\n  start: done\n  nodes:\n    done:\n      node_type: return\n      output: {ok: true}\n";
    std::fs::write(
        dir.join("titled_graph.yaml"),
        lillux::signature::sign_content(body, &fixture.publisher, "#", None),
    )
    .expect("write graph");
    let (status, run) = h
        .post_execute(
            "graph:titled_graph",
            project.path().to_str().unwrap(),
            json!({}),
        )
        .await
        .expect("run the graph");
    assert!(status.is_success(), "graph run: {status} {run:#}");
    let thread_id = run["thread"]["thread_id"]
        .as_str()
        .expect("graph thread id");
    let got = owner_service(&h, GET, json!({"thread_id": thread_id})).await;
    assert_eq!(got["thread"]["title"], "titled_graph", "{got:#}");
}

/// A service launch with no stated title stores one derived from its item ref
/// (a recorded service: the rename itself runs as one).
#[tokio::test(flavor = "multi_thread")]
async fn a_service_launch_stores_a_title_derived_from_its_item_ref() {
    let (h, _fixture, project) = start_node().await;
    let (_, rename_thread) = run_and_rename(&h, project.path(), Some("Packing list")).await;
    let service_thread = rename_thread.expect("the recorded service's thread id");
    let got = owner_service(&h, GET, json!({"thread_id": service_thread})).await;
    assert_eq!(got["thread"]["title"], "set_facet", "{got:#}");
}
