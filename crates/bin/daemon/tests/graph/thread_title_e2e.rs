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
//! - a key without `threads/set_facet` is refused naming that capability.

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

fn plant_title_tool(project_dir: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let tool_dir = project_dir.join(".ryeos").join("tools").join("titled");
    std::fs::create_dir_all(&tool_dir)?;
    let body = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: titled
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "print one json object"

import json
import time

# Long enough for the test to rename the thread while it still runs: a
# finished thread takes no more events.
time.sleep(8)
print(json.dumps({"msg": "ok"}))
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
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
    let path = "/execute";
    let body = json!({
        "item_ref": format!("service:{service}"),
        "ref_bindings": {},
        "parameters": parameters,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait
        ),
    });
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

#[tokio::test(flavor = "multi_thread")]
async fn a_thread_title_is_read_and_renamed_by_its_owner_and_hidden_from_a_stranger() {
    let (h, _fixture, project) = start_node().await;

    // The run holds for a few seconds; the title is read and renamed while the
    // thread runs, since a finished thread takes no more events.
    let run = async {
        let (status, run) = h
            .post_execute(
                "tool:titled/weekly_review",
                project.path().to_str().unwrap(),
                json!({}),
            )
            .await
            .expect("run the tool");
        assert!(status.is_success(), "run: {status} {run:#}");
        run
    };
    let while_running = async {
        let mut thread_id = None;
        for _ in 0..40 {
            let listed = owner_service(&h, LIST, json!({})).await;
            thread_id = listed["rows"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|row| row["item_ref"] == "tool:titled/weekly_review")
                .and_then(|row| row["thread_id"].as_str().map(str::to_owned));
            if thread_id.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let thread_id = thread_id.expect("the running thread shows in the owner's list");
        // The title derived at start reads back through the exact read (the
        // list tier carries the thread; list-built details carry no title).
        let got = owner_service(&h, GET, json!({"thread_id": thread_id})).await;
        assert_eq!(got["thread"]["title"], "weekly_review", "{got:#}");
        // The owner renames; the new title is the one read.
        owner_service(
            &h,
            SET_FACET,
            json!({"thread_id": thread_id, "key": "title", "value": "  Packing list "}),
        )
        .await;
        let got = owner_service(&h, GET, json!({"thread_id": thread_id})).await;
        assert_eq!(got["thread"]["title"], "Packing list", "{got:#}");
        thread_id
    };
    let (run, thread_id) = tokio::join!(run, while_running);
    assert_eq!(run["thread"]["thread_id"], thread_id.as_str(), "{run:#}");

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
}
