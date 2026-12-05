//! End to end: a key that joined a principal through a pinned record is judged
//! as the principal's owner by an owner-filtered read.
//!
//! The node runs three keys: P1 (the operator), P2 (a key the operator's
//! principal record adds, a record authored as `ryeos trust principal add-key`
//! writes it and pinned as `ryeos trust principal pin` pins it) and Q (a key of
//! another principal). P1 registers a checkout as a stated project and
//! launches threads in it and outside any project. These tests prove, on a
//! real daemon, that:
//!
//! 1. the joined key lists the project's thread, which P1 launched in a
//!    checkout registered to the principal, exactly as the principal's own
//!    key does;
//! 2. it never lists a thread P1 launched outside any project, and Q lists
//!    nothing of the principal's;
//! 3. a head push by the joined key moves the principal's own project head
//!    (the push builds on the head P1 published), while Q's push of the same
//!    project name lands in Q's own, previously empty head.

use ryeosd::test_support as common;

use crate::project_push;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FAST_FIXTURE_TIME, FastFixture, register_fixture_bundle, write_authorized_key_with_scopes,
};
use lillux::crypto::SigningKey;
use reqwest::StatusCode;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use ryeos_engine::trust::PrincipalEventKind;
use serde_json::{Value, json};

const BUNDLE: &str = "joinfix";
const TOOL_REF: &str = "tool:joinfix/echo";
const PROJECT_NAME: &str = "principal-join-project";

/// A direct subprocess tool that prints one line and exits: the cheapest
/// launch that leaves a thread behind.
const ECHO_TOOL: &str = "category: joinfix
version: \"1.0.0\"
executor_id: \"@subprocess\"
execution_protocol: \"protocol:ryeos/core/opaque\"
description: \"principal join fixture\"
config:
  command: /bin/echo
  args: [\"principal-join\"]
";

/// P2: the key the principal's record adds.
fn joined_key() -> SigningKey {
    SigningKey::from_bytes(&[0x71_u8; 32])
}

/// Q: a key of another principal.
fn other_principal() -> SigningKey {
    SigningKey::from_bytes(&[0x72_u8; 32])
}

/// Register a bundle holding [`ECHO_TOOL`].
fn plant_bundle(state_path: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    let root = state_path.join(".ryeos/bundles").join(BUNDLE);
    let tool = root.join(format!(".ryeos/tools/{BUNDLE}/echo.yaml"));
    std::fs::create_dir_all(tool.parent().expect("tool parent"))?;
    std::fs::write(
        &tool,
        lillux::signature::sign_content_at(
            ECHO_TOOL,
            &fixture.publisher,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    register_fixture_bundle(state_path, BUNDLE, &root, fixture)
}

/// Pin the operator's principal record with `added` joined by an `add_key`
/// event both keys signed, before the daemon loads its registry.
fn pin_record_with(
    state_path: &Path,
    fixture: &FastFixture,
    added: &SigningKey,
) -> anyhow::Result<()> {
    let record = ryeos_engine::trust::principal_record_for_tests(
        &fixture.user,
        &[(PrincipalEventKind::AddKey, &fixture.user, added)],
    );
    ryeos_engine::trust::write_principal_pin(
        state_path,
        &fixture.node,
        &record,
        &lillux::sha256_hex(b"principal join e2e"),
    )
    .map_err(|error| anyhow::anyhow!("pin the principal record: {error}"))?;
    Ok(())
}

struct World {
    h: DaemonHarness,
    p1: SigningKey,
    p2: SigningKey,
    q: SigningKey,
    project: tempfile::TempDir,
}

async fn start() -> World {
    let (p2, q) = (joined_key(), other_principal());
    let (p2_plant, q_plant) = (p2.clone(), q.clone());
    let plant = move |state_path: &Path,
                      _user: &Path,
                      fixture: &FastFixture|
          -> anyhow::Result<()> {
        plant_bundle(state_path, fixture)?;
        for key in [&p2_plant, &q_plant] {
            write_authorized_key_with_scopes(state_path, key, &fixture.node, &["ryeos.execute.*"])?;
        }
        pin_record_with(state_path, fixture, &p2_plant)
    };
    let (h, _fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start a daemon with a pinned principal record and another principal");
    let p1 = h.user_key.clone().expect("fast fixture operator key");

    let project = tempfile::tempdir().expect("project tempdir");
    std::fs::create_dir_all(project.path().join(".ryeos")).expect("project .ryeos directory");
    std::fs::write(
        project.path().join(".ryeos/manifest.yaml"),
        format!("name: {PROJECT_NAME}\n"),
    )
    .expect("project manifest");
    h.register_checkout_for_key(&p1, project.path(), PROJECT_NAME)
        .expect("register P's checkout");
    World {
        h,
        p1,
        p2,
        q,
        project,
    }
}

/// A signed `/execute` call as `key`.
async fn execute_as(h: &DaemonHarness, key: &SigningKey, body: Value) -> (StatusCode, Value) {
    let bytes = serde_json::to_vec(&body).expect("encode the request");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", "/execute", &bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(60), request.send())
        .await
        .expect("/execute timed out")
        .expect("/execute send failed");
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

fn thread_id_of(status: StatusCode, body: &Value) -> String {
    assert_eq!(status, StatusCode::OK, "launch: {body:#}");
    body.pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the launch names no thread: {body:#}"))
        .to_owned()
}

/// Launch [`TOOL_REF`] outside any project as `key`.
async fn launch_projectless(w: &World, key: &SigningKey) -> String {
    let (status, body) = execute_as(
        &w.h,
        key,
        json!({
            "item_ref": TOOL_REF,
            "ref_bindings": {},
            "project_path": null,
            "parameters": {},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await;
    thread_id_of(status, &body)
}

/// Launch [`TOOL_REF`] in P's registered checkout as `key`.
async fn launch_in_project(w: &World, key: &SigningKey) -> String {
    let (status, body) = execute_as(
        &w.h,
        key,
        json!({
            "item_ref": TOOL_REF,
            "ref_bindings": {},
            "project_path": w.project.path().to_str().expect("utf-8 project path"),
            "parameters": {},
            "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
        }),
    )
    .await;
    thread_id_of(status, &body)
}

/// The thread ids `service:threads/list` answers to `key`.
async fn listed_as(w: &World, key: &SigningKey) -> Vec<String> {
    let (status, body) = execute_as(
        &w.h,
        key,
        json!({
            "item_ref": "service:threads/list",
            "ref_bindings": {},
            "parameters": {"limit": 200},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "threads/list: {body:#}");
    body.pointer("/result/rows")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("threads/list answered no rows array: {body:#}"))
        .iter()
        .map(|row| {
            row["thread_id"]
                .as_str()
                .unwrap_or_else(|| panic!("a row has no thread_id: {row}"))
                .to_owned()
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_the_pinned_record_adds_reads_as_the_owner_of_the_principals_threads() {
    let w = start().await;
    let project_thread = launch_in_project(&w, &w.p1).await;
    let projectless_thread = launch_projectless(&w, &w.p1).await;

    // The principal's own key lists both threads it launched.
    let p1_ids = listed_as(&w, &w.p1).await;
    assert!(p1_ids.contains(&project_thread), "{p1_ids:?}");
    assert!(p1_ids.contains(&projectless_thread), "{p1_ids:?}");

    // The joined key is judged as the same owner: the project's thread, never
    // the projectless thread P1 alone launched.
    let p2_ids = listed_as(&w, &w.p2).await;
    assert!(p2_ids.contains(&project_thread), "{p2_ids:?}");
    assert!(!p2_ids.contains(&projectless_thread), "{p2_ids:?}");

    // Another principal reads none of them.
    let q_ids = listed_as(&w, &w.q).await;
    assert!(!q_ids.contains(&project_thread), "{q_ids:?}");
    assert!(!q_ids.contains(&projectless_thread), "{q_ids:?}");
}

/// A source project holding one AI file whose content is `content`, and a
/// live checkout naming the same project: the checkout is what a push names.
fn push_fixture(content: &str) -> (tempfile::TempDir, tempfile::TempDir, String) {
    let source = tempfile::tempdir().expect("source tempdir");
    let notes = source.path().join(".ryeos/knowledge/join");
    std::fs::create_dir_all(&notes).expect("source knowledge directory");
    std::fs::write(notes.join("notes.md"), content).expect("source notes");
    std::fs::write(
        source.path().join(".ryeos/manifest.yaml"),
        format!("name: {HEAD_PROJECT}\n"),
    )
    .expect("source manifest");
    let live = tempfile::tempdir().expect("live tempdir");
    std::fs::create_dir_all(live.path().join(".ryeos")).expect("live .ryeos directory");
    std::fs::write(
        live.path().join(".ryeos/manifest.yaml"),
        format!("name: {HEAD_PROJECT}\n"),
    )
    .expect("live manifest");
    let path = live
        .path()
        .canonicalize()
        .expect("canonical live path")
        .to_str()
        .expect("utf-8 live path")
        .to_owned();
    (source, live, path)
}

const HEAD_PROJECT: &str = "principal-join-heads";

#[tokio::test(flavor = "multi_thread")]
async fn a_push_by_the_joined_key_moves_the_principals_head_and_a_strangers_does_not() {
    let w = start().await;
    let (first_source, _first_live, live_path) = push_fixture("first");

    // P1 publishes the principal's head.
    let first = project_push::capture_ai_only_snapshot(first_source.path(), None)
        .expect("capture the first snapshot");
    let (pushed, p1_answer) = project_push::push_snapshot_as(&w.h, Some(&w.p1), &live_path, &first)
        .await
        .expect("P1 publishes the first head");

    // P2's push must build on that head: the node hands P2 the principal's
    // head as its previous head (the helper refuses a snapshot whose parent
    // is not the node's previous head), and the answer names the same head
    // slot P1's did.
    let (second_source, _second_live, _) = push_fixture("second");
    let second =
        project_push::capture_ai_only_snapshot(second_source.path(), Some(&pushed.snapshot_hash))
            .expect("capture the second snapshot");
    let (_, p2_answer) = project_push::push_snapshot_as(&w.h, Some(&w.p2), &live_path, &second)
        .await
        .expect("P2 moves the principal's head");
    assert_eq!(p2_answer["principal_key"], p1_answer["principal_key"]);
    assert_eq!(p2_answer["project_hash"], p1_answer["project_hash"]);
    assert_eq!(p2_answer["snapshot_hash"], json!(second.snapshot_hash));

    // The principal's own key now sees P2's snapshot as its head: a third
    // push by P1 must name it as the parent.
    let (third_source, _third_live, _) = push_fixture("third");
    let third =
        project_push::capture_ai_only_snapshot(third_source.path(), Some(&second.snapshot_hash))
            .expect("capture the third snapshot");
    let (_, again) = project_push::push_snapshot_as(&w.h, Some(&w.p1), &live_path, &third)
        .await
        .expect("P1 builds on the head P2 moved");
    assert_eq!(again["principal_key"], p1_answer["principal_key"]);

    // Q names the same project and starts from an empty head of its own.
    let (q_source, _q_live, _) = push_fixture("stranger");
    let stranger = project_push::capture_ai_only_snapshot(q_source.path(), None)
        .expect("capture the stranger's snapshot");
    let (_, q_answer) = project_push::push_snapshot_as(&w.h, Some(&w.q), &live_path, &stranger)
        .await
        .expect("Q publishes its own first head");
    assert_ne!(q_answer["principal_key"], p1_answer["principal_key"]);
    assert_eq!(q_answer["project_hash"], p1_answer["project_hash"]);
}
