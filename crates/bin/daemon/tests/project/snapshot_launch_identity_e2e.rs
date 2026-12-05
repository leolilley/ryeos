//! A launch pinned to a snapshot states the caller's own project identity
//! only while that snapshot is the caller's current head for the name it
//! declares, the same judgement a current-head launch makes. Once a newer
//! head is pushed, the same snapshot launches with no identity, and is not
//! refused for that. A schedule pinned to the head snapshot seals that
//! identity at registration and fires under it after the head has moved.

use crate::project_push;
use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::write_authorized_key_with_scopes;
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use ryeos_state::project_identity::LogicalProject;
use serde_json::{Value, json};

const MANIFEST: &str = "name: identity-project\n";

fn plant_tool(source: &Path, signer: &Ed25519SigningKey, marker: &str) {
    let dir = source.join(".ryeos/tools/identity");
    std::fs::create_dir_all(&dir).expect("create tools dir");
    let body = format!(
        "category: identity\nexecutor_id: \"@subprocess\"\nexecution_protocol: \"protocol:ryeos/core/opaque\"\ndescription: \"{marker}\"\nconfig:\n  command: /bin/true\n  args: []\n"
    );
    std::fs::write(
        dir.join("noop.yaml"),
        lillux::signature::sign_content(&body, signer, "#", None),
    )
    .expect("write tool");
}

async fn launch_snapshot(h: &DaemonHarness, live: &str, snapshot: &str) -> Value {
    let (status, body) = h
        .post_json(
            "/execute",
            json!({
                "item_ref": "tool:identity/noop",
                "ref_bindings": {},
                "project_path": live,
                "parameters": {},
                "execution_policy": ExecutionPolicy::local_pinned_snapshot_read_only(
                    ExecutionResponse::Wait,
                    snapshot.to_owned(),
                ),
            }),
        )
        .await
        .expect("post /execute");
    assert!(status.is_success(), "snapshot launch: {status}: {body:#}");
    assert_eq!(
        body.pointer("/thread/status"),
        Some(&json!("completed")),
        "snapshot launch did not complete: {body:#}"
    );
    body
}

fn signer_project(body: &Value) -> LogicalProject {
    let authority: ryeos_state::objects::ExecutionProjectAuthority =
        serde_json::from_value(body["thread"]["project_authority"].clone())
            .expect("thread carries its project authority");
    authority.signer_project()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_snapshot_launch_states_the_identity_only_while_it_is_the_current_head() {
    let (h, fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {})
        .await
        .expect("start daemon");

    let source = tempfile::tempdir().expect("source tempdir");
    std::fs::create_dir_all(source.path().join(".ryeos")).expect("source .ryeos");
    std::fs::write(source.path().join(".ryeos/manifest.yaml"), MANIFEST).expect("source manifest");
    plant_tool(source.path(), &fixture.publisher, "first");
    let live = tempfile::tempdir().expect("live tempdir");
    std::fs::create_dir_all(live.path().join(".ryeos")).expect("live .ryeos");
    std::fs::write(live.path().join(".ryeos/manifest.yaml"), MANIFEST).expect("live manifest");
    let live_path = live
        .path()
        .canonicalize()
        .expect("canonical live")
        .to_str()
        .expect("utf-8 live")
        .to_owned();

    let first = project_push::capture_ai_only_snapshot(source.path(), None).expect("capture first");
    let first = project_push::push_snapshot(&h, &live_path, &first)
        .await
        .expect("push first head");

    let body = launch_snapshot(&h, &live_path, &first.snapshot_hash).await;
    let LogicalProject::Stated(identity) = signer_project(&body) else {
        panic!("the current-head snapshot must state its identity: {body:#}");
    };
    assert_eq!(identity.name().as_str(), "identity-project");

    plant_tool(source.path(), &fixture.publisher, "second");
    let second = project_push::capture_ai_only_snapshot(source.path(), Some(&first.snapshot_hash))
        .expect("capture second");
    project_push::push_snapshot(&h, &live_path, &second)
        .await
        .expect("push second head");

    let body = launch_snapshot(&h, &live_path, &first.snapshot_hash).await;
    assert!(
        matches!(signer_project(&body), LogicalProject::Absent(_)),
        "a snapshot that is no longer the head states no identity: {body:#}"
    );
}

fn thread_signer_project(thread: &Value) -> LogicalProject {
    let authority = [
        "/result/thread/project_authority",
        "/result/project_authority",
        "/thread/project_authority",
    ]
    .iter()
    .find_map(|pointer| thread.pointer(pointer))
    .cloned()
    .unwrap_or_else(|| panic!("fire thread carries no project authority: {thread:#}"));
    let authority: ryeos_state::objects::ExecutionProjectAuthority =
        serde_json::from_value(authority).expect("parse fire project authority");
    authority.signer_project()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_snapshot_schedule_fires_as_the_project_it_was_registered_under() {
    let (h, fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");

    let source = tempfile::tempdir().expect("source tempdir");
    std::fs::create_dir_all(source.path().join(".ryeos")).expect("source .ryeos");
    std::fs::write(source.path().join(".ryeos/manifest.yaml"), MANIFEST).expect("source manifest");
    plant_tool(source.path(), &fixture.publisher, "first");
    let live = tempfile::tempdir().expect("live tempdir");
    std::fs::create_dir_all(live.path().join(".ryeos")).expect("live .ryeos");
    std::fs::write(live.path().join(".ryeos/manifest.yaml"), MANIFEST).expect("live manifest");
    let live_path = live
        .path()
        .canonicalize()
        .expect("canonical live")
        .to_str()
        .expect("utf-8 live")
        .to_owned();
    let first = project_push::capture_ai_only_snapshot(source.path(), None).expect("capture first");
    let first = project_push::push_snapshot(&h, &live_path, &first)
        .await
        .expect("push first head");

    let fire_at = ryeos_effect_contract::rfc3339::format_unix_millis(
        lillux::time::timestamp_millis() + 8_000,
    )
    .unwrap();
    let policy = ExecutionPolicy::local_pinned_snapshot_read_only(
        ExecutionResponse::Accepted,
        first.snapshot_hash.clone(),
    )
    .exclude_operator_vault();
    let (status, body) = h
        .post_execute(
            "service:scheduler/register",
            ".",
            json!({
                "schedule_id": "identity-snapshot-fire",
                "item_ref": "tool:identity/noop",
                "ref_bindings": {},
                "schedule_type": "at",
                "expression": fire_at,
                "params": {},
                "timezone": "UTC",
                "misfire_policy": "skip",
                "overlap_policy": "skip",
                "lateness_grace_secs": 60,
                "enabled": true,
                "project_root": live_path,
                "capabilities": ["ryeos.execute.tool.identity/noop"],
                "execution_policy": policy,
            }),
        )
        .await
        .expect("register schedule");
    assert!(status.is_success(), "register: {status}: {body:#}");

    // The head moves on before the fire: only the sealed identity can state it.
    plant_tool(source.path(), &fixture.publisher, "second");
    let second = project_push::capture_ai_only_snapshot(source.path(), Some(&first.snapshot_hash))
        .expect("capture second");
    project_push::push_snapshot(&h, &live_path, &second)
        .await
        .expect("push second head");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    let thread = loop {
        let (status, body) = h
            .post_execute(
                "service:scheduler/show_fires",
                ".",
                json!({"schedule_id": "identity-snapshot-fire"}),
            )
            .await
            .expect("show fires");
        assert!(status.is_success(), "show_fires: {status}: {body:#}");
        if let Some(fire) = body["result"]["fires"]
            .as_array()
            .and_then(|fires| fires.first())
            .filter(|fire| matches!(fire["status"].as_str(), Some("failed" | "completed")))
        {
            assert_eq!(fire["status"], "completed", "the fire must run: {fire:#}");
            let thread_id = fire["thread_id"].as_str().expect("fire names its thread");
            let (_, thread) = h
                .post_execute("service:threads/get", ".", json!({"thread_id": thread_id}))
                .await
                .expect("get thread");
            break thread;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the scheduled fire never reached a terminal state"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    let LogicalProject::Stated(identity) = thread_signer_project(&thread) else {
        panic!("the fire must run as the project sealed at registration: {thread:#}");
    };
    assert_eq!(identity.name().as_str(), "identity-project");
}

/// A request signed by `key` instead of the harness's own client key.
async fn post_json_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    route: &str,
    body: &Value,
) -> (reqwest::StatusCode, Value) {
    let bytes = serde_json::to_vec(body).expect("encode request");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{}", h.bind, route))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", route, &bytes)
    {
        request = request.header(name, value);
    }
    let response = request.send().await.expect("send request");
    let status = response.status();
    (status, response.json().await.unwrap_or_else(|_| json!({})))
}

#[tokio::test(flavor = "multi_thread")]
async fn another_principals_head_states_no_identity_for_the_launcher() {
    let other = Ed25519SigningKey::from_seed(&[0x5au8; 32]);
    let other_for_plant = Ed25519SigningKey::from_seed(&[0x5au8; 32]);
    let (h, fixture) = DaemonHarness::start_fast_with(
        move |state, _, fixture| {
            write_authorized_key_with_scopes(
                state,
                &other_for_plant,
                &fixture.node,
                &["ryeos.execute.*"],
            )
        },
        |_| {},
    )
    .await
    .expect("start daemon with a second key");

    let source = tempfile::tempdir().expect("source tempdir");
    std::fs::create_dir_all(source.path().join(".ryeos")).expect("source .ryeos");
    std::fs::write(source.path().join(".ryeos/manifest.yaml"), MANIFEST).expect("source manifest");
    plant_tool(source.path(), &fixture.publisher, "first");
    let live = tempfile::tempdir().expect("live tempdir");
    std::fs::create_dir_all(live.path().join(".ryeos")).expect("live .ryeos");
    std::fs::write(live.path().join(".ryeos/manifest.yaml"), MANIFEST).expect("live manifest");
    let live_path = live
        .path()
        .canonicalize()
        .expect("canonical live")
        .to_str()
        .expect("utf-8 live")
        .to_owned();
    // The harness key's head: another principal's, from the second key's view.
    let pushed = project_push::capture_ai_only_snapshot(source.path(), None).expect("capture");
    let pushed = project_push::push_snapshot(&h, &live_path, &pushed)
        .await
        .expect("push the first principal's head");

    let (status, body) = post_json_as(
        &h,
        &other,
        "/execute",
        &json!({
            "item_ref": "tool:identity/noop",
            "ref_bindings": {},
            "project_path": live_path,
            "parameters": {},
            "execution_policy": ExecutionPolicy::local_pinned_snapshot_read_only(
                ExecutionResponse::Wait,
                pushed.snapshot_hash.clone(),
            )
            .exclude_operator_vault(),
        }),
    )
    .await;
    // The launch may be refused for other reasons; it must never run as the
    // first principal's project.
    if status.is_success() {
        assert!(
            matches!(signer_project(&body), LogicalProject::Absent(_)),
            "another principal's head must state no identity: {body:#}"
        );
    } else {
        assert!(
            !body.to_string().contains("\"stated\""),
            "a refused launch names no identity: {status}: {body:#}"
        );
    }
}
