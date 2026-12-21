//! The conformance cases of the client contract page that need a launch:
//! lost-acknowledgement discovery, cancel and reconnect. Each test is named for
//! its case on the page and reads status, JSON fields and frame ids only.

use ryeosd::test_support as common;

use std::time::{Duration, Instant};

use super::client_contract_e2e::signed;
use common::DaemonHarness;
use lillux::crypto::Ed25519SigningKey;
use reqwest::StatusCode;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

pub(crate) const QUICK_TOOL: &str = "category: clientlaunch
executor_id: \"@subprocess\"
execution_protocol: \"protocol:ryeos/core/opaque\"
config:
  command: /bin/sh
  args: [\"-c\", \"echo done\"]
";

pub(crate) const SLOW_TOOL: &str = "category: clientlaunch
executor_id: \"@subprocess\"
execution_protocol: \"protocol:ryeos/core/opaque\"
config:
  command: /bin/sh
  args: [\"-c\", \"sleep 120\"]
";

const LAUNCH_A: &str = "L-0123456789abcdef0123456789abcde1";
const LAUNCH_B: &str = "L-0123456789abcdef0123456789abcde2";
const LAUNCH_C: &str = "L-0123456789abcdef0123456789abcde3";

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|error| panic!("not JSON ({error}): {text}"))
}

async fn start() -> (DaemonHarness, Ed25519SigningKey, tempfile::TempDir) {
    let (h, fixture) = DaemonHarness::start_fast().await.expect("start a daemon");
    let operator = h.user_key.clone().expect("fast fixture operator key");
    let project = tempfile::tempdir().expect("project tempdir");
    let dir = project.path().join(".ryeos/tools/clientlaunch");
    std::fs::create_dir_all(&dir).expect("create tools dir");
    for (name, body) in [("quick", QUICK_TOOL), ("slow", SLOW_TOOL)] {
        std::fs::write(
            dir.join(format!("{name}.yaml")),
            lillux::signature::sign_content(body, &fixture.user, "#", None),
        )
        .expect("write tool");
    }
    (h, operator, project)
}

/// Submit an accepted launch under a caller-chosen `launch_id`, and return the
/// raw answer's status and body.
async fn accept(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    project: &std::path::Path,
    tool: &str,
    launch_id: &str,
) -> (StatusCode, Value) {
    let (status, text) = signed(
        h,
        key,
        "POST",
        "/execute/launch",
        Some(json!({
            "item_ref": format!("tool:clientlaunch/{tool}"),
            "launch_id": launch_id,
            "ref_bindings": {},
            "project_path": project,
            "parameters": {},
            "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Accepted),
        })),
    )
    .await;
    (status, json_of(&text))
}

async fn thread_status(h: &DaemonHarness, key: &Ed25519SigningKey, thread_id: &str) -> Value {
    let (_status, text) = signed(h, key, "GET", &format!("/threads/{thread_id}"), None).await;
    json_of(&text)
}

async fn wait_for_status(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    thread_id: &str,
    wanted: &[&str],
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let record = thread_status(h, key, thread_id).await;
        if let Some(status) = record.pointer("/thread/status").and_then(Value::as_str)
            && wanted.contains(&status)
        {
            return record;
        }
        assert!(
            Instant::now() < deadline,
            "thread {thread_id} never reached {wanted:?}: {record}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `lost_ack/launch_status_names_the_accepted_launch`: a caller that lost the
/// answer to its submission reads the launch by the id it chose, and the
/// record names the thread the node started.
#[tokio::test(flavor = "multi_thread")]
async fn lost_ack_launch_status_names_the_accepted_launch() {
    let (h, operator, project) = start().await;
    let (status, accepted) = accept(&h, &operator, project.path(), "quick", LAUNCH_A).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    let thread_id = accepted["thread_id"]
        .as_str()
        .expect("thread_id")
        .to_owned();
    // The caller discards `accepted` and asks by the id it kept.
    let (status, text) = signed(&h, &operator, "GET", &format!("/launches/{LAUNCH_A}"), None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let record = json_of(&text);
    assert_eq!(record["launch_id"], json!(LAUNCH_A), "{text}");
    assert_eq!(record["thread_id"], json!(thread_id), "{text}");
}

/// `lost_ack/thread_record_readable_after_a_lost_final_read`: a finished
/// thread's record answers the same read again, with the same result.
#[tokio::test(flavor = "multi_thread")]
async fn lost_ack_thread_record_readable_after_a_lost_final_read() {
    let (h, operator, project) = start().await;
    let (status, accepted) = accept(&h, &operator, project.path(), "quick", LAUNCH_B).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    let thread_id = accepted["thread_id"]
        .as_str()
        .expect("thread_id")
        .to_owned();
    let first = wait_for_status(&h, &operator, &thread_id, &["completed"]).await;
    let again = thread_status(&h, &operator, &thread_id).await;
    assert_eq!(first["result"], again["result"], "{first} / {again}");
    assert!(first["result"].is_object(), "{first}");
}

/// `cancel/launch_is_cancelled_and_second_cancel_is_answered`: a running launch
/// is cancelled by its launch id; a second cancel of the same launch is
/// refused with `400` and `code: method_invalid_arg` (the thread is already finished).
#[tokio::test(flavor = "multi_thread")]
async fn cancel_launch_is_cancelled_and_second_cancel_is_answered() {
    let (h, operator, project) = start().await;
    let (status, accepted) = accept(&h, &operator, project.path(), "slow", LAUNCH_C).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    let thread_id = accepted["thread_id"]
        .as_str()
        .expect("thread_id")
        .to_owned();
    wait_for_status(&h, &operator, &thread_id, &["running"]).await;

    let path = format!("/launches/{LAUNCH_C}/cancel");
    let (status, text) = signed(&h, &operator, "POST", &path, None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    wait_for_status(&h, &operator, &thread_id, &["cancelled"]).await;

    let (status, text) = signed(&h, &operator, "POST", &path, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    let body = json_of(&text);
    assert!(body.get("error_code").is_none(), "{text}");
    assert_eq!(body["code"], "method_invalid_arg", "{text}");
}

/// `reconnect/resume_after_last_event_id`: a stream reopened with the last
/// `chain_seq` read carries only later events, in order.
#[tokio::test(flavor = "multi_thread")]
async fn reconnect_resume_after_last_event_id() {
    let (h, operator, project) = start().await;
    let (status, accepted) = accept(&h, &operator, project.path(), "quick", LAUNCH_A).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    let thread_id = accepted["thread_id"]
        .as_str()
        .expect("thread_id")
        .to_owned();
    let record = wait_for_status(&h, &operator, &thread_id, &["completed"]).await;
    let chain = record
        .pointer("/thread/chain_root_id")
        .and_then(Value::as_str)
        .unwrap_or(&thread_id)
        .to_owned();

    let all = frame_ids(&h, &operator, &chain, None).await;
    assert!(
        all.len() >= 3,
        "the chain has at least three events: {all:?}"
    );
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]), "{all:?}");
    let cut = all[1];
    let resumed = frame_ids(&h, &operator, &chain, Some(cut)).await;
    assert_eq!(
        resumed,
        all[2..].to_vec(),
        "after {cut}: {resumed:?} vs {all:?}"
    );
}

/// The `id:` of every event frame the chain stream sends within a few seconds
/// of being opened, optionally resumed with `Last-Event-ID`.
async fn frame_ids(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    chain: &str,
    after: Option<i64>,
) -> Vec<i64> {
    let path = format!("/chains/{chain}/events/stream");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new().get(format!("http://{}{path}", h.bind));
    if let Some(after) = after {
        request = request.header("Last-Event-ID", after.to_string());
    }
    for (name, value) in common::build_signed_headers_for_bytes(key, node_key, "GET", &path, &[]) {
        request = request.header(name, value);
    }
    let mut response = request.send().await.expect("open the stream");
    assert_eq!(response.status(), StatusCode::OK);
    let mut raw = String::new();
    let deadline = Instant::now() + Duration::from_secs(4);
    while let Ok(Ok(Some(chunk))) = tokio::time::timeout(
        deadline.saturating_duration_since(Instant::now()),
        response.chunk(),
    )
    .await
    {
        raw.push_str(&String::from_utf8_lossy(&chunk));
    }
    raw.lines()
        .filter_map(|line| line.strip_prefix("id:"))
        .filter_map(|id| id.trim().parse::<i64>().ok())
        .collect()
}
