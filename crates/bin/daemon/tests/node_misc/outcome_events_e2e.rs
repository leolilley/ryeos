//! An application embedding ryeos reads a run's outcome from the terminal
//! lifecycle event of its chain. A real run's `thread_completed` event is
//! read through `events.chain_replay` with the fields the shipped reference
//! names, and another principal's read of the same chain returns no event.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::write_authorized_key_with_scopes;
use lillux::crypto::Ed25519SigningKey;
use reqwest::StatusCode;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const TOOL: &str = "category: eventcheck
executor_id: \"@subprocess\"
execution_protocol: \"protocol:ryeos/core/opaque\"
config:
  command: /bin/sh
  args: [\"-c\", \"echo done\"]
";

/// Q: a key of another principal.
fn other_principal() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x73_u8; 32])
}

async fn execute_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    body: Value,
) -> (StatusCode, Value) {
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

fn plant(project: &Path, signer: &Ed25519SigningKey) {
    let dir = project.join(".ryeos/tools/eventcheck");
    std::fs::create_dir_all(&dir).expect("create tools dir");
    std::fs::write(
        dir.join("echo.yaml"),
        lillux::signature::sign_content(TOOL, signer, "#", None),
    )
    .expect("write tool");
}

async fn chain_replay_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    chain: &str,
) -> (StatusCode, Value) {
    execute_as(
        h,
        key,
        json!({
            "item_ref": "service:events/chain_replay",
            "ref_bindings": {},
            "parameters": {"chain_root_id": chain, "limit": 100},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await
}

fn events(body: &Value) -> Vec<Value> {
    body.pointer("/result/events")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_completed_run_is_read_as_its_terminal_event_and_another_principal_reads_none() {
    let q = other_principal();
    let q_plant = q.clone();
    let (h, fixture) = DaemonHarness::start_fast_with(
        move |state_path, _user, fixture| {
            common::fast_fixture::write_authorized_key_with_own_scopes(
                state_path,
                &q_plant,
                &fixture.node,
                &["ryeos.execute.*"],
            )
        },
        |_| {},
    )
    .await
    .expect("start a daemon with another principal's key");
    let p1 = h.user_key.clone().expect("fast fixture operator key");
    let project = tempfile::tempdir().expect("project tempdir");
    plant(project.path(), &fixture.user);

    let (status, body) = execute_as(
        &h,
        &p1,
        json!({
            "item_ref": "tool:eventcheck/echo",
            "ref_bindings": {},
            "project_path": project.path().to_str().expect("utf-8 path"),
            "parameters": {},
            "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "launch: {body:#}");
    let thread = body
        .pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .expect("the launch names its thread")
        .to_owned();
    let chain = body
        .pointer("/thread/chain_root_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| thread.clone());

    let (status, own) = chain_replay_as(&h, &p1, &chain).await;
    assert_eq!(status, StatusCode::OK, "the owner reads its chain: {own:#}");
    let own_events = events(&own);
    let terminal = own_events
        .iter()
        .find(|event| event["event_type"] == "thread_completed")
        .unwrap_or_else(|| panic!("the chain has no thread_completed event: {own:#}"));
    let payload = &terminal["payload"];
    for (field, kind) in [
        ("result_present", "boolean"),
        ("result_size_bytes", "number"),
        ("result_digest", "string"),
        ("has_error", "boolean"),
        ("error_size_bytes", "number"),
        ("error_digest", "null"),
        ("artifact_count", "number"),
    ] {
        let value = &payload[field];
        let matches = match kind {
            "boolean" => value.is_boolean(),
            "number" => value.is_number(),
            "null" => value.is_null(),
            _ => value.is_string(),
        };
        assert!(
            matches,
            "terminal payload field `{field}` is not a {kind}: {payload}"
        );
    }
    assert_eq!(payload["has_error"], json!(false), "{payload}");
    let seqs: Vec<i64> = own_events
        .iter()
        .map(|event| event["chain_seq"].as_i64().expect("chain_seq"))
        .collect();
    assert!(
        seqs.windows(2).all(|pair| pair[0] < pair[1]),
        "events are in chain_seq order: {seqs:?}"
    );

    let (status, other) = chain_replay_as(&h, &q, &chain).await;
    // The owner filter answers a chain that is not the caller's as absent,
    // the same as a chain that does not exist, so it does not reveal that it
    // exists.
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "another principal's read of the chain is answered as not found: {other:#}"
    );
    assert_eq!(other["code"], json!("not_found"), "{other:#}");
    let seen = events(&other);
    assert!(
        seen.is_empty(),
        "another principal must read none of the chain's events ({status}): {other:#}"
    );

    // A chain that does not exist is answered exactly as another
    // principal's chain is, so the two cannot be told apart.
    let (unknown_status, unknown) =
        chain_replay_as(&h, &p1, "T-00000000-0000-0000-0000-00000000dead").await;
    assert_eq!(unknown_status, status, "{unknown:#}");
    assert_eq!(unknown["code"], other["code"], "{unknown:#}");

    // A cursor at or past the chain's last event is a valid resume point: an
    // empty page and no further cursor, never an error.
    let last = *seqs.last().expect("the chain has events");
    let (status, tail) = execute_as(
        &h,
        &p1,
        json!({
            "item_ref": "service:events/chain_replay",
            "ref_bindings": {},
            "parameters": {"chain_root_id": chain, "after_chain_seq": last, "limit": 100},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tail:#}");
    assert!(events(&tail).is_empty(), "{tail:#}");
    assert!(
        tail.pointer("/result/next_cursor")
            .is_none_or(Value::is_null),
        "{tail:#}"
    );
}

async fn usage_window_as(h: &DaemonHarness, key: &Ed25519SigningKey) -> (StatusCode, Value) {
    execute_as(
        h,
        key,
        json!({
            "item_ref": "service:threads/usage/window",
            "ref_bindings": {},
            "parameters": {"window": "today"},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_without_the_capability_is_refused_every_event_read_and_one_that_holds_it_reads_usage()
 {
    let without = Ed25519SigningKey::from_seed(&[0x74_u8; 32]);
    let with = Ed25519SigningKey::from_seed(&[0x75_u8; 32]);
    let (without_plant, with_plant) = (without.clone(), with.clone());
    let (h, _fixture) = DaemonHarness::start_fast_with(
        move |state_path, _user, fixture| {
            write_authorized_key_with_scopes(
                state_path,
                &without_plant,
                &fixture.node,
                &["ryeos.execute.service.threads/usage/summary"],
            )?;
            write_authorized_key_with_scopes(
                state_path,
                &with_plant,
                &fixture.node,
                &["ryeos.execute.service.threads/usage/window"],
            )
        },
        |_| {},
    )
    .await
    .expect("start a daemon with a key that lacks the capability and one that holds it");

    let (status, refused) = usage_window_as(&h, &without).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a caller without `ryeos.execute.service.threads/usage/window` is refused: {refused:#}"
    );
    assert!(
        refused.pointer("/result/totals").is_none(),
        "a refused read carries no usage: {refused:#}"
    );

    // The three event reads refuse the same caller, and so does opening the
    // live stream's address directly.
    let chain = "T-00000000-0000-0000-0000-00000000dead";
    for (item_ref, parameters) in [
        ("service:threads/tail", json!({"thread_id": chain})),
        ("service:events/replay", json!({"thread_id": chain})),
        (
            "service:events/chain_replay",
            json!({"chain_root_id": chain}),
        ),
    ] {
        let (status, body) = execute_as(
            &h,
            &without,
            json!({
                "item_ref": item_ref,
                "ref_bindings": {},
                "parameters": parameters,
                "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
            }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{item_ref}: {body:#}");
    }
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    for path in [
        format!("/chains/{chain}/events/stream"),
        format!("/threads/{chain}/events/stream"),
    ] {
        let mut request = reqwest::Client::new().get(format!("http://{}{path}", h.bind));
        for (name, value) in
            common::build_signed_headers_for_bytes(&without, node_key, "GET", &path, &[])
        {
            request = request.header(name, value);
        }
        let response = request.send().await.expect("stream request");
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "{path} opened without the tail capability"
        );
    }

    let (status, allowed) = usage_window_as(&h, &with).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a caller that holds the capability reads usage: {allowed:#}"
    );
    assert!(
        allowed.pointer("/result/totals").is_some(),
        "the answer carries its totals: {allowed:#}"
    );
}
