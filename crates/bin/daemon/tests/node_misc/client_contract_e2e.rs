//! The conformance cases of the client contract page that need no long-running
//! launch: the shapes of a refusal, and exact 64-bit integers. Each test is
//! named for its case on the page. They read the wire fields only: status,
//! JSON fields and the raw response text, never a message's wording.

use ryeosd::test_support as common;

use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::write_authorized_key_with_scopes;
use lillux::crypto::Ed25519SigningKey;
use reqwest::StatusCode;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

/// Prints the parameters it was given, as the python runtime delivers them on
/// standard input.
pub(crate) const ECHO_TOOL: &str = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "clientcontract"
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "echoes its parameters"

import sys

print(sys.stdin.read())
"#;

/// A key whose grant holds only the status read, so it holds neither the
/// execute capability of any tool nor the capability of the event services.
pub(crate) fn limited_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x7a_u8; 32])
}

/// Send one signed request and return its status and its raw body text.
pub(crate) async fn signed(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, String) {
    let bytes = body
        .as_ref()
        .map(|body| serde_json::to_vec(body).expect("encode the request"))
        .unwrap_or_default();
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let url = format!("http://{}{path}", h.bind);
    let client = reqwest::Client::new();
    let mut request = if method == "GET" {
        client.get(url)
    } else {
        client
            .post(url)
            .header("content-type", "application/json")
            .body(bytes.clone())
    };
    for (name, value) in common::build_signed_headers_for_bytes(key, node_key, method, path, &bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(60), request.send())
        .await
        .expect("request timed out")
        .expect("request failed");
    let status = response.status();
    let text = response.text().await.expect("read the response body");
    (status, text)
}

async fn start() -> (DaemonHarness, common::fast_fixture::FastFixture) {
    let limited = limited_key();
    DaemonHarness::start_fast_with(
        move |state_path, _user, fixture| {
            write_authorized_key_with_scopes(
                state_path,
                &limited,
                &fixture.node,
                &["ryeos.execute.service.node/status"],
            )
        },
        |_| {},
    )
    .await
    .expect("start a daemon with a limited key")
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|error| panic!("not JSON ({error}): {text}"))
}

/// `errors/error_code_shape`: a refusal for a missing execute capability names
/// its type in `error_code`, and the capability in `required_capability`.
#[tokio::test(flavor = "multi_thread")]
async fn errors_error_code_shape() {
    let (h, _fixture) = start().await;
    let (status, text) = signed(
        &h,
        &limited_key(),
        "POST",
        "/execute",
        Some(json!({
            "item_ref": "service:events/chain_replay",
            "ref_bindings": {},
            "parameters": {"chain_root_id": "T-00000000-0000-0000-0000-00000000dead"},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    let body = json_of(&text);
    assert_eq!(
        body["error_code"],
        json!("missing_required_capability"),
        "{text}"
    );
    assert_eq!(
        body["required_capability"],
        json!("ryeos.execute.service.events/chain_replay"),
        "{text}"
    );
}

/// `errors/code_shape`: a service's refusal names its type in `code`.
#[tokio::test(flavor = "multi_thread")]
async fn errors_code_shape() {
    let (h, _fixture) = start().await;
    let operator = h.user_key.clone().expect("fast fixture operator key");
    let (status, text) = signed(
        &h,
        &operator,
        "POST",
        "/execute",
        Some(json!({
            "item_ref": "service:events/chain_replay",
            "ref_bindings": {},
            "parameters": {"chain_root_id": "T-00000000-0000-0000-0000-00000000dead"},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{text}");
    assert_eq!(json_of(&text)["code"], json!("not_found"), "{text}");
}

/// `errors/status_only_shape`: the live stream's refusal for a missing
/// capability has no type field; the HTTP status is its only type.
#[tokio::test(flavor = "multi_thread")]
async fn errors_status_only_shape() {
    let (h, _fixture) = start().await;
    let (status, text) = signed(
        &h,
        &limited_key(),
        "GET",
        "/chains/T-00000000-0000-0000-0000-00000000dead/events/stream",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    let body = json_of(&text);
    assert!(body.get("error").is_some(), "{text}");
    assert!(body.get("error_code").is_none(), "{text}");
    assert!(body.get("code").is_none(), "{text}");
}

/// `u64/value_above_2_pow_53_round_trips_by_digits`: an integer above 2^53 goes
/// in as a request parameter and comes back with the same digits, read from
/// the raw response text and not from a parsed number.
#[tokio::test(flavor = "multi_thread")]
async fn u64_value_above_2_pow_53_round_trips_by_digits() {
    let (h, fixture) = start().await;
    let operator = h.user_key.clone().expect("fast fixture operator key");
    let project = tempfile::tempdir().expect("project tempdir");
    let dir = project.path().join(".ryeos/tools/clientcontract");
    std::fs::create_dir_all(&dir).expect("create tools dir");
    std::fs::write(
        dir.join("echo.py"),
        lillux::signature::sign_content(ECHO_TOOL, &fixture.user, "#", None),
    )
    .expect("write tool");

    // 2^53 + 1 is the first integer a 64-bit float cannot hold; u64::MAX is
    // the largest the node can write.
    for digits in ["9007199254740993", "18446744073709551615"] {
        let request = format!(
            r#"{{"item_ref":"tool:clientcontract/echo","ref_bindings":{{}},"project_path":{},"parameters":{{"n":{digits}}},"execution_policy":{}}}"#,
            serde_json::to_string(project.path()).expect("encode the path"),
            serde_json::to_string(&ExecutionPolicy::local_live(ExecutionResponse::Wait))
                .expect("encode the policy"),
        );
        let node_key = h.node_key.as_ref().expect("fast fixture node key");
        let bytes = request.into_bytes();
        let mut http = reqwest::Client::new()
            .post(format!("http://{}/execute", h.bind))
            .header("content-type", "application/json")
            .body(bytes.clone());
        for (name, value) in
            common::build_signed_headers_for_bytes(&operator, node_key, "POST", "/execute", &bytes)
        {
            http = http.header(name, value);
        }
        let response = http.send().await.expect("post /execute");
        let status = response.status();
        let text = response.text().await.expect("read the response");
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(
            text.contains(digits),
            "the response does not carry {digits} digit for digit: {text}"
        );
    }
}
