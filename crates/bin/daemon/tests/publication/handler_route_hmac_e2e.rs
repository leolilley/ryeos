//! HTTP end-to-end coverage for a `response.mode: handler` route behind
//! `auth: hmac`: an HMAC-signed webhook is verified, then runs the route
//! bundle's fixed tool and relays its result; a wrong signature is refused
//! with the route's own `unauthorized` code and the tool never runs. The
//! signature check is never switched off for the second case.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;

const BUNDLE: &str = "handler-hmac-fixture";
const SECRET_ENV: &str = "HANDLER_HMAC_FIXTURE_SECRET";
const SECRET: &str = "handler-hmac-fixture-secret-91d4";

/// Reports that it ran and which event it was given. It also drops a marker
/// named after the event into the directory named by the `marker_dir` query
/// parameter, so a test can tell a run that happened from one that did not;
/// whether that write is allowed depends on the node's isolation mode, and the
/// tool says whether it succeeded.
const RECEIVE_TOOL: &str = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: handler-hmac-fixture/hook
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "Receives a signed webhook and reports it"

import json
import os
import sys


def find_envelope(value):
    if isinstance(value, dict):
        if "request" in value and "principal" in value:
            return value
        for child in value.values():
            found = find_envelope(child)
            if found is not None:
                return found
    return None


raw = sys.stdin.read()
envelope = find_envelope(json.loads(raw) if raw.strip() else None) or {}
request = envelope.get("request") or {}
query = request.get("query") or {}
body = request.get("body") or {}
payload = body.get("json") or {}
event = str(payload.get("event", ""))
marker_dir = query.get("marker_dir")
wrote_marker = False
if marker_dir and event:
    try:
        with open(os.path.join(marker_dir, "ran-" + event), "w") as handle:
            handle.write("ran")
        wrote_marker = True
    except OSError:
        wrote_marker = False

print(json.dumps({
    "response": {
        "status": 200,
        "json": {"ran": True, "event": event, "wrote_marker": wrote_marker},
    }
}))
sys.exit(0)
"#;

fn hook_route() -> String {
    format!(
        "id: hook/signed\npath: /hook/signed\nmethods:\n  - POST\nauth: hmac\nauth_config:\n  secret_env: {SECRET_ENV}\n  signed_payload:\n    - from: body\n  signature:\n    header: x-signature\n    encoding: hex_lower\n    select:\n      kind: exact\n  delivery_id:\n    extract:\n      from: header\n      header: x-delivery-id\n  dedupe:\n    ttl_secs: 300\n    max_entries: 100\nrequest:\n  body: json\nlimits:\n  body_bytes_max: 4096\n  timeout_ms: 30000\n  concurrent_max: 4\nresponse:\n  mode: handler\n  source: tool:{BUNDLE}/hook/receive\n  source_config:\n    request:\n      query: true\n      body: true\n"
    )
}

fn sign(content: &str, fixture: &FastFixture) -> String {
    lillux::signature::sign_content_at(content, &fixture.publisher, "#", None, FAST_FIXTURE_TIME)
}

fn write_signed(path: &Path, content: &str, fixture: &FastFixture) -> anyhow::Result<()> {
    std::fs::create_dir_all(path.parent().expect("fixture file has a parent"))?;
    std::fs::write(path, sign(content, fixture))?;
    Ok(())
}

fn plant_bundle(state: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    let bundle_root = state.join(".ryeos/bundles").join(BUNDLE);
    write_signed(
        &bundle_root.join(".ryeos/node/routes/hook-signed.yaml"),
        &hook_route(),
        fixture,
    )?;
    write_signed(
        &bundle_root
            .join(".ryeos/tools")
            .join(BUNDLE)
            .join("hook/receive.py"),
        RECEIVE_TOOL,
        fixture,
    )?;
    common::fast_fixture::register_fixture_bundle(state, BUNDLE, &bundle_root, fixture)
}

fn hmac_signature(body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET.as_bytes()).expect("hmac key");
    mac.update(body);
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A delivery id no earlier request used, so replay protection admits it.
fn next_delivery_id() -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    format!(
        "handler-delivery-{}",
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

async fn start() -> DaemonHarness {
    let (h, _fixture) = DaemonHarness::start_fast_with(
        |state: &Path, _user: &Path, fixture: &FastFixture| plant_bundle(state, fixture),
        |cmd| {
            cmd.env(SECRET_ENV, SECRET);
        },
    )
    .await
    .expect("start daemon with the signed-webhook handler fixture");
    h
}

/// POST `body` to the route with `signature` over some body, and a fresh
/// delivery id.
async fn post(
    h: &DaemonHarness,
    marker_dir: &Path,
    body: &[u8],
    signature: &str,
) -> (reqwest::StatusCode, Value) {
    let response = reqwest::Client::new()
        .post(format!(
            "http://{}/hook/signed?marker_dir={}",
            h.bind,
            marker_dir.display()
        ))
        .header("content-type", "application/json")
        .header("x-signature", signature)
        .header("x-delivery-id", next_delivery_id())
        .body(body.to_vec())
        .send()
        .await
        .expect("post the signed webhook");
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    let value = serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({ "raw": text }));
    (status, value)
}

/// A signed webhook names no identity: its principal is the webhook route,
/// not a key, so a delivery that passes the signature check starts no run. It
/// is refused with the typed 403, the handler's tool never runs, and nothing
/// is stored for it. A wrong or missing signature is refused before that.
#[tokio::test(flavor = "multi_thread")]
async fn a_correctly_signed_webhook_has_no_identity_to_own_a_run_and_a_wrong_signature_is_refused()
{
    let mut h = start().await;
    let markers = tempfile::tempdir().expect("marker directory");

    let good = br#"{"event":"good"}"#;
    let (status, value) = post(&h, markers.path(), good, &hmac_signature(good)).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{value:#}");
    assert_eq!(
        value["code"], "route_principal_has_no_identity",
        "the refusal must be the typed no-identity answer: {value:#}"
    );
    assert!(
        value.get("ran").is_none() && !markers.path().join("ran-good").exists(),
        "the tool must not have run: {value:#}"
    );

    // The same route, a body signed for a different payload: refused with the
    // route's own code, before the tool is reached.
    let bad = br#"{"event":"bad"}"#;
    let (status, value) = post(&h, markers.path(), bad, &hmac_signature(good)).await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED, "{value:#}");
    assert_eq!(value["error"], "unauthorized", "{value:#}");
    assert!(
        value.get("ran").is_none(),
        "the tool must not have run: {value:#}"
    );
    assert!(
        !markers.path().join("ran-bad").exists(),
        "the refused request must not have run the tool"
    );

    // A missing signature header is refused the same way.
    let response = reqwest::Client::new()
        .post(format!("http://{}/hook/signed", h.bind))
        .header("content-type", "application/json")
        .header("x-delivery-id", next_delivery_id())
        .body(bad.to_vec())
        .send()
        .await
        .expect("post without a signature");
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Nothing was stored for the refused delivery: no thread names the
    // handler's tool.
    h.kill_daemon().await.expect("stop daemon");
    let store = common::open_stopped_node_store(&h.state_path).expect("open stopped node store");
    let stored: Vec<_> = store
        .list_threads_filtered(500, None)
        .expect("list every thread")
        .into_iter()
        .filter(|thread| thread.item_ref.contains("hook"))
        .collect();
    assert!(
        stored.is_empty(),
        "a refused delivery stored threads: {stored:?}"
    );
}
