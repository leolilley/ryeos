//! End to end: a bundle whose signer the node revokes is left out of the load.
//!
//! A node holds the shipped bundles and one more, signed by a second pinned
//! publisher. The operator revokes that publisher with a signed offline
//! operation and the node restarts. The node comes up, the second bundle is
//! not loaded and contributes nothing, the others are unaffected, and the
//! doctor lists the bundle under its stable code. The skip is checked on the
//! live node: one of the bundle's items no longer resolves through the items
//! service and one of its routes answers 404, where both worked before the
//! revocation.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture, register_presigned_fixture_bundle};
use lillux::crypto::Ed25519SigningKey;
use ryeos_engine::trust::{SignerRole, SignerScope};
use ryeos_node::offline_operation::sign::{Delivery, SignDraft, sign_request_now};
use serde_json::{Value, json};

const BUNDLE: &str = "revoked-signer-demo";
const REVOKE: &str = "node.trust.revoke";
const TOOL_REF: &str = "tool:revoked-signer-demo/hello/report";
const ROUTE_PATH: &str = "/revoked-signer-demo/hello";

const TOOL: &str = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: revoked-signer-demo/hello
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "Answers a route request"

import json
import sys

print(json.dumps({"response": {"status": 200, "json": {"hello": "bundle"}}}))
sys.exit(0)
"#;

const ROUTE: &str = r#"id: revoked-signer-demo/hello
path: /revoked-signer-demo/hello
methods:
  - GET
auth: ryeos_signed
limits:
  body_bytes_max: 0
  timeout_ms: 30000
  concurrent_max: 4
response:
  mode: handler
  source: tool:revoked-signer-demo/hello/report
  source_config:
    request:
      query: true
"#;

fn second_publisher() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x61; 32])
}

fn second_publisher_fingerprint() -> String {
    lillux::signature::compute_fingerprint(&second_publisher().public_key())
}

/// Pin the second publisher and install a bundle it signed throughout: the
/// manifest, one tool and one route that runs the tool.
fn plant_second_publisher_bundle(
    state_path: &Path,
    _: &Path,
    fixture: &FastFixture,
) -> anyhow::Result<()> {
    let key = second_publisher();
    common::pin_signer(
        state_path,
        &key.public_key(),
        SignerRole::Publisher,
        SignerScope::everywhere(),
    );
    let root = state_path.join(".ryeos/bundles").join(BUNDLE);
    std::fs::create_dir_all(root.join(".ryeos"))?;
    let manifest = format!(
        "name: {BUNDLE}\nversion: 1.0.0\ndescription: synthetic revoked-signer fixture\nprovides_kinds: []\nrequires_kinds:\n  - config\n  - handler\n  - parser\n  - runtime\nuses_kinds: []\n"
    );
    let sign =
        |body: &str| lillux::signature::sign_content_at(body, &key, "#", None, FAST_FIXTURE_TIME);
    for (rel, body) in [
        (".ryeos/tools/revoked-signer-demo/hello/report.py", TOOL),
        (".ryeos/node/routes/hello.yaml", ROUTE),
    ] {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().expect("fixture file has a parent"))?;
        std::fs::write(path, sign(body))?;
    }
    std::fs::write(root.join(".ryeos/manifest.yaml"), sign(&manifest))?;
    register_presigned_fixture_bundle(state_path, BUNDLE, &root, fixture)?;
    // The node serves the keyless route only once its limits are named.
    common::public_routes::name_planted_keyless_routes(state_path, &fixture.node)?;
    Ok(())
}

async fn get_signed(h: &DaemonHarness, path: &str) -> (u16, Value) {
    let user_key = h.user_key.as_ref().expect("fast fixture operator key");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new().get(format!("http://{}{path}", h.bind));
    for (name, value) in
        common::build_signed_headers_for_bytes(user_key, node_key, "GET", path, b"")
    {
        request = request.header(name, value);
    }
    let response = request.send().await.expect("get");
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or_else(|_| json!({})))
}

/// Sign `operation` with the node's operator against the facts the running
/// node reports.
async fn sign_operation(h: &DaemonHarness, operation: &str, arguments: Value) -> Delivery {
    let key = h.user_key.clone().expect("fast fixture operator key");
    let (status, report) = get_signed(h, "/offline-operations/facts").await;
    assert!(
        (200..300).contains(&status),
        "facts route: {status} {report}"
    );
    let facts = report["facts"].as_object().expect("facts object");
    let spec = ryeos_node::offline_operation::table::lookup(operation).expect("operation");
    let pins = ryeos_node::offline_operation::facts::MANDATORY_FACTS
        .iter()
        .chain(spec.preconditions)
        .map(|fact| {
            (
                (*fact).to_owned(),
                facts[*fact].as_str().expect("fact value").to_owned(),
            )
        })
        .collect();
    sign_request_now(
        SignDraft {
            node_fingerprint: report["node_fingerprint"]
                .as_str()
                .expect("node fingerprint")
                .to_owned(),
            operation: operation.to_owned(),
            arguments,
            inputs: Default::default(),
            expected_result: Default::default(),
            pins,
            limits: ryeos_node::offline_operation::limits::from_report(&report)
                .expect("the node records offline limits"),
            lifetime_minutes: None,
            grant: ryeos_node::offline_operation::sign::signer_authority(
                &report,
                report["signer"]["fingerprint"].as_str().expect("signer"),
            )
            .expect("the signing key holds a grant on the node"),
        },
        &key,
    )
    .expect("sign the request")
}

async fn queue_operation(h: &DaemonHarness, operation: &str, arguments: Value) {
    let delivery = sign_operation(h, operation, arguments).await;
    let (status, reply) = h
        .post_json_on_operator_socket(
            "/offline-operations",
            serde_json::to_value(&delivery).expect("delivery json"),
        )
        .await
        .expect("post the request");
    assert!(status.is_success(), "{status}: {reply}");
}

async fn listing(h: &DaemonHarness) -> Value {
    let key = h.user_key.clone().expect("fast fixture operator key");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let body = json!({
        "item_ref": "service:bundle/list",
        "ref_bindings": {},
        "project_path": null,
        "parameters": {},
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let bytes = serde_json::to_vec(&body).unwrap();
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(&key, node_key, "POST", "/execute", &bytes)
    {
        request = request.header(name, value);
    }
    let response = request.send().await.expect("post /execute");
    assert_eq!(response.status().as_u16(), 200);
    let listed: Value = response.json().await.expect("bundle list json");
    listed["result"].clone()
}

fn is_installed(listed: &Value, name: &str) -> bool {
    listed["bundles"]
        .as_array()
        .expect("bundles")
        .iter()
        .any(|entry| entry["name"] == name)
}

/// Resolve the bundle's tool through the live items service: the status and
/// body of the answer.
async fn resolve_tool(h: &DaemonHarness) -> (u16, Value) {
    let (status, body) = h
        .post_execute(
            "service:items/effective",
            ".",
            json!({ "canonical_ref": TOOL_REF }),
        )
        .await
        .expect("post /execute");
    (status.as_u16(), body)
}

/// The status of an anonymous request to the bundle's route.
/// A GET to the bundle's route, signed by the operator: the run its handler
/// starts is owned by that identity, and a route that names no identity
/// starts none.
async fn route_status(h: &DaemonHarness) -> u16 {
    let key = h.user_key.clone().expect("fast fixture operator key");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new().get(format!("http://{}{ROUTE_PATH}", h.bind));
    for (name, value) in
        common::build_signed_headers_for_bytes(&key, node_key, "GET", ROUTE_PATH, b"")
    {
        request = request.header(name, value);
    }
    request
        .send()
        .await
        .expect("get the bundle route")
        .status()
        .as_u16()
}

fn doctor_rows(h: &DaemonHarness) -> Vec<Value> {
    let output = std::process::Command::new(common::ryeos_binary())
        .args([
            "node",
            "doctor",
            "--no-bundles",
            "--json",
            "--app-root",
            h.state_path.to_str().unwrap(),
        ])
        .env("RYEOS_APP_ROOT", &h.state_path)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", h.user_space.path())
        .env("NO_COLOR", "1")
        .output()
        .expect("spawn ryeos");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "doctor printed no JSON ({error}): stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    report["checks"].as_array().expect("checks").clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_bundle_signer_e2e() {
    let (mut h, _fixture) = DaemonHarness::start_fast_with(plant_second_publisher_bundle, |_| {})
        .await
        .expect("start the node");

    // Before the revocation the second publisher's bundle is loaded.
    let before = listing(&h).await;
    assert!(is_installed(&before, BUNDLE), "{before:#}");
    assert!(is_installed(&before, "core"), "{before:#}");
    let (resolved, body) = resolve_tool(&h).await;
    assert_eq!(resolved, 200, "the bundle's tool resolves before: {body:#}");
    assert_eq!(route_status(&h).await, 200, "the bundle's route answers");

    // The operator revokes the second publisher. The request is applied when
    // the node stops and starts again.
    queue_operation(
        &h,
        REVOKE,
        json!({ "fingerprint": second_publisher_fingerprint() }),
    )
    .await;
    h.stop_gracefully().await.expect("stop the node");
    h.respawn_with(|_| {})
        .await
        .expect("the node starts with a bundle left out");

    // The node is up, the bundle is absent and the others are untouched.
    let after = listing(&h).await;
    assert!(!is_installed(&after, BUNDLE), "{after:#}");
    assert!(is_installed(&after, "core"), "{after:#}");

    // Left out on the live node: the item no longer resolves through the
    // items service and the route is not registered.
    let (resolved, body) = resolve_tool(&h).await;
    assert!(
        !(200..300).contains(&resolved),
        "a skipped bundle's tool still resolves: {resolved} {body:#}"
    );
    assert_eq!(route_status(&h).await, 404, "the skipped bundle's route");

    // Its registration is still on the volume: the bundle is left out, not
    // removed. The doctor names it under its stable code.
    assert!(
        h.state_path
            .join(".ryeos/node/bundles")
            .join(format!("{BUNDLE}.yaml"))
            .is_file()
    );
    let rows = doctor_rows(&h);
    let row = rows
        .iter()
        .find(|check| check["name"] == "bundle_signer_revoked")
        .unwrap_or_else(|| panic!("doctor has no bundle_signer_revoked row: {rows:#?}"));
    assert_eq!(row["detail"]["bundle"], BUNDLE, "{row}");
    assert_eq!(row["detail"]["code"], "bundle_signer_revoked", "{row}");
    assert_eq!(
        row["detail"]["signer_fingerprint"],
        second_publisher_fingerprint(),
        "{row}"
    );
    assert_eq!(row["detail"]["revoked_by"], "signer_revoked", "{row}");
}
