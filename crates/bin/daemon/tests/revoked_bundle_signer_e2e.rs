//! End to end: a bundle whose signer the node revokes is left out of the load.
//!
//! A node holds the shipped bundles and one more, signed by a second pinned
//! publisher. The operator revokes that publisher with a signed offline
//! operation and the node restarts. The node comes up, the second bundle is
//! not loaded and contributes nothing, the others are unaffected, and the
//! doctor lists the bundle under its stable code.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture, register_presigned_fixture_bundle};
use lillux::crypto::SigningKey;
use ryeos_engine::trust::{SignerRole, SignerScope};
use ryeos_node::offline_operation::sign::{Delivery, SignDraft, sign_request_now};
use serde_json::{Value, json};

const BUNDLE: &str = "revoked-signer-demo";
const REVOKE: &str = "node.trust.revoke";

fn second_publisher() -> SigningKey {
    SigningKey::from_bytes(&[0x61; 32])
}

fn second_publisher_fingerprint() -> String {
    lillux::signature::compute_fingerprint(&second_publisher().verifying_key())
}

/// Pin the second publisher and install a bundle whose manifest it signed.
fn plant_second_publisher_bundle(
    state_path: &Path,
    _: &Path,
    fixture: &FastFixture,
) -> anyhow::Result<()> {
    let key = second_publisher();
    common::pin_signer(
        state_path,
        &key.verifying_key(),
        SignerRole::Publisher,
        SignerScope::everywhere(),
    );
    let root = state_path.join(".ai/bundles").join(BUNDLE);
    std::fs::create_dir_all(root.join(".ai"))?;
    let manifest = format!(
        "name: {BUNDLE}\nversion: 1.0.0\ndescription: synthetic revoked-signer fixture\nprovides_kinds: []\nrequires_kinds:\n  - config\nuses_kinds: []\n"
    );
    std::fs::write(
        root.join(".ai/manifest.yaml"),
        lillux::signature::sign_content_at(&manifest, &key, "#", None, FAST_FIXTURE_TIME),
    )?;
    register_presigned_fixture_bundle(state_path, BUNDLE, &root, fixture)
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
            lifetime_minutes: None,
            remote: None,
        },
        &key,
    )
    .expect("sign the request")
}

async fn queue_operation(h: &DaemonHarness, operation: &str, arguments: Value) {
    let delivery = sign_operation(h, operation, arguments).await;
    let (status, reply) = h
        .post_json(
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

    // Its registration is still on the volume: the bundle is left out, not
    // removed. The doctor names it under its stable code.
    assert!(
        h.state_path
            .join(".ai/node/bundles")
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
}
