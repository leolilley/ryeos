//! A fresh-act service through a live node's `/execute` route: a person's
//! own signed request reaches it as their act, and nothing else does.
//!
//! `identity/revoke-key` stands for every service that declares
//! `requires_fresh_act: true`. Each test revokes a key that only it plants,
//! so a revocation that should not happen shows as a success.
//!
//! - a signed `/execute` of the service is the caller's own act: a key that
//!   holds the service is answered by the service's own rule (it did not
//!   grant the key), and the operator's request revokes the key;
//! - the same service as the step of a graph run (a run that a signed
//!   `/execute` started, calling back into the node) is refused
//!   `fresh_request_required`: the run is not the person's own request;
//! - the same service reached through a kind's alias from a different root
//!   item is refused before the service acts: the service step admits only
//!   the compiled handler of the item the request named, and only that
//!   root item carries the act.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_fixture_bundle, register_workflow_bundles,
    write_authorized_key_with_scopes,
};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const SERVICE: &str = "service:identity/revoke-key";
const SERVICE_CAP: &str = "ryeos.execute.service.identity/revoke-key";
const REFUSAL: &str = "fresh_request_required";

/// The kind whose alias leads to the service, and its one item.
const ALIAS_KIND: &str = "fresh_alias_kind";
const ALIAS_ITEM: &str = "fresh_alias_kind:probe";

/// A key that holds the service at scope any and is not the operator.
fn holder_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x51_u8; 32])
}

/// A key the holder's own request revokes.
pub(super) fn revoked_by_request() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x52_u8; 32])
}

/// A key that a graph's step tries to revoke.
pub(super) fn revoked_by_graph() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x53_u8; 32])
}

/// A key that the alias item tries to revoke.
pub(super) fn revoked_by_alias() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x54_u8; 32])
}

/// Signs the fixture bundle that carries the alias kind and its item.
fn alias_bundle_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x55_u8; 32])
}

pub(super) fn fingerprint(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

/// A graph whose one step revokes [`revoked_by_graph`].
fn plant_revoking_graph(project_dir: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let graphs_dir = project_dir.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs_dir)?;
    let target = fingerprint(&revoked_by_graph());
    let body = format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - {SERVICE_CAP}
config:
  start: revoke
  nodes:
    revoke:
      action:
        item_id: "{SERVICE}"
        ref_bindings: {{}}
        params:
          fingerprint: "{target}"
          reason: "a run's own step"
      next:
        type: unconditional
        to: done
    done:
      node_type: return
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(graphs_dir.join("fresh_act_probe.yaml"), signed)?;
    Ok(())
}

/// A registered bundle carrying a kind with no terminator of its own, whose
/// `@<kind>` alias leads to the service, and one item of that kind.
fn plant_alias_bundle(state_path: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    let sk = alias_bundle_key();
    common::pin_signer(
        state_path,
        &sk.public_key(),
        ryeos_engine::trust::SignerRole::Publisher,
        ryeos_engine::trust::SignerScope::everywhere(),
    );
    let bundle_root = state_path.join(".ryeos/bundles/fresh-alias-fixture");
    let kind_dir = bundle_root.join(format!(".ryeos/node/engine/kinds/{ALIAS_KIND}"));
    std::fs::create_dir_all(&kind_dir)?;
    let kind_body = format!(
        r##"category: "engine/kinds/{ALIAS_KIND}"
version: "1.0.0"
location:
  directory: fresh_alias_items
resolution: []
effective_trust:
  include_references: false
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  aliases:
    "@{ALIAS_KIND}": "{SERVICE}"
  thread_profile:
    name: fresh_alias_run
    root_executable: true
formats:
  - extensions: [".yaml"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: "#"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {{}}
metadata:
  rules: {{}}
"##
    );
    let signed_kind = lillux::signature::sign_content(&kind_body, &sk, "#", None);
    std::fs::write(
        kind_dir.join(format!("{ALIAS_KIND}.kind-schema.yaml")),
        signed_kind,
    )?;
    let items_dir = bundle_root.join(".ryeos/fresh_alias_items");
    std::fs::create_dir_all(&items_dir)?;
    let item =
        lillux::signature::sign_content("category: probe\nversion: \"1.0.0\"\n", &sk, "#", None);
    std::fs::write(items_dir.join("probe.yaml"), item)?;
    register_fixture_bundle(state_path, "fresh-alias-fixture", &bundle_root, fixture)
}

/// A node with the workflow bundles, the alias bundle, the holder key and
/// the three keys the tests revoke.
pub(super) async fn start_node() -> (DaemonHarness, FastFixture) {
    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        plant_alias_bundle(state_path, fixture)?;
        common::fast_fixture::register_scheduling_bundle(state_path, fixture)?;
        write_authorized_key_with_scopes(state_path, &holder_key(), &fixture.node, &[SERVICE_CAP])?;
        for key in [revoked_by_request(), revoked_by_graph(), revoked_by_alias()] {
            write_authorized_key_with_scopes(
                state_path,
                &key,
                &fixture.node,
                &["ryeos.execute.service.threads/get"],
            )?;
        }
        Ok(())
    };
    DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with the workflow and alias bundles")
}

/// A signed POST of `body` to `/execute` as `key`.
pub(super) async fn execute_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    body: Value,
) -> (reqwest::StatusCode, Value) {
    let bytes = serde_json::to_vec(&body).expect("encode request");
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
        .expect("request timed out")
        .expect("request failed to send");
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

/// `item_ref` with `parameters`, outside any project.
pub(super) fn projectless(item_ref: &str, parameters: Value) -> Value {
    json!({
        "item_ref": item_ref,
        "ref_bindings": {},
        "parameters": parameters,
        "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
    })
}

/// Everything a run says about its failure: the whole answer and the
/// thread it names, with that thread's node receipts and child threads,
/// read as the operator.
pub(super) async fn run_text(h: &DaemonHarness, body: &Value) -> String {
    let operator = h.user_key.clone().expect("fast fixture operator key");
    let mut text = body.to_string();
    let Some(thread_id) = body.pointer("/thread/thread_id").and_then(Value::as_str) else {
        return text;
    };
    let (_, thread) = execute_as(
        h,
        &operator,
        projectless("service:threads/get", json!({ "thread_id": thread_id })),
    )
    .await;
    text.push('\n');
    text.push_str(&thread.to_string());
    let children: Vec<String> = text
        .split("child_thread_id=")
        .skip(1)
        .filter_map(|rest| {
            let id: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            (!id.is_empty()).then_some(id)
        })
        .collect();
    for child in children {
        let (_, child_thread) = execute_as(
            h,
            &operator,
            projectless("service:threads/get", json!({ "thread_id": child })),
        )
        .await;
        text.push('\n');
        text.push_str(&child_thread.to_string());
    }
    text
}

/// Whether `key`'s grant still stands, asked as the key itself.
pub(super) async fn still_authorized(h: &DaemonHarness, key: &Ed25519SigningKey) -> bool {
    let (status, _) = execute_as(
        h,
        key,
        projectless("service:threads/get", json!({ "thread_id": "T-none" })),
    )
    .await;
    status != reqwest::StatusCode::UNAUTHORIZED
}

#[tokio::test(flavor = "multi_thread")]
async fn a_holders_own_signed_execute_of_a_fresh_act_service_is_admitted() {
    let (h, _fixture) = start_node().await;
    let operator = h.user_key.clone().expect("fast fixture operator key");
    let target = revoked_by_request();
    assert!(
        still_authorized(&h, &target).await,
        "the key starts authorized"
    );
    let request = projectless(
        SERVICE,
        json!({ "fingerprint": fingerprint(&target), "reason": "a person's own act" }),
    );

    // A key that holds the service but did not grant the target is past the
    // gate and the fresh act, and is answered by the service's own rule.
    let (status, body) = execute_as(&h, &holder_key(), request.clone()).await;
    assert_eq!(
        body.get("error_code").and_then(Value::as_str),
        Some("grant_revocation_not_permitted"),
        "the holder's own request reaches the service's own rule: {status} {body:#}"
    );
    assert!(
        still_authorized(&h, &target).await,
        "the service's own rule keeps the key"
    );

    // The operator may revoke any key: its own signed request is its act,
    // and the revocation is made.
    let (status, body) = execute_as(&h, &operator, request).await;
    assert!(
        !body.to_string().contains(REFUSAL),
        "a signed /execute is the person's own act: {status} {body:#}"
    );
    assert!(
        status.is_success(),
        "the operator's own request revokes the key: {status} {body:#}"
    );
    assert!(
        !still_authorized(&h, &target).await,
        "the revoked key is no longer authorized"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_act_service_called_by_a_run_is_refused() {
    let (h, fixture) = start_node().await;
    let operator = h.user_key.clone().expect("fast fixture operator key");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_revoking_graph(project.path(), &fixture.publisher).expect("plant the graph");

    // The graph is started by the operator's own signed request; its step
    // reaches the service through the run's callback, which is no request
    // of the operator's.
    let (status, body) = execute_as(
        &h,
        &operator,
        json!({
            "item_ref": "graph:fresh_act_probe",
            "ref_bindings": {},
            "project_path": project.path().to_str().unwrap(),
            "parameters": {},
            "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
        }),
    )
    .await;
    let text = run_text(&h, &body).await;
    assert_ne!(
        body.pointer("/result/success").and_then(Value::as_bool),
        Some(true),
        "the run's step must not revoke the key: {status} {text}"
    );
    assert!(
        text.contains(REFUSAL),
        "the step is refused for want of the person's own request: {status} {text}"
    );
    assert!(
        still_authorized(&h, &revoked_by_graph()).await,
        "the key the step named is still authorized"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_act_service_reached_through_an_alias_is_refused() {
    let (h, _fixture) = start_node().await;
    let operator = h.user_key.clone().expect("fast fixture operator key");
    let target = revoked_by_alias();

    // The request's root item is the alias kind's item, not the service.
    // The service step admits only the compiled handler for the item it was
    // asked to run, so the hop that lands on the service is refused there,
    // before any act is read. Were it not, the hop would still carry no act:
    // the dispatch gives the act only to the root item's own service step.
    let (status, body) = execute_as(
        &h,
        &operator,
        projectless(
            ALIAS_ITEM,
            json!({ "fingerprint": fingerprint(&target), "reason": "an alias hop" }),
        ),
    )
    .await;
    let text = run_text(&h, &body).await;
    assert!(
        !status.is_success()
            || body.pointer("/result/success").and_then(Value::as_bool) != Some(true),
        "the alias hop must not revoke the key: {status} {text}"
    );
    assert_eq!(
        body.get("code").and_then(Value::as_str),
        Some("service_descriptor_missing"),
        "the hop is refused at the service step, before the service acts: {status} {text}"
    );
    assert!(
        still_authorized(&h, &target).await,
        "the key the alias item named is still authorized"
    );
}
