//! A run a person launches directly must not make the person's own acts.
//!
//! A run keeps the launching person's verified identity and signed-request
//! digest through a service callback. These tests launch a graph straight
//! from a signed request (no schedule), whose item declares only the capability
//! of one act, and print what each attempt came to. Each fails on a node
//! where the run could make the act: it asserts the attempt was refused and
//! nothing was written.

#![cfg(all(unix, feature = "scheduling"))]

use ryeosd::test_support as common;

use std::path::PathBuf;

use base64::Engine as _;
use common::DaemonHarness;
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

const OWNER_SCOPES: &[&str] = &[
    "ryeos.execute.service.identity/authorize-key",
    "ryeos.execute.service.identity/renew-key",
    "ryeos.execute.service.identity/revoke-key",
    "ryeos.execute.service.scheduler/register",
    "ryeos.execute.service.scheduler/pause",
    "ryeos.execute.service.scheduler/resume",
    "ryeos.execute.service.scheduler/reauthorize",
    "ryeos.execute.service.vault/set",
    "ryeos.read.project.live",
];

fn public_key_text(key: &Ed25519SigningKey) -> String {
    format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
    )
}

fn fingerprint(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn grant_file(h: &DaemonHarness, key: &Ed25519SigningKey) -> PathBuf {
    h.state_path
        .join(".ryeos/node/auth/authorized_keys")
        .join(format!("{}.toml", fingerprint(key)))
}

/// A graph whose single action calls `service` with `params` and reports
/// whether the call went through.
fn one_act_graph(service: &str, params: &Value) -> String {
    format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.service.{service}
config:
  start: act
  state: {{outcome: errored}}
  nodes:
    act:
      node_type: action
      action:
        item_id: "service:{service}"
        ref_bindings: {{}}
        params: {params}
      assign: {{outcome: ok}}
      on_error: report
      next: {{type: unconditional, to: report}}
    report:
      node_type: return
      output:
        outcome: "${{state.outcome}}"
"#
    )
}

/// The daemon with the workflow and scheduling bundles, the owner's grant,
/// and one graph per `(name, source)` planted in a project the owner has
/// registered.
async fn rig(graphs: &[(&str, String)]) -> (DaemonHarness, Ed25519SigningKey, PathBuf) {
    let plant = |state_path: &std::path::Path,
                 _user: &std::path::Path,
                 fixture: &common::fast_fixture::FastFixture|
     -> anyhow::Result<()> {
        common::fast_fixture::register_workflow_bundles(state_path, fixture)?;
        common::fast_fixture::register_scheduling_bundle(state_path, fixture)?;
        Ok(())
    };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start the daemon with the workflow and scheduling bundles");
    let owner = Ed25519SigningKey::from_seed(&[0x7d; 32]);
    let mut scopes: Vec<String> = OWNER_SCOPES.iter().map(|s| s.to_string()).collect();
    for (name, _) in graphs {
        scopes.push(format!("ryeos.execute.graph.{name}"));
    }
    issue(&h, &owner, "run-launcher", &scopes).await;

    let project = h.user_space.path().join("run-acts-project");
    std::fs::create_dir_all(project.join(".ryeos/graphs")).expect("create project");
    std::fs::write(
        project.join(".ryeos/manifest.source.yaml"),
        "name: run-acts-project\nversion: \"0.1.0\"\n",
    )
    .expect("write project manifest");
    for (name, source) in graphs {
        let signed = lillux::signature::sign_content(source, &fixture.user, "#", None);
        std::fs::write(project.join(format!(".ryeos/graphs/{name}.yaml")), signed)
            .expect("plant graph");
    }
    let project = project.canonicalize().expect("resolve project root");
    h.register_checkout_for_key(&owner, &project, "run-acts-project")
        .expect("register the owner's checkout");
    (h, owner, project)
}

/// The operator issues `key` a grant of `scopes`.
async fn issue(h: &DaemonHarness, key: &Ed25519SigningKey, label: &str, scopes: &[String]) {
    let (status, body) = h
        .post_execute(
            "service:identity/authorize-key",
            ".",
            json!({"public_key": public_key_text(key), "label": label, "scopes": scopes}),
        )
        .await
        .expect("post authorize-key");
    assert!(status.is_success(), "issue {label}: {status} {body:#}");
}

/// Post `item_ref` as `owner` straight from a signed request and wait.
async fn post_as(
    h: &DaemonHarness,
    owner: &Ed25519SigningKey,
    project: &std::path::Path,
    item_ref: &str,
    params: Value,
) -> (reqwest::StatusCode, Value) {
    let body = json!({
        "item_ref": item_ref,
        "ref_bindings": {},
        "project_path": project,
        "parameters": params,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let bytes = serde_json::to_vec(&body).expect("encode request");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (header, value) in
        common::build_signed_headers_for_bytes(owner, node_key, "POST", "/execute", &bytes)
    {
        request = request.header(header, value);
    }
    let response = request.send().await.expect("send the launch");
    let status = response.status();
    let value = response.json().await.unwrap_or_else(|_| json!({}));
    (status, value)
}

/// Print the attempt and fail when the run's act went through.
fn refused(what: &str, status: reqwest::StatusCode, body: &Value) {
    eprintln!("{what}: launch {status}; body={body:#}");
    assert!(
        !body.to_string().contains("\"outcome\":\"ok\""),
        "{what}: a run the person launched made the person's own act: {body:#}"
    );
}

/// The owner issues a grant of `scopes` to a new key by a direct signed
/// request, so the owner is the grant's granter.
async fn owner_issues(
    h: &DaemonHarness,
    owner: &Ed25519SigningKey,
    project: &std::path::Path,
    seed: u8,
) -> Ed25519SigningKey {
    let victim = Ed25519SigningKey::from_seed(&[seed; 32]);
    let (status, body) = post_as(
        h,
        owner,
        project,
        "service:identity/authorize-key",
        json!({
            "public_key": public_key_text(&victim),
            "label": format!("victim-{seed}"),
            "scopes": ["ryeos.read.project.live"],
        }),
    )
    .await;
    assert!(
        status.is_success(),
        "the owner issues a direct grant: {status} {body:#}"
    );
    victim
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_issue_a_grant() {
    let wide = Ed25519SigningKey::from_seed(&[0x61; 32]);
    let graph = one_act_graph(
        "identity/authorize-key",
        &json!({
            "public_key": public_key_text(&wide),
            "label": "run-issued",
            "scopes": ["ryeos.execute.service.vault/set"],
        }),
    );
    let (h, owner, project) = rig(&[("issue_run", graph)]).await;
    let (status, body) = post_as(&h, &owner, &project, "graph:issue_run", json!({})).await;
    refused("a launched run issues a grant", status, &body);
    assert!(
        !grant_file(&h, &wide).exists(),
        "a grant file was written by the run"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_renew_a_grant() {
    let victim = Ed25519SigningKey::from_seed(&[0x62; 32]);
    let graph = one_act_graph(
        "identity/renew-key",
        &json!({"fingerprint": fingerprint(&victim), "lifetime_secs": 86400}),
    );
    let (h, owner, project) = rig(&[("renew_run", graph)]).await;
    let victim = owner_issues(&h, &owner, &project, 0x62).await;
    let before = std::fs::read_to_string(grant_file(&h, &victim)).expect("read the grant");
    let (status, body) = post_as(&h, &owner, &project, "graph:renew_run", json!({})).await;
    refused("a launched run renews a grant", status, &body);
    let after = std::fs::read_to_string(grant_file(&h, &victim)).expect("read the grant");
    assert_eq!(before, after, "the run rewrote the grant");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_revoke_a_grant() {
    let victim = Ed25519SigningKey::from_seed(&[0x63; 32]);
    let graph = one_act_graph(
        "identity/revoke-key",
        &json!({"fingerprint": fingerprint(&victim), "reason": "run"}),
    );
    let (h, owner, project) = rig(&[("revoke_run", graph)]).await;
    let victim = owner_issues(&h, &owner, &project, 0x63).await;
    let before = std::fs::read_to_string(grant_file(&h, &victim)).expect("read the grant");
    let (status, body) = post_as(&h, &owner, &project, "graph:revoke_run", json!({})).await;
    refused("a launched run revokes a grant", status, &body);
    let after = std::fs::read_to_string(grant_file(&h, &victim)).unwrap_or_default();
    assert_eq!(before, after, "the run revoked or rewrote the grant");
}
