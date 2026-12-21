//! An operator-only service called as a graph step is judged against the key
//! that requested the graph run.
//!
//! Services that admit only the node operator (the bundle-release operations,
//! the node-key remote services) check the request's own context first. When
//! one is the action of a graph node, the key that check sees must be the
//! requesting key, not the node's key or a runtime's. `remote/descriptor`
//! stands for them here: it ships in the Standard profile and its check is
//! the first thing its handler does, as the bundle-release handler's is.
//!
//! - the operator's key runs the graph and its step succeeds;
//! - a second key that is authorized for the graph, the service and the live
//!   project, but is not the operator, runs the same graph and its step is
//!   refused: for `remote/descriptor`, because its grant does not hold the
//!   node-signature capability.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_workflow_bundles, write_authorized_key_with_scopes,
};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::execution_policy::{
    ExecutionPolicy, ExecutionResponse, LIVE_PROJECT_READ_CAPABILITY, LIVE_PROJECT_WRITE_CAPABILITY,
};
use serde_json::{Value, json};

const SERVICE_CAP: &str = "ryeos.execute.service.remote/descriptor";
const GRAPH_CAP: &str = "ryeos.execute.graph.operator_service_probe";
/// The descriptor service has the node's key sign, so its step asks for the
/// node-signature capability too; a graph passes on only what it declares.
const NODE_SIGNATURE_CAP: &str = "ryeos.sign.node.outbound";

/// Every refusal an operator-only handler can answer a non-operator with.
const OPERATOR_REFUSAL_CODES: &[&str] = &[
    "local_operator_required",
    "operator_key_required",
    "operator_class_required",
    "operator_rejects_remote_node",
    // A node-key remote service refuses a key without the node-signature
    // capability.
    "node_signature_not_granted",
];

/// The sentences those refusals carry as context, for a step error that keeps
/// the message of the failure but not its code.
const OPERATOR_REFUSAL_SENTENCES: &[&str] = &[
    "action requires a local_client configured operator",
    "local action requires the configured local operator",
    "a remote_principal is an operator only if its own key is the configured operator key or an active operator signer here",
    "action requires an authenticated admitted-operator class",
    "operator actions reject remote_node grants",
    "this call has the node's key sign for you",
];

fn second_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x37_u8; 32])
}

/// A graph whose one step calls `service:remote/descriptor`.
fn plant_probe_graph(project_dir: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let graphs_dir = project_dir.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs_dir)?;
    let body = format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - {SERVICE_CAP}
      - {NODE_SIGNATURE_CAP}
config:
  start: probe
  nodes:
    probe:
      action:
        item_id: "service:remote/descriptor"
        ref_bindings: {{}}
        params:
          name: "caller-identity-probe"
      next:
        type: unconditional
        to: done
    done:
      node_type: return
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(graphs_dir.join("operator_service_probe.yaml"), signed)?;
    Ok(())
}

/// Start a node with the workflow bundles, the
/// second key authorized for the graph, the service and the live project, and
/// a project holding the graph.
async fn start_node() -> (DaemonHarness, FastFixture, tempfile::TempDir) {
    let second = second_key();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            // The graph, the service and the live project, and nothing that
            // makes the key an operator.
            write_authorized_key_with_scopes(
                state_path,
                &second,
                &fixture.node,
                &[
                    GRAPH_CAP,
                    SERVICE_CAP,
                    "ryeos.execute.service.threads/get",
                    LIVE_PROJECT_READ_CAPABILITY,
                    LIVE_PROJECT_WRITE_CAPABILITY,
                ],
            )
        };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with the workflow bundles");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_probe_graph(project.path(), &fixture.publisher).expect("plant the probe graph");
    // A key that is not the operator runs a live project only at a checkout
    // registered to its owner.
    h.register_checkout_for_key(
        &second_key(),
        project.path(),
        "operator-service-caller-project",
    )
    .expect("register the second key's checkout");
    (h, fixture, project)
}

/// A signed POST to `path` as `key`.
async fn post_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    path: &str,
    body: Value,
) -> (reqwest::StatusCode, Value) {
    let bytes = serde_json::to_vec(&body).expect("encode request");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{path}", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in common::build_signed_headers_for_bytes(key, node_key, "POST", path, &bytes)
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

/// Run `graph:operator_service_probe` in `project` as `key`.
async fn run_graph_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    project: &Path,
) -> (reqwest::StatusCode, Value) {
    post_as(
        h,
        key,
        "/execute",
        json!({
            "item_ref": "graph:operator_service_probe",
            "ref_bindings": {},
            "project_path": project.to_str().unwrap(),
            "parameters": {},
            // The vault overlay needs a capability the second key does not
            // hold and the step does not use.
            "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait)
                .exclude_operator_vault(),
        }),
    )
    .await
}

/// Everything the run says about its step's failure: the whole response and
/// the error each persisted node receipt carries, read as `key`.
async fn step_failure_text(h: &DaemonHarness, key: &Ed25519SigningKey, body: &Value) -> String {
    let mut text = body.to_string();
    let Some(thread_id) = body.pointer("/thread/thread_id").and_then(Value::as_str) else {
        return text;
    };
    let (status, thread) = post_as(
        h,
        key,
        "/execute",
        json!({
            "item_ref": "service:threads/get",
            "ref_bindings": {},
            "parameters": {"thread_id": thread_id},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await;
    assert!(
        status.is_success(),
        "threads.get of the graph thread as the requesting key: {status} {thread:#}"
    );
    for artifact in thread
        .pointer("/result/artifacts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if artifact.get("artifact_type").and_then(Value::as_str) == Some("graph_node_receipt")
            && let Some(error) = artifact.pointer("/metadata/error").and_then(Value::as_str)
        {
            text.push('\n');
            text.push_str(error);
        }
    }
    // The graph reports a failed step as a summary naming the child thread
    // the step ran in; the refusal itself is that child's outcome, read as
    // the same requesting key.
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
        let (_, child_thread) = post_as(
            h,
            key,
            "/execute",
            json!({
                "item_ref": "service:threads/get",
                "ref_bindings": {},
                "parameters": {"thread_id": child},
                "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
            }),
        )
        .await;
        text.push('\n');
        text.push_str(&child_thread.to_string());
    }
    text
}

fn names_an_operator_refusal(text: &str) -> bool {
    OPERATOR_REFUSAL_CODES
        .iter()
        .chain(OPERATOR_REFUSAL_SENTENCES)
        .any(|marker| text.contains(marker))
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_only_service_step_run_by_the_operator_succeeds() {
    let (h, _fixture, project) = start_node().await;
    let operator_key = h.user_key.clone().expect("fast fixture operator key");

    let (status, body) = run_graph_as(&h, &operator_key, project.path()).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the operator's graph run is admitted: {body:#}"
    );
    // The step must not fail as a non-operator, whatever else it does.
    let text = step_failure_text(&h, &operator_key, &body).await;
    assert!(
        !names_an_operator_refusal(&text),
        "the operator's key must reach the service as the operator: {text}"
    );
    // The step reached the service past its operator check and the service
    // answered: the node's signed descriptor.
    assert_eq!(
        body.pointer("/result/success").and_then(Value::as_bool),
        Some(true),
        "the operator's step must succeed: {text}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_only_service_step_run_by_a_non_operator_is_refused_as_a_non_operator() {
    let (mut h, _fixture, project) = start_node().await;
    let second = second_key();

    let (status, body) = run_graph_as(&h, &second, project.path()).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the second key is authorized to run the graph, so the run is admitted and the step \
         is what is refused: {body:#}"
    );
    assert_eq!(
        body.pointer("/result/success").and_then(Value::as_bool),
        Some(false),
        "the non-operator's operator-only service step must fail: {body:#}"
    );
    // A non-operator never sees a failure's own text (its outcome is
    // `handler_error`, with the reason withheld), so the refusal is read where
    // the node records it: the daemon's own log of the withheld failure.
    let mut text = step_failure_text(&h, &second, &body).await;
    text.push('\n');
    text.push_str(&h.drain_stderr_nonblocking().await);
    assert!(
        text.contains("handler_error"),
        "the non-operator's step must end as a handler error: {text}"
    );
    assert!(
        names_an_operator_refusal(&text),
        "the step must be refused as a non-operator: {text}"
    );
}
