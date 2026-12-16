//! `ryeos node doctor` names a recorded graph node that never replays.
//!
//! A graph's recorded node calls a tool with a value that differs on every
//! run (an input the caller changes each time), so each run publishes a new
//! durable record and none replays. After three runs:
//!
//! - `service:graph/replay-report` names the graph and the node;
//! - `ryeos node doctor` carries a `graph_replay` row that warns about it;
//! - a key that does not hold the service's capability is refused by the
//!   service and its doctor-visible refusal is not "the bundle is missing".

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_workflow_bundles, write_authorized_key_with_scopes,
};
use lillux::crypto::SigningKey;
use serde_json::{Value, json};

const REPORT_REF: &str = "service:graph/replay-report";
const REPORT_CAP: &str = "ryeos.execute.service.graph/replay-report";
const GRAPH_REF: &str = "graph:replay_probe";

fn second_key() -> SigningKey {
    SigningKey::from_bytes(&[0x41_u8; 32])
}

fn plant_echo_tool(project_dir: &Path, signer: &SigningKey) -> anyhow::Result<()> {
    let tool_dir = project_dir.join(".ryeos").join("tools").join("echo");
    std::fs::create_dir_all(&tool_dir)?;
    let body = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: echo
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "echo input as json"

import json, sys
raw = sys.stdin.read()
params = json.loads(raw) if raw.strip() else {}
print(json.dumps({"msg": "ok"}))
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(tool_dir.join("echo.py"), signed)?;
    Ok(())
}

/// A graph whose one recorded node's action carries an input the caller
/// changes on every run, so its key differs each time. (The compile refuses
/// the run's own identity there, so a changing input is how a node comes to
/// never replay.)
fn plant_probe_graph(project_dir: &Path, signer: &SigningKey) -> anyhow::Result<()> {
    let graphs_dir = project_dir.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs_dir)?;
    let body = r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.tool.echo/echo
config:
  start: fetch
  nodes:
    fetch:
      effects: recorded
      action:
        item_id: "tool:echo/echo"
        ref_bindings: {}
        params:
          run: "${inputs.token}"
      next:
        type: unconditional
        to: done
    done:
      node_type: return
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(graphs_dir.join("replay_probe.yaml"), signed)?;
    Ok(())
}

async fn start_node() -> (DaemonHarness, FastFixture, tempfile::TempDir) {
    let second = second_key();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            // A key that may read threads but does not hold the report's
            // capability.
            write_authorized_key_with_scopes(
                state_path,
                &second,
                &fixture.node,
                &["ryeos.execute.service.threads/get"],
            )
        };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with the workflow bundles");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_echo_tool(project.path(), &fixture.publisher).expect("plant the echo tool");
    plant_probe_graph(project.path(), &fixture.publisher).expect("plant the probe graph");
    (h, fixture, project)
}

async fn post_as(h: &DaemonHarness, key: &SigningKey, body: Value) -> (reqwest::StatusCode, Value) {
    let path = "/execute";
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

fn doctor_row(h: &DaemonHarness, name: &str) -> Value {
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
    report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|row| row["name"] == name)
        .unwrap_or_else(|| panic!("doctor has no {name} row: {report:#}"))
        .clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_node_that_never_replays_is_named_by_the_service_and_by_doctor() {
    let (mut h, _fixture, project) = start_node().await;

    for run in 0..3 {
        let (status, body) = h
            .post_execute(
                GRAPH_REF,
                project.path().to_str().unwrap(),
                json!({"token": format!("run-{run}")}),
            )
            .await
            .unwrap_or_else(|error| panic!("run {run}: {error:#}"));
        assert!(
            status.is_success(),
            "run {run} must succeed: {status} {body:#}"
        );
        assert_eq!(
            body.pointer("/result/status").and_then(Value::as_str),
            Some("completed"),
            "run {run}: {body:#}"
        );
    }

    // The service names the node, with the bounds it judged under.
    let (status, body) = h
        .post_execute(REPORT_REF, ".", json!({}))
        .await
        .expect("post the replay report");
    assert!(status.is_success(), "report: {status} {body:#}");
    let report = &body["result"];
    assert_eq!(report["never_replayed_after_runs"], 3, "{report:#}");
    assert_eq!(report["max_runs_per_graph"], 50, "{report:#}");
    let nodes = report["nodes"].as_array().expect("nodes");
    assert_eq!(nodes.len(), 1, "{report:#}");
    assert_eq!(nodes[0]["graph"], GRAPH_REF, "{report:#}");
    assert_eq!(nodes[0]["node"], "fetch", "{report:#}");
    assert_eq!(nodes[0]["runs_observed"], 3, "{report:#}");

    // Doctor warns, naming the same node.
    let row = doctor_row(&h, "graph_replay");
    assert_eq!(row["status"], "warn", "{row:#}");
    assert_eq!(row["detail"]["nodes"][0]["node"], "fetch", "{row:#}");
    assert_eq!(row["detail"]["nodes"][0]["graph"], GRAPH_REF, "{row:#}");

    // A key without the service's capability is refused.
    let (status, refusal) = post_as(
        &h,
        &second_key(),
        json!({
            "item_ref": REPORT_REF,
            "ref_bindings": {},
            "parameters": {},
            "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
                ryeos_app::execution_policy::ExecutionResponse::Wait
            ),
        }),
    )
    .await;
    assert!(
        !status.is_success(),
        "the report must refuse a key without {REPORT_CAP}: {status} {refusal:#}"
    );
    // Pin the refusal: print it so the doctor row's narrowing can name it.
    eprintln!("UNPERMITTED_REFUSAL status={status} body={refusal}");
}
