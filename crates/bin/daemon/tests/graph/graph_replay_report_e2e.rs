//! The replay report through a running node: its service, its doctor row and
//! the refusal of a key that lacks the service's capability.
//!
//! A graph with a live node runs three times. Its node receipts exist but
//! carry no durable-dispatch evidence, so the report reads all three runs and
//! names no node: a live node is unobserved, never a miss.
//!
//! - `service:graph/replay-report` answers the operator with the bounds it
//!   judged under, the three runs it read and no node;
//! - `ryeos node doctor` carries an OK `graph_replay` row that states its window;
//! - a key without `ryeos.execute.service.graph/replay-report` is refused by
//!   the service with `missing_required_capability`.
//!
//! What this does not prove: that a node which publishes a new record on every
//! run is named. A recorded dispatch completes only for an admitted
//! retained-product launch, which this fixture has none of. That half is
//! proved on a real daemon by the ignored
//! `recorded_external_tool_replays_after_real_daemon_restart` in
//! `external_adapter_restart_e2e.rs` (a varied-marker recorded graph: three
//! Misses name its node through the service and doctor; a replayed graph names
//! none), and by the judgement's unit tests over receipt evidence.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_workflow_bundles, write_authorized_key_with_scopes,
};
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

const REPORT_REF: &str = "service:graph/replay-report";
const REPORT_CAP: &str = "ryeos.execute.service.graph/replay-report";
const GRAPH_REF: &str = "graph:replay_probe";
const REFUSAL_CODE: &str = "missing_required_capability";

fn second_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x41_u8; 32])
}

fn plant_echo_tool(project_dir: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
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

/// A graph with one live node that calls the echo tool.
fn plant_probe_graph(project_dir: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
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
      action:
        item_id: "tool:echo/echo"
        ref_bindings: {}
        params:
          msg: "hello"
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

async fn post_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    body: Value,
) -> (reqwest::StatusCode, Value) {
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
async fn the_report_reads_graph_runs_and_refuses_a_key_without_its_capability() {
    let (h, _fixture, project) = start_node().await;

    for run in 0..3 {
        let (status, body) = h
            .post_execute(GRAPH_REF, project.path().to_str().unwrap(), json!({}))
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

    // The service answers with its bounds and the runs it read, and names no
    // node: a live node's receipts carry no durable-dispatch evidence.
    let (status, body) = h
        .post_execute(REPORT_REF, ".", json!({}))
        .await
        .expect("post the replay report");
    assert!(status.is_success(), "report: {status} {body:#}");
    let report = &body["result"];
    assert_eq!(report["never_replayed_after_runs"], 3, "{report:#}");
    assert_eq!(report["max_runs_per_graph"], 50, "{report:#}");
    assert_eq!(report["max_threads_scanned"], 2000, "{report:#}");
    assert_eq!(report["runs_with_receipts"], 3, "{report:#}");
    assert_eq!(report["runs_without_graph_name"], 0, "{report:#}");
    assert_eq!(report["nodes"], json!([]), "{report:#}");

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
    // The refusal the doctor row's grant fix is narrowed to.
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{refusal:#}");
    assert_eq!(refusal["error_code"], REFUSAL_CODE, "{refusal:#}");
    assert_eq!(refusal["required_capability"], REPORT_CAP, "{refusal:#}");

    // Doctor is OK and says what its window is.
    let row = doctor_row(&h, "graph_replay");
    assert_eq!(row["status"], "ok", "{row:#}");
    assert_eq!(row["detail"]["runs_with_receipts"], 3, "{row:#}");
    assert!(
        row["detail"]["window"]
            .as_str()
            .is_some_and(|window| window.contains("unobserved")),
        "{row:#}"
    );
}
