//! A run that is between steps when the node is stopped is still there when
//! the node is started again, and resumes from the same state: the steps that
//! finished do not run again and the run completes.
//!
//! A graph of three gate nodes is parked after its checkpoint at the second
//! node by a test hook that only the first daemon carries, so the run is
//! durable and waiting with no worker turn open when `ryeos stop` runs. The
//! daemon that `ryeos start` launches has no hook.

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use ryeos_runtime::CheckpointWriter;
use serde_json::{Value, json};

use super::supervision_cli::{StopOnDrop, is_ready, ryeos, wait_ready};
use ryeosd::test_support::fast_fixture::{FastFixture, register_workflow_bundles};
use ryeosd::test_support::{DaemonHarness, build_signed_headers_for_bytes};

/// Put a key in the sealed vault so the graph runtime's preflight passes.
fn plant_vault_key(state_path: &Path) -> Result<()> {
    let public = lillux::vault::read_public_key(
        &state_path
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("vault")
            .join("public_key.pem"),
    )?;
    let secrets = std::collections::HashMap::from([(
        "ZEN_API_KEY".to_string(),
        "test-zen-api-key-value".to_string(),
    )]);
    ryeos_app::vault::write_sealed_secrets(
        &ryeos_app::vault::default_sealed_store_path(state_path),
        &public,
        &secrets,
    )?;
    Ok(())
}

/// `a` then `b` then `c`, each a gate with a default branch: the run writes a
/// checkpoint after each node and needs no tool or model.
fn plant_chain_graph(project: &Path, fixture: &FastFixture) -> Result<()> {
    let dir = project.join(".ryeos/graphs");
    std::fs::create_dir_all(&dir)?;
    let body = r#"category: test
version: "1.0.0"
config:
  start: a
  nodes:
    a:
      node_type: gate
      next:
        type: conditional
        branches:
          - to: b
    b:
      node_type: gate
      next:
        type: conditional
        branches:
          - to: c
    c:
      node_type: return
"#;
    std::fs::write(
        dir.join("chain.yaml"),
        lillux::signature::sign_content(body, &fixture.publisher, "#", None),
    )?;
    Ok(())
}

async fn events_of(daemon: &DaemonHarness, thread: &str) -> Vec<(String, Value)> {
    daemon
        .thread_events(thread)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn count(events: &[(String, Value)], kind: &str) -> usize {
    events.iter().filter(|(event, _)| event == kind).count()
}

fn steps_started(events: &[(String, Value)], node: &str) -> usize {
    events
        .iter()
        .filter(|(event, payload)| {
            event == "graph_step_started"
                && payload.get("node").and_then(Value::as_str) == Some(node)
        })
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_run_carries_on_after_the_documented_stop_and_start() -> Result<()> {
    let (daemon, fixture) = DaemonHarness::start_fast_with(
        |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            register_workflow_bundles(state_path, fixture)?;
            plant_vault_key(state_path)
        },
        |command| {
            command.env("RYEOS_GRAPH_TEST_BLOCK_AFTER_CHECKPOINT", "b");
        },
    )
    .await?;
    let project = tempfile::tempdir()?;
    plant_chain_graph(project.path(), &fixture)?;
    wait_ready(&daemon, "before the launch").await?;

    // The launch waits for the run's end, so it runs on its own task and is
    // dropped when the node stops.
    let body = serde_json::to_vec(&json!({
        "item_ref": "graph:chain",
        "ref_bindings": {},
        "project_path": project.path(),
        "parameters": {},
        "execution_policy": {
            "schema_version": 2,
            "ownership": "daemon_owned",
            "recovery": "restart_recoverable",
            "response": "wait",
            "target": { "kind": "here" },
            "environment": {
                "kind": "project_overlay",
                "include_operator_vault": true,
                "name_policy": { "kind": "declared_required" }
            },
            "project": {
                "kind": "pinned",
                "source": { "kind": "capture_live", "scope": "full_project" },
                "realization": { "kind": "read_only" },
                "child_policy": { "kind": "inherit" }
            }
        }
    }))?;
    let headers = build_signed_headers_for_bytes(
        daemon.user_key.as_ref().context("user key")?,
        daemon.node_key.as_ref().context("node key")?,
        "POST",
        "/execute",
        &body,
    );
    let url = format!("http://{}/execute", daemon.bind);
    let launch = tokio::spawn(async move {
        let mut request = reqwest::Client::new()
            .post(url)
            .header("content-type", "application/json")
            .body(body);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        request.send().await
    });

    // The run is parked once the checkpoint whose next node is `b` is durable.
    let threads = daemon.state_path.join("threads");
    let deadline = Instant::now() + Duration::from_secs(90);
    let thread = loop {
        let found: Vec<String> = std::fs::read_dir(&threads)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.path().is_dir())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        if let [only] = found.as_slice() {
            let reader = CheckpointWriter::new(threads.join(only).join("checkpoints"));
            if let Ok(Some(payload)) = reader.load_latest()
                && payload.get("current_node").and_then(Value::as_str) == Some("b")
            {
                break only.clone();
            }
        }
        anyhow::ensure!(Instant::now() < deadline, "the run never reached `b`");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let before = events_of(&daemon, &thread).await;
    assert_eq!(count(&before, "thread_completed"), 0, "{before:?}");
    assert_eq!(steps_started(&before, "a"), 1, "{before:?}");

    let app_root = daemon.state_path.to_string_lossy().into_owned();
    let guard = StopOnDrop {
        app_root: daemon.state_path.clone(),
        home: daemon.user_space.path().to_path_buf(),
    };
    let stopped = ryeos(
        &daemon,
        &["stop", "--timeout-secs", "60", "--app-root", &app_root],
    )
    .await?;
    anyhow::ensure!(
        stopped.status.success(),
        "ryeos stop failed: {}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    launch.abort();
    anyhow::ensure!(
        !is_ready(&daemon).await?,
        "the node still reports running after the stop"
    );

    let bind = daemon.bind.to_string();
    let uds = daemon.uds_path.to_string_lossy().into_owned();
    let started = ryeos(
        &daemon,
        &[
            "start",
            "--app-root",
            &app_root,
            "--bind",
            &bind,
            "--uds-path",
            &uds,
        ],
    )
    .await?;
    anyhow::ensure!(
        started.status.success(),
        "ryeos start failed: {}",
        String::from_utf8_lossy(&started.stderr)
    );
    wait_ready(&daemon, "after the start").await?;

    let deadline = Instant::now() + Duration::from_secs(120);
    let after = loop {
        let events = events_of(&daemon, &thread).await;
        if count(&events, "thread_completed") > 0 {
            break events;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "the run never completed after the start: {events:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert!(
        after.starts_with(&before),
        "the record before the stop starts the record after it\nbefore: {before:?}\nafter: {after:?}"
    );
    assert_eq!(count(&after, "thread_started"), 1, "{after:?}");
    assert_eq!(
        steps_started(&after, "a"),
        1,
        "node `a` does not run again: {after:?}"
    );
    assert_eq!(count(&after, "thread_completed"), 1, "{after:?}");
    drop(guard);
    Ok(())
}
