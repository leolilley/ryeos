//! End-to-end **graph crash recovery** through the daemon's managed
//! native-resume path (V5.5 Blocker-2 closeout).
//!
//! `graph_native_resume_after_restart_e2e.rs` pins the load-bearing
//! checkpoint primitives in isolation. This file drives the WHOLE loop
//! at the OS level, exercising the exact seam the Blocker-2 fix added:
//!
//!   1. Launch a multi-step graph (`a` → `b` → `c`). The graph is a
//!      runtime-registry kind that declares `native_resume` and
//!      `supports_continuation: true`, so the managed launch captures a
//!      `ResumeContext` carrying `runtime_ref: graph` and allocates a
//!      per-thread checkpoint dir.
//!   2. A prod-inert test hook (`RYEOS_GRAPH_TEST_BLOCK_AFTER_CHECKPOINT`)
//!      parks the graph runtime AFTER it durably writes the checkpoint
//!      whose cursor is node `b` — i.e. node `a` is done, `b` is next.
//!   3. SIGKILL the daemon (it never observes the child exit, so the
//!      thread row stays `running`) and leave the exact orphan group alive.
//!   4. Respawn the daemon. Holding the single-daemon state lock, startup
//!      reconcile pins and hard-kills that exact prior group, compare-clears
//!      its attachment, classifies the row `NativeResume`, and routes it through
//!      `launch_existing_native_resume` → the managed envelope path. The
//!      resumed launch injects `RYEOS_RESUME=1`, so the park hook does NOT
//!      fire and the walker resumes from node `b` to completion.
//!
//! Asserted invariants (the heart of Blocker-2 + the Oracle refinements):
//!   - `thread_started` is emitted EXACTLY ONCE across both runs — the
//!     resumed runtime's `runtime.mark_running` callback hits the
//!     idempotent `running → running` no-op (no duplicate lifecycle
//!     event, `started_at` preserved).
//!   - node `a`'s `graph_step_started` appears EXACTLY ONCE — the resume
//!     started from the checkpoint cursor (`b`), it did NOT cold-restart
//!     and re-run `a`.
//!   - node `b` runs (post-resume step) and the thread reaches
//!     `thread_completed` — the resumed graph drove past the checkpoint
//!     to a clean terminal.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::fast_fixture::{FastFixture, register_workflow_bundles};
use common::{DaemonHarness, build_signed_headers_for_bytes};
use lillux::crypto::Ed25519SigningKey;
use ryeos_runtime::CheckpointWriter;
use serde_json::{Value, json};

/// Plant ZEN_API_KEY in the sealed vault so the graph runtime preflight
/// passes (mirrors `graph_spawn_smoke`).
fn plant_vault_with_zen_key(state_path: &Path) -> anyhow::Result<()> {
    use std::collections::HashMap;
    let pub_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault")
        .join("public_key.pem");
    let pub_key = lillux::vault::read_public_key(&pub_path)?;
    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    let secrets = HashMap::from([(
        "ZEN_API_KEY".to_string(),
        "test-zen-api-key-value".to_string(),
    )]);
    ryeos_app::vault::write_sealed_secrets(&store_path, &pub_key, &secrets)?;
    Ok(())
}

/// Plant a three-node gate chain: `a` → `b` → `c(return)`. Each gate
/// completion writes a checkpoint whose cursor is the NEXT node, so the
/// run produces an intermediate, resumable checkpoint at `b`. No action
/// nodes ⇒ no tool/LLM dependency, fully deterministic.
fn plant_chain_graph(project_dir: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let graphs_dir = project_dir.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs_dir)?;
    // A branch with no `when` is the default/fallback (always taken) —
    // the proven shape from the walker's gate fixtures.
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
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(graphs_dir.join("chain.yaml"), signed)?;
    Ok(())
}

/// Block until exactly one thread directory exists under
/// `<state>/threads/` and return its id (the daemon creates
/// `<state>/threads/<thread_id>/checkpoints` at launch, before the
/// runtime subprocess starts).
async fn await_thread_id(
    state_path: &Path,
    deadline: Instant,
    execute_request: &mut tokio::task::JoinHandle<Result<(u16, String), String>>,
) -> String {
    let threads_root = state_path.join("threads");
    loop {
        if let Ok(entries) = std::fs::read_dir(&threads_root) {
            let dirs: Vec<_> = entries
                .flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            if dirs.len() == 1 {
                return dirs.into_iter().next().unwrap();
            }
            assert!(
                dirs.len() <= 1,
                "expected at most one graph thread dir, found {dirs:?}"
            );
        }
        assert!(
            Instant::now() < deadline,
            "no graph thread dir appeared under {}",
            threads_root.display()
        );
        tokio::select! {
            result = &mut *execute_request => {
                panic!("execute request settled before graph admission: {result:?}");
            }
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

/// Block until the graph has durably written a checkpoint whose cursor is
/// `cursor` (proves node before `cursor` completed and the runtime is now
/// parked at the test hook).
async fn await_checkpoint_cursor(
    h: &DaemonHarness,
    thread_id: &str,
    checkpoints_dir: &Path,
    cursor: &str,
    deadline: Instant,
    execute_request: &mut tokio::task::JoinHandle<Result<(u16, String), String>>,
) {
    let reader = CheckpointWriter::new(checkpoints_dir.to_path_buf());
    loop {
        if let Ok(Some(payload)) = reader.load_latest()
            && payload.get("current_node").and_then(|v| v.as_str()) == Some(cursor)
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "checkpoint with cursor `{cursor}` never appeared at {}; events={:#?}",
            checkpoints_dir.display(),
            projection_events(h, thread_id).await,
        );
        tokio::select! {
            result = &mut *execute_request => {
                panic!("execute request settled before checkpoint `{cursor}`: {result:?}");
            }
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

/// Read the recorded process identity for `thread_id` from a stopped node's
/// Runtime store through the native test gate (recorded by the runtime's
/// `runtime.mark_running` callback, which is its first action — so it is
/// present by the time any checkpoint exists). The daemon must already have
/// exited; a live store is never reopened.
fn read_process_identity(
    state_path: &Path,
    thread_id: &str,
) -> ryeos_app::process::ExecutionProcessIdentity {
    let db_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("state/runtime.sqlite3");
    let identity: Option<String> =
        ryeos_app::test_support::read_existing_runtime(&db_path, |connection| {
            let mut statement = connection
                .prepare("SELECT process_identity FROM thread_runtime WHERE thread_id = ?1")?;
            let mut rows = statement.query([thread_id])?;
            Ok(match rows.next()? {
                Some(row) => row.get::<_, Option<String>>(0)?,
                None => None,
            })
        });
    let identity = identity.unwrap_or_else(|| {
        panic!(
            "process identity for {thread_id} never recorded in {}",
            db_path.display()
        )
    });
    serde_json::from_str(&identity)
        .unwrap_or_else(|e| panic!("decode recorded process identity for {thread_id}: {e}"))
}

/// Persisted events of `thread_id` through the daemon's replay service;
/// empty while the daemon does not know the thread or cannot answer.
async fn projection_events(h: &DaemonHarness, thread_id: &str) -> Vec<(String, Value)> {
    h.thread_events(thread_id)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn count_event(events: &[(String, Value)], event_type: &str) -> usize {
    events.iter().filter(|(ty, _)| ty == event_type).count()
}

fn count_step_started_for_node(events: &[(String, Value)], node: &str) -> usize {
    events
        .iter()
        .filter(|(ty, payload)| {
            ty == "graph_step_started" && payload.get("node").and_then(|v| v.as_str()) == Some(node)
        })
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn graph_resumes_from_checkpoint_after_daemon_crash() {
    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        plant_vault_with_zen_key(state_path)?;
        Ok(())
    };

    // The block node is the resume cursor: node `a` completes, the
    // checkpoint records `b` as next, then the runtime parks.
    let (mut h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env("RYEOS_GRAPH_TEST_BLOCK_AFTER_CHECKPOINT", "b");
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "info,ryeosd=debug,ryeos_graph_runtime=debug".into()),
        );
    })
    .await
    .expect("start daemon with the workflow bundles");

    let project = tempfile::tempdir().expect("project tempdir");
    plant_chain_graph(project.path(), &fixture.publisher).expect("plant chain graph");

    // Fire `/execute` as a detached background request: it will hang while
    // the graph is parked, and error out when we SIGKILL the daemon. We
    // build the signed request fully up-front (fresh timestamp/nonce) so no
    // signing key needs to cross the spawn boundary.
    let url = format!("http://{}/execute", h.bind);
    let body = json!({
        "item_ref": "graph:chain",
        "ref_bindings": {},
        "project_path": project.path().to_str().unwrap(),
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
    });
    let body_bytes = serde_json::to_vec(&body).expect("serialize body");
    let headers = build_signed_headers_for_bytes(
        h.user_key.as_ref().expect("user key"),
        h.node_key.as_ref().expect("node key"),
        "POST",
        "/execute",
        &body_bytes,
    );
    let mut exec_task = tokio::spawn(async move {
        let mut req = reqwest::Client::new()
            .post(url)
            .header("content-type", "application/json")
            .body(body_bytes);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let response = req.send().await.map_err(|error| error.to_string())?;
        let status = response.status().as_u16();
        let body = response.text().await.map_err(|error| error.to_string())?;
        Ok((status, body))
    });

    let setup_deadline = Instant::now() + Duration::from_secs(30);

    // 1. Discover the graph thread + wait for it to checkpoint at cursor `b`.
    let thread_id = await_thread_id(&h.state_path, setup_deadline, &mut exec_task).await;
    let checkpoints_dir = h
        .state_path
        .join("threads")
        .join(&thread_id)
        .join("checkpoints");
    await_checkpoint_cursor(
        &h,
        &thread_id,
        &checkpoints_dir,
        "b",
        setup_deadline,
        &mut exec_task,
    )
    .await;

    // Sanity: pre-crash, node `a` ran exactly once and the thread started once.
    let pre = projection_events(&h, &thread_id).await;
    assert_eq!(
        count_step_started_for_node(&pre, "a"),
        1,
        "pre-crash: node `a` should have started exactly once; events={pre:#?}"
    );
    assert_eq!(
        count_event(&pre, "thread_started"),
        1,
        "pre-crash: exactly one thread_started; events={pre:#?}"
    );

    // 2. SIGKILL only the daemon (leaving the row `running` and the exact
    //    attached group alive for restart-owned teardown), then read the
    //    process identity it recorded from the stopped Runtime store.
    h.kill_daemon().await.expect("kill daemon");
    exec_task.abort();
    let process_identity = read_process_identity(&h.state_path, &thread_id);
    assert!(
        ryeos_app::process::execution_group_alive(&process_identity),
        "restart recovery fixture requires the exact orphan group to remain pin-able"
    );

    // 3. Respawn: startup reconcile must terminate the exact orphan and
    // native-resume the crashed graph.
    h.respawn_with(|cmd| {
        // Crucially do NOT set the block hook on respawn — the resumed run
        // also carries RYEOS_RESUME=1 so the hook is inert, but leaving it
        // unset keeps the intent of the resume pass unambiguous.
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "info,ryeosd=debug,ryeos_graph_runtime=debug".into()),
        );
    })
    .await
    .expect("respawn daemon");

    // 4. Poll for terminal completion of the SAME thread.
    let resume_deadline = Instant::now() + Duration::from_secs(45);
    let final_events = loop {
        let events = projection_events(&h, &thread_id).await;
        if count_event(&events, "thread_completed") >= 1 {
            break events;
        }
        if Instant::now() >= resume_deadline {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!(
                "graph thread {thread_id} never reached thread_completed after resume.\n\
                 events={events:#?}\n--- daemon stderr ---\n{stderr}"
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    // ── Blocker-2 invariants ────────────────────────────────────────────

    // Idempotent running → running: the resumed runtime's mark_running must
    // NOT append a second thread_started.
    assert_eq!(
        count_event(&final_events, "thread_started"),
        1,
        "thread_started must be emitted exactly once across crash + resume \
         (idempotent running→running); events={final_events:#?}"
    );

    // Resumed from the checkpoint cursor, not a cold restart: node `a`
    // (completed pre-crash) must NOT run again.
    assert_eq!(
        count_step_started_for_node(&final_events, "a"),
        1,
        "node `a` must run exactly once — resume started at cursor `b`, not a \
         cold restart; events={final_events:#?}"
    );

    // Progressed past the checkpoint to completion.
    assert!(
        count_step_started_for_node(&final_events, "b") >= 1,
        "node `b` must run on the resumed pass; events={final_events:#?}"
    );
    assert!(
        count_event(&final_events, "thread_completed") >= 1,
        "thread must reach thread_completed after resume; events={final_events:#?}"
    );
}

/// Rewrite the fixture's signed native-capacity policy to a 300 s window with
/// the minimum 60 s cleanup occupancy and drain margin, so the planned
/// rollover begins 180 s after the daemon starts.
fn plant_planned_rollover_window(
    state_path: &Path,
    node: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let path = state_path.join(".ryeos/node/policies/native_capacity.yaml");
    let raw = std::fs::read_to_string(&path)?;
    let body = lillux::signature::strip_signature_lines(&raw);
    let mut policy: serde_yaml::Value = serde_yaml::from_str(&body)?;
    let incarnation = policy["incarnation"]
        .as_mapping_mut()
        .ok_or_else(|| anyhow::anyhow!("incarnation envelope"))?;
    incarnation.insert("maximum_occupancy_ms".into(), 300_000u64.into());
    incarnation.insert("cleanup_occupancy_ms".into(), 60_000u64.into());
    incarnation.insert("rollover_drain_margin_ms".into(), 60_000u64.into());
    let body = serde_yaml::to_string(&policy)?;
    let signed = lillux::signature::sign_content_at(
        &body,
        node,
        "#",
        None,
        common::fast_fixture::FAST_FIXTURE_TIME,
    );
    std::fs::write(&path, signed)?;
    Ok(())
}

/// An orderly end of the daemon (planned rollover: exit 75; orderly stop:
/// exit 0) while a graph is parked mid-run must leave restart uninhibited and
/// let the next start resume the same thread from its checkpoint without
/// re-running a completed node.
async fn run_graph_midflight_stop(rollover: bool) {
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            plant_vault_with_zen_key(state_path)?;
            if rollover {
                plant_planned_rollover_window(state_path, &fixture.node)?;
            }
            Ok(())
        };
    let (mut h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env("RYEOS_GRAPH_TEST_BLOCK_AFTER_CHECKPOINT", "b");
        cmd.env("RUST_LOG", "info,ryeosd=debug,ryeos_graph_runtime=debug");
    })
    .await
    .expect("start daemon with the workflow bundles");
    let daemon_started = Instant::now();

    let project = tempfile::tempdir().expect("project tempdir");
    plant_chain_graph(project.path(), &fixture.publisher).expect("plant chain graph");

    let url = format!("http://{}/execute", h.bind);
    let body = json!({
        "item_ref": "graph:chain",
        "ref_bindings": {},
        "project_path": project.path().to_str().unwrap(),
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
    });
    let body_bytes = serde_json::to_vec(&body).expect("serialize body");
    let headers = build_signed_headers_for_bytes(
        h.user_key.as_ref().expect("user key"),
        h.node_key.as_ref().expect("node key"),
        "POST",
        "/execute",
        &body_bytes,
    );
    let mut exec_task = tokio::spawn(async move {
        let mut req = reqwest::Client::new()
            .post(url)
            .header("content-type", "application/json")
            .body(body_bytes);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let response = req.send().await.map_err(|error| error.to_string())?;
        let status = response.status().as_u16();
        let body = response.text().await.map_err(|error| error.to_string())?;
        Ok((status, body))
    });

    let setup_deadline = Instant::now() + Duration::from_secs(60);
    let thread_id = await_thread_id(&h.state_path, setup_deadline, &mut exec_task).await;
    let checkpoints_dir = h
        .state_path
        .join("threads")
        .join(&thread_id)
        .join("checkpoints");
    await_checkpoint_cursor(
        &h,
        &thread_id,
        &checkpoints_dir,
        "b",
        setup_deadline,
        &mut exec_task,
    )
    .await;

    if rollover {
        // The window opens when the daemon starts and the rollover begins 180 s
        // later, so the bound is measured from the window start, not from the
        // moment this wait begins.
        let rollover_deadline = daemon_started + Duration::from_secs(180 + 240);
        let remaining = rollover_deadline.saturating_duration_since(Instant::now());
        let waited = tokio::time::timeout(remaining, h.child.wait()).await;
        let status = match waited {
            Ok(status) => status.expect("wait for daemon exit"),
            Err(_) => panic!(
                "the service window did not end within its bound\n--- daemon stderr tail (last 200 lines) ---\n{}",
                h.stderr_tail(200)
            ),
        };
        assert_eq!(
            status.code(),
            Some(75),
            "a planned rollover with a graph in flight exits 75: {status:?}\n--- daemon stderr tail (last 200 lines) ---\n{}",
            h.stderr_tail(200)
        );
    } else {
        h.stop_gracefully()
            .await
            .expect("orderly stop with a graph in flight exits 0");
    }
    exec_task.abort();
    let stderr = h.stderr_so_far();
    assert!(
        !stderr.contains("runtime requested exact same-thread recovery"),
        "shutdown must not launch a same-thread recovery successor\n--- daemon stderr ---\n{stderr}"
    );
    assert!(
        !stderr.contains("native custody remains held"),
        "an orderly stop must not end in held custody\n--- daemon stderr ---\n{stderr}"
    );
    assert!(
        ryeos_node::lifecycle_marker::read_restart_inhibition(&h.state_path)
            .expect("read restart inhibition")
            .is_none(),
        "an orderly end must not inhibit restart"
    );

    h.respawn_with(|cmd| {
        cmd.env("RUST_LOG", "info,ryeosd=debug,ryeos_graph_runtime=debug");
    })
    .await
    .expect("restart after the orderly end");
    let resume_deadline = Instant::now() + Duration::from_secs(60);
    let final_events = loop {
        let events = projection_events(&h, &thread_id).await;
        if count_event(&events, "thread_completed") >= 1 {
            break events;
        }
        if Instant::now() >= resume_deadline {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!(
                "graph thread {thread_id} never reached thread_completed after resume.\n\
                 events={events:#?}\n--- daemon stderr ---\n{stderr}"
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(
        count_event(&final_events, "thread_started"),
        1,
        "resume must not duplicate thread_started; events={final_events:#?}"
    );
    assert_eq!(
        count_step_started_for_node(&final_events, "a"),
        1,
        "node `a` must not run again after resume; events={final_events:#?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn graph_planned_rollover_midflight_exits_75_and_resumes() {
    run_graph_midflight_stop(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn graph_orderly_stop_midflight_exits_0_and_resumes() {
    run_graph_midflight_stop(false).await;
}

/// A two-action graph whose state grows by one variable per step: `a` records
/// `first`, `b` records `second`, then `c` returns. The checkpoint after each
/// action holds the state the run would resume from.
fn plant_growing_state_graph(project_dir: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let tool_dir = project_dir.join(".ryeos/tools/echo");
    std::fs::create_dir_all(&tool_dir)?;
    let tool = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: echo
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "echo input as json"

import json, sys
raw = sys.stdin.read()
params = json.loads(raw) if raw.strip() else {}
print(json.dumps({"msg": params.get("msg", "default")}))
"#;
    std::fs::write(
        tool_dir.join("echo.py"),
        lillux::signature::sign_content(tool, signer, "#", None),
    )?;
    let graphs_dir = project_dir.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs_dir)?;
    let body = r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.tool.echo/echo
config:
  start: a
  nodes:
    a:
      action:
        item_id: "tool:echo/echo"
        ref_bindings: {}
        params: {msg: "one"}
      assign: {first: "${result.msg}"}
      next: {type: unconditional, to: b}
    b:
      action:
        item_id: "tool:echo/echo"
        ref_bindings: {}
        params: {msg: "two"}
      assign: {second: "${result.msg}"}
      next: {type: unconditional, to: c}
    c:
      node_type: return
"#;
    std::fs::write(
        graphs_dir.join("growing.yaml"),
        lillux::signature::sign_content(body, signer, "#", None),
    )?;
    Ok(())
}

/// Run a core tool, which is not a graph, to its end; returns its thread id.
async fn run_non_graph_thread(h: &DaemonHarness) -> String {
    let (status, body) = h
        .post_json(
            "/execute/launch",
            json!({
                "item_ref": "tool:ryeos/core/identity/public_key",
                "launch_id": "L-0123456789abcdef0123456789abc133",
                "ref_bindings": {},
                "project_path": null,
                "parameters": {},
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
                    ryeos_app::execution_policy::ExecutionResponse::Accepted,
                ),
            }),
        )
        .await
        .expect("launch a non-graph thread");
    assert_eq!(status.as_u16(), 202, "{body:#}");
    let thread_id = body["thread_id"]
        .as_str()
        .expect("the launch names its thread")
        .to_owned();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let thread = h.get_thread(&thread_id).await.expect("read the thread");
        let done = thread
            .as_ref()
            .and_then(|thread| thread["thread"]["status"].as_str())
            .is_some_and(|status| {
                matches!(status, "completed" | "failed" | "cancelled" | "killed")
            });
        if done {
            return thread_id;
        }
        assert!(
            Instant::now() < deadline,
            "the non-graph thread never ended"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `service:threads/graph-state` for a graph thread, with an optional step.
async fn graph_state(
    h: &DaemonHarness,
    thread_id: &str,
    step: Option<u32>,
) -> (reqwest::StatusCode, Value) {
    let mut params = json!({"thread_id": thread_id});
    if let Some(step) = step {
        params["step"] = json!(step);
    }
    h.post_execute("service:threads/graph-state", ".", params)
        .await
        .expect("post graph-state")
}

/// A graph's state is readable at each step while it runs and after it
/// finishes: the state at the first step is not the state at the last, a step
/// the graph never had is refused typed, and a read of a thread that is not a
/// graph says it recorded none.
#[tokio::test(flavor = "multi_thread")]
async fn graph_state_reads_at_each_step_while_running_and_after_it_finishes() {
    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        plant_vault_with_zen_key(state_path)
    };
    let (mut h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env("RYEOS_GRAPH_TEST_BLOCK_AFTER_CHECKPOINT", "b");
        cmd.env("RUST_LOG", "info,ryeosd=debug,ryeos_graph_runtime=debug");
    })
    .await
    .expect("start daemon with the workflow bundles");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_growing_state_graph(project.path(), &fixture.publisher).expect("plant graph");

    let body = json!({
        "item_ref": "graph:growing",
        "ref_bindings": {},
        "project_path": project.path().to_str().unwrap(),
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
    });
    let url = format!("http://{}/execute", h.bind);
    let body_bytes = serde_json::to_vec(&body).expect("serialize body");
    let headers = build_signed_headers_for_bytes(
        h.user_key.as_ref().expect("user key"),
        h.node_key.as_ref().expect("node key"),
        "POST",
        "/execute",
        &body_bytes,
    );
    let mut exec_task = tokio::spawn(async move {
        let mut req = reqwest::Client::new()
            .post(url)
            .header("content-type", "application/json")
            .body(body_bytes);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let response = req.send().await.map_err(|error| error.to_string())?;
        let status = response.status().as_u16();
        let body = response.text().await.map_err(|error| error.to_string())?;
        Ok((status, body))
    });

    let setup_deadline = Instant::now() + Duration::from_secs(60);
    let thread_id = await_thread_id(&h.state_path, setup_deadline, &mut exec_task).await;
    let checkpoints_dir = h
        .state_path
        .join("threads")
        .join(&thread_id)
        .join("checkpoints");
    await_checkpoint_cursor(
        &h,
        &thread_id,
        &checkpoints_dir,
        "b",
        setup_deadline,
        &mut exec_task,
    )
    .await;

    // While the graph is parked mid-run: step 0 is `a`'s state, and it is
    // the latest recorded step.
    let read_deadline = Instant::now() + Duration::from_secs(30);
    let running = loop {
        let (status, answer) = graph_state(&h, &thread_id, None).await;
        if status.is_success() {
            break answer;
        }
        assert!(
            Instant::now() < read_deadline,
            "no graph state while running: {status} {answer:#}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let running = running.get("result").cloned().unwrap_or(running);
    assert_eq!(running["step"], 0, "{running:#}");
    assert_eq!(running["next_node"], "b", "{running:#}");
    assert_eq!(running["state"]["first"], "one", "{running:#}");
    assert!(running["state"].get("second").is_none(), "{running:#}");

    // A step the graph has not reached is refused typed, and is not the
    // answer for a thread that recorded nothing.
    let (status, refused) = graph_state(&h, &thread_id, Some(7)).await;
    assert_eq!(status.as_u16(), 404, "{refused:#}");
    assert!(
        refused.to_string().contains("graph_step_not_found"),
        "{refused:#}"
    );

    h.stop_gracefully().await.expect("orderly stop");
    exec_task.abort();
    h.respawn_with(|cmd| {
        cmd.env("RUST_LOG", "info,ryeosd=debug,ryeos_graph_runtime=debug");
    })
    .await
    .expect("restart after the orderly end");
    let resume_deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let events = projection_events(&h, &thread_id).await;
        if count_event(&events, "thread_completed") >= 1 {
            break;
        }
        assert!(
            Instant::now() < resume_deadline,
            "graph thread never completed after resume; events={events:#?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // After it finished: the last recorded step holds both variables, the
    // first still holds one, and the two differ.
    let (_, last) = graph_state(&h, &thread_id, None).await;
    let last = last.get("result").cloned().unwrap_or(last);
    let (_, first) = graph_state(&h, &thread_id, Some(0)).await;
    let first = first.get("result").cloned().unwrap_or(first);
    assert_eq!(last["step"], 1, "{last:#}");
    assert_eq!(last["state"]["second"], "two", "{last:#}");
    assert_eq!(last["state"]["first"], "one", "{last:#}");
    assert_eq!(first["step"], 0, "{first:#}");
    assert!(first["state"].get("second").is_none(), "{first:#}");
    assert_ne!(first["state"], last["state"]);

    // A thread that is not a graph run recorded no state at all, and the
    // answer says so typed, apart from a step a graph never reached.
    let service_thread = run_non_graph_thread(&h).await;
    let (status, unrecorded) = graph_state(&h, &service_thread, None).await;
    assert_eq!(status.as_u16(), 404, "{unrecorded:#}");
    assert!(
        unrecorded.to_string().contains("graph_state_not_recorded"),
        "{unrecorded:#}"
    );
    assert!(
        !unrecorded.to_string().contains("graph_step_not_found"),
        "{unrecorded:#}"
    );
}
