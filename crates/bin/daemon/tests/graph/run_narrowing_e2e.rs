//! A three-step graph run whose owner's grant narrows mid-run, on a real
//! daemon whose node policy says `authority_change.run_on_grant_narrowing:
//! next_step`.
//!
//! The run's owner is a second key, granted the graph and its three steps'
//! tools. While step 1 runs (a tool that waits for a release file), the
//! operator narrows that grant so it no longer holds step 2's own tool. Step 1
//! finishes and commits; the run stops before step 2: the chain records
//! `run_stopped`, step 2 never starts and the run does not complete. The
//! operator then grants the tool again; the run resumes at step 2 (a
//! `run_resumed` on the chain), runs steps 2 and 3 once each and completes,
//! and step 1 is never run again.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::{Duration, Instant};

use base64::Engine as _;
use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture, register_workflow_bundles};
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

const GRAPH: &str = "graph:runstop_flow";
const STEP_ONE: &str = "ryeos.execute.tool.runstop/hold";
const STEP_TWO: &str = "ryeos.execute.tool.runstop/two";
const STEP_THREE: &str = "ryeos.execute.tool.runstop/three";

fn owner_scopes(with_step_two: bool) -> Vec<&'static str> {
    let mut scopes = vec![
        "ryeos.execute.graph.runstop_flow",
        STEP_ONE,
        STEP_THREE,
        "ryeos.read.project.live",
        "ryeos.write.project.live",
        // The graph runtime's environment exposes the operator vault.
        "ryeos.use.vault.operator",
    ];
    if with_step_two {
        scopes.push(STEP_TWO);
    }
    scopes
}

/// Plant ZEN_API_KEY in the sealed vault so the graph runtime launch
/// preflight passes, as the other graph fixtures do.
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

/// Rewrite the node's `authority_change` policy so a narrowed run waits
/// before its next step, signed by the node as init signs it.
fn plant_next_step_policy(state_path: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    let path = state_path.join(".ryeos/node/policies/authority_change.yaml");
    let raw = std::fs::read_to_string(&path)?;
    let mut document: Value =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))?;
    document["run_on_grant_narrowing"] = json!("next_step");
    std::fs::write(
        &path,
        lillux::signature::sign_content_at(
            &serde_yaml::to_string(&document)?,
            &fixture.node,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    Ok(())
}

fn plant_tool(
    project_dir: &Path,
    signer: &Ed25519SigningKey,
    name: &str,
    script: &str,
) -> anyhow::Result<()> {
    let tool_dir = project_dir.join(".ryeos/tools/runstop");
    std::fs::create_dir_all(&tool_dir)?;
    let body = format!(
        r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: runstop
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "run narrowing step {name}"

import json, os, sys, time
raw = sys.stdin.read()
params = json.loads(raw) if raw.strip() else {{}}
{script}
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(tool_dir.join(format!("{name}.py")), signed)?;
    Ok(())
}

/// Step 1 waits (bounded) for `release`, so the test narrows the grant while
/// it runs; steps 2 and 3 answer at once. `release` lies outside the project:
/// a step's parameters may not name a path inside it, and the tool runs in an
/// execution copy of the project, not the project directory itself.
fn plant_three_step_graph(
    project_dir: &Path,
    signer: &Ed25519SigningKey,
    release: &Path,
) -> anyhow::Result<()> {
    plant_tool(
        project_dir,
        signer,
        "hold",
        r#"release = params["release"]
deadline = time.time() + 90
while not os.path.exists(release) and time.time() < deadline:
    time.sleep(0.1)
print(json.dumps({"step": "one"}))"#,
    )?;
    plant_tool(
        project_dir,
        signer,
        "two",
        r#"print(json.dumps({"step": "two"}))"#,
    )?;
    plant_tool(
        project_dir,
        signer,
        "three",
        r#"print(json.dumps({"step": "three"}))"#,
    )?;
    let graphs_dir = project_dir.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs_dir)?;
    let body = format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - {STEP_ONE}
      - {STEP_TWO}
      - {STEP_THREE}
config:
  start: hold
  nodes:
    hold:
      action:
        item_id: "tool:runstop/hold"
        ref_bindings: {{}}
        params:
          release: {release:?}
      next:
        type: unconditional
        to: two
    two:
      action:
        item_id: "tool:runstop/two"
        ref_bindings: {{}}
        params: {{}}
      next:
        type: unconditional
        to: three
    three:
      action:
        item_id: "tool:runstop/three"
        ref_bindings: {{}}
        params: {{}}
      next:
        type: unconditional
        to: done
    done:
      node_type: return
"#,
        release = release.to_str().unwrap()
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(graphs_dir.join("runstop_flow.yaml"), signed)?;
    Ok(())
}

struct Owner {
    key: Ed25519SigningKey,
}

impl Owner {
    fn fingerprint(&self) -> String {
        lillux::signature::compute_fingerprint(&self.key.public_key())
    }

    /// The operator grants this key `scopes`, replacing any grant it held: a
    /// live grant act, which also wakes the daemon's recovery pass.
    async fn grant(&self, h: &DaemonHarness, scopes: &[&str]) {
        let path = h
            .state_path
            .join(".ryeos/node/auth/authorized_keys")
            .join(format!("{}.toml", self.fingerprint()));
        if path.exists() {
            std::fs::remove_file(&path).expect("remove the owner's old grant");
            // A grant records its creation to the second; the new one must
            // be a new generation.
            tokio::time::sleep(Duration::from_millis(1_100)).await;
        }
        let public_key =
            base64::engine::general_purpose::STANDARD.encode(self.key.public_key().raw_bytes());
        let (status, body) = h
            .post_execute(
                "service:identity/authorize-key",
                ".",
                json!({
                    "public_key": format!("ed25519:{public_key}"),
                    "label": "run owner",
                    "scopes": scopes,
                    "custody": "file",
                }),
            )
            .await
            .expect("post authorize-key");
        assert!(
            status.is_success(),
            "authorize the run owner: {status} {body:#}"
        );
    }

    /// `service:threads/cancel` for `thread_id`, as this key.
    async fn cancel(&self, h: &DaemonHarness, thread_id: &str) -> (reqwest::StatusCode, Value) {
        let body = json!({
            "item_ref": "service:threads/cancel",
            "ref_bindings": {},
            "project_path": null,
            "parameters": {"thread_id": thread_id},
            "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
                ryeos_app::execution_policy::ExecutionResponse::Wait,
            ),
        });
        let bytes = serde_json::to_vec(&body).expect("encode the cancel");
        let headers = common::build_signed_headers_for_bytes(
            &self.key,
            h.node_key.as_ref().expect("fast fixture node key"),
            "POST",
            "/execute",
            &bytes,
        );
        let mut request = reqwest::Client::new()
            .post(format!("http://{}/execute", h.bind))
            .header("content-type", "application/json")
            .body(bytes);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.send().await.expect("send the cancel");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// Launch `item_ref` in `project` as this key, in the background: the
    /// first segment's answer is not what the test judges.
    fn launch(&self, h: &DaemonHarness, project: &Path) -> tokio::task::JoinHandle<()> {
        let body = json!({
            "item_ref": GRAPH,
            "ref_bindings": {},
            "project_path": project.to_str().unwrap(),
            "parameters": {},
            "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
                ryeos_app::execution_policy::ExecutionResponse::Wait,
            ),
        });
        let bytes = serde_json::to_vec(&body).expect("encode the launch");
        let headers = common::build_signed_headers_for_bytes(
            &self.key,
            h.node_key.as_ref().expect("fast fixture node key"),
            "POST",
            "/execute",
            &bytes,
        );
        let url = format!("http://{}/execute", h.bind);
        tokio::spawn(async move {
            let mut request = reqwest::Client::new()
                .post(url)
                .header("content-type", "application/json")
                .body(bytes);
            for (name, value) in headers {
                request = request.header(name, value);
            }
            match request.send().await {
                Ok(response) => {
                    let status = response.status();
                    let body = response.text().await.unwrap_or_default();
                    eprintln!("owner launch answered {status}: {body}");
                }
                Err(error) => eprintln!("owner launch failed: {error}"),
            }
        })
    }
}

fn count(events: &[(String, String, Value)], event_type: &str) -> usize {
    events.iter().filter(|(_, ty, _)| ty == event_type).count()
}

/// Threads created for `tool`: a step's own thread exists while it runs, but
/// the walker writes `graph_step_started` only when it commits the step.
fn tool_threads(events: &[(String, String, Value)], tool: &str) -> usize {
    events
        .iter()
        .filter(|(_, ty, payload)| {
            ty == "thread_created" && payload.get("item_ref").and_then(Value::as_str) == Some(tool)
        })
        .count()
}

/// The graph run threads in `events`, in the order they were created.
fn graph_runs(events: &[(String, String, Value)]) -> Vec<String> {
    events
        .iter()
        .filter(|(_, ty, payload)| {
            ty == "thread_created"
                && payload.get("kind").and_then(Value::as_str) == Some("graph_run")
        })
        .map(|(thread, _, _)| thread.clone())
        .collect()
}

/// Events of `event_type` on `thread`.
fn count_on(events: &[(String, String, Value)], thread: &str, event_type: &str) -> usize {
    events
        .iter()
        .filter(|(id, ty, _)| id == thread && ty == event_type)
        .count()
}

fn step_started(events: &[(String, String, Value)], node: &str) -> usize {
    events
        .iter()
        .filter(|(_, ty, payload)| {
            ty == "graph_step_started" && payload.get("node").and_then(Value::as_str) == Some(node)
        })
        .count()
}

/// The diagnostics of every step thread a failed event names, so one failed
/// remote run is enough to see why a step's tool failed.
async fn failed_step_diagnostics(h: &DaemonHarness, events: &[(String, String, Value)]) -> String {
    const MARK: &str = "diagnostics of thread ";
    let mut ids: Vec<String> = Vec::new();
    for (_, _, payload) in events {
        let text = payload.to_string();
        let mut rest = text.as_str();
        while let Some(at) = rest.find(MARK) {
            rest = &rest[at + MARK.len()..];
            let id: String = rest
                .chars()
                .take_while(|c| c.is_ascii_hexdigit() || *c == '-' || *c == 'T')
                .collect();
            if !id.is_empty() && !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    let mut report = String::new();
    for id in ids {
        let answer = h
            .post_execute("service:threads/diagnostics", ".", json!({"thread_id": id}))
            .await
            .map(|(status, body)| format!("{status} {body:#}"))
            .unwrap_or_else(|error| format!("diagnostics failed: {error}"));
        report.push_str(&format!("== {id}\n{answer}\n"));
    }
    report
}

/// Poll every chain the operator can list until `done` holds.
async fn poll(
    h: &mut DaemonHarness,
    within: Duration,
    what: &str,
    done: impl Fn(&[(String, String, Value)]) -> bool,
) -> Vec<(String, String, Value)> {
    let deadline = Instant::now() + within;
    loop {
        let events = h.principal_events().await;
        if done(&events) {
            return events;
        }
        if Instant::now() >= deadline {
            let failed = failed_step_diagnostics(h, &events).await;
            let stderr = h.drain_stderr_nonblocking().await;
            panic!(
                "{what}: not seen in {within:?}\nevents={events:#?}\n--- failed steps ---\n{failed}\n--- daemon stderr ---\n{stderr}"
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A daemon with the workflow bundles, under `next_step` or the shipped
/// `at_once`.
async fn start_daemon(next_step: bool) -> (DaemonHarness, FastFixture) {
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            plant_vault_with_zen_key(state_path)?;
            if next_step {
                plant_next_step_policy(state_path, fixture)?;
            }
            Ok(())
        };
    DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "info,ryeosd=debug,ryeos_graph_runtime=debug".into()),
        );
    })
    .await
    .expect("start daemon with the workflow bundles")
}

/// The cancel capability stops a running run at once, whatever the setting,
/// and a caller without it is refused. A fresh run is launched here, held at
/// step 1, and cancelled.
async fn cancel_stops_at_once(
    h: &mut DaemonHarness,
    owner: &Owner,
    project: &Path,
    release: &Path,
) {
    let _ = std::fs::remove_file(release);
    let before = h.principal_events().await;
    let (runs_before, holds_before) = (
        graph_runs(&before),
        tool_threads(&before, "tool:runstop/hold"),
    );
    let launch = owner.launch(h, project);
    let running = poll(
        h,
        Duration::from_secs(60),
        "the run to cancel holds at step 1",
        |events| {
            graph_runs(events).len() > runs_before.len()
                && tool_threads(events, "tool:runstop/hold") > holds_before
        },
    )
    .await;
    // Events come chain by chain, not in launch order: the new run is the
    // graph run that was not there before.
    let run = graph_runs(&running)
        .into_iter()
        .find(|run| !runs_before.contains(run))
        .expect("the new run");

    let stranger = Owner {
        key: Ed25519SigningKey::from_seed(&[0x3c; 32]),
    };
    stranger
        .grant(h, &["ryeos.execute.service.threads/list"])
        .await;
    let (status, body) = stranger.cancel(h, &run).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body:#}");
    assert!(
        body.to_string()
            .contains("ryeos.execute.service.threads/cancel"),
        "the refusal names the cancel capability: {body:#}"
    );

    let (status, body) = h
        .post_execute("service:threads/cancel", ".", json!({"thread_id": run}))
        .await
        .expect("post the operator's cancel");
    assert!(status.is_success(), "cancel: {status} {body:#}");
    let cancelled = poll(h, Duration::from_secs(60), "the cancelled run", |events| {
        count_on(events, &run, "thread_cancelled") == 1
    })
    .await;
    launch.abort();
    // Step 1 was never released: the cancel did not wait for a step to end.
    assert!(!release.exists());
    assert_eq!(
        count_on(&cancelled, &run, "graph_completed"),
        0,
        "{cancelled:#?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn run_narrowing_a_three_step_run_stops_before_step_two_and_resumes_there() {
    let (mut h, fixture) = start_daemon(true).await;

    let project = tempfile::tempdir().expect("project tempdir");
    let gate = tempfile::tempdir().expect("release tempdir");
    let release = gate.path().join("release-step-one");
    plant_three_step_graph(project.path(), &fixture.publisher, &release)
        .expect("plant the three-step graph");

    let owner = Owner {
        key: Ed25519SigningKey::from_seed(&[0x3b; 32]),
    };
    owner.grant(&h, &owner_scopes(true)).await;
    let launch = owner.launch(&h, project.path());

    // Step 1 is running.
    poll(
        &mut h,
        Duration::from_secs(60),
        "step 1 started",
        |events| tool_threads(events, "tool:runstop/hold") == 1,
    )
    .await;

    // Narrow the owner's grant below step 2's own tool, then let step 1 end.
    owner.grant(&h, &owner_scopes(false)).await;
    std::fs::write(&release, b"go").expect("release step 1");

    // Step 1 finished; the run stopped before step 2.
    let stopped = poll(&mut h, Duration::from_secs(60), "run_stopped", |events| {
        count(events, "run_stopped") == 1
    })
    .await;
    let stop = stopped
        .iter()
        .find(|(_, ty, _)| ty == "run_stopped")
        .map(|(_, _, payload)| payload.clone())
        .unwrap();
    assert_eq!(stop["reason"], "owner_grant_narrowed", "{stop:#}");
    assert_eq!(stop["when"], "before_step", "{stop:#}");
    assert_eq!(stop["capability"], STEP_TWO, "{stop:#}");
    assert!(stop.get("seen_log_seq").is_some(), "{stop:#}");
    // It stays stopped: step 2 never starts while the grant lacks its tool.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let waiting = h.principal_events().await;
    assert_eq!(step_started(&waiting, "two"), 0, "{waiting:#?}");
    assert_eq!(
        tool_threads(&waiting, "tool:runstop/two"),
        0,
        "{waiting:#?}"
    );
    assert_eq!(count(&waiting, "graph_completed"), 0, "{waiting:#?}");
    // The stopped segment settles continued, never failed: the park's
    // successor is recorded unprepared and waits.
    assert_eq!(count(&waiting, "thread_failed"), 0, "{waiting:#?}");
    assert_eq!(count(&waiting, "thread_continued"), 1, "{waiting:#?}");
    assert_eq!(count(&waiting, "run_resumed"), 0, "{waiting:#?}");

    // Another grant act wakes a recovery pass: its reconcile leaves the
    // parked successor, which no prepared launch backs, to the resume sweep,
    // and step 2 still does not start.
    let bystander = Owner {
        key: Ed25519SigningKey::from_seed(&[0x3d; 32]),
    };
    bystander
        .grant(&h, &["ryeos.execute.service.threads/list"])
        .await;
    let deadline = Instant::now() + Duration::from_secs(60);
    while !h
        .stderr_so_far()
        .contains("parked run successor — leaving it to the resume sweep")
    {
        assert!(
            Instant::now() < deadline,
            "no recovery pass left the parked successor alone:\n{}",
            h.stderr_so_far()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let after_pass = h.principal_events().await;
    assert_eq!(
        tool_threads(&after_pass, "tool:runstop/two"),
        0,
        "{after_pass:#?}"
    );
    assert_eq!(count(&after_pass, "run_resumed"), 0, "{after_pass:#?}");

    // The tool is granted again: the run resumes at step 2 and completes.
    owner.grant(&h, &owner_scopes(true)).await;
    let finished = poll(
        &mut h,
        Duration::from_secs(150),
        "graph completed",
        |events| count(events, "graph_completed") >= 1,
    )
    .await;
    launch.abort();
    assert_eq!(count(&finished, "run_resumed"), 1, "{finished:#?}");
    assert_eq!(
        step_started(&finished, "hold"),
        1,
        "step 1 ran once: {finished:#?}"
    );
    assert_eq!(
        step_started(&finished, "two"),
        1,
        "step 2 ran once: {finished:#?}"
    );
    assert_eq!(
        step_started(&finished, "three"),
        1,
        "step 3 ran once: {finished:#?}"
    );

    // Under next_step too, the cancel capability stops a run at once.
    cancel_stops_at_once(&mut h, &owner, project.path(), &release).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn run_narrowing_under_at_once_stops_a_three_step_run_at_once() {
    let (mut h, fixture) = start_daemon(false).await;
    let project = tempfile::tempdir().expect("project tempdir");
    let gate = tempfile::tempdir().expect("release tempdir");
    let release = gate.path().join("release-step-one");
    plant_three_step_graph(project.path(), &fixture.publisher, &release)
        .expect("plant the three-step graph");
    let owner = Owner {
        key: Ed25519SigningKey::from_seed(&[0x3b; 32]),
    };
    owner.grant(&h, &owner_scopes(true)).await;
    let launch = owner.launch(&h, project.path());
    let running = poll(
        &mut h,
        Duration::from_secs(60),
        "step 1 started",
        |events| tool_threads(events, "tool:runstop/hold") == 1,
    )
    .await;
    let run = graph_runs(&running)[0].clone();

    // Narrowed while step 1 runs: under at_once the run stops now, with step
    // 1 still unreleased, and is cancelled.
    owner.grant(&h, &owner_scopes(false)).await;
    let stopped = poll(
        &mut h,
        Duration::from_secs(150),
        "the run stopped at once",
        |events| count_on(events, &run, "thread_cancelled") == 1,
    )
    .await;
    launch.abort();
    assert!(!release.exists());
    let stop = stopped
        .iter()
        .find(|(id, ty, _)| id == &run && ty == "run_stopped")
        .map(|(_, _, payload)| payload.clone())
        .unwrap_or_else(|| panic!("no run_stopped on {run}: {stopped:#?}"));
    assert_eq!(stop["reason"], "owner_grant_narrowed", "{stop:#}");
    assert_eq!(stop["when"], "now", "{stop:#}");
    assert_eq!(
        tool_threads(&stopped, "tool:runstop/two"),
        0,
        "{stopped:#?}"
    );
    assert_eq!(count(&stopped, "run_resumed"), 0, "{stopped:#?}");

    // Under at_once the cancel capability stops a run at once as well.
    owner.grant(&h, &owner_scopes(true)).await;
    cancel_stops_at_once(&mut h, &owner, project.path(), &release).await;
}
