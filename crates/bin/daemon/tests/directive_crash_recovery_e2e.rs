//! OS-level recovery acceptance for the directive model/tool event braid.
//!
//! Each test parks the first directive process immediately after one durable
//! boundary, kills the daemon, and lets startup reconciliation native-resume
//! the same thread. The only recovery authorities under test are the existing
//! provider record, directive events, runtime-action intent, and child thread.

#![cfg(all(unix, feature = "crash-qualification-test-support"))]

use ryeosd::test_support as common;

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::mock_provider::{MockProvider, MockResponse, MockToolCallSpec};
use common::runtime_phase_cut::RuntimePhaseCutGate;
use common::{DaemonHarness, build_signed_headers_for_bytes};
use lillux::crypto::SigningKey;
use rusqlite::OptionalExtension as _;
use serde_json::{Value, json};

#[path = "common/stub_rig.rs"]
mod stub_rig;

const DIRECTIVE_REF: &str = "directive:test/recovery";
const TOOL_NAME: &str = "marker_marker";
const DIRECTIVE_RETURN_NAME: &str = "directive_return";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrashCut {
    ProviderEffectSettled,
    ProviderRetrySettled,
    ToolProposalRecorded,
    ChildBorn,
    ToolSettled,
    ToolObservationRecorded,
    FinalCognitionRecorded,
    DirectiveReturnRecorded,
    ToolLimitRefusalStartRecorded,
}

impl CrashCut {
    const fn runtime_block_stage(self) -> Option<&'static str> {
        match self {
            Self::ProviderEffectSettled => Some("provider_effect_settled"),
            Self::ProviderRetrySettled => Some("provider_retry_settled"),
            Self::ToolProposalRecorded => Some("tool_proposal_recorded"),
            Self::ChildBorn => None,
            Self::ToolSettled => Some("tool_settled"),
            Self::ToolObservationRecorded => Some("tool_observation_recorded"),
            Self::FinalCognitionRecorded => Some("final_cognition_recorded"),
            Self::DirectiveReturnRecorded => Some("directive_return_recorded"),
            Self::ToolLimitRefusalStartRecorded => Some("tool_limit_refusal_start_recorded"),
        }
    }
}

fn plant_recorded_mock_provider(
    root: &Path,
    mock_base_url: &str,
    signer: &SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime/model-providers");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"family: chat_completions
transport:
  kind: remote_http
  base_url: "{mock_base_url}"
body_template:
  model: "{{model}}"
  messages: "{{messages}}"
  tools: "{{tools}}"
  stream: "{{stream}}"
auth: {{}}
headers: {{}}
schemas:
  streaming:
    mode: delta_merge
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
pricing:
  explicitly_free: true
  input_per_million: "0"
  output_per_million: "0"
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("mock.yaml"), signed)?;
    Ok(())
}

fn register_recorded_mock_provider_bundle(
    state_path: &Path,
    mock_base_url: &str,
    fixture: &FastFixture,
) -> anyhow::Result<()> {
    register_config_fixture_bundle(
        state_path,
        "fixture-directive-recovery-model-config",
        fixture,
        |bundle_root| plant_recorded_mock_provider(bundle_root, mock_base_url, &fixture.publisher),
    )
}

fn plant_model_routing(root: &Path, signer: &SigningKey) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let body = r#"tiers:
  general:
    provider: mock
    model: mock-model
    context_window: 200000
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join("model_routing.yaml"), signed)?;
    Ok(())
}

fn plant_retry_execution_policy(
    root: &Path,
    signer: &SigningKey,
    backoff_base_ms: u64,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"category: "ryeos-runtime"
retries: 2
retry_status_codes: [503]
never_retry: []
backoff_base_ms: {backoff_base_ms}
timeout_seconds: 300
max_provider_output_tokens_per_turn: 32768
max_stream_output_bytes_per_turn: 131072
max_provider_stream_frame_bytes: 1048576
accounting:
  failure_policy: auto
  budget_mode: settled
tool_preload: false
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("execution.yaml"), signed)?;
    Ok(())
}

fn plant_recovery_directive(
    root: &Path,
    signer: &SigningKey,
    tool_call_limit: u32,
    declares_outputs: bool,
) -> anyhow::Result<()> {
    let path = root.join(".ryeos/directives/test/recovery.md");
    std::fs::create_dir_all(path.parent().expect("directive parent"))?;
    let outputs = if declares_outputs {
        "outputs:\n  - name: answer\n    type: string\n"
    } else {
        ""
    };
    let body = format!(
        r#"---
name: recovery
category: "test"
description: "Recorded directive crash-recovery fixture"
effects: recorded
inputs:
  - name: name
    type: string
    required: true
model:
  tier: general
context:
  before:
    - "knowledge:recovery/before"
  after:
    - "knowledge:recovery/after"
requires:
  capabilities:
    declared:
      - "ryeos.execute.tool.*"
limits:
  turns: 4
  tool_calls: {tool_call_limit}
{outputs}return_nudge: false
---
Call the marker tool exactly once, then report completion.
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "<!--", Some("-->"));
    std::fs::write(path, signed)?;
    plant_knowledge_item(root, "recovery/before", RECOVERY_BEFORE_TEXT, signer)?;
    plant_knowledge_item(root, "recovery/after", RECOVERY_AFTER_TEXT, signer)
}

const RECOVERY_BEFORE_TEXT: &str = "RECOVERY-BEFORE: keep the marker tool to one call.";
const RECOVERY_AFTER_TEXT: &str = "RECOVERY-AFTER: report completion plainly.";

/// Plant a knowledge item at `<root>/.ryeos/knowledge/<rel>.md`.
fn plant_knowledge_item(
    root: &Path,
    rel: &str,
    body: &str,
    signer: &SigningKey,
) -> anyhow::Result<()> {
    let path = root.join(format!(".ryeos/knowledge/{rel}.md"));
    std::fs::create_dir_all(path.parent().expect("knowledge parent"))?;
    let stem = Path::new(rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(rel);
    let category = Path::new(rel)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("");
    let content = format!("```yaml\nname: {stem}\ncategory: \"{category}\"\n```\n\n{body}\n");
    let signed = lillux::signature::sign_content(&content, signer, "<!--", Some("-->"));
    std::fs::write(path, signed)?;
    Ok(())
}

fn plant_marker_tool(
    root: &Path,
    marker_path: &Path,
    sleep_after_marker: Duration,
    signer: &SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/tools/marker");
    std::fs::create_dir_all(&dir)?;
    let marker_literal = serde_json::to_string(
        marker_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("marker path is not UTF-8"))?,
    )?;
    let body = format!(
        r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "marker"
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "Crash-recovery execution marker"

import json
import os
import time

MARKER = {marker_literal}
with open(MARKER, "a", encoding="utf-8") as marker:
    marker.write("executed\n")
    marker.flush()
    os.fsync(marker.fileno())
time.sleep({sleep_seconds})
print(json.dumps({{"executed": True}}))
"#,
        sleep_seconds = sleep_after_marker.as_secs_f64(),
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("marker.py"), signed)?;
    Ok(())
}

/// Persisted events of `thread_id` through the daemon's replay service. The
/// daemon must be answering; a refusal or an unknown thread is an error.
async fn projection_events(
    harness: &DaemonHarness,
    thread_id: &str,
) -> anyhow::Result<Vec<(String, Value)>> {
    harness.existing_thread_events(thread_id).await
}

/// The chain root thread of `item_ref`, through `service:threads/list`. A
/// continuation successor shares the item ref but is not a chain root.
async fn root_thread_id_of(
    harness: &DaemonHarness,
    item_ref: &str,
) -> anyhow::Result<Option<String>> {
    Ok(harness
        .list_threads(500)
        .await?
        .into_iter()
        .find(|thread| thread.item_ref == item_ref && thread.thread_id == thread.chain_root_id)
        .map(|thread| thread.thread_id))
}

/// Status of `thread_id` through `service:threads/get`; `None` while the
/// daemon does not know the thread.
async fn thread_status(harness: &DaemonHarness, thread_id: &str) -> anyhow::Result<Option<String>> {
    let Some(detail) = harness.get_thread(thread_id).await? else {
        return Ok(None);
    };
    Ok(Some(
        detail
            .pointer("/thread/status")
            .and_then(Value::as_str)
            .with_context(|| format!("threads/get returned no status: {detail}"))?
            .to_owned(),
    ))
}

/// Everything a reader can see when the root row never appears: every thread
/// the daemon lists.
async fn describe_listed_threads(harness: &DaemonHarness) -> String {
    match harness.list_threads(500).await {
        Ok(threads) => threads
            .iter()
            .map(|thread| format!("{} {} {}", thread.thread_id, thread.item_ref, thread.status))
            .collect::<Vec<_>>()
            .join("\n"),
        Err(error) => format!("threads/list failed: {error:#}"),
    }
}

/// Runtime-action intents of one chain from the stopped node's Runtime store
/// through the native test gate. The daemon must already have exited.
fn runtime_action_intents(state_path: &Path, chain_root_id: &str) -> Vec<(String, String)> {
    let db_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("state/runtime.sqlite3");
    let rows = ryeos_app::test_support::read_existing_runtime(&db_path, |connection| {
        let mut statement = connection.prepare(
            "SELECT chain_root_id, operation_id, child_thread_id FROM runtime_action_intent \
             ORDER BY created_at_ms ASC",
        )?;
        Ok(statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?)
    });
    rows.into_iter()
        .filter_map(|(retained_chain, operation_id, child_thread_id)| {
            (retained_chain == chain_root_id).then_some((operation_id, child_thread_id))
        })
        .collect()
}

fn accounting_db_path(state_path: &Path) -> std::path::PathBuf {
    state_path
        .join(ryeos_engine::AI_DIR)
        .join("state")
        .join(ryeos_app::accounting_db::ACCOUNTING_DB_FILENAME)
}

/// The first retry advancement recorded for `thread_id`, from the stopped
/// node's accounting ledger through the native test gate.
fn provider_retry_advance(
    state_path: &Path,
    thread_id: &str,
) -> Option<ryeos_accounting::ProviderRetryAdvance> {
    let raw: Option<String> = ryeos_app::test_support::read_existing_accounting(
        &accounting_db_path(state_path),
        |connection| {
            Ok(connection
                .query_row(
                    "SELECT operation.response_json
                       FROM accounting_operation AS operation
                       JOIN provider_attempt_reservation AS attempt
                         ON attempt.attempt_id=operation.attempt_id
                      WHERE attempt.thread_id=?1 AND operation.operation_kind='retry_advance'
                      ORDER BY attempt.turn, attempt.attempt_number
                      LIMIT 1",
                    rusqlite::params![thread_id],
                    |row| row.get(0),
                )
                .optional()?)
        },
    );
    raw.map(|raw| serde_json::from_str(&raw).expect("decode the recorded retry advancement"))
}

/// Provider attempts of `thread_id` from the stopped node's accounting
/// ledger through the native test gate.
fn provider_attempts(state_path: &Path, thread_id: &str) -> Vec<(u32, u32, String)> {
    ryeos_app::test_support::read_existing_accounting(
        &accounting_db_path(state_path),
        |connection| {
            let mut statement = connection.prepare(
                "SELECT turn, attempt_number, state
               FROM provider_attempt_reservation
              WHERE thread_id=?1
              ORDER BY turn, attempt_number",
            )?;
            Ok(statement
                .query_map(rusqlite::params![thread_id], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?
                .collect::<Result<Vec<_>, _>>()?)
        },
    )
}

fn event_count(events: &[(String, Value)], event_type: &str) -> usize {
    events.iter().filter(|(kind, _)| kind == event_type).count()
}

fn transcript_cognition_out_count(events: &[(String, Value)]) -> usize {
    events
        .iter()
        .filter(|(kind, payload)| {
            kind == "cognition_out"
                && payload
                    .get("parts")
                    .and_then(Value::as_array)
                    .is_some_and(|parts| !parts.is_empty())
        })
        .count()
}

fn marker_execution_count(marker_path: &Path) -> usize {
    std::fs::read_to_string(marker_path)
        .map(|body| body.lines().filter(|line| *line == "executed").count())
        .unwrap_or(0)
}

async fn start_execute_request(
    harness: &DaemonHarness,
    project_path: &Path,
) -> tokio::task::JoinHandle<Result<(u16, String), String>> {
    start_execute_request_for(harness, DIRECTIVE_REF, project_path).await
}

/// Start a restart-recoverable execute of the directive `item_ref` in the
/// background.
async fn start_execute_request_for(
    harness: &DaemonHarness,
    item_ref: &str,
    project_path: &Path,
) -> tokio::task::JoinHandle<Result<(u16, String), String>> {
    let url = format!("http://{}/execute", harness.bind);
    let body = json!({
        "item_ref": item_ref,
        "ref_bindings": {"model": item_ref},
        "project_path": project_path.to_str().expect("UTF-8 project path"),
        "parameters": {"name": "recovery"},
        "execution_policy": {
            "schema_version": 2,
            "ownership": "daemon_owned",
            "recovery": "restart_recoverable",
            "response": "wait",
            "target": {"kind": "here"},
            "environment": {
                "kind": "project_overlay",
                "include_operator_vault": true,
                "name_policy": {"kind": "declared_required"}
            },
            "project": {
                "kind": "pinned",
                "source": {"kind": "capture_live", "scope": "full_project"},
                "realization": {"kind": "read_only"},
                "child_policy": {"kind": "inherit"}
            }
        }
    });
    let body_bytes = serde_json::to_vec(&body).expect("serialize execute request");
    let headers = build_signed_headers_for_bytes(
        harness.user_key.as_ref().expect("operator key"),
        harness.node_key.as_ref().expect("node key"),
        "POST",
        "/execute",
        &body_bytes,
    );
    tokio::spawn(async move {
        let mut request = reqwest::Client::new()
            .post(url)
            .header("content-type", "application/json")
            .body(body_bytes);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(|error| error.to_string())?;
        let status = response.status().as_u16();
        let body = response.text().await.map_err(|error| error.to_string())?;
        Ok((status, body))
    })
}

async fn await_root_thread(
    harness: &mut DaemonHarness,
    request: &mut tokio::task::JoinHandle<Result<(u16, String), String>>,
) -> String {
    await_root_thread_of(harness, DIRECTIVE_REF, request).await
}

async fn await_root_thread_of(
    harness: &mut DaemonHarness,
    item_ref: &str,
    request: &mut tokio::task::JoinHandle<Result<(u16, String), String>>,
) -> String {
    // The first execute on a cold node builds the request engine, verifies
    // the bundle set and runs the directive's augmentation subprocess, which
    // a slow debug host can stretch well past half a minute.
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut last_read_error = None;
    loop {
        match root_thread_id_of(harness, item_ref).await {
            Ok(Some(thread_id)) => return thread_id,
            Ok(None) => {}
            Err(error) => last_read_error = Some(format!("{error:#}")),
        }
        if Instant::now() >= deadline {
            let stderr = harness.drain_stderr_nonblocking().await;
            let pending = !request.is_finished();
            let rows = describe_listed_threads(harness).await;
            panic!(
                "directive root thread did not appear within 120 s (execute request still pending: {pending}; last read error: {last_read_error:?})\n{rows}\n--- daemon stderr ---\n{stderr}"
            );
        }
        tokio::select! {
            result = &mut *request => {
                let stderr = harness.drain_stderr_nonblocking().await;
                panic!("execute request settled before root admission: {result:?}\n--- daemon stderr ---\n{stderr}");
            },
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

async fn await_child_born_marker(
    harness: &mut DaemonHarness,
    marker_path: &Path,
    request: &mut tokio::task::JoinHandle<Result<(u16, String), String>>,
) {
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if marker_execution_count(marker_path) == 1 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "directive child did not durably write its execution marker"
        );
        tokio::select! {
            result = &mut *request => {
                let stderr = harness.drain_stderr_nonblocking().await;
                let daemon_status = harness.child.try_wait();
                panic!(
                    "execute request settled before the parked marker child: {result:?}; \
                     daemon_status={daemon_status:?}; marker_count={}\n\
                     --- daemon stderr ---\n{stderr}",
                    marker_execution_count(marker_path),
                );
            },
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

async fn await_completed(harness: &mut DaemonHarness, thread_id: &str) {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut last_read_error = None;
    loop {
        match thread_status(harness, thread_id).await {
            Ok(Some(status)) if status == "completed" => return,
            Ok(Some(status))
                if matches!(
                    status.as_str(),
                    "failed" | "cancelled" | "killed" | "timed_out" | "continued"
                ) =>
            {
                let events = projection_events(harness, thread_id).await;
                let stderr = harness.drain_stderr_nonblocking().await;
                panic!(
                    "resumed directive reached a non-completed terminal ({status}); events={events:#?}\n\
                     --- daemon stderr ---\n{stderr}"
                );
            }
            Ok(_) => {}
            Err(error) => last_read_error = Some(format!("{error:#}")),
        }
        if Instant::now() >= deadline {
            let events = projection_events(harness, thread_id).await;
            let stderr = harness.drain_stderr_nonblocking().await;
            panic!(
                "resumed directive did not complete (last read error: {last_read_error:?}); events={events:#?}\n\
                 --- daemon stderr ---\n{stderr}"
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn run_crash_cut(cut: CrashCut) {
    let responses = match cut {
        CrashCut::ProviderRetrySettled => vec![
            MockResponse::HttpError {
                status: 503,
                body: "transient provider failure".to_owned(),
            },
            MockResponse::ToolCall {
                id: "marker-call".to_string(),
                name: TOOL_NAME.to_string(),
                arguments: "{}".to_string(),
            },
            MockResponse::Text("recovery complete".to_string()),
        ],
        CrashCut::DirectiveReturnRecorded => vec![
            MockResponse::ToolCall {
                id: "marker-call".to_string(),
                name: TOOL_NAME.to_string(),
                arguments: "{}".to_string(),
            },
            MockResponse::ToolCalls(vec![
                MockToolCallSpec {
                    id: "return-call".to_string(),
                    name: DIRECTIVE_RETURN_NAME.to_string(),
                    arguments: r#"{"answer":"recovery complete"}"#.to_string(),
                },
                MockToolCallSpec {
                    id: "abandoned-marker-call".to_string(),
                    name: TOOL_NAME.to_string(),
                    arguments: "{}".to_string(),
                },
            ]),
        ],
        CrashCut::ToolLimitRefusalStartRecorded => vec![
            MockResponse::ToolCalls(vec![
                MockToolCallSpec {
                    id: "marker-call".to_string(),
                    name: TOOL_NAME.to_string(),
                    arguments: "{}".to_string(),
                },
                MockToolCallSpec {
                    id: "refused-marker-call".to_string(),
                    name: TOOL_NAME.to_string(),
                    arguments: "{}".to_string(),
                },
            ]),
            MockResponse::Text("recovery complete".to_string()),
        ],
        _ => vec![
            MockResponse::ToolCall {
                id: "marker-call".to_string(),
                name: TOOL_NAME.to_string(),
                arguments: "{}".to_string(),
            },
            MockResponse::Text("recovery complete".to_string()),
        ],
    };
    let mock = MockProvider::start(responses).await;
    let mock_url = mock.base_url.clone();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_recorded_mock_provider_bundle(state_path, &mock_url, fixture)
        };
    let (mut phase_gate, mut phase_child) = match cut.runtime_block_stage() {
        Some(stage) => {
            let (gate, child) =
                RuntimePhaseCutGate::pair(stage).expect("create exact directive phase-cut gate");
            (Some(gate), Some(child))
        }
        None => (None, None),
    };
    let (mut harness, fixture) = DaemonHarness::start_fast_with(plant, |command| {
        if let Some(stage) = cut.runtime_block_stage() {
            phase_child
                .as_mut()
                .expect("phase child exists for selected runtime stage")
                .configure_command(command, stage)
                .expect("configure exact directive phase-cut channel");
            command.env("RYEOS_DIRECTIVE_TEST_BLOCK_AT", stage);
        }
        command.env(
            "RUST_LOG",
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "info,ryeos_directive_runtime=debug,ryeosd=debug".into()),
        );
    })
    .await
    .expect("start directive recovery daemon");

    let project = tempfile::tempdir().expect("project tempdir");
    let marker_dir = tempfile::tempdir().expect("marker tempdir");
    let marker_path = marker_dir.path().join("executions.log");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    if cut == CrashCut::ProviderRetrySettled {
        // Long enough that daemon termination and respawn still reach the
        // ledger before the durable earliest-admission boundary.
        plant_retry_execution_policy(project.path(), &fixture.publisher, 4_000)
            .expect("plant exact retry execution policy");
    }
    plant_recovery_directive(
        project.path(),
        &fixture.publisher,
        if cut == CrashCut::ToolLimitRefusalStartRecorded {
            1
        } else {
            2
        },
        cut == CrashCut::DirectiveReturnRecorded,
    )
    .expect("plant directive");
    plant_marker_tool(
        project.path(),
        &marker_path,
        if cut == CrashCut::ChildBorn {
            Duration::from_secs(120)
        } else {
            Duration::ZERO
        },
        &fixture.publisher,
    )
    .expect("plant marker tool");

    let mut execute_request = start_execute_request(&harness, project.path()).await;
    let root_thread_id = await_root_thread(&mut harness, &mut execute_request).await;
    if cut == CrashCut::ChildBorn {
        // This child fsyncs the marker and then remains inside its admitted
        // process for two minutes. The marker is the exact child-owned effect
        // boundary; runtime-action authority is inspected only after shutdown.
        await_child_born_marker(&mut harness, &marker_path, &mut execute_request).await;
    } else {
        let gate = phase_gate
            .as_mut()
            .expect("runtime-owned cut has an inherited phase gate");
        tokio::select! {
            result = gate.wait_reached() => {
                if let Err(error) = result {
                    let stderr = harness.drain_stderr_nonblocking().await;
                    panic!("directive did not report exact {cut:?} boundary: {error:#}\n--- daemon stderr ---\n{stderr}");
                }
            }
            result = &mut execute_request => {
                let stderr = harness.drain_stderr_nonblocking().await;
                panic!("execute request settled before exact {cut:?} boundary: {result:?}\n--- daemon stderr ---\n{stderr}");
            }
        }
    }

    harness.kill_daemon().await.expect("kill daemon at cut");
    let retry_advance = (cut == CrashCut::ProviderRetrySettled).then(|| {
        provider_retry_advance(&harness.state_path, &root_thread_id)
            .expect("atomic retry advancement must exist at the selected crash cut")
    });
    execute_request.abort();
    harness
        .respawn_with(|command| {
            command.env(
                "RUST_LOG",
                std::env::var("RUST_LOG")
                    .unwrap_or_else(|_| "info,ryeos_directive_runtime=debug,ryeosd=debug".into()),
            );
        })
        .await
        .expect("respawn daemon without cut hook");
    await_completed(&mut harness, &root_thread_id).await;
    let events = match projection_events(&harness, &root_thread_id).await {
        Ok(events) => events,
        Err(error) => {
            let stderr = harness.drain_stderr_nonblocking().await;
            panic!(
                "read the recovered directive's events: {error:#}\n--- daemon stderr ---\n{stderr}"
            );
        }
    };
    harness
        .kill_daemon()
        .await
        .expect("stop recovered directive daemon before evidence inspection");

    assert_eq!(
        event_count(&events, "thread_started"),
        1,
        "native resume must not duplicate thread_started; events={events:#?}"
    );
    assert_eq!(
        transcript_cognition_out_count(&events),
        2,
        "the retained tool proposal and final answer must each settle once; events={events:#?}"
    );
    let expected_tool_events = if matches!(
        cut,
        CrashCut::DirectiveReturnRecorded | CrashCut::ToolLimitRefusalStartRecorded
    ) {
        2
    } else {
        1
    };
    assert_eq!(
        event_count(&events, "tool_call_start"),
        expected_tool_events,
        "one proposal has one start; events={events:#?}"
    );
    assert_eq!(
        event_count(&events, "tool_call_result"),
        expected_tool_events,
        "one proposal has one result; events={events:#?}"
    );
    let start_operation = events
        .iter()
        .find(|(kind, _)| kind == "tool_call_start")
        .and_then(|(_, payload)| payload.get("operation_id"))
        .and_then(Value::as_str)
        .expect("start operation id");
    let result_operation = events
        .iter()
        .find(|(kind, _)| kind == "tool_call_result")
        .and_then(|(_, payload)| payload.get("operation_id"))
        .and_then(Value::as_str)
        .expect("result operation id");
    assert_eq!(start_operation, result_operation);
    assert!(ryeos_runtime::callback::valid_action_operation_id(
        start_operation
    ));

    let intents = runtime_action_intents(&harness.state_path, &root_thread_id);
    assert_eq!(
        intents.len(),
        1,
        "one logical tool occurrence must own one child; intents={intents:?}"
    );
    assert_eq!(intents[0].0, start_operation);
    assert_eq!(
        marker_execution_count(&marker_path),
        1,
        "the child mutation marker must execute exactly once"
    );
    if cut == CrashCut::DirectiveReturnRecorded {
        assert!(events.iter().all(|(kind, payload)| {
            kind != "tool_call_start"
                || payload.get("call_id").and_then(Value::as_str) != Some("abandoned-marker-call")
        }));
    }
    if cut == CrashCut::ToolLimitRefusalStartRecorded {
        assert!(events.iter().any(|(kind, payload)| {
            kind == "tool_call_result"
                && payload.get("call_id").and_then(Value::as_str) == Some("refused-marker-call")
                && payload.get("status").and_then(Value::as_str) == Some("error")
        }));
    }

    let bodies = mock.captured_bodies().await;
    let expected_provider_calls = if cut == CrashCut::ProviderRetrySettled {
        3
    } else {
        2
    };
    assert_eq!(
        bodies.len(),
        expected_provider_calls,
        "restart must issue only the exact required provider calls; bodies={bodies:#?}"
    );
    let final_body_index = if cut == CrashCut::ProviderRetrySettled {
        2
    } else {
        1
    };
    assert!(
        bodies[final_body_index]
            .get("messages")
            .and_then(Value::as_array)
            .is_some_and(|messages| messages.iter().any(|message| {
                message.get("role").and_then(Value::as_str) == Some("tool")
                    && message.get("tool_call_id").and_then(Value::as_str) == Some("marker-call")
            })),
        "the final request must consume the one retained tool observation; body={:#?}",
        bodies[final_body_index]
    );
    // The context positions are in the record and the resumed run rebuilds
    // them: the first request carries them in order (before, its
    // acknowledgement, the task, after, its acknowledgement), and the request
    // after recovery starts with exactly the first request's whole message
    // list, system text included.
    let first_messages = bodies[0]
        .get("messages")
        .and_then(Value::as_array)
        .expect("first request messages");
    let final_messages = bodies[final_body_index]
        .get("messages")
        .and_then(Value::as_array)
        .expect("final request messages");
    let texts = first_messages
        .iter()
        .map(|message| {
            message
                .get("content")
                .map(Value::to_string)
                .unwrap_or_default()
        })
        .collect::<Vec<_>>();
    let before_at = texts
        .iter()
        .position(|text| text.contains(RECOVERY_BEFORE_TEXT))
        .expect("the first request carries the before context");
    let after_at = texts
        .iter()
        .position(|text| text.contains(RECOVERY_AFTER_TEXT))
        .expect("the first request carries the after context");
    assert!(before_at < after_at, "texts={texts:?}");
    assert!(
        final_messages.len() > first_messages.len()
            && final_messages[..first_messages.len()] == first_messages[..],
        "the request after recovery must start with the first request's messages; first={first_messages:#?} final={final_messages:#?}"
    );
    let provider_observations = events
        .iter()
        .filter(|(kind, _)| kind == "provider_call_observation_recorded")
        .map(|(_, payload)| payload)
        .collect::<Vec<_>>();
    let unique_provider_records = provider_observations
        .iter()
        .filter_map(|payload| payload.get("record_hash").and_then(Value::as_str))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        unique_provider_records.len(),
        2,
        "the tool proposal and final answer must resolve to two exact provider records; observations={provider_observations:#?}"
    );
    if cut == CrashCut::ProviderEffectSettled {
        assert!(
            provider_observations.iter().any(|payload| {
                payload.get("source").and_then(Value::as_str) == Some("replay")
                    || payload.get("source").and_then(Value::as_str) == Some("replayed")
            }) && events.iter().any(|(kind, payload)| {
                kind == "cognition_out"
                    && payload
                        .pointer("/provider_accounting/replayed_from")
                        .and_then(Value::as_str)
                        .is_some()
            }),
            "the first cognition and provider observation must testify that they replayed the already-published effect; observations={provider_observations:#?}"
        );
    }
    if cut == CrashCut::ProviderRetrySettled {
        let advance = retry_advance.expect("retry advancement selected for retry crash cut");
        assert_eq!(
            event_count(&events, "provider_retry"),
            1,
            "the recovered atomic advancement must produce one retry testimony; events={events:#?}"
        );
        assert_eq!(
            bodies[0], bodies[1],
            "the exact successor must preserve provider-visible behavior bytes"
        );
        let request_times = mock.captured_request_times_ms().await;
        assert_eq!(request_times.len(), 3);
        assert!(
            request_times[1] >= advance.not_before_ms,
            "successor contacted provider at {} before durable not-before {}",
            request_times[1],
            advance.not_before_ms
        );
        let turn_one_attempts = provider_attempts(&harness.state_path, &root_thread_id)
            .into_iter()
            .filter(|(turn, _, _)| *turn == 1)
            .collect::<Vec<_>>();
        assert_eq!(
            turn_one_attempts
                .iter()
                .map(|(_, attempt, _)| *attempt)
                .collect::<Vec<_>>(),
            vec![1, 2],
            "failed attempt must not be recontacted or skipped; attempts={turn_one_attempts:?}"
        );
        assert_eq!(advance.decision.failed_attempt_number, 1);
        assert_eq!(advance.decision.next_attempt_number, 2);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn resumes_once_across_every_durable_directive_cut() {
    for cut in [
        CrashCut::ProviderEffectSettled,
        CrashCut::ProviderRetrySettled,
        CrashCut::ToolProposalRecorded,
        CrashCut::ChildBorn,
        CrashCut::ToolSettled,
        CrashCut::ToolObservationRecorded,
        CrashCut::FinalCognitionRecorded,
        CrashCut::DirectiveReturnRecorded,
        CrashCut::ToolLimitRefusalStartRecorded,
    ] {
        eprintln!("[directive-recovery] exercising {cut:?}");
        run_crash_cut(cut).await;
    }
}

/// The text of a recorded tool result's first part, as the model reads it.
fn tool_result_text(payload: &Value) -> String {
    payload
        .get("parts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|part| part.get("text").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("")
}

/// A batch of `[directive_return (fails output validation), marker tool]`,
/// then a valid return. The call after the failed return must never run, but
/// must be answered in the record, in the next provider request, and across a
/// crash cut between the return's result and the call's result.
async fn run_failed_return(crash_between_results: bool) {
    const REFUSED_CALL: &str = "refused-marker-call";
    const REFUSED_RETURN_CALL: &str = "refused-return-call";
    let mock = MockProvider::start(vec![
        MockResponse::ToolCall {
            id: "marker-call".to_string(),
            name: TOOL_NAME.to_string(),
            arguments: "{}".to_string(),
        },
        MockResponse::ToolCalls(vec![
            MockToolCallSpec {
                id: "failing-return-call".to_string(),
                name: DIRECTIVE_RETURN_NAME.to_string(),
                arguments: "{}".to_string(),
            },
            MockToolCallSpec {
                id: REFUSED_CALL.to_string(),
                name: TOOL_NAME.to_string(),
                arguments: "{}".to_string(),
            },
            // A second return in the batch is refused like any other call
            // after the failed one, not settled as a lifecycle return.
            MockToolCallSpec {
                id: REFUSED_RETURN_CALL.to_string(),
                name: DIRECTIVE_RETURN_NAME.to_string(),
                arguments: r#"{"answer":"too early"}"#.to_string(),
            },
        ]),
        MockResponse::ToolCall {
            id: "valid-return-call".to_string(),
            name: DIRECTIVE_RETURN_NAME.to_string(),
            arguments: r#"{"answer":"recovery complete"}"#.to_string(),
        },
    ])
    .await;
    let mock_url = mock.base_url.clone();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_recorded_mock_provider_bundle(state_path, &mock_url, fixture)
        };
    let stage = "failed_directive_return_recorded";
    let (mut phase_gate, mut phase_child) = if crash_between_results {
        let (gate, child) =
            RuntimePhaseCutGate::pair(stage).expect("create exact directive phase-cut gate");
        (Some(gate), Some(child))
    } else {
        (None, None)
    };
    let (mut harness, fixture) = DaemonHarness::start_fast_with(plant, |command| {
        if let Some(child) = phase_child.as_mut() {
            child
                .configure_command(command, stage)
                .expect("configure exact directive phase-cut channel");
            command.env("RYEOS_DIRECTIVE_TEST_BLOCK_AT", stage);
        }
        command.env(
            "RUST_LOG",
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "info,ryeos_directive_runtime=debug,ryeosd=debug".into()),
        );
    })
    .await
    .expect("start directive recovery daemon");

    let project = tempfile::tempdir().expect("project tempdir");
    let marker_dir = tempfile::tempdir().expect("marker tempdir");
    let marker_path = marker_dir.path().join("executions.log");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_recovery_directive(project.path(), &fixture.publisher, 2, true).expect("plant directive");
    plant_marker_tool(
        project.path(),
        &marker_path,
        Duration::ZERO,
        &fixture.publisher,
    )
    .expect("plant marker tool");

    let mut execute_request = start_execute_request(&harness, project.path()).await;
    let root_thread_id = await_root_thread(&mut harness, &mut execute_request).await;
    if let Some(gate) = phase_gate.as_mut() {
        tokio::select! {
            result = gate.wait_reached() => {
                if let Err(error) = result {
                    let stderr = harness.drain_stderr_nonblocking().await;
                    panic!("directive did not report the failed-return boundary: {error:#}\n--- daemon stderr ---\n{stderr}");
                }
            }
            result = &mut execute_request => {
                let stderr = harness.drain_stderr_nonblocking().await;
                panic!("execute request settled before the failed-return boundary: {result:?}\n--- daemon stderr ---\n{stderr}");
            }
        }
        harness.kill_daemon().await.expect("kill daemon at cut");
        execute_request.abort();
        harness
            .respawn_with(|command| {
                command.env(
                    "RUST_LOG",
                    std::env::var("RUST_LOG").unwrap_or_else(|_| {
                        "info,ryeos_directive_runtime=debug,ryeosd=debug".into()
                    }),
                );
            })
            .await
            .expect("respawn daemon without cut hook");
    }
    await_completed(&mut harness, &root_thread_id).await;
    let events = match projection_events(&harness, &root_thread_id).await {
        Ok(events) => events,
        Err(error) => {
            let stderr = harness.drain_stderr_nonblocking().await;
            panic!("read the directive's events: {error:#}\n--- daemon stderr ---\n{stderr}");
        }
    };
    harness
        .kill_daemon()
        .await
        .expect("stop daemon before evidence inspection");

    // Starts and results: the marker, the failing return, the two refused
    // calls, and the valid return, each exactly once.
    assert_eq!(
        event_count(&events, "tool_call_start"),
        5,
        "events={events:#?}"
    );
    assert_eq!(
        event_count(&events, "tool_call_result"),
        5,
        "events={events:#?}"
    );
    let for_call = |kind: &str, call_id: &str| {
        events
            .iter()
            .filter(|(event_kind, payload)| {
                event_kind == kind
                    && payload.get("call_id").and_then(Value::as_str) == Some(call_id)
            })
            .map(|(_, payload)| payload)
            .collect::<Vec<_>>()
    };
    assert_eq!(for_call("tool_call_start", REFUSED_CALL).len(), 1);
    let refused_return = for_call("tool_call_result", REFUSED_RETURN_CALL);
    assert_eq!(refused_return.len(), 1, "events={events:#?}");
    assert_eq!(
        refused_return[0].get("status").and_then(Value::as_str),
        Some("error")
    );
    let refusal = for_call("tool_call_result", REFUSED_CALL);
    assert_eq!(refusal.len(), 1, "events={events:#?}");
    assert_eq!(
        refusal[0].get("status").and_then(Value::as_str),
        Some("error")
    );
    assert!(
        tool_result_text(refusal[0]).contains("tool_not_run_after_failed_return"),
        "refusal={:#?}",
        refusal[0]
    );
    // The refused call never ran: one child, one marker execution.
    assert_eq!(
        marker_execution_count(&marker_path),
        1,
        "the call after the failed return must not run"
    );
    assert_eq!(
        runtime_action_intents(&harness.state_path, &root_thread_id).len(),
        1,
        "only the first marker call owns a child"
    );

    // The request after the failed return carries a result for every call the
    // assistant message named, in proposal order, and the recovered run issued
    // no provider request the uninterrupted run would not have.
    let bodies = mock.captured_bodies().await;
    assert_eq!(bodies.len(), 3, "bodies={bodies:#?}");
    let second = bodies[1]["messages"].as_array().expect("second messages");
    let third = bodies[2]["messages"].as_array().expect("third messages");
    assert!(
        third.len() > second.len() && third[..second.len()] == second[..],
        "the request after the failed return must extend the previous request"
    );
    let appended = &third[second.len()..];
    let tool_ids = appended
        .iter()
        .filter(|message| message.get("role").and_then(Value::as_str) == Some("tool"))
        .map(|message| message.get("tool_call_id").and_then(Value::as_str))
        .collect::<Vec<_>>();
    assert_eq!(
        tool_ids,
        vec![
            Some("failing-return-call"),
            Some(REFUSED_CALL),
            Some(REFUSED_RETURN_CALL)
        ],
        "appended={appended:#?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_return_answers_the_calls_after_it_without_running_them() {
    run_failed_return(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_crash_between_a_failed_return_and_its_siblings_still_refuses_them_unrun() {
    run_failed_return(true).await;
}

/// How the first daemon incarnation ends while a tool child is in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MidflightStop {
    /// The signed service window reaches its drain margin: planned rollover.
    PlannedRollover,
    /// An operator-requested orderly stop (the same path a service stop takes).
    OrderlyStop,
}

/// Rewrite the fixture's signed native-capacity policy to a 300 s window with
/// the minimum 60 s cleanup occupancy and drain margin, so the planned
/// rollover begins 180 s after the daemon starts. The window must exceed the
/// margin plus the cleanup occupancy the reservation requires.
fn lengthen_short_service_window(state_path: &Path, node: &SigningKey) -> anyhow::Result<()> {
    let path = state_path.join(".ryeos/node/policies/native_capacity.yaml");
    let raw = std::fs::read_to_string(&path)?;
    let body = lillux::signature::strip_signature_lines(&raw);
    let mut policy: serde_yaml::Value = serde_yaml::from_str(&body)?;
    let incarnation = policy["incarnation"]
        .as_mapping_mut()
        .context("incarnation envelope")?;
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

/// A daemon that ends in an orderly way while a directive's tool child is in
/// flight must end cleanly (75 on a planned rollover, 0 on an orderly stop),
/// leave restart uninhibited, and let the next start resume the same thread
/// to completion without running the tool again.
async fn run_midflight_stop(stop: MidflightStop) {
    let mock = MockProvider::start(vec![
        MockResponse::ToolCall {
            id: "marker-call".to_string(),
            name: TOOL_NAME.to_string(),
            arguments: "{}".to_string(),
        },
        MockResponse::Text("recovery complete".to_string()),
    ])
    .await;
    let mock_url = mock.base_url.clone();
    let rollover = stop == MidflightStop::PlannedRollover;
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_recorded_mock_provider_bundle(state_path, &mock_url, fixture)?;
            if rollover {
                lengthen_short_service_window(state_path, &fixture.node)?;
            }
            Ok(())
        };
    let log_env = |command: &mut tokio::process::Command| {
        command.env(
            "RUST_LOG",
            "info,ryeos_directive_runtime=debug,ryeosd=debug",
        );
    };
    let (mut harness, fixture) = DaemonHarness::start_fast_with(plant, log_env)
        .await
        .expect("start directive daemon");

    let project = tempfile::tempdir().expect("project tempdir");
    let marker_dir = tempfile::tempdir().expect("marker tempdir");
    let marker_path = marker_dir.path().join("executions.log");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_recovery_directive(project.path(), &fixture.publisher, 2, false)
        .expect("plant directive");
    // The tool outlives the stop in both variants: it sleeps well past the
    // planned rollover point (180 s) so it is in flight when the stop begins.
    plant_marker_tool(
        project.path(),
        &marker_path,
        Duration::from_secs(400),
        &fixture.publisher,
    )
    .expect("plant marker tool");

    let mut execute_request = start_execute_request(&harness, project.path()).await;
    let root_thread_id = await_root_thread(&mut harness, &mut execute_request).await;
    await_child_born_marker(&mut harness, &marker_path, &mut execute_request).await;

    match stop {
        MidflightStop::PlannedRollover => {
            let status = tokio::time::timeout(Duration::from_secs(300), harness.child.wait())
                .await
                .expect("the service window ends within its bound")
                .expect("wait for daemon exit");
            assert_eq!(
                status.code(),
                Some(75),
                "a planned rollover with a tool in flight exits 75: {status:?}\n--- daemon stderr ---\n{}",
                harness.stderr_so_far()
            );
        }
        MidflightStop::OrderlyStop => {
            harness
                .stop_gracefully()
                .await
                .expect("orderly stop with a tool in flight exits 0");
        }
    }
    execute_request.abort();
    let stderr = harness.stderr_so_far();
    assert!(
        !stderr.contains("runtime requested exact same-thread recovery"),
        "shutdown must not launch a same-thread recovery successor\n--- daemon stderr ---\n{stderr}"
    );
    assert!(
        !stderr.contains("native custody remains held"),
        "an orderly stop must not end in held custody\n--- daemon stderr ---\n{stderr}"
    );
    assert!(
        ryeos_node::lifecycle_marker::read_restart_inhibition(&harness.state_path)
            .expect("read restart inhibition")
            .is_none(),
        "an orderly end must not inhibit restart"
    );
    if rollover {
        let summary = ryeos_node::native_capacity::inspect_capacity_account(&harness.state_path)
            .expect("inspect capacity account")
            .expect("issued account");
        assert!(
            !summary.outstanding_incarnation,
            "the rolled-over incarnation settled"
        );
        assert_eq!(summary.last_operation, "rollover_renewal");
        assert_eq!(summary.recovery_attempts_used, 0);
    }
    assert_eq!(
        marker_execution_count(&marker_path),
        1,
        "the tool ran before the stop"
    );

    harness
        .respawn_with(|command| {
            command.env(
                "RUST_LOG",
                "info,ryeos_directive_runtime=debug,ryeosd=debug",
            );
        })
        .await
        .expect("restart after the orderly end");
    await_completed(&mut harness, &root_thread_id).await;
    let events = projection_events(&harness, &root_thread_id)
        .await
        .expect("read the resumed directive's events");
    harness
        .kill_daemon()
        .await
        .expect("stop resumed daemon before evidence inspection");

    assert_eq!(
        event_count(&events, "thread_started"),
        1,
        "resume must not duplicate thread_started; events={events:#?}"
    );
    assert_eq!(
        event_count(&events, "tool_call_start"),
        1,
        "one proposal has one start; events={events:#?}"
    );
    assert_eq!(
        event_count(&events, "tool_call_result"),
        1,
        "one proposal has one result; events={events:#?}"
    );
    assert_eq!(
        marker_execution_count(&marker_path),
        1,
        "the resumed thread must not run the tool again"
    );
    assert_eq!(
        runtime_action_intents(&harness.state_path, &root_thread_id).len(),
        1,
        "one logical tool occurrence owns one child"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn planned_rollover_midflight_exits_75_and_the_thread_resumes() {
    run_midflight_stop(MidflightStop::PlannedRollover).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn orderly_stop_midflight_exits_0_and_the_thread_resumes() {
    run_midflight_stop(MidflightStop::OrderlyStop).await;
}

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

/// A graph that follows the recovery directive: the directive runs as its own
/// managed thread, detached from the parent, with the marker tool in flight.
fn plant_follow_parent_graph(project_dir: &Path, signer: &SigningKey) -> anyhow::Result<()> {
    let graphs_dir = project_dir.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs_dir)?;
    let body = r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.directive.test/recovery
      - ryeos.execute.tool.*
config:
  start: fetch
  nodes:
    fetch:
      node_type: action
      follow: true
      action:
        item_id: "directive:test/recovery"
        ref_bindings:
          model: "directive:test/recovery"
        params:
          name: recovery
      next:
        type: unconditional
        to: done
    done:
      node_type: return
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(graphs_dir.join("follow_parent.yaml"), signed)?;
    Ok(())
}

/// A planned rollover that begins while a graph's followed directive child is
/// running. The child's runtime exits during the stop and its launch owner
/// settles it between the drain's attached-thread list and its row read; the
/// qualification delay holds the snapshot there so the interleaving always
/// happens. The daemon must still drain, exit 75 without holding custody, and
/// the next start must resume the child and the graph run.
#[tokio::test(flavor = "multi_thread")]
async fn planned_rollover_with_a_settling_follow_child_exits_75_and_the_run_resumes() {
    let mock = MockProvider::start(vec![
        MockResponse::ToolCall {
            id: "marker-call".to_string(),
            name: TOOL_NAME.to_string(),
            arguments: "{}".to_string(),
        },
        MockResponse::Text("recovery complete".to_string()),
    ])
    .await;
    let mock_url = mock.base_url.clone();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_recorded_mock_provider_bundle(state_path, &mock_url, fixture)?;
            plant_vault_with_zen_key(state_path)?;
            lengthen_short_service_window(state_path, &fixture.node)
        };
    let log_env = |command: &mut tokio::process::Command| {
        command
            .env(
                "RUST_LOG",
                "info,ryeos_directive_runtime=debug,ryeosd=debug",
            )
            // After listing, the drain's snapshot waits (up to 30 s) until
            // one listed thread, the follow child, has been settled by its
            // launch owner, so the child always settles between the list and
            // the row read. The running tool thread stays attached.
            .env("RYEOSD_TEST_ATTACHED_SNAPSHOT_HOLD_MS", "30000");
    };
    let (mut harness, fixture) = DaemonHarness::start_fast_with(plant, log_env)
        .await
        .expect("start daemon");

    let project = tempfile::tempdir().expect("project tempdir");
    let marker_dir = tempfile::tempdir().expect("marker tempdir");
    let marker_path = marker_dir.path().join("executions.log");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_recovery_directive(project.path(), &fixture.publisher, 2, false)
        .expect("plant directive");
    plant_marker_tool(
        project.path(),
        &marker_path,
        Duration::from_secs(400),
        &fixture.publisher,
    )
    .expect("plant marker tool");
    plant_follow_parent_graph(project.path(), &fixture.publisher).expect("plant parent graph");

    let (status, body) = tokio::time::timeout(
        Duration::from_secs(120),
        harness.post_execute(
            "graph:follow_parent",
            project.path().to_str().expect("UTF-8 project path"),
            json!({}),
        ),
    )
    .await
    .expect("the parent graph suspends at its follow node")
    .expect("post the parent graph");
    assert_eq!(status, reqwest::StatusCode::OK, "body={body:#}");
    assert_eq!(
        body["result"]["status"], "continued",
        "the parent suspends at the follow node; body={body:#}"
    );

    let deadline = Instant::now() + Duration::from_secs(60);
    while marker_execution_count(&marker_path) != 1 {
        assert!(
            Instant::now() < deadline,
            "the followed directive's tool never started\n{}",
            harness.drain_stderr_nonblocking().await
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let waited = tokio::time::timeout(Duration::from_secs(300), harness.child.wait()).await;
    let Ok(waited) = waited else {
        panic!(
            "the service window did not end within its bound\n--- daemon stderr tail ---\n{}",
            harness.stderr_tail(80)
        );
    };
    let status = waited.expect("wait for daemon exit");
    let stderr = harness.stderr_so_far();
    assert_eq!(
        status.code(),
        Some(75),
        "a planned rollover with a settling follow child exits 75: {status:?}\n--- daemon stderr ---\n{stderr}"
    );
    assert!(
        stderr.contains("attached process was settled by its launch owner during the snapshot"),
        "the child must settle between the snapshot's list and read\n--- daemon stderr ---\n{stderr}"
    );
    for refused in [
        "unresolved process custody",
        "daemon remains alive holding",
        "lost its durable process identity",
    ] {
        assert!(
            !stderr.contains(refused),
            "the stop must not hold custody ({refused})\n--- daemon stderr ---\n{stderr}"
        );
    }
    assert!(
        ryeos_node::lifecycle_marker::read_restart_inhibition(&harness.state_path)
            .expect("read restart inhibition")
            .is_none(),
        "an orderly end must not inhibit restart"
    );

    harness
        .respawn_with(|command| {
            command.env(
                "RUST_LOG",
                "info,ryeos_directive_runtime=debug,ryeosd=debug",
            );
        })
        .await
        .expect("restart after the rollover");
    let child_thread_id = {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let events = harness.principal_events().await;
            let found = events.iter().find_map(|(thread_id, event_type, payload)| {
                (event_type == "thread_created"
                    && payload.get("item_ref").and_then(Value::as_str) == Some(DIRECTIVE_REF))
                .then(|| thread_id.clone())
            });
            if let Some(thread_id) = found {
                break thread_id;
            }
            assert!(
                Instant::now() < deadline,
                "the followed child thread is gone"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    await_completed(&mut harness, &child_thread_id).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let events = harness.principal_events().await;
        if events
            .iter()
            .any(|(_, event_type, _)| event_type == "graph_completed")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the graph run did not resume to completion; events={events:#?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        marker_execution_count(&marker_path),
        1,
        "the resumed child must not run the tool again"
    );
    harness
        .kill_daemon()
        .await
        .expect("stop resumed daemon before the test ends");
}

/// X-39: an orderly stop while a runtime callback request is in flight. The
/// request task holds the application state, and with it the live Store and
/// the scheduler gate, until it returns; shutdown must join it before it closes
/// the scheduler database, so the stop exits 0 with a clean close. The gate
/// parks the callback at a proven boundary (no timing), and the daemon ends it
/// on shutdown.
#[tokio::test(flavor = "multi_thread")]
async fn orderly_stop_with_a_runtime_request_in_flight_closes_clean_and_exits_0() {
    let stage = "provider_effect_settled";
    let mock = MockProvider::start(vec![
        MockResponse::ToolCall {
            id: "marker-call".to_string(),
            name: TOOL_NAME.to_string(),
            arguments: "{}".to_string(),
        },
        MockResponse::Text("recovery complete".to_string()),
    ])
    .await;
    let mock_url = mock.base_url.clone();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_recorded_mock_provider_bundle(state_path, &mock_url, fixture)
        };
    let (mut phase_gate, mut phase_child) =
        RuntimePhaseCutGate::pair(stage).expect("create exact directive phase-cut gate");
    let (mut harness, fixture) = DaemonHarness::start_fast_with(plant, |command| {
        phase_child
            .configure_command(command, stage)
            .expect("configure exact directive phase-cut channel");
        command.env("RYEOS_DIRECTIVE_TEST_BLOCK_AT", stage);
        command.env(
            "RUST_LOG",
            "info,ryeos_directive_runtime=debug,ryeosd=debug",
        );
    })
    .await
    .expect("start directive daemon");

    let project = tempfile::tempdir().expect("project tempdir");
    let marker_dir = tempfile::tempdir().expect("marker tempdir");
    let marker_path = marker_dir.path().join("executions.log");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_recovery_directive(project.path(), &fixture.publisher, 2, false)
        .expect("plant directive");
    plant_marker_tool(
        project.path(),
        &marker_path,
        Duration::ZERO,
        &fixture.publisher,
    )
    .expect("plant marker tool");

    let mut execute_request = start_execute_request(&harness, project.path()).await;
    let _root_thread_id = await_root_thread(&mut harness, &mut execute_request).await;
    tokio::select! {
        result = phase_gate.wait_reached() => {
            if let Err(error) = result {
                let stderr = harness.drain_stderr_nonblocking().await;
                panic!("directive did not report the {stage} boundary: {error:#}\n--- daemon stderr ---\n{stderr}");
            }
        }
        result = &mut execute_request => {
            let stderr = harness.drain_stderr_nonblocking().await;
            panic!("execute request settled before the {stage} boundary: {result:?}\n--- daemon stderr ---\n{stderr}");
        }
    }

    // The runtime's callback request is now parked inside the daemon.
    harness
        .stop_gracefully()
        .await
        .expect("an orderly stop with a request in flight exits 0");
    execute_request.abort();
    let stderr = harness.stderr_so_far();
    assert!(
        !stderr.contains("scheduler database close did not complete"),
        "the scheduler database must close cleanly\n--- daemon stderr ---\n{stderr}"
    );
    assert!(
        !stderr.contains("still has service owners"),
        "no request task may still hold the live Store at close\n--- daemon stderr ---\n{stderr}"
    );
    assert!(
        !stderr.contains("native custody remains held"),
        "an orderly stop must not end in held custody\n--- daemon stderr ---\n{stderr}"
    );
    assert!(
        ryeos_node::lifecycle_marker::read_restart_inhibition(&harness.state_path)
            .expect("read restart inhibition")
            .is_none(),
        "an orderly end must not inhibit restart"
    );
}

/// A graph that cuts a machine continuation after every step: four gates on
/// four threads, with no tool or model dependency.
fn plant_segment_chain_graph(project_dir: &Path, signer: &SigningKey) -> anyhow::Result<()> {
    let graphs_dir = project_dir.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs_dir)?;
    let body = r#"category: test
version: "1.0.0"
config:
  start: a
  segment_steps: 1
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
      node_type: gate
      next:
        type: conditional
        branches:
          - to: done
    done:
      node_type: return
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(graphs_dir.join("segment_chain.yaml"), signed)?;
    Ok(())
}

/// X-39 part 2a: an orderly stop while a real machine-successor launch task is
/// admitted and holds the application state. The first segment's continuation
/// request spawns the successor launch through the state-task tracker; the
/// daemon-side boundary parks that task (no timing) until the stop begins and
/// then holds it past the drain, so a stop that does not join launch tasks
/// reaches the Store close while it still holds the state. Shutdown must join
/// it, so the stop exits 0 with a clean close. The launch task ends without
/// launching, which drops the claim it owned: a restart recovers the successor
/// and the chain completes with every gate run once.
#[tokio::test(flavor = "multi_thread")]
async fn orderly_stop_during_a_successor_launch_closes_clean_and_the_successor_recovers() {
    let stage = "successor_launch_started";
    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        plant_vault_with_zen_key(state_path)
    };
    let (mut phase_gate, mut phase_child) =
        RuntimePhaseCutGate::pair(stage).expect("create exact successor-launch gate");
    let (mut harness, fixture) = DaemonHarness::start_fast_with(plant, |command| {
        phase_child
            .configure_command(command, stage)
            .expect("configure exact successor-launch channel");
        command.env("RUST_LOG", "info,ryeosd=debug,ryeos_graph_runtime=debug");
    })
    .await
    .expect("start daemon with the workflow bundles");

    let project = tempfile::tempdir().expect("project tempdir");
    plant_segment_chain_graph(project.path(), &fixture.publisher).expect("plant segment chain");

    let body = json!({
        "item_ref": "graph:segment_chain",
        "ref_bindings": {},
        "project_path": project.path().to_str().expect("UTF-8 project path"),
        "parameters": {},
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let body_bytes = serde_json::to_vec(&body).expect("serialize body");
    let headers = build_signed_headers_for_bytes(
        harness.user_key.as_ref().expect("user key"),
        harness.node_key.as_ref().expect("node key"),
        "POST",
        "/execute",
        &body_bytes,
    );
    let url = format!("http://{}/execute", harness.bind);
    let execute = tokio::spawn(async move {
        let mut request = reqwest::Client::new()
            .post(url)
            .header("content-type", "application/json")
            .body(body_bytes);
        for (key, value) in headers {
            request = request.header(key, value);
        }
        let _ = request.send().await;
    });

    let evidence = match phase_gate.wait_reached_with_evidence().await {
        Ok(evidence) => evidence,
        Err(error) => {
            let stderr = harness.drain_stderr_nonblocking().await;
            panic!(
                "the successor launch did not report the {stage} boundary: {error:#}\n--- daemon stderr ---\n{stderr}"
            );
        }
    };
    assert_eq!(
        evidence, "tracked=true",
        "the successor launch must run inside a task the state-task tracker admitted"
    );

    // The successor launch task is now admitted and parked inside the daemon.
    harness
        .stop_gracefully()
        .await
        .expect("an orderly stop with a successor launch in flight exits 0");
    execute.abort();
    let stderr = harness.stderr_so_far();
    // Timing evidence for the log: the shutdown lines with their timestamps.
    for line in stderr.lines().filter(|line| {
        line.contains("shutdown")
            || line.contains("state_tasks")
            || line.contains("successor launch")
            || line.contains("scheduler database")
    }) {
        eprintln!("[successor-stop] {line}");
    }
    for refused in [
        "scheduler database close did not complete",
        "still has service owners",
        "native custody remains held",
    ] {
        assert!(
            !stderr.contains(refused),
            "the stop must close clean ({refused})\n--- daemon stderr ---\n{stderr}"
        );
    }
    assert!(
        ryeos_node::lifecycle_marker::read_restart_inhibition(&harness.state_path)
            .expect("read restart inhibition")
            .is_none(),
        "an orderly end must not inhibit restart"
    );

    harness
        .respawn_with(|command| {
            command.env("RUST_LOG", "info,ryeosd=debug,ryeos_graph_runtime=debug");
        })
        .await
        .expect("restart after the stop");
    let deadline = Instant::now() + Duration::from_secs(90);
    let events = loop {
        let events = harness.principal_events().await;
        if events
            .iter()
            .any(|(_, event_type, _)| event_type == "thread_completed")
        {
            break events;
        }
        assert!(
            Instant::now() < deadline,
            "the chain did not complete after the restart recovered the successor; events={events:#?}\n{}",
            harness.drain_stderr_nonblocking().await
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for node in ["a", "b", "c"] {
        let started = events
            .iter()
            .filter(|(_, event_type, payload)| {
                event_type == "graph_step_started"
                    && payload.get("node").and_then(Value::as_str) == Some(node)
            })
            .count();
        assert_eq!(
            started, 1,
            "node `{node}` must run exactly once across the stop and the recovery; events={events:#?}"
        );
    }
    harness
        .kill_daemon()
        .await
        .expect("stop the recovered daemon before the test ends");
}

/// One scripted model turn of the continuation run: a call of the counted
/// `bulk` tool, whose 600-byte numbered result fills the context window.
const BULK_TURN: &str =
    "    tool_calls:\n      - { id: \"call_{n}\", name: bulk_bulk, arguments: {} }\n";

/// How many times the `bulk` tool has run in the rig, from its locked counter.
fn bulk_executions(rig: &stub_rig::Rig) -> usize {
    std::fs::read_to_string(rig.aux.path().join("bulk.count"))
        .ok()
        .and_then(|count| count.trim().parse().ok())
        .unwrap_or(0)
}

/// The threads of one chain, as `(thread_id, status)`.
async fn chain_statuses(harness: &DaemonHarness, chain_root_id: &str) -> Vec<(String, String)> {
    harness
        .list_threads(500)
        .await
        .map(|listed| {
            listed
                .into_iter()
                .filter(|thread| thread.chain_root_id == chain_root_id)
                .map(|thread| (thread.thread_id, thread.status))
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a provider request carries a tool message holding `needle`.
fn request_has_tool_result(body: &Value, needle: &str) -> bool {
    body.get("messages")
        .and_then(Value::as_array)
        .is_some_and(|messages| {
            messages.iter().any(|message| {
                message.get("role").and_then(Value::as_str) == Some("tool")
                    && message
                        .get("content")
                        .is_some_and(|content| content.to_string().contains(needle))
            })
        })
}

/// A run whose first thread reaches the context threshold and continues. The
/// daemon is killed in the successor after its continuation is committed and
/// before its first model request. The restarted node resumes the successor:
/// it makes that request once, from the carried start that holds the
/// predecessor's settled tool result, and no tool runs twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_continuation_committed_before_its_first_request_resumes_once() {
    const STAGE: &str = "continuation_committed";
    // Enough tool turns that the 2000-token window's threshold is crossed,
    // and the run continues, well before the model answers.
    const TOOL_TURNS: usize = 40;
    let script = format!("steps:\n  - repeat: {TOOL_TURNS}\n{BULK_TURN}  - text: done\n");
    let mut rig = stub_rig::start_rig(
        &script,
        stub_rig::RigOptions {
            context_window: 2000,
            header_extra: "continuation:\n  carry_turns: 2\n",
            limits: Some((300, 300)),
            phase_cut: Some(STAGE),
            // The run must reach the cut inside one daemon incarnation.
            long_service_window: true,
            ..stub_rig::RigOptions::default()
        },
    )
    .await
    .expect("start the continuation rig");

    let mut execute_request =
        start_execute_request_for(&rig.h, stub_rig::DIRECTIVE_REF, rig.project.path()).await;
    let root_thread_id =
        await_root_thread_of(&mut rig.h, stub_rig::DIRECTIVE_REF, &mut execute_request).await;
    // The gate's own wait is short; first wait for the successor to exist.
    let deadline = Instant::now() + Duration::from_secs(240);
    while chain_statuses(&rig.h, &root_thread_id).await.len() < 2 {
        if Instant::now() >= deadline {
            let stderr = rig.h.drain_stderr_nonblocking().await;
            panic!(
                "the run never continued; requests={}\n--- daemon stderr ---\n{stderr}",
                rig.stub.requests().await.len()
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if let Err(error) = rig
        .phase_gate
        .as_mut()
        .expect("the rig has a phase gate")
        .wait_reached()
        .await
    {
        let stderr = rig.h.drain_stderr_nonblocking().await;
        panic!("the successor did not report {STAGE}: {error:#}\n--- daemon stderr ---\n{stderr}");
    }
    let before = rig.stub.requests().await.len();
    let ran_before = bulk_executions(&rig);
    rig.h
        .kill_daemon()
        .await
        .expect("kill the daemon at the cut");
    execute_request.abort();
    assert!(before >= 1, "the first thread made model requests");
    assert_eq!(
        ran_before, before,
        "every request before the continuation proposed one tool call that settled before it"
    );

    rig.h
        .respawn_with(|_| {})
        .await
        .expect("respawn the daemon without the cut");
    let deadline = Instant::now() + Duration::from_secs(600);
    let mut stable = 0u32;
    let chain = loop {
        if rig
            .h
            .child
            .try_wait()
            .map(|status| status.is_some())
            .unwrap_or(false)
        {
            rig.h
                .respawn_with(|_| {})
                .await
                .expect("respawn the daemon after its service window ended");
            stable = 0;
        }
        let chain = chain_statuses(&rig.h, &root_thread_id).await;
        let settled = !chain.is_empty()
            && chain
                .iter()
                .all(|(_, status)| stub_rig::TERMINAL.contains(&status.as_str()))
            && chain.iter().any(|(_, status)| status != "continued");
        stable = if settled { stable + 1 } else { 0 };
        if stable >= 4 {
            break chain;
        }
        if Instant::now() >= deadline {
            let stderr = rig.h.drain_stderr_nonblocking().await;
            panic!("the chain did not settle: {chain:?}\n--- daemon stderr ---\n{stderr}");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let bodies: Vec<Value> = rig
        .stub
        .requests()
        .await
        .into_iter()
        .map(|request| request.body)
        .collect();
    let ran = bulk_executions(&rig);
    rig.h
        .kill_daemon()
        .await
        .expect("stop the recovered daemon before evidence inspection");

    assert!(chain.len() >= 2, "the run continued: {chain:?}");
    assert_eq!(
        chain
            .iter()
            .filter(|(_, status)| status == "completed")
            .count(),
        1,
        "the chain ends in one completed thread: {chain:?}"
    );
    assert!(
        chain
            .iter()
            .all(|(_, status)| status == "completed" || status == "continued"),
        "every other thread of the chain continued: {chain:?}"
    );
    assert_eq!(
        bodies.len(),
        TOOL_TURNS + 1,
        "each scripted reply was asked for exactly once, the successor's first request included"
    );
    assert_eq!(ran, TOOL_TURNS, "no tool ran twice across the crash");
    // The successor's first request carries the predecessor's last settled
    // tool result, and the request after it is the next turn, not a repeat.
    let last_result = format!("{ran_before:08}");
    assert!(
        request_has_tool_result(&bodies[before], &last_result),
        "the successor's first request must carry the settled result {last_result}; body={:#?}",
        bodies[before]
    );
    let next_result = format!("{:08}", ran_before + 1);
    assert!(
        request_has_tool_result(&bodies[before + 1], &next_result)
            && bodies[before + 1] != bodies[before],
        "the request after the successor's first is the next turn; body={:#?}",
        bodies[before + 1]
    );
}

/// Wait until the daemon announces the parked in-process cut on stderr.
async fn await_crash_cut_line(harness: &mut DaemonHarness, site_and_boundary: &str) {
    let marker = format!(
        "{}{site_and_boundary}",
        ryeos_app::env_contract::TEST_CRASH_CUT_REACHED_PREFIX
    );
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let stderr = harness.drain_stderr_nonblocking().await;
        if stderr.lines().any(|line| line == marker) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not reach the {site_and_boundary} cut within 120s\n--- daemon stderr ---\n{stderr}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A graph suspends at a follow node while its followed directive runs. The
/// daemon is killed after the directive's terminal is stored on the follow
/// waiter and before it reaches the graph. The restarted node delivers it
/// once: the graph resumes past the follow node once with the child's result,
/// and the child is neither run again nor asked for again.
#[tokio::test(flavor = "multi_thread")]
async fn a_followed_child_terminal_is_delivered_once_after_a_crash() {
    const CUT: &str = "terminal_marked";
    let mock = MockProvider::start(vec![
        MockResponse::ToolCall {
            id: "marker-call".to_string(),
            name: TOOL_NAME.to_string(),
            arguments: "{}".to_string(),
        },
        MockResponse::Text("recovery complete".to_string()),
    ])
    .await;
    let mock_url = mock.base_url.clone();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_recorded_mock_provider_bundle(state_path, &mock_url, fixture)?;
            plant_vault_with_zen_key(state_path)
        };
    let log_env = |command: &mut tokio::process::Command| {
        command.env(
            "RUST_LOG",
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "info,ryeos_directive_runtime=debug,ryeosd=debug".into()),
        );
    };
    let (mut harness, fixture) = DaemonHarness::start_fast_with(plant, |command| {
        log_env(command);
        command.env(ryeos_app::env_contract::FOLLOW_DELIVERY_TEST_CUT_ENV, CUT);
    })
    .await
    .expect("start daemon with the follow-delivery cut");

    let project = tempfile::tempdir().expect("project tempdir");
    let marker_dir = tempfile::tempdir().expect("marker tempdir");
    let marker_path = marker_dir.path().join("executions.log");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_recovery_directive(project.path(), &fixture.publisher, 2, false)
        .expect("plant directive");
    plant_marker_tool(
        project.path(),
        &marker_path,
        Duration::ZERO,
        &fixture.publisher,
    )
    .expect("plant marker tool");
    plant_follow_parent_graph(project.path(), &fixture.publisher).expect("plant parent graph");

    let (status, body) = tokio::time::timeout(
        Duration::from_secs(120),
        harness.post_execute(
            "graph:follow_parent",
            project.path().to_str().expect("UTF-8 project path"),
            json!({}),
        ),
    )
    .await
    .expect("the parent graph suspends at its follow node")
    .expect("post the parent graph");
    assert_eq!(status, reqwest::StatusCode::OK, "body={body:#}");
    assert_eq!(
        body["result"]["status"], "continued",
        "the parent suspends at the follow node; body={body:#}"
    );

    await_crash_cut_line(&mut harness, &format!("follow_delivery:{CUT}")).await;
    let delivered_before = harness
        .principal_events()
        .await
        .iter()
        .filter(|(_, event_type, payload)| {
            event_type == "graph_step_completed"
                && payload.get("node").and_then(Value::as_str) == Some("fetch")
        })
        .count();
    harness.kill_daemon().await.expect("kill daemon at the cut");
    assert_eq!(
        delivered_before, 0,
        "nothing reached the graph before the cut"
    );
    assert_eq!(
        marker_execution_count(&marker_path),
        1,
        "the child ran its tool once before the cut"
    );

    harness
        .respawn_with(log_env)
        .await
        .expect("respawn daemon without the cut");
    let deadline = Instant::now() + Duration::from_secs(120);
    let events = loop {
        let events = harness.principal_events().await;
        if events
            .iter()
            .any(|(_, event_type, _)| event_type == "graph_completed")
        {
            break events;
        }
        if Instant::now() >= deadline {
            let stderr = harness.drain_stderr_nonblocking().await;
            panic!(
                "the graph did not resume to completion; events={events:#?}\n--- daemon stderr ---\n{stderr}"
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    // Let any second delivery that recovery might make land before counting.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let events = {
        let later = harness.principal_events().await;
        if later.len() >= events.len() {
            later
        } else {
            events
        }
    };
    harness
        .kill_daemon()
        .await
        .expect("stop recovered daemon before evidence inspection");

    let count = |event_type: &str, node: Option<&str>| {
        events
            .iter()
            .filter(|(_, kind, payload)| {
                kind == event_type
                    && node.is_none_or(|node| {
                        payload.get("node").and_then(Value::as_str) == Some(node)
                    })
            })
            .count()
    };
    assert_eq!(
        count("graph_follow_suspended", Some("fetch")),
        1,
        "the graph suspended once and never re-suspended; events={events:#?}"
    );
    let fetch_completions = events
        .iter()
        .filter(|(_, kind, payload)| {
            kind == "graph_step_completed"
                && payload.get("node").and_then(Value::as_str) == Some("fetch")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        fetch_completions.len(),
        1,
        "the child's terminal reached the graph exactly once; events={events:#?}"
    );
    assert_eq!(
        fetch_completions[0].2.get("status").and_then(Value::as_str),
        Some("ok"),
        "the delivered terminal carried the child's settled result; events={events:#?}"
    );
    assert_eq!(
        count("graph_completed", None),
        1,
        "the graph completed once; events={events:#?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|(_, kind, payload)| {
                kind == "thread_created"
                    && payload.get("item_ref").and_then(Value::as_str) == Some(DIRECTIVE_REF)
            })
            .count(),
        1,
        "the followed child was born once; events={events:#?}"
    );
    assert_eq!(
        marker_execution_count(&marker_path),
        1,
        "the followed child's tool ran once"
    );
    assert_eq!(
        mock.captured_bodies().await.len(),
        2,
        "the followed child asked the model only its two turns"
    );
}
