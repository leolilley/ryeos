//! A live-root run interrupted and restarted within one boot resumes only on
//! the directory it was launched on.
//!
//! A restartable directive runs against the live project (`live_direct`), is
//! parked at a durable runtime boundary and killed with the daemon, and the
//! daemon starts again on the same boot. Resume re-admits the live project and
//! then compares the directory identity recorded at launch with the one now at
//! the path. When the directory was moved aside and another created at the
//! same path, the resumed run ends `resume_project_not_admitted`; when it is
//! unchanged the run resumes and completes.
//!
//! Needs a daemon built with `crash-qualification-test-support` and populated
//! bundles.

#![cfg(all(unix, feature = "crash-qualification-test-support"))]

use ryeosd::test_support as common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::mock_provider::{MockProvider, MockResponse};
use common::runtime_phase_cut::RuntimePhaseCutGate;
use common::{DaemonHarness, build_signed_headers_for_bytes};
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

const DIRECTIVE_REF: &str = "directive:test/liveroot";
const CUT_STAGE: &str = "provider_effect_settled";

fn plant_recorded_mock_provider(
    root: &Path,
    mock_base_url: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime/model-providers");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"family: chat_completions
capabilities: {{seed: true, temperature: true}}
reviewed: unreviewed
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

fn plant_model_routing(root: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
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

/// The directive root thread, by item ref, through `service:threads/list`.
async fn root_thread_id(harness: &DaemonHarness) -> anyhow::Result<Option<String>> {
    Ok(harness
        .list_threads(500)
        .await?
        .into_iter()
        .find(|thread| thread.item_ref == DIRECTIVE_REF)
        .map(|thread| thread.thread_id))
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

async fn await_root_thread(
    harness: &mut DaemonHarness,
    request: &mut tokio::task::JoinHandle<Result<(u16, String), String>>,
) -> String {
    // The first execute on a cold node builds the request engine, verifies
    // the bundle set and runs the directive's augmentation subprocess, which
    // a slow debug host can stretch well past half a minute.
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut last_read_error = None;
    loop {
        match root_thread_id(harness).await {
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

fn plant_directive(root: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let path = root.join(".ryeos/directives/test/liveroot.md");
    std::fs::create_dir_all(path.parent().expect("directive parent"))?;
    let body = r#"---
name: liveroot
category: "test"
description: "Live-root resume fixture"
effects: recorded
inputs:
  - name: name
    type: string
    required: true
model:
  tier: general
limits:
  turns: 2
return_nudge: false
---
Report completion.
"#;
    let signed = lillux::signature::sign_content(body, signer, "<!--", Some("-->"));
    std::fs::write(path, signed)?;
    Ok(())
}

async fn start_execute_request(
    harness: &DaemonHarness,
    project_path: &Path,
) -> tokio::task::JoinHandle<Result<(u16, String), String>> {
    let url = format!("http://{}/execute", harness.bind);
    let body = json!({
        "item_ref": DIRECTIVE_REF,
        "ref_bindings": {"model": DIRECTIVE_REF},
        "project_path": project_path.to_str().expect("UTF-8 project path"),
        "parameters": {"name": "liveroot"},
        "execution_policy": {
            "schema_version": 2,
            "ownership": "daemon_owned",
            "recovery": "restart_recoverable",
            "response": "wait",
            "target": {"kind": "here"},
            "environment": {"kind": "none"},
            "project": {
                "kind": "live_direct",
                "access": "read_write",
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

/// The resumed thread's detail once it is terminal.
async fn await_terminal(harness: &mut DaemonHarness, thread_id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(Some(detail)) = harness.get_thread(thread_id).await {
            let status = detail
                .pointer("/thread/status")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if matches!(
                status,
                "completed" | "failed" | "cancelled" | "killed" | "timed_out"
            ) {
                return detail;
            }
        }
        if Instant::now() >= deadline {
            let stderr = harness.drain_stderr_nonblocking().await;
            panic!("resumed run did not reach a terminal status\n--- daemon stderr ---\n{stderr}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Copies the directory tree at `src` to a new `dst`: directories and
/// regular files only, which is all a planted project holds.
fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Launch the live-root directive, park it at a durable boundary, kill the
/// daemon, optionally replace the project directory at the same path, start
/// the daemon again (same boot) and return the resumed thread's terminal
/// detail.
async fn interrupt_and_resume(replace_directory: bool) -> Value {
    let mock = MockProvider::start(vec![MockResponse::Text("liveroot complete".to_string())]).await;
    let mock_url = mock.base_url.clone();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_recorded_mock_provider_bundle(state_path, &mock_url, fixture)
        };
    let (mut phase_gate, mut phase_child) =
        RuntimePhaseCutGate::pair(CUT_STAGE).expect("create exact directive phase-cut gate");
    let (mut harness, fixture) = DaemonHarness::start_fast_with(plant, |command| {
        phase_child
            .configure_command(command, CUT_STAGE)
            .expect("configure exact directive phase-cut channel");
        command.env("RYEOS_DIRECTIVE_TEST_BLOCK_AT", CUT_STAGE);
    })
    .await
    .expect("start live-root daemon");

    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_directive(project.path(), &fixture.publisher).expect("plant directive");

    let mut execute_request = start_execute_request(&harness, project.path()).await;
    let root_thread_id = await_root_thread(&mut harness, &mut execute_request).await;
    tokio::select! {
        result = phase_gate.wait_reached() => {
            if let Err(error) = result {
                let stderr = harness.drain_stderr_nonblocking().await;
                panic!("directive did not report the {CUT_STAGE} boundary: {error:#}\n--- daemon stderr ---\n{stderr}");
            }
        }
        result = &mut execute_request => {
            let stderr = harness.drain_stderr_nonblocking().await;
            panic!("execute request settled before the {CUT_STAGE} boundary: {result:?}\n--- daemon stderr ---\n{stderr}");
        }
    }
    harness.kill_daemon().await.expect("kill daemon at cut");
    execute_request.abort();

    let aside = tempfile::tempdir().expect("aside tempdir");
    if replace_directory {
        std::fs::rename(project.path(), aside.path().join("original"))
            .expect("move the project directory aside");
        // The replacement carries the same project content, so every path
        // and content check on resume passes and only the directory's
        // identity differs from the one recorded at launch.
        std::fs::create_dir(project.path()).expect("create a new directory at the same path");
        copy_tree(
            &aside.path().join("original").join(".ryeos"),
            &project.path().join(".ryeos"),
        )
        .expect("copy the project content into the replacement directory");
    }
    harness
        .respawn_with(|_| {})
        .await
        .expect("respawn daemon on the same boot");
    let detail = await_terminal(&mut harness, &root_thread_id).await;
    if replace_directory {
        // Put the original back so the project tempdir removes what it owns.
        std::fs::remove_dir_all(project.path()).expect("remove the replacement directory");
        std::fs::rename(aside.path().join("original"), project.path())
            .expect("restore the project directory");
    }
    harness
        .kill_daemon()
        .await
        .expect("stop daemon before the project is removed");
    detail
}

#[tokio::test(flavor = "multi_thread")]
async fn a_live_root_replaced_at_the_same_path_within_one_boot_ends_resume_project_not_admitted() {
    let detail = interrupt_and_resume(true).await;
    assert_eq!(
        detail.pointer("/thread/status").and_then(Value::as_str),
        Some("failed"),
        "{detail:#}"
    );
    assert_eq!(
        detail.pointer("/result/error/code").and_then(Value::as_str),
        Some("resume_project_not_admitted"),
        "the resumed run must end with the typed refusal: {detail:#}"
    );
    assert_eq!(
        detail
            .pointer("/result/error/stage")
            .and_then(Value::as_str),
        Some("resume_project_admission"),
        "the refusal comes from the resume's identity comparison, not an earlier \
         check: {detail:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unchanged_live_root_resumes_within_one_boot_and_completes() {
    let detail = interrupt_and_resume(false).await;
    assert_eq!(
        detail.pointer("/thread/status").and_then(Value::as_str),
        Some("completed"),
        "{detail:#}"
    );
    assert!(
        !detail.to_string().contains("resume_project_not_admitted"),
        "{detail:#}"
    );
}
