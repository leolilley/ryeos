//! A run launched under an authorized-key grant that was revoked while the
//! daemon was stopped does not resume.
//!
//! A restartable directive is launched by a second key (not the operator),
//! parked at a durable runtime boundary and killed with the daemon. While the
//! daemon is stopped the second key's grant is revoked with a node-signed
//! tombstone. On restart the resume re-checks the grant that covered the
//! launch and ends the run `resume_grant_revoked` before any provider
//! request is made; with the grant left standing the run resumes and
//! completes.
//!
//! Needs a daemon built with `crash-qualification-test-support` and populated
//! bundles.

#![cfg(all(unix, feature = "crash-qualification-test-support"))]

use ryeosd::test_support as common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
    write_authorized_key_with_scopes,
};
use common::mock_provider::{MockProvider, MockResponse};
use common::runtime_phase_cut::RuntimePhaseCutGate;
use common::{DaemonHarness, build_signed_headers_for_bytes};
use lillux::crypto::Ed25519SigningKey;
use ryeos_engine::roots::RuntimeRoot;
use ryeos_node_runtime::identity::{NodeIdentity, revoke_authorized_key};
use serde_json::{Value, json};

const DIRECTIVE_REF: &str = "directive:test/liveroot";
const LAUNCHER_SEED: [u8; 32] = [73u8; 32];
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
/// One projectless service call signed by `key`. Thread reads answer only the
/// caller's own threads, so the launcher's run is read with the launcher's
/// key, not the operator's.
async fn service_as(
    harness: &DaemonHarness,
    key: &Ed25519SigningKey,
    item_ref: &str,
    parameters: Value,
) -> anyhow::Result<(u16, Value)> {
    let body = json!({
        "item_ref": item_ref,
        "ref_bindings": {},
        "project_path": null,
        "parameters": parameters,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let body_bytes = serde_json::to_vec(&body)?;
    let headers = build_signed_headers_for_bytes(
        key,
        harness.node_key.as_ref().expect("node key"),
        "POST",
        "/execute",
        &body_bytes,
    );
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", harness.bind))
        .header("content-type", "application/json")
        .body(body_bytes);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status().as_u16();
    let text = response.text().await?;
    Ok((
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    ))
}

/// The launcher's threads, as `(thread_id, item_ref, status)`.
async fn launcher_threads(
    harness: &DaemonHarness,
    launcher: &Ed25519SigningKey,
) -> anyhow::Result<Vec<(String, String, String)>> {
    let (status, body) = service_as(
        harness,
        launcher,
        "service:threads/list",
        json!({ "limit": 500 }),
    )
    .await?;
    anyhow::ensure!(
        (200..300).contains(&status),
        "threads/list failed: {status} {body}"
    );
    let threads = body
        .pointer("/result/threads")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    Ok(threads
        .iter()
        .map(|thread| {
            let field = |name: &str| {
                thread
                    .get(name)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            (field("thread_id"), field("item_ref"), field("status"))
        })
        .collect())
}

async fn root_thread_id(
    harness: &DaemonHarness,
    launcher: &Ed25519SigningKey,
) -> anyhow::Result<Option<String>> {
    Ok(launcher_threads(harness, launcher)
        .await?
        .into_iter()
        .find(|(_, item_ref, _)| item_ref == DIRECTIVE_REF)
        .map(|(thread_id, _, _)| thread_id))
}

/// Everything a reader can see when the root row never appears: every thread
/// the daemon lists.
async fn describe_listed_threads(harness: &DaemonHarness, launcher: &Ed25519SigningKey) -> String {
    match launcher_threads(harness, launcher).await {
        Ok(threads) => threads
            .iter()
            .map(|(id, item_ref, status)| format!("{id} {item_ref} {status}"))
            .collect::<Vec<_>>()
            .join("\n"),
        Err(error) => format!("threads/list failed: {error:#}"),
    }
}

async fn await_root_thread(
    harness: &mut DaemonHarness,
    launcher: &Ed25519SigningKey,
    request: &mut tokio::task::JoinHandle<Result<(u16, String), String>>,
) -> String {
    // The first execute on a cold node builds the request engine, verifies
    // the bundle set and runs the directive's augmentation subprocess, which
    // a slow debug host can stretch well past half a minute.
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut last_read_error = None;
    loop {
        match root_thread_id(harness, launcher).await {
            Ok(Some(thread_id)) => return thread_id,
            Ok(None) => {}
            Err(error) => last_read_error = Some(format!("{error:#}")),
        }
        if Instant::now() >= deadline {
            let stderr = harness.drain_stderr_nonblocking().await;
            let pending = !request.is_finished();
            let rows = describe_listed_threads(harness, launcher).await;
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
    launcher: &Ed25519SigningKey,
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
        launcher,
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
async fn await_terminal(
    harness: &mut DaemonHarness,
    launcher: &Ed25519SigningKey,
    thread_id: &str,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let read = service_as(
            harness,
            launcher,
            "service:threads/get",
            json!({ "thread_id": thread_id }),
        )
        .await;
        if let Ok((200..=299, body)) = read
            && let Some(detail) = body.get("result").filter(|value| !value.is_null()).cloned()
        {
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

/// Launch the directive as a second, non-operator key, park it at a durable
/// boundary, kill the daemon, optionally revoke the launcher's grant while
/// the daemon is stopped, start the daemon again and return the resumed
/// thread's terminal detail with the provider's request count before the kill
/// and after the thread settled.
async fn interrupt_and_resume(revoke_grant: bool) -> (Value, usize, usize) {
    let launcher = Ed25519SigningKey::from_seed(&LAUNCHER_SEED);
    let launcher_fp = lillux::signature::compute_fingerprint(&launcher.public_key());
    let mock = MockProvider::start(vec![MockResponse::Text("liveroot complete".to_string())]).await;
    let mock_url = mock.base_url.clone();
    let plant_launcher = launcher.clone();
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_recorded_mock_provider_bundle(state_path, &mock_url, fixture)?;
            write_authorized_key_with_scopes(state_path, &plant_launcher, &fixture.node, &["*"])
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
    .expect("start daemon");

    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_directive(project.path(), &fixture.publisher).expect("plant directive");

    // A key that is not the node operator runs a live project only at a
    // checkout registered to its own owner.
    harness
        .register_checkout_for_key(&launcher, project.path(), "resume-grant")
        .expect("register the launcher's checkout");
    let mut execute_request = start_execute_request(&harness, project.path(), &launcher).await;
    let root_thread_id = await_root_thread(&mut harness, &launcher, &mut execute_request).await;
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
    let requests_before_kill = mock.captured_bodies().await.len();

    if revoke_grant {
        let state_root = RuntimeRoot::new(harness.state_path.clone());
        let node = NodeIdentity::load(&state_root.node_signing_key_path())
            .expect("load the node identity from the state");
        let operator_fp = format!(
            "fp:{}",
            lillux::signature::compute_fingerprint(&fixture.user.public_key())
        );
        revoke_authorized_key(
            &state_root.authorized_keys_dir(),
            &launcher_fp,
            "test revoke",
            &operator_fp,
            &node,
        )
        .expect("revoke the launcher's grant while the daemon is stopped");
        // A new, narrower grant (a different digest) lets the launcher read
        // its own thread after the restart. The run's covering grant stays
        // revoked, so the run must still end resume_grant_revoked.
        write_authorized_key_with_scopes(
            &harness.state_path,
            &launcher,
            &fixture.node,
            &[
                "ryeos.execute.service.threads/list",
                "ryeos.execute.service.threads/get",
            ],
        )
        .expect("re-grant the launcher read access only");
    }

    harness
        .respawn_with(|_| {})
        .await
        .expect("respawn daemon on the same boot");
    let detail = await_terminal(&mut harness, &launcher, &root_thread_id).await;
    let requests_after_settle = mock.captured_bodies().await.len();
    harness
        .kill_daemon()
        .await
        .expect("stop daemon before the project is removed");
    (detail, requests_before_kill, requests_after_settle)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_whose_covering_grant_was_revoked_while_stopped_ends_resume_grant_revoked() {
    let (detail, before, after) = interrupt_and_resume(true).await;
    assert_eq!(
        detail.pointer("/thread/status").and_then(Value::as_str),
        Some("failed"),
        "{detail:#}"
    );
    assert_eq!(
        detail
            .pointer("/result/outcome_code")
            .and_then(Value::as_str),
        Some("resume_grant_revoked"),
        // The launcher reads its own thread at principal tier, which shows
        // the outcome code but withholds the error record (and its stage).
        // The code resume_grant_revoked is written only by the covering-grant
        // re-check before a resume, so it pins the refusal to that check.
        "the resumed run must end with the typed refusal from the covering-grant re-check: {detail:#}"
    );
    assert_eq!(
        before, after,
        "no provider request may be made after the grant was revoked"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_whose_covering_grant_still_stands_resumes() {
    let (detail, _before, _after) = interrupt_and_resume(false).await;
    assert_eq!(
        detail.pointer("/thread/status").and_then(Value::as_str),
        Some("completed"),
        "{detail:#}"
    );
    assert!(
        !detail.to_string().contains("resume_grant_revoked"),
        "{detail:#}"
    );
}
