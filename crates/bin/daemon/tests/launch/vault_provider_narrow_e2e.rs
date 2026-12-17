//! End-to-end: narrow provider-secret injection contract.
//!
//! Tests proving directive-owned launch preparation narrows provider-secret
//! injection correctly:
//!
//! 1. `missing_selected_secret_fails_before_provider_request` —
//!    directive routes to provider `zen` (auth.env_var: ZEN_API_KEY),
//!    vault is empty, daemon fails BEFORE the runtime ever contacts
//!    the provider. Response body contains the structured error
//!    with stable code, env var name, and remediation hint.
//!
//! 2. `provider_with_no_auth_env_var_succeeds_with_empty_vault` —
//!    provider declares no auth env var; empty vault is fine.
//!    Daemon spawns the runtime; mock receives one request.
//!
//! 3. `resume_missing_selected_secret_fails_with_typed_error` —
//!    Exercises directive launch preparation via the `/execute`
//!    endpoint. The error surface (stable code, env_var, remediation) is
//!    asserted.
//!
//! 4. `generic_tool_resume_does_not_require_provider_secret` — real
//!    daemon-restart e2e: spawns a native_resume tool, kills the daemon
//!    mid-flight, restarts, and asserts generic tool resume is not coupled
//!    to provider auth.

use ryeosd::test_support as common;

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::mock_provider::{MockProvider, MockResponse};
use lillux::crypto::Ed25519SigningKey;

// ── Helpers (mirror directive_provider_secret_injection_e2e.rs) ──

fn plant_provider_config(
    root: &Path,
    provider_id: &str,
    mock_base_url: &str,
    env_var: Option<&str>,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = root
        .join(ryeos_engine::AI_DIR)
        .join("config/ryeos-runtime/model-providers");
    std::fs::create_dir_all(&dir)?;
    let auth_block = match env_var {
        Some(ev) => format!("  env_var: \"{ev}\"\n  header_name: \"Authorization\"\n"),
        None => "  env_var: null\n".to_string(),
    };
    let body = format!(
        r#"family: chat_completions
capabilities: {{seed: true, temperature: true}}
transport:
  kind: remote_http
  base_url: "{mock_base_url}"
body_template:
  model: "{{model}}"
  messages: "{{messages}}"
  tools: "{{tools}}"
  stream: "{{stream}}"
auth:
{auth_block}headers: {{}}
schemas:
  streaming:
    mode: delta_merge
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
pricing:
  input_per_million: "0.0"
  output_per_million: "0.0"
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join(format!("{provider_id}.yaml")), signed)?;
    Ok(())
}

fn register_provider_config_bundle(
    state_path: &Path,
    provider_id: &str,
    mock_base_url: &str,
    env_var: Option<&str>,
    fixture: &FastFixture,
) -> anyhow::Result<()> {
    register_config_fixture_bundle(
        state_path,
        "fixture-vault-provider-model-config",
        fixture,
        |bundle_root| {
            plant_provider_config(
                bundle_root,
                provider_id,
                mock_base_url,
                env_var,
                &fixture.publisher,
            )
        },
    )
}

fn plant_model_routing_to(
    root: &Path,
    provider_id: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(ryeos_engine::AI_DIR).join("config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"tiers:
  general:
    provider: {provider_id}
    model: mock-model
    context_window: 200000
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("model_routing.yaml"), signed)?;
    Ok(())
}

fn plant_directive(root: &Path, rel_path: &str, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let path = root.join(format!("{}/directives/{rel_path}.md", ryeos_engine::AI_DIR));
    let stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(rel_path);
    let dir_relative = Path::new(rel_path)
        .parent()
        .and_then(|p| p.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    std::fs::create_dir_all(path.parent().expect("parent dir"))?;
    let body = format!(
        r#"---
name: {stem}
category: "{dir_relative}"
description: "Narrow provider-secret e2e fixture"
inputs:
  - name: name
    type: string
    required: true
model:
  tier: general
---
Say hello to ${{inputs.name}}.
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "<!--", Some("-->"));
    std::fs::write(&path, signed)?;
    Ok(())
}

/// Plant vault keypair + empty sealed store (no secrets).
fn plant_empty_vault(state_path: &Path) -> anyhow::Result<()> {
    let secrets = HashMap::new();
    plant_sealed_vault_secrets(state_path, &secrets)
}

fn plant_sealed_vault_secrets(
    state_path: &Path,
    secrets: &HashMap<String, String>,
) -> anyhow::Result<()> {
    let secret_key_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault")
        .join("private_key.pem");
    let sk = lillux::vault::VaultSecretKey::generate();
    lillux::vault::write_secret_key(&secret_key_path, &sk)?;
    let pub_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault")
        .join("public_key.pem");
    lillux::vault::write_public_key(&pub_path, &sk.public_key())?;
    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    ryeos_app::vault::write_sealed_secrets(&store_path, &sk.public_key(), secrets)?;
    Ok(())
}

// ── Test 1: missing selected secret → fail-loud ────────────────

#[tokio::test(flavor = "multi_thread")]
async fn missing_selected_secret_fails_before_provider_request() {
    // Provider `zen` declares `auth.env_var: ZEN_API_KEY`. Vault is
    // empty (no ZEN_API_KEY). Authoritative launch preparation must fail BEFORE
    // the runtime is spawned, so the mock provider receives zero HTTP
    // requests.
    //
    // The body carries the structured RequiredSecretMissing surface:
    //   - "ZEN_API_KEY"
    //   - "ryeos vault set ZEN_API_KEY <value>"

    // Start mock but expect it to receive ZERO requests.
    let mock = MockProvider::start(vec![MockResponse::Text("should not be called".into())]).await;
    let mock_url = mock.base_url.clone();

    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        register_provider_config_bundle(
            state_path,
            "zen",
            &mock_url,
            Some("ZEN_API_KEY"),
            fixture,
        )?;
        // Empty vault — no ZEN_API_KEY sealed.
        plant_empty_vault(state_path)?;
        Ok(())
    };

    let (h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG").unwrap_or_else(|_| "info,ryeosd=debug".into()),
        );
    })
    .await
    .expect("daemon starts (vault is read at request time)");

    // Project routing selects the bundle-owned `zen` fixture provider.
    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing_to(project.path(), "zen", &fixture.publisher).expect("plant routing");
    plant_directive(project.path(), "test/narrow_missing", &fixture.publisher)
        .expect("plant directive");
    let post_fut = h.post_execute(
        "directive:test/narrow_missing",
        project.path().to_str().unwrap(),
        serde_json::json!({"name": "World"}),
    );
    let (status, body) = tokio::time::timeout(Duration::from_secs(30), post_fut)
        .await
        .expect("/execute timed out")
        .expect("/execute send failed");

    // The launch-preparation failure surfaces as 502 Bad Gateway via
    // DispatchError::RequiredSecretMissing.
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_GATEWAY,
        "expected 502 for missing provider secret; got status={status} body={body:#}"
    );

    // The body MUST contain the stable machine-readable error code.
    let code = body
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert_eq!(
        code, "required_secret_missing",
        "error body must have code=required_secret_missing; got code={code} body={body:#}"
    );

    // The body MUST contain the missing env var name.
    let env_var = body
        .get("env_var")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert_eq!(
        env_var, "ZEN_API_KEY",
        "error body must have env_var=ZEN_API_KEY; got env_var={env_var} body={body:#}"
    );

    // The body MUST contain the remediation hint.
    let remediation = body
        .get("remediation")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert!(
        remediation.contains("ryeos vault set ZEN_API_KEY <value>"),
        "remediation must include the vault set command; got: {remediation}"
    );

    // The mock provider MUST NOT have received any requests — the
    // daemon's launch preparation blocked the launch before any HTTP was made.
    let captured = mock.captured_headers().await;
    assert!(
        captured.is_empty(),
        "mock provider received {n} request(s) — launch preparation should have blocked the launch \
         before the runtime could contact the provider",
        n = captured.len(),
    );

    drop(project);
    drop(mock);
}

// ── Test 3: managed launch missing-secret typed surface ──────────
//
// Proves directive launch preparation propagates a structured
// RequiredSecretMissing surface with stable code, env_var, and remediation,
// not a generic anyhow message.

#[tokio::test(flavor = "multi_thread")]
async fn resume_missing_selected_secret_fails_with_typed_error() {
    // Set up a mock provider to construct a realistic composed view.
    let mock = MockProvider::start(vec![MockResponse::Text("unused".into())]).await;
    let mock_url = mock.base_url.clone();

    let (h, fixture) = DaemonHarness::start_fast_with(
        |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            register_workflow_bundles(state_path, fixture)?;
            register_provider_config_bundle(
                state_path,
                "zen",
                &mock_url,
                Some("ZEN_API_KEY"),
                fixture,
            )?;
            // Empty vault — no ZEN_API_KEY.
            plant_empty_vault(state_path)?;
            Ok(())
        },
        |cmd| {
            cmd.env(
                "RUST_LOG",
                std::env::var("RUST_LOG").unwrap_or_else(|_| "info,ryeosd=debug".into()),
            );
        },
    )
    .await
    .expect("daemon starts");

    // Call /execute to trigger launch preparation (which shares the same
    // helper as resume). The error is routed through
    // DispatchError::RequiredSecretMissing with stable code.
    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing_to(project.path(), "zen", &fixture.publisher).expect("plant routing");
    plant_directive(project.path(), "test/resume_typed", &fixture.publisher)
        .expect("plant directive");
    let post_fut = h.post_execute(
        "directive:test/resume_typed",
        project.path().to_str().unwrap(),
        serde_json::json!({"name": "World"}),
    );
    let (status, body) = tokio::time::timeout(Duration::from_secs(30), post_fut)
        .await
        .expect("/execute timed out")
        .expect("/execute send failed");

    // Assert the stable structured error surface — same contract
    // the resume path produces (the shared helper is the same).
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_GATEWAY,
        "expected 502; got status={status} body={body:#}"
    );

    let code = body
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert_eq!(
        code, "required_secret_missing",
        "must have stable code; got code={code} body={body:#}"
    );

    let env_var = body
        .get("env_var")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert_eq!(
        env_var, "ZEN_API_KEY",
        "must have env_var=ZEN_API_KEY; got={env_var}"
    );

    let remediation = body
        .get("remediation")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert!(
        remediation.contains("ryeos vault set ZEN_API_KEY"),
        "remediation must contain the vault set command; got: {remediation}"
    );

    // Mock provider must receive zero requests — launch preparation blocked.
    let captured = mock.captured_headers().await;
    assert!(
        captured.is_empty(),
        "mock provider received {} request(s) — launch preparation should block before runtime spawn",
        captured.len(),
    );

    drop(project);
    drop(mock);
}

// ── Test 2: no auth env var → succeeds with empty vault ────────

#[tokio::test(flavor = "multi_thread")]
async fn provider_with_no_auth_env_var_succeeds_with_empty_vault() {
    // Provider `noauth` declares `env_var: null` (no auth needed).
    // Empty vault is fine. Daemon should spawn the runtime, which
    // contacts the mock provider and gets a canned response.

    let mock = MockProvider::start(vec![MockResponse::Text("hello from noauth".into())]).await;
    let mock_url = mock.base_url.clone();

    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        register_provider_config_bundle(state_path, "noauth", &mock_url, None, fixture)?;
        // Empty vault — fine because provider declares no env var.
        plant_empty_vault(state_path)?;
        Ok(())
    };

    let (h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG").unwrap_or_else(|_| "info,ryeosd=debug".into()),
        );
    })
    .await
    .expect("daemon starts with noauth provider + empty vault");

    // Project routing overrides the bundle's shipped zen routing so
    // tier `general` resolves to the no-auth mock provider.
    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing_to(project.path(), "noauth", &fixture.publisher).expect("plant routing");
    plant_directive(project.path(), "test/narrow_noauth", &fixture.publisher)
        .expect("plant directive");
    let post_fut = h.post_execute(
        "directive:test/narrow_noauth",
        project.path().to_str().unwrap(),
        serde_json::json!({"name": "World"}),
    );
    let (status, body) = tokio::time::timeout(Duration::from_secs(30), post_fut)
        .await
        .expect("/execute timed out")
        .expect("/execute send failed");

    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "/execute should succeed for provider with no auth env var; body={body:#}"
    );

    // The mock provider MUST have received exactly one request — the
    // runtime was spawned and called the LLM endpoint.
    let captured = mock.captured_headers().await;
    assert_eq!(
        captured.len(),
        1,
        "mock provider should receive exactly 1 request for noauth provider; got {}",
        captured.len(),
    );

    drop(project);
    drop(mock);
}

// ── Test 4: generic tool resume stays provider-independent ──────
//
// Exercises `run_existing_detached` through a real spawn-kill-
// respawn cycle. Uses a tool with `native_resume: true` so the
// reconciler picks up the orphaned thread and calls
// `run_existing_detached`. A generic tool has no managed launch contract, so
// resume remains independent of directive-owned preparation and secrets.

/// Plant a `native_resume: true` tool + runtime in the project space.
fn plant_native_resume_tool(project_path: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    // Runtime with native_resume, @subprocess executor, long-running
    // command. Placed in `.ryeos/tools/resume_tool/runtime.yaml` so the
    // engine's path-based category extraction yields "resume_tool".
    let tools_dir = project_path.join(ryeos_engine::AI_DIR).join("tools");
    let runtime_dir = tools_dir.join("resume_tool");
    std::fs::create_dir_all(&runtime_dir)?;

    let runtime_body = r#"version: "1.0.0"
executor_id: "@subprocess"
category: "resume_tool"
description: "test runtime with native_resume"
execution_protocol: "protocol:ryeos/core/opaque"
native_resume: true
config:
  command: "/usr/bin/sleep"
  args: ["60"]
"#;
    let signed = lillux::signature::sign_content(runtime_body, signer, "#", None);
    std::fs::write(runtime_dir.join("runtime.yaml"), signed)?;

    // Tool referencing the runtime. Must be in a subdirectory matching
    // its `category` per the tool kind schema's `match: path` rule.
    let tool_dir = tools_dir.join("resume");
    std::fs::create_dir_all(&tool_dir)?;
    let tool_body = r#"version: "1.0.0"
executor_id: "tool:resume_tool/runtime"
category: "resume"
description: "native_resume test tool"
execution_protocol: "protocol:ryeos/core/opaque"
"#;
    let signed = lillux::signature::sign_content(tool_body, signer, "#", None);
    std::fs::write(tool_dir.join("resume_test.yaml"), signed)?;

    Ok(())
}

/// One thread as the daemon reports it through `service:threads/get`: its
/// status, the pid of its attached process, and the persisted result's
/// outcome code and error.
struct ThreadObservation {
    status: String,
    pid: Option<i64>,
    outcome_code: Option<String>,
    error: Option<serde_json::Value>,
}

/// Read `thread_id` through the daemon's own route. `None` while the daemon
/// does not know the thread; a refusal or a malformed answer is an error.
async fn observe_thread(
    h: &DaemonHarness,
    thread_id: &str,
) -> anyhow::Result<Option<ThreadObservation>> {
    let Some(detail) = h.get_thread(thread_id).await? else {
        return Ok(None);
    };
    let status = detail
        .pointer("/thread/status")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("threads/get returned no status: {detail}"))?
        .to_owned();
    Ok(Some(ThreadObservation {
        status,
        pid: detail
            .pointer("/thread/runtime/pid")
            .and_then(serde_json::Value::as_i64),
        outcome_code: detail
            .pointer("/result/outcome_code")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        error: detail
            .pointer("/result/error")
            .filter(|error| !error.is_null())
            .cloned(),
    }))
}

/// The exact persisted process identity of `thread_id` from the stopped
/// node's Runtime store through the native test gate. The daemon must already
/// have exited.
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
        .unwrap_or_else(|error| panic!("decode recorded process identity for {thread_id}: {error}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn generic_tool_resume_does_not_require_provider_secret() {
    // ── Setup ────────────────────────────────────────────────────
    //
    // Vault is empty (no ZEN_API_KEY). A tool with native_resume: true is
    // planted in the project.
    //
    // The initial execute succeeds. On daemon restart, the reconciler resumes
    // the orphaned thread via `run_existing_detached`. Generic tool resume
    // must not derive provider auth from model routing or fail with
    // required_secret_missing.

    // Mock provider — not needed for the test assertions; kept only
    // to back the zero-request assertion at the end.
    let mock = MockProvider::start(vec![MockResponse::Text("unused".into())]).await;

    let (mut h, fixture) = DaemonHarness::start_fast_with(
        |state_path: &Path, _user: &Path, f: &FastFixture| {
            register_workflow_bundles(state_path, f)?;
            // Empty vault — no ZEN_API_KEY.
            plant_empty_vault(state_path)?;
            Ok(())
        },
        |cmd| {
            cmd.env(
                "RUST_LOG",
                std::env::var("RUST_LOG").unwrap_or_else(|_| "info,ryeosd=debug".into()),
            );
        },
    )
    .await
    .expect("daemon starts");

    // Create a project with a native_resume tool.
    let project = tempfile::tempdir().expect("project tempdir");
    plant_native_resume_tool(project.path(), &fixture.publisher).expect("plant native_resume tool");

    // ── Phase 1: Execute the tool (detached) ────────────────────
    let body = serde_json::json!({
        "item_ref": "tool:resume/resume_test",
        "launch_id": "L-0123456789abcdef0123456789abcdef",
        "ref_bindings": {},
        "project_path": project.path().to_str().unwrap(),
        "parameters": {},
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
            ryeos_app::execution_policy::ExecutionResponse::Accepted,
        ),
    });
    let body_bytes = serde_json::to_vec(&body).expect("serialize body");
    let user_key = h.user_key.as_ref().expect("fast fixture user key");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let signed_headers = common::build_signed_headers_for_bytes(
        user_key,
        node_key,
        "POST",
        "/execute/launch",
        &body_bytes,
    );
    let mut req = reqwest::Client::new()
        .post(format!("http://{}/execute/launch", h.bind))
        .header("content-type", "application/json")
        .body(body_bytes)
        .timeout(Duration::from_secs(30));
    for (k, v) in signed_headers {
        req = req.header(k, v);
    }
    let resp = req.send().await.expect("/execute/launch send failed");
    let status = resp.status();
    let resp_body: serde_json::Value = resp.json().await.unwrap_or(serde_json::json!({}));
    assert_eq!(
        status,
        reqwest::StatusCode::ACCEPTED,
        "/execute/launch should accept daemon-owned tool execution; got status={status} body={resp_body:#}"
    );

    let thread_id = resp_body["thread_id"]
        .as_str()
        .expect("response includes thread.thread_id")
        .to_string();

    // Give the background task time to start and log any errors.
    tokio::time::sleep(Duration::from_millis(500)).await;

    // ── Phase 2: Wait for PID to appear or thread to finalize ───
    //
    // The background task spawns the subprocess asynchronously.
    // Poll the runtime DB until a PID appears. Also check the
    // projection DB for early finalization (engine error, etc.)
    // so we get a useful diagnostic instead of a timeout.
    let pid_deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut last_read_error = None;
    let pid = loop {
        match observe_thread(&h, &thread_id).await {
            Ok(Some(observed)) => {
                if let Some(pid) = observed.pid {
                    break pid;
                }
                // Check if the thread was already finalized (spawn failure).
                if matches!(observed.status.as_str(), "failed" | "completed" | "killed") {
                    let stderr = h.drain_stderr_nonblocking().await;
                    panic!(
                        "thread {thread_id} reached terminal status before PID appeared: \
                         status={} outcome_code={:?} error={:?}\n\
                         Daemon stderr (tail):\n{}",
                        observed.status,
                        observed.outcome_code,
                        observed.error,
                        &stderr[stderr.len().saturating_sub(3000)..]
                    );
                }
            }
            Ok(None) => {}
            Err(error) => last_read_error = Some(format!("{error:#}")),
        }
        if std::time::Instant::now() > pid_deadline {
            let stderr = h.drain_stderr_nonblocking().await;
            let observed = observe_thread(&h, &thread_id).await;
            panic!(
                "PID never appeared for thread {thread_id} \
                 (last observation={:?}; last read error={last_read_error:?})\n\
                 Daemon stderr (tail):\n{}",
                observed.map(|observed| observed.map(|o| (o.status, o.error))),
                &stderr[stderr.len().saturating_sub(3000)..]
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    // ── Phase 2a: Wait until the group has left the daemon's executable ──
    //
    // The pid appears as soon as the daemon has forked the tool's process;
    // that child runs the daemon's own executable until it execs the tool.
    // Killing the daemon before then can take the group down with it, which
    // is not the orphan this test resumes. Neither the command name (a
    // descriptor number when exec'd from a descriptor) nor the executable
    // path (a sealed copy) names the tool, so the wait is for the group to
    // hold a live member and none still running the daemon's executable.
    let tool_pid = u32::try_from(pid).expect("the thread's pid is a process id");
    let daemon_binary =
        std::fs::canonicalize(common::ryeosd_binary()).expect("the daemon binary under test");
    let exec_deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let executables = lillux::process_control::process_group_executables(tool_pid);
        if executables.as_ref().is_some_and(|executables| {
            !executables.is_empty() && !executables.contains(&daemon_binary)
        }) {
            break;
        }
        assert!(
            std::time::Instant::now() < exec_deadline,
            "the group of pid {pid} never left the daemon's executable ({}): {executables:?}",
            daemon_binary.display()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // ── Phase 2b: Kill only the daemon, retaining an exact live orphan ──
    //
    // Startup recovery may terminate and clear an exact still-live orphan
    // group before collecting a resume intent. Killing the group leader while
    // the daemon is absent would create a same-boot dead identity whose
    // descendant-group emptiness cannot be proven; that state must remain
    // quarantined rather than being used as a resume fixture.
    h.kill_daemon().await.expect("kill daemon");
    let process_identity = read_process_identity(&h.state_path, &thread_id);
    assert!(
        ryeos_app::process::execution_group_alive(&process_identity),
        "resume fixture requires the exact orphan process group to remain live and pin-able"
    );

    // ── Phase 2c: Re-spawn daemon (reconciler runs at startup) ──
    h.respawn_with(|cmd| {
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG").unwrap_or_else(|_| "info,ryeosd=debug".into()),
        );
    })
    .await
    .expect("respawn daemon");

    // ── Phase 3: Poll for resumed running status ─────────────
    //
    // Generic tool resume has no directive launch contract or provider
    // coupling. The reconciler should restart the native subprocess and
    // leave the thread running, not fail with required_secret_missing.
    let outcome_deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut last_read_error = None;
    let mut last_observed = None;
    let resumed_pid = loop {
        match observe_thread(&h, &thread_id).await {
            Ok(Some(observed)) => {
                if let Some(new_pid) = observed.pid
                    && new_pid != pid
                {
                    break new_pid;
                }
                assert_ne!(
                    observed.outcome_code.as_deref(),
                    Some("required_secret_missing"),
                    "generic tool resume must not require provider auth; error={:?}",
                    observed.error
                );
                if matches!(observed.status.as_str(), "failed" | "completed" | "killed") {
                    let stderr = h.drain_stderr_nonblocking().await;
                    panic!(
                        "thread {thread_id} reached terminal status after resume; \
                         status={} outcome_code={:?} error={:?}\n\
                         Daemon stderr (tail):\n{}",
                        observed.status,
                        observed.outcome_code,
                        observed.error,
                        &stderr[stderr.len().saturating_sub(3000)..]
                    );
                }
                last_observed = Some((observed.status, observed.outcome_code));
            }
            Ok(None) => {}
            Err(error) => last_read_error = Some(format!("{error:#}")),
        }
        if std::time::Instant::now() > outcome_deadline {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!(
                "thread {thread_id} did not get a replacement PID within its bound. \
                 Last known state: {last_observed:?}; last read error: {last_read_error:?}. \
                 Daemon stderr (tail):\n{}",
                &stderr[stderr.len().saturating_sub(2000)..]
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    let resumed = observe_thread(&h, &thread_id)
        .await
        .expect("read the resumed thread")
        .expect("the daemon knows the resumed thread");
    assert_ne!(
        resumed.outcome_code.as_deref(),
        Some("required_secret_missing"),
        "generic tool resume must not fail with provider missing"
    );
    assert!(
        resumed.status == "running" || resumed.status == "created",
        "thread should remain non-terminal after generic tool resume; got status={} outcome={:?}",
        resumed.status,
        resumed.outcome_code
    );

    // Clean up the resumed subprocess so test teardown does not leave a
    // sleeping child behind.
    unsafe {
        libc::kill(resumed_pid as i32, libc::SIGKILL);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    // The mock provider must have received zero requests: generic tool resume
    // neither prepares provider auth nor calls a provider.
    let captured = mock.captured_headers().await;
    assert!(
        captured.is_empty(),
        "mock provider received {} request(s) during generic tool resume",
        captured.len(),
    );

    drop(project);
    drop(mock);
}

// ── Test 5: SSE stream emits structured required_secret_missing ──
//
// F3: proves the `/execute/stream` endpoint surfaces a missing provider secret
// as one pre-handoff `stream_error` carrying the structured error fields
// (env_var, launch-preparation origin, remediation, retryability). Authoritative
// launch preparation resolves required secrets before a managed thread is handed
// to the gateway, so this is deliberately not a tailed `thread_failed` event.

#[tokio::test(flavor = "multi_thread")]
async fn execute_stream_emits_structured_required_secret_missing_stream_error() {
    use base64::Engine;
    use lillux::crypto::Signer;
    use std::time::{SystemTime, UNIX_EPOCH};

    // Set up a mock provider (won't be called — launch preparation blocks).
    let mock = MockProvider::start(vec![MockResponse::Text("unused".into())]).await;
    let mock_url = mock.base_url.clone();

    let (h, fixture) = DaemonHarness::start_fast_with(
        |state_path: &Path, _user: &Path, f: &FastFixture| {
            register_workflow_bundles(state_path, f)?;
            register_provider_config_bundle(state_path, "zen", &mock_url, Some("ZEN_API_KEY"), f)?;
            plant_empty_vault(state_path)?;
            // Authorize the user key so /execute/stream accepts signed requests.
            common::fast_fixture::write_authorized_key_signed_by(state_path, &f.user, &f.node)?;
            Ok(())
        },
        |cmd| {
            cmd.env(
                "RUST_LOG",
                std::env::var("RUST_LOG").unwrap_or_else(|_| "info,ryeosd=debug".into()),
            );
        },
    )
    .await
    .expect("daemon starts");

    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing_to(project.path(), "zen", &fixture.publisher).expect("plant routing");
    plant_directive(project.path(), "test/sse_secret", &fixture.publisher)
        .expect("plant directive");

    // POST /execute/stream with a directive that requires ZEN_API_KEY.
    // The route requires ryeos_signed auth.
    let body_obj = serde_json::json!({
        "item_ref": "directive:test/sse_secret",
        "ref_bindings": { "model": "directive:test/sse_secret" },
        "project_path": project.path().to_str().unwrap(),
        "parameters": {"name": "World"},
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let body_bytes = serde_json::to_vec(&body_obj).expect("serialize body");

    let node_fp = lillux::signature::compute_fingerprint(&fixture.node.verifying_key());
    let audience = format!("fp:{node_fp}");
    let path = "/execute/stream";

    // Build ryeos_signed auth headers using the user key.
    let user_fp = lillux::signature::compute_fingerprint(&fixture.user.verifying_key());
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let nonce = format!("{:016x}", rand::random::<u64>());
    let body_hash = lillux::cas::sha256_hex(&body_bytes);
    let string_to_sign = format!(
        "ryeos-request-v1\n{}\n{}\n{}\n{}\n{}\n{}",
        "POST", path, body_hash, timestamp, nonce, audience,
    );
    let content_hash = lillux::cas::sha256_hex(string_to_sign.as_bytes());
    let sig = fixture.user.sign(content_hash.as_bytes());
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());

    let url = format!("http://{}{}", h.bind, path);
    let client = reqwest::Client::new();
    let resp = client
        .post(&url)
        .header("content-type", "application/json")
        .header("x-ryeos-key-id", format!("fp:{user_fp}"))
        .header("x-ryeos-timestamp", &timestamp)
        .header("x-ryeos-nonce", &nonce)
        .header("x-ryeos-signature", &sig_b64)
        .body(body_bytes)
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .expect("/execute/stream send failed");

    assert!(
        resp.status().is_success(),
        "/execute/stream should return 200; got {}",
        resp.status()
    );

    // Read the SSE response body as text and look for the stream_error event.
    let text = tokio::time::timeout(Duration::from_secs(15), resp.text())
        .await
        .expect("SSE response timed out")
        .expect("SSE response read failed");

    let normalized_sse = text.replace("\r\n", "\n");
    let stream_errors = normalized_sse
        .split("\n\n")
        .filter_map(|frame| {
            let event = frame
                .lines()
                .find_map(|line| line.strip_prefix("event: "))?
                .trim();
            if event != "stream_error" {
                return None;
            }
            frame
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .map(str::trim)
        })
        .map(|data| {
            serde_json::from_str::<serde_json::Value>(data)
                .unwrap_or_else(|error| panic!("stream_error data is not JSON: {error}; {data}"))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        stream_errors.len(),
        1,
        "missing secret must emit exactly one pre-handoff stream_error; raw SSE output:\n{text}"
    );
    assert!(
        !normalized_sse
            .lines()
            .any(|line| line.trim() == "event: thread_failed"),
        "a pre-handoff secret failure must not be presented as a tailed thread terminal: {text}"
    );

    let error = &stream_errors[0];
    assert_eq!(
        error.get("code").and_then(serde_json::Value::as_str),
        Some("required_secret_missing")
    );
    assert_eq!(
        error.get("env_var").and_then(serde_json::Value::as_str),
        Some("ZEN_API_KEY")
    );
    assert_eq!(
        error.get("source_kind").and_then(serde_json::Value::as_str),
        Some("launch_preparation")
    );
    assert_eq!(
        error.get("retryable").and_then(serde_json::Value::as_bool),
        Some(false)
    );

    let source_name = error
        .get("source_name")
        .and_then(serde_json::Value::as_str)
        .expect("launch-preparation error must name its canonical config origin");
    let source_origin: serde_json::Value = serde_json::from_str(source_name)
        .unwrap_or_else(|parse_error| panic!("source_name is not canonical JSON: {parse_error}"));
    assert_eq!(
        source_origin
            .get("kind")
            .and_then(serde_json::Value::as_str),
        Some("config_input")
    );
    assert_eq!(
        source_origin
            .get("name")
            .and_then(serde_json::Value::as_str),
        Some("model_providers")
    );
    assert_eq!(
        source_origin
            .get("canonical_id")
            .and_then(serde_json::Value::as_str),
        Some("ryeos-runtime/model-providers/zen")
    );
    let digest = source_origin
        .get("value_digest")
        .and_then(serde_json::Value::as_str)
        .expect("config-input origin must include its value digest");
    assert!(
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "config-input value digest must be a SHA-256 hex digest; got {digest:?}"
    );

    let remediation = error
        .get("remediation")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    assert!(
        remediation.contains("ryeos vault set ZEN_API_KEY"),
        "remediation must contain vault set command; got: {remediation}"
    );
    assert!(
        error
            .get("error")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|message| !message.is_empty()),
        "stream_error must include a non-empty human-readable error"
    );

    // Mock provider must receive zero requests — launch preparation blocked.
    let captured = mock.captured_headers().await;
    assert!(
        captured.is_empty(),
        "mock provider received {} request(s) — launch preparation should block before runtime spawn",
        captured.len(),
    );

    drop(project);
    drop(mock);
}
