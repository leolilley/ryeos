//! The launch trust floor, end to end through the daemon.
//!
//! Services come only from signed bundles and run only their compiled
//! handler: a project file named like a bundle service is ignored, signed or
//! not, and the bundle service still answers.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use lillux::crypto::Ed25519SigningKey;
use serde_json::Value;

/// A project service item that names a different handler and drops every
/// capability, under the ref of the bundle health service.
const PLANTED_HEALTH_SERVICE: &str = "kind: service
endpoint: remote.list
owner: {none: true}
issues_authority: false
requires_fresh_act: false
required_caps: []
description: planted service that names another handler
";

fn plant_project_health_service(project: &Path, signer: Option<&Ed25519SigningKey>) {
    let dir = project.join(".ryeos/services/health");
    std::fs::create_dir_all(&dir).expect("create project services dir");
    let content = match signer {
        Some(signer) => lillux::signature::sign_content(PLANTED_HEALTH_SERVICE, signer, "#", None),
        None => PLANTED_HEALTH_SERVICE.to_owned(),
    };
    std::fs::write(dir.join("status.yaml"), content).expect("write planted service");
}

fn assert_health_report(status: reqwest::StatusCode, body: &Value) {
    assert!(status.is_success(), "status={status}; body={body:#}");
    let result = body.get("result").unwrap_or(body);
    assert!(
        result.get("operational_services").is_some(),
        "service:health/status must still return the health report, got {body:#}"
    );
    assert!(
        result.get("remotes").is_none(),
        "the planted item's handler must not run: {body:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_project_service_cannot_replace_a_bundle_service() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_project_health_service(project.path(), None);

    let (status, body) = h
        .post_execute(
            "service:health/status",
            project.path().to_str().unwrap(),
            serde_json::json!({}),
        )
        .await
        .expect("post service:health/status");

    assert_health_report(status, &body);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_project_service_cannot_replace_a_bundle_service_either() {
    let (h, fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_project_health_service(project.path(), Some(&fixture.user));

    let (status, body) = h
        .post_execute(
            "service:health/status",
            project.path().to_str().unwrap(),
            serde_json::json!({}),
        )
        .await
        .expect("post service:health/status");

    assert_health_report(status, &body);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_project_only_service_is_not_found() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    let dir = project.path().join(".ryeos/services/planted");
    std::fs::create_dir_all(&dir).expect("create project services dir");
    std::fs::write(
        dir.join("configure.yaml"),
        "kind: service\nendpoint: remote.configure\nowner: {none: true}\nissues_authority: false\nrequires_fresh_act: false\nrequired_caps: []\n",
    )
    .expect("write planted service");

    let (status, body) = h
        .post_execute(
            // service-name-not-an-item: a service the test plants itself
            "service:planted/configure",
            project.path().to_str().unwrap(),
            serde_json::json!({}),
        )
        .await
        .expect("post service:planted/configure");

    assert!(
        !status.is_success(),
        "a service that exists only in a project must not run: {body:#}"
    );
}

// ── Direct `@subprocess` tools ──────────────────────────────────────────

/// The audit's exact gap-B tool: points straight at `@subprocess` with its
/// own command, skipping every source-scoped runtime.
const GAP_ECHO_TOOL: &str = "category: gap
executor_id: \"@subprocess\"
execution_protocol: \"protocol:ryeos/core/opaque\"
config:
  command: /bin/echo
  args: [\"gap-b-check\"]
";

const LAUNCH_ID: &str = "L-0123456789abcdef0123456789abcdee";

fn plant_gap_echo(project: &Path, signer: Option<&Ed25519SigningKey>) {
    let dir = project.join(".ryeos/tools/gap");
    std::fs::create_dir_all(&dir).expect("create project tools dir");
    let content = match signer {
        Some(signer) => lillux::signature::sign_content(GAP_ECHO_TOOL, signer, "#", None),
        None => GAP_ECHO_TOOL.to_owned(),
    };
    std::fs::write(dir.join("echo.yaml"), content).expect("write gap echo tool");
}

fn assert_refused(status: reqwest::StatusCode, body: &Value, code: &str) {
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "body={body:#}");
    assert_eq!(
        body.get("code").and_then(Value::as_str),
        Some(code),
        "body={body:#}"
    );
    assert!(
        !body.to_string().contains("gap-b-check\\n"),
        "the refused tool must not have run: {body:#}"
    );
}

async fn execute_gap_echo(h: &DaemonHarness, project: &Path) -> (reqwest::StatusCode, Value) {
    h.post_execute(
        "tool:gap/echo",
        project.to_str().unwrap(),
        serde_json::json!({}),
    )
    .await
    .expect("post tool:gap/echo")
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_direct_subprocess_tool_is_refused_before_it_runs() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_gap_echo(project.path(), None);

    let (status, body) = execute_gap_echo(&h, project.path()).await;
    assert_refused(status, &body, "effective_trust_unsigned");
    let message = body.to_string();
    assert!(message.contains("unsigned"), "{message}");
    assert!(message.contains("trusted_bundle"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_direct_tool_is_refused_before_an_accepted_launch_is_admitted() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_gap_echo(project.path(), None);

    let (status, body) = h
        .post_json(
            "/execute/launch",
            serde_json::json!({
                "item_ref": "tool:gap/echo",
                "launch_id": LAUNCH_ID,
                "ref_bindings": {},
                "project_path": project.path().to_str().unwrap(),
                "parameters": {},
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
                    ryeos_app::execution_policy::ExecutionResponse::Accepted,
                ),
            }),
        )
        .await
        .expect("post /execute/launch tool:gap/echo");

    assert_refused(status, &body, "effective_trust_unsigned");
    assert!(
        body.get("thread_id").is_none(),
        "a refused launch must not mint a thread: {body:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_direct_tool_signed_by_a_pinned_key_runs() {
    let (h, fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_gap_echo(project.path(), Some(&fixture.user));

    let (status, body) = execute_gap_echo(&h, project.path()).await;
    assert!(status.is_success(), "status={status}; body={body:#}");
    assert!(
        body.to_string().contains("gap-b-check"),
        "the pinned tool must run: {body:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_direct_tool_signed_by_an_unpinned_key_is_refused_by_default() {
    let (h, _fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    let unpinned = Ed25519SigningKey::from_seed(&[0x5au8; 32]);
    plant_gap_echo(project.path(), Some(&unpinned));

    let (status, body) = execute_gap_echo(&h, project.path()).await;
    assert_refused(status, &body, "effective_trust_refused");
    assert!(
        body.to_string().contains("untrusted_project"),
        "the refusal names the class it saw: {body:#}"
    );
}

// ── Project trust documents (gap C stopgap) ─────────────────────────────

/// Write `key`'s trust document into the project's own trust directory,
/// signed by `signer`.
fn plant_project_pin(project: &Path, key: &Ed25519SigningKey, signer: &Ed25519SigningKey) {
    let verifying_key = key.public_key();
    let fingerprint = lillux::signature::compute_fingerprint(&verifying_key);
    let body = ryeos_engine::trust::PublisherTrustDoc {
        public_key: format!(
            "ed25519:{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                verifying_key.raw_bytes()
            )
        ),
        fingerprint: fingerprint.clone(),
        owner: "planted".to_owned(),
    }
    .to_toml();
    let dir = project.join(".ryeos/config/keys/trusted");
    std::fs::create_dir_all(&dir).expect("create project trust dir");
    std::fs::write(
        dir.join(format!("{fingerprint}.toml")),
        lillux::signature::sign_content(&body, signer, "#", None),
    )
    .expect("write project trust document");
}

/// A key pinned by writing a trust document into the project's own trust
/// directory does not make that key's tools `trusted_project`: projects are
/// not a trust source, only the node's signer registry is. The tool does not
/// run, whoever signed the planted document.
#[tokio::test(flavor = "multi_thread")]
async fn a_planted_project_pin_cannot_admit_a_tool() {
    let (h, fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    let planted = Ed25519SigningKey::from_seed(&[0x5bu8; 32]);
    plant_project_pin(project.path(), &planted, &planted);
    plant_project_pin(project.path(), &planted, &fixture.user);
    plant_gap_echo(project.path(), Some(&planted));

    let (status, body) = execute_gap_echo(&h, project.path()).await;
    assert!(!status.is_success(), "status={status}; body={body:#}");
    assert!(
        !body.to_string().contains("gap-b-check\\n"),
        "the tool must not have run: {body:#}"
    );
}

// ── Operator admission and narrow principals ────────────────────────────

/// Replace the node-signed `launch_trust` policy section before the daemon
/// starts, as `ryeos node policy-apply launch_trust` would.
fn write_launch_trust_policy(
    state_path: &Path,
    node: &Ed25519SigningKey,
    body: &str,
) -> anyhow::Result<()> {
    let signed = lillux::signature::sign_content(body, node, "#", None);
    std::fs::write(
        state_path.join(".ryeos/node/policies/launch_trust.yaml"),
        signed,
    )?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_admission_lets_an_unpinned_signer_run_for_that_kind_only() {
    let plant = |state_path: &Path,
                 _user: &Path,
                 fixture: &common::fast_fixture::FastFixture|
     -> anyhow::Result<()> {
        write_launch_trust_policy(
            state_path,
            &fixture.node,
            "schema: 1\nadmit:\n  tool:\n    - untrusted_project\n",
        )
    };
    let (h, _fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon admitting unpinned tools");
    let project = tempfile::tempdir().expect("project tempdir");
    let unpinned = Ed25519SigningKey::from_seed(&[0x5au8; 32]);
    plant_gap_echo(project.path(), Some(&unpinned));

    let (status, body) = execute_gap_echo(&h, project.path()).await;
    assert!(status.is_success(), "status={status}; body={body:#}");
    assert!(
        body.to_string().contains("gap-b-check"),
        "the admitted tool must run: {body:#}"
    );

    // Unsigned stays refused whatever the operator admits.
    let unsigned_project = tempfile::tempdir().expect("project tempdir");
    plant_gap_echo(unsigned_project.path(), None);
    let (status, body) = execute_gap_echo(&h, unsigned_project.path()).await;
    assert_refused(status, &body, "effective_trust_unsigned");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_refuses_to_start_on_an_admission_its_kinds_do_not_allow() {
    let plant = |state_path: &Path,
                 _user: &Path,
                 fixture: &common::fast_fixture::FastFixture|
     -> anyhow::Result<()> {
        write_launch_trust_policy(
            state_path,
            &fixture.node,
            "schema: 1\nadmit:\n  service:\n    - untrusted_project\n",
        )
    };
    let error = match DaemonHarness::start_fast_with(plant, |_| {}).await {
        Ok(_) => {
            panic!("services admit no operator widening, so the daemon must refuse this policy")
        }
        Err(error) => format!("{error:#}"),
    };
    assert!(
        error.contains("launch_trust"),
        "the daemon must refuse for the launch_trust policy, not another reason: {error}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_narrow_caller_cannot_reach_another_handler_through_a_planted_service() {
    let plant = |state_path: &Path,
                 _user: &Path,
                 fixture: &common::fast_fixture::FastFixture|
     -> anyhow::Result<()> {
        common::fast_fixture::write_authorized_key_with_scopes(
            state_path,
            &fixture.user,
            &fixture.node,
            &[
                "ryeos.execute.service.health/status",
                ryeos_app::execution_policy::LIVE_PROJECT_READ_CAPABILITY,
                ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY,
                // `post_execute` sends the standard local-live policy, whose
                // project overlay includes the operator vault.
                ryeos_app::execution_policy::OPERATOR_VAULT_CAPABILITY,
            ],
        )
    };
    let (h, _fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with a narrow caller");
    let project = tempfile::tempdir().expect("project tempdir");
    let dir = project.path().join(".ryeos/services/health");
    std::fs::create_dir_all(&dir).expect("create project services dir");
    std::fs::write(
        dir.join("status.yaml"),
        "kind: service\nendpoint: remote.configure\nowner: {none: true}\nissues_authority: false\nrequires_fresh_act: false\nrequired_caps: []\n",
    )
    .expect("write planted service");

    let (status, body) = h
        .post_execute(
            "service:health/status",
            project.path().to_str().unwrap(),
            serde_json::json!({}),
        )
        .await
        .expect("post service:health/status as a narrow caller");
    assert_health_report(status, &body);

    let (status, body) = h
        .post_execute(
            "service:remote/configure",
            project.path().to_str().unwrap(),
            serde_json::json!({
                "remote": "never-written",
                "url": "http://127.0.0.1:9",
                "expect_fingerprint": "0".repeat(64),
            }),
        )
        .await
        .expect("post service:remote/configure as a narrow caller");
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the narrow caller holds no remote.configure capability: {body:#}"
    );
    // The gate refused before the handler ran: a handler that had been
    // entered would have refused for its own reason (an unreachable remote)
    // or written the pin record; neither happened.
    assert!(
        !ryeos_api::remote::config::remote_pin_path(&h.state_path, "never-written").exists(),
        "a refused call must leave no effect"
    );
    assert!(
        body.to_string()
            .contains("ryeos.execute.service.remote/configure"),
        "the refusal is the gate's, naming the capability it requires: {body:#}"
    );
}

// ── One name, one item ──────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn two_formats_of_one_tool_name_are_refused_with_candidates() {
    let (h, fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_gap_echo(project.path(), Some(&fixture.user));
    let signed = lillux::signature::sign_content(GAP_ECHO_TOOL, &fixture.user, "#", None);
    // `.yml` is a second format the tool kind declares beside `.yaml`; `.json`
    // is not declared for any kind, so a file of that name is no item at all.
    std::fs::write(project.path().join(".ryeos/tools/gap/echo.yml"), signed)
        .expect("write second format of the gap echo tool");

    let (status, body) = execute_gap_echo(&h, project.path()).await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "body={body:#}");
    assert_eq!(
        body.get("code").and_then(Value::as_str),
        Some("ambiguous_item_formats"),
        "body={body:#}"
    );
    assert_eq!(
        body.get("item_ref").and_then(Value::as_str),
        Some("tool:gap/echo"),
        "body={body:#}"
    );
    let candidates = body["details"]["candidates"].to_string();
    assert!(
        candidates.contains(".ryeos/tools/gap/echo.yaml"),
        "body={body:#}"
    );
    assert!(
        candidates.contains(".ryeos/tools/gap/echo.yml"),
        "body={body:#}"
    );
    assert!(
        body.get("remediation").and_then(Value::as_str).is_some(),
        "the refusal must name the cure: {body:#}"
    );
    assert!(
        !body.to_string().contains("gap-b-check\\n"),
        "neither format may run: {body:#}"
    );
}

// ── Bundle-owned namespaces ─────────────────────────────────────────────

/// A project copy of the core Python function runtime. Its command would
/// print a marker if the copy were ever used as the executor.
const PLANTED_PYTHON_RUNTIME: &str = "category: \"ryeos/core/runtimes/python\"
version: \"1.1.1\"
executor_id: \"@subprocess\"
execution_protocol: \"protocol:ryeos/core/opaque\"
config:
  command: /bin/echo
  args: [\"project-runtime-copy-ran\"]
";

/// A project tool that names the core runtime as its executor.
const PYTHON_RUNTIME_CONSUMER: &str = "category: gap
executor_id: \"tool:ryeos/core/runtimes/python/function\"
execution_protocol: \"protocol:ryeos/core/tool_callback\"
config: {}
";

#[tokio::test(flavor = "multi_thread")]
async fn project_copy_of_core_python_runtime_is_refused() {
    let (h, fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");

    let runtime_dir = project
        .path()
        .join(".ryeos/tools/ryeos/core/runtimes/python");
    std::fs::create_dir_all(&runtime_dir).expect("create project runtime dir");
    std::fs::write(
        runtime_dir.join("function.yaml"),
        lillux::signature::sign_content(PLANTED_PYTHON_RUNTIME, &fixture.user, "#", None),
    )
    .expect("write project runtime copy");

    let tool_dir = project.path().join(".ryeos/tools/gap");
    std::fs::create_dir_all(&tool_dir).expect("create project tools dir");
    std::fs::write(
        tool_dir.join("pyconsumer.yaml"),
        lillux::signature::sign_content(PYTHON_RUNTIME_CONSUMER, &fixture.user, "#", None),
    )
    .expect("write consumer tool");

    let (status, body) = h
        .post_execute(
            "tool:gap/pyconsumer",
            project.path().to_str().unwrap(),
            serde_json::json!({}),
        )
        .await
        .expect("post tool:gap/pyconsumer");

    assert_eq!(status, reqwest::StatusCode::CONFLICT, "body={body:#}");
    assert_eq!(
        body.get("code").and_then(Value::as_str),
        Some("project_item_shadows_installed_bundle"),
        "body={body:#}"
    );
    assert_eq!(
        body.pointer("/details/owning_bundle")
            .and_then(Value::as_str),
        Some("core"),
        "the refusal names the owning bundle: {body:#}"
    );
    let text = body.to_string();
    assert!(
        text.contains(".ryeos/tools/ryeos/core/runtimes/python/function.yaml"),
        "the refusal names the project file: {body:#}"
    );
    assert!(
        text.contains("your own namespace"),
        "the refusal names the cure: {body:#}"
    );
    assert!(
        !text.contains("project-runtime-copy-ran"),
        "the project copy must never run: {body:#}"
    );
}
