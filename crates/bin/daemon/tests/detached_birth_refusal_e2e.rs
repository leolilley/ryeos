//! A detached child whose birth is cut after its reservation is sealed, and
//! whose project root then changes, is refused by startup reconcile with a
//! stored code.
//!
//! The detached spawn parks at the sealed-but-unborn boundary (a
//! crash-qualification build only) and the daemon is killed there, leaving a
//! sealed reservation with no child row. The live project directory is moved
//! aside and another created at the same path, and the daemon starts again on
//! the same boot: reconcile cannot birth the child, because the re-admitted
//! directory is not the one the reservation was sealed against. It keeps the
//! reservation and stores `resume_project_not_admitted` on it, and the
//! offline report `ryeos node doctor` reads lists the reservation with that
//! code. A later restart with the original root back keeps that refusal and
//! never births the child.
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
use common::mock_provider::MockProvider;
use common::{DaemonHarness, build_signed_headers_for_bytes};
use lillux::crypto::Ed25519SigningKey;
use serde_json::json;

const CUT: &str = "sealed_unborn";
const REFUSAL: &str = "resume_project_not_admitted";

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

fn plant_mock_provider(
    root: &Path,
    base_url: &str,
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
  base_url: "{base_url}"
body_template:
  model: "{{model}}"
  messages: "{{messages}}"
  tools: "{{tools}}"
  stream: "{{stream}}"
auth: {{}}
headers: {{}}
schemas:
  accounting:
    require_usage: true
  streaming:
    mode: delta_merge
  output_limit:
    path: max_tokens
    semantics: provider_native_output_tokens
pricing:
  input_per_million: "0.0"
  output_per_million: "0.0"
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("mock.yaml"), signed)?;
    Ok(())
}

fn plant_routing(root: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let body = "tiers:\n  general:\n    provider: mock\n    model: mock-model\n    context_window: 200000\n";
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join("model_routing.yaml"), signed)?;
    Ok(())
}

fn plant_directive(project: &Path, signer: &Ed25519SigningKey) {
    let dir = project.join(".ryeos/directives");
    std::fs::create_dir_all(&dir).expect("directives dir");
    let body = "---\nname: refused\ncategory: \"\"\ndescription: \"declares a hard spend limit\"\nmodel:\n  tier: general\nlimits:\n  spend_usd: \"1\"\n---\nSay hello.\n";
    let signed = lillux::signature::sign_content(body, signer, "<!--", Some("-->"));
    std::fs::write(dir.join("refused.md"), signed).expect("write directive");
}

fn plant_graph(project: &Path, signer: &Ed25519SigningKey, name: &str, body: &str) {
    let dir = project.join(".ryeos/graphs");
    std::fs::create_dir_all(&dir).expect("graphs dir");
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join(format!("{name}.yaml")), signed).expect("write graph");
}

/// Launches the same directive detached and returns at once.
const DETACH_PARENT: &str = r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.directive.refused
config:
  start: launch
  nodes:
    launch:
      node_type: action
      detach: true
      action:
        item_id: "directive:refused"
        ref_bindings:
          model: "directive:refused"
        params: {}
      next: {type: unconditional, to: done}
    done:
      node_type: return
      output: {launched: true}
"#;

/// POST the live-root parent graph from a task: the request parks with the
/// spawn at the cut and ends with the daemon.
async fn start_execute_request(
    harness: &DaemonHarness,
    project_path: &Path,
) -> tokio::task::JoinHandle<Result<u16, String>> {
    let url = format!("http://{}/execute", harness.bind);
    let body = json!({
        "item_ref": "graph:detach_parent",
        "ref_bindings": {},
        "project_path": project_path.to_str().expect("UTF-8 project path"),
        "parameters": {},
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
        Ok(response.status().as_u16())
    })
}

/// Wait until the daemon announces the parked boundary on stderr.
async fn wait_for_cut(harness: &mut DaemonHarness) {
    let marker = format!(
        "{}detached_birth:{CUT}",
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
            "daemon did not reach the detached birth cut within 120s; stderr:\n{stderr}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sealed_unborn_detached_child_whose_root_was_replaced_is_refused_and_reported() {
    let mock = MockProvider::start(Vec::new()).await;
    let url = mock.base_url.clone();
    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        register_config_fixture_bundle(
            state_path,
            "fixture-refusal-model-config",
            fixture,
            |root| plant_mock_provider(root, &url, &fixture.publisher),
        )?;
        plant_vault_with_zen_key(state_path)?;
        Ok(())
    };
    let (mut harness, fixture) = DaemonHarness::start_fast_with(plant, |command| {
        command.env(ryeos_app::env_contract::DETACHED_BIRTH_TEST_CUT_ENV, CUT);
    })
    .await
    .expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_routing(project.path(), &fixture.publisher).expect("routing");
    plant_directive(project.path(), &fixture.publisher);
    plant_graph(
        project.path(),
        &fixture.publisher,
        "detach_parent",
        DETACH_PARENT,
    );

    let request = start_execute_request(&harness, project.path()).await;
    wait_for_cut(&mut harness).await;
    harness.kill_daemon().await.expect("kill daemon at the cut");
    request.abort();

    let aside = tempfile::tempdir().expect("aside tempdir");
    std::fs::rename(project.path(), aside.path().join("original"))
        .expect("move the project directory aside");
    std::fs::create_dir(project.path()).expect("create a new directory at the same path");
    harness
        .respawn_with(|_| {})
        .await
        .expect("respawn daemon on the same boot");

    // Startup reconcile stores the refusal on the kept reservation and
    // mirrors it into the report doctor reads.
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(harness.state_path.clone()).state();
    let deadline = Instant::now() + Duration::from_secs(60);
    let report = loop {
        if let Ok(Some(report)) = ryeos_app::detached_birth_refusal_report::read_report(&state_dir)
        {
            break report;
        }
        if Instant::now() >= deadline {
            let stderr = harness.drain_stderr_nonblocking().await;
            panic!("no detached birth refusal was reported\n--- daemon stderr ---\n{stderr}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert_eq!(report.reservations.len(), 1, "{report:#?}");
    let reservation = &report.reservations[0];
    assert_eq!(reservation.code, REFUSAL, "{report:#?}");
    assert!(!reservation.operation_id.is_empty(), "{report:#?}");
    assert!(!reservation.child_thread_id.is_empty(), "{report:#?}");

    harness
        .kill_daemon()
        .await
        .expect("stop daemon before the project is removed");
    std::fs::remove_dir(project.path()).expect("remove the replacement directory");
    std::fs::rename(aside.path().join("original"), project.path())
        .expect("restore the project directory");

    // With the original root back the reservation could now be born, but the
    // refusal stored on it stands: a restart keeps the reservation and never
    // births its child, which would have no lineage event.
    let child = reservation.child_thread_id.clone();
    harness
        .respawn_with(|command| {
            command.env_remove(ryeos_app::env_contract::DETACHED_BIRTH_TEST_CUT_ENV);
        })
        .await
        .expect("respawn daemon with the root restored");
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        harness.get_thread(&child).await.ok().flatten().is_none(),
        "a reservation with a stored refusal was born after restart"
    );
    let report = ryeos_app::detached_birth_refusal_report::read_report(&state_dir)
        .expect("read the report")
        .expect("the report stays");
    assert_eq!(report.reservations.len(), 1, "{report:#?}");
    assert_eq!(report.reservations[0].code, REFUSAL, "{report:#?}");
    harness.kill_daemon().await.expect("stop daemon");
}
