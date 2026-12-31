// Scratch proof of the e2e shard planner on a crash-only change; not for merge.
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
) -> tokio::task::JoinHandle<Result<(u16, String), String>> {
    let key = harness.user_key.clone().expect("operator key");
    start_execute_request_as(harness, &key, project_path).await
}

/// [`start_execute_request`] signed by `key`.
async fn start_execute_request_as(
    harness: &DaemonHarness,
    key: &Ed25519SigningKey,
    project_path: &Path,
) -> tokio::task::JoinHandle<Result<(u16, String), String>> {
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
        key,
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
        let body = response.text().await.unwrap_or_default();
        eprintln!("an execute request ended with {status}: {body}");
        Ok((status, body))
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

const PROJECT_A: &str = "birth-refusal-a";
const PROJECT_B: &str = "birth-refusal-b";
/// A well-formed thread id no node holds.
const ABSENT_THREAD: &str = "T-00000000-0000-4000-8000-000000000000";

/// Wait until the daemon has announced the parked boundary `count` times.
async fn wait_for_cuts(
    harness: &DaemonHarness,
    count: usize,
    requests: &[(
        &str,
        &tokio::task::JoinHandle<Result<(u16, String), String>>,
    )],
) {
    let marker = format!(
        "{}detached_birth:{CUT}",
        ryeos_app::env_contract::TEST_CRASH_CUT_REACHED_PREFIX
    );
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let reached = harness
            .stderr_so_far()
            .lines()
            .filter(|line| line.contains(&marker))
            .count();
        if reached >= count {
            return;
        }
        // A request that ended before the cut was refused or failed: say how.
        for (who, request) in requests {
            assert!(
                !request.is_finished(),
                "{who}'s request ended before its detached birth reached the cut \
                 ({reached} of {count} reached it)"
            );
        }
        assert!(
            Instant::now() < deadline,
            "{reached} of {count} detached births reached the cut within 120s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A signed `/execute` call of a projectless service as `key`.
async fn service_as(
    harness: &DaemonHarness,
    key: &Ed25519SigningKey,
    item_ref: &str,
    parameters: serde_json::Value,
) -> (reqwest::StatusCode, serde_json::Value) {
    let body = json!({
        "item_ref": item_ref,
        "ref_bindings": {},
        "parameters": parameters,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait
        ),
    });
    let bytes = serde_json::to_vec(&body).expect("encode the request");
    let headers = build_signed_headers_for_bytes(
        key,
        harness.node_key.as_ref().expect("node key"),
        "POST",
        "/execute",
        &bytes,
    );
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", harness.bind))
        .header("content-type", "application/json")
        .body(bytes);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = request.send().await.expect("send the service call");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

/// The rows of the threads `key` lists.
async fn thread_rows_of(
    harness: &DaemonHarness,
    key: &Ed25519SigningKey,
) -> Vec<serde_json::Value> {
    let (status, body) =
        service_as(harness, key, "service:threads/list", json!({"limit": 200})).await;
    assert!(status.is_success(), "threads/list: {status} {body:#}");
    body.pointer("/result/rows")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("threads/list answered no rows: {body:#}"))
        .clone()
}

/// The ids of the threads `key` lists.
async fn thread_ids_of(harness: &DaemonHarness, key: &Ed25519SigningKey) -> Vec<String> {
    thread_rows_of(harness, key)
        .await
        .iter()
        .map(|row| row["thread_id"].as_str().expect("row thread_id").to_owned())
        .collect()
}

/// Everything `key` reads of its own threads, as one string.
async fn everything_read_by(harness: &DaemonHarness, key: &Ed25519SigningKey) -> String {
    let mut all = String::new();
    for id in thread_ids_of(harness, key).await {
        let (status, body) = service_as(
            harness,
            key,
            "service:threads/get",
            json!({"thread_id": id}),
        )
        .await;
        assert!(status.is_success(), "threads/get {id}: {status} {body:#}");
        all.push_str(&body.to_string());
    }
    all
}

/// Two identities each park a detached child at the sealed boundary. Only
/// B's live root is replaced before the restart: B's reservation is refused
/// and listed with B's operation, B's parent ends with the same code, A's
/// child is born, and nothing A can read carries the code.
#[tokio::test(flavor = "multi_thread")]
async fn one_identitys_refused_birth_is_stored_and_listed_and_the_other_identitys_child_is_born() {
    let mock = MockProvider::start(Vec::new()).await;
    let url = mock.base_url.clone();
    // Both identities are members, so neither reads the other's threads the
    // way the node operator would.
    let key_a = Ed25519SigningKey::from_seed(&[0x64_u8; 32]);
    let key_b = Ed25519SigningKey::from_seed(&[0x63_u8; 32]);
    let member_keys = [key_a.clone(), key_b.clone()];
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_config_fixture_bundle(
                state_path,
                "fixture-refusal-model-config",
                fixture,
                |root| plant_mock_provider(root, &url, &fixture.publisher),
            )?;
            plant_vault_with_zen_key(state_path)?;
            // A member reaches only what it owns; the capability its graph
            // declares is held at scope any, because a launch lends only those.
            for member in &member_keys {
                common::fast_fixture::write_member_key(
                    state_path,
                    member,
                    &fixture.node,
                    &[
                        "ryeos.execute.*",
                        "ryeos.read.project.live",
                        "ryeos.write.project.live",
                    ],
                    &["ryeos.execute.directive.refused"],
                )?;
            }
            Ok(())
        };
    let (mut harness, fixture) = DaemonHarness::start_fast_with(plant, |command| {
        command.env(ryeos_app::env_contract::DETACHED_BIRTH_TEST_CUT_ENV, CUT);
    })
    .await
    .expect("start daemon");

    let mut projects = Vec::new();
    for (key, name) in [(&key_a, PROJECT_A), (&key_b, PROJECT_B)] {
        let project = tempfile::tempdir().expect("project tempdir");
        std::fs::create_dir_all(project.path().join(".ryeos")).expect("project .ryeos");
        std::fs::write(
            project.path().join(".ryeos/manifest.yaml"),
            format!("name: {name}\n"),
        )
        .expect("project manifest");
        plant_routing(project.path(), &fixture.publisher).expect("routing");
        plant_directive(project.path(), &fixture.publisher);
        plant_graph(
            project.path(),
            &fixture.publisher,
            "detach_parent",
            DETACH_PARENT,
        );
        harness
            .register_checkout_for_key(key, project.path(), name)
            .expect("register the checkout");
        projects.push(project);
    }
    let (project_a, project_b) = (&projects[0], &projects[1]);

    let request_a = start_execute_request_as(&harness, &key_a, project_a.path()).await;
    let request_b = start_execute_request_as(&harness, &key_b, project_b.path()).await;
    wait_for_cuts(&harness, 2, &[("A", &request_a), ("B", &request_b)]).await;
    let parent_a = thread_ids_of(&harness, &key_a).await;
    let parent_b = thread_ids_of(&harness, &key_b).await;
    if (parent_a.len(), parent_b.len()) != (1, 1) {
        eprintln!(
            "A lists: {:#?}\nB lists: {:#?}",
            thread_rows_of(&harness, &key_a).await,
            thread_rows_of(&harness, &key_b).await
        );
    }
    assert_eq!(
        (parent_a.len(), parent_b.len()),
        (1, 1),
        "{parent_a:?} {parent_b:?}"
    );
    harness
        .kill_daemon()
        .await
        .expect("kill daemon at the cuts");
    request_a.abort();
    request_b.abort();

    // Only B's root is replaced, at the same path.
    let aside = tempfile::tempdir().expect("aside tempdir");
    std::fs::rename(project_b.path(), aside.path().join("original"))
        .expect("move B's project directory aside");
    std::fs::create_dir(project_b.path()).expect("create a new directory at the same path");
    // The new directory is a project of the same name, so only its identity
    // differs: the parent's own resume is refused for that, not earlier for
    // a root with no `.ryeos` directory.
    std::fs::create_dir_all(project_b.path().join(".ryeos")).expect("new project .ryeos");
    std::fs::write(
        project_b.path().join(".ryeos/manifest.yaml"),
        format!("name: {PROJECT_B}\n"),
    )
    .expect("new project manifest");
    harness
        .respawn_with(|command| {
            command.env_remove(ryeos_app::env_contract::DETACHED_BIRTH_TEST_CUT_ENV);
        })
        .await
        .expect("respawn daemon on the same boot");

    // A's detached child is born across the restart.
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if thread_ids_of(&harness, &key_a).await.len() >= 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "A's detached child was never born"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // Reconcile stores B's refusal and mirrors it into the report doctor
    // reads: exactly one reservation, whose child is not A's.
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(harness.state_path.clone()).state();
    let deadline = Instant::now() + Duration::from_secs(60);
    let report = loop {
        if let Ok(Some(report)) = ryeos_app::detached_birth_refusal_report::read_report(&state_dir)
        {
            break report;
        }
        assert!(
            Instant::now() < deadline,
            "no detached birth refusal was reported"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert_eq!(report.reservations.len(), 1, "{report:#?}");
    assert_eq!(report.reservations[0].code, REFUSAL, "{report:#?}");
    assert!(
        !report.reservations[0].operation_id.is_empty(),
        "{report:#?}"
    );
    let refused_child = report.reservations[0].child_thread_id.clone();
    // The listed reservation is B's parent's: the report names the thread
    // that made the detach, and that is B's parent, not A's.
    assert_eq!(
        report.reservations[0].parent_thread_id, parent_b[0],
        "the reservation belongs to B's parent: {report:#?}"
    );
    assert_ne!(
        report.reservations[0].parent_thread_id, parent_a[0],
        "{report:#?}"
    );
    assert!(
        harness
            .get_thread(&refused_child)
            .await
            .ok()
            .flatten()
            .is_none(),
        "the refused child was born"
    );

    // B's parent ends failed with the typed refusal, read by B.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (status, body) = service_as(
            &harness,
            &key_b,
            "service:threads/get",
            json!({"thread_id": parent_b[0]}),
        )
        .await;
        assert!(status.is_success(), "B reads its parent: {status} {body:#}");
        if body.pointer("/result/thread/status") == Some(&json!("failed")) {
            // The member's read of a settled thread carries the typed
            // outcome code, and no error object.
            assert_eq!(
                body.pointer("/result/result/outcome_code"),
                Some(&json!(REFUSAL)),
                "B's parent ends with the typed refusal: {body:#}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "B's parent never ended failed: {body:#}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // A reads B's parent as it reads a thread that does not exist.
    let (status, body) = service_as(
        &harness,
        &key_a,
        "service:threads/get",
        json!({"thread_id": parent_b[0]}),
    )
    .await;
    let (absent_status, absent_body) = service_as(
        &harness,
        &key_a,
        "service:threads/get",
        json!({"thread_id": ABSENT_THREAD}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND, "{body:#}");
    assert_eq!(
        (
            status,
            body.to_string()
                .replace(parent_b[0].as_str(), ABSENT_THREAD)
        ),
        (absent_status, absent_body.to_string()),
        "A's read of B's parent is the answer on a thread that does not exist"
    );
    assert!(body.to_string().contains("not_found"), "{body:#}");
    let a_reads = everything_read_by(&harness, &key_a).await;
    assert!(
        !a_reads.contains(REFUSAL),
        "A's threads show B's refusal: {a_reads}"
    );
    harness.kill_daemon().await.expect("stop daemon");
}
