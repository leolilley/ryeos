//! A worker turn open when the node is stopped is cut: under the next start the
//! turn is abandoned and the run ends cancelled, with no turn run twice.
//!
//! The `claude-code` bundle's adapter runs in stub mode, as in the worker
//! follow suite, so no model and no network are involved; the stub holds one
//! turn open so the node is stopped while it runs. A host that cannot qualify
//! process scopes skips the case, or fails it when
//! `RYEOS_TEST_REQUIRE_PROCESS_SCOPES` is set.

use super::supervision_cli::{StopOnDrop, is_ready, ryeos, wait_ready};
use ryeosd::test_support as common;

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::runtime_db::NewCredentialProfile;
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_app::test_support::TestStateStore;
use ryeos_node_runtime::identity::NodeIdentity;
use serde_json::{Value, json};

use common::DaemonHarness;
use common::fast_fixture::FastFixture;

const BUNDLE_NAME: &str = "claude-code";
const TURN_ITEM: &str = "worker_execution:claude-code/bounded-turn";
/// A synthetic test bundle holding one item: the bundle's trusted-lane
/// environment without its pinned Claude Code tree, which the stub-driven
/// turns never run.
const ENVIRONMENT_BUNDLE: &str = "claude-code-stub-environment-fixture";
const ENVIRONMENT_REF: &str =
    "config:claude-code-stub-environment-fixture/environments/trusted-lane";
const CREDENTIAL_PROFILE_ID: &str = "credential:claude-code-follow-e2e";

/// The two host-provided names the bundle's environment delivers.
const KEY_NAME: &str = "ANTHROPIC_API_KEY";
const URL_NAME: &str = "ANTHROPIC_BASE_URL";
const KEY_VALUE: &str = "stub-key-follow-e2e-0123456789abcdef";
const URL_VALUE: &str = "http://127.0.0.1:9";

/// The turn prompt. The stub reports `prompt.len() / 4` input tokens and
/// `text.len() / 4` output tokens, which the cost assertions rely on.
const PROMPT: &str = "Summarise the project in one short line.";
const ANSWER_TEXT: &str = "answer text";

#[allow(dead_code)]
fn principal_of_fingerprint(fingerprint: &str) -> String {
    format!("fp:{fingerprint}")
}

fn open_daemon_state(state_path: &Path) -> Result<TestStateStore> {
    let identity_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/private_key.pem");
    let identity = NodeIdentity::load(&identity_path)
        .with_context(|| format!("load daemon identity {}", identity_path.display()))?;
    let signer = std::sync::Arc::new(NodeIdentitySigner::from_identity(&identity));
    let mut head_trust = ryeos_state::refs::TrustStore::new();
    head_trust.insert(
        identity.fingerprint().to_owned(),
        identity.verifying_key().clone(),
    );
    TestStateStore::open(state_path, signer, std::sync::Arc::new(head_trust))
}

/// Replace the node-signed `sealed_vault_names` section so that `operator` is
/// the only recipient and writer of both delivered names.
fn write_sealed_vault_names(
    state_path: &Path,
    node: &Ed25519SigningKey,
    principals: &[String],
) -> Result<()> {
    // The policy requires the principal entries sorted and unique.
    let mut principals = principals.to_vec();
    principals.sort();
    principals.dedup();
    let list = json!({"principals": principals, "capabilities": []});
    let entry = |name: &str| json!({"name": name, "recipients": list, "writers": list});
    let body = serde_yaml::to_string(&json!({
        "schema": 1,
        "names": [entry(KEY_NAME), entry(URL_NAME)],
    }))?;
    let signed = lillux::signature::sign_content(&body, node, "#", None);
    std::fs::write(
        state_path.join(".ryeos/node/policies/sealed_vault_names.yaml"),
        signed,
    )?;
    Ok(())
}

fn plant_sealed_vault_secrets(state_path: &Path, secrets: &HashMap<String, String>) -> Result<()> {
    let vault_dir = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault");
    let sk = lillux::vault::VaultSecretKey::generate();
    lillux::vault::write_secret_key(&vault_dir.join("private_key.pem"), &sk)?;
    let pk = sk.public_key();
    lillux::vault::write_public_key(&vault_dir.join("public_key.pem"), &pk)?;
    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    ryeos_app::vault::write_sealed_secrets(&store_path, &pk, secrets)?;
    Ok(())
}

/// Install the prepared `claude-code` bundle exactly as published, the sealed
/// vault holding its two delivered names, and an operator-owned credential
/// profile that activates from them.
fn plant_claude_code(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    plant_claude_code_for(state_path, fixture, &[])
}

/// [`plant_claude_code`], and for each of `holders` (a short name and its key)
/// a credential profile of its own, owned by that key, on a home of its own;
/// the sealed names are delivered to the operator and to each holder.
fn plant_claude_code_for(
    state_path: &Path,
    fixture: &FastFixture,
    holders: &[(&str, &Ed25519SigningKey)],
) -> Result<()> {
    common::require_bundles_prepared(&["core", BUNDLE_NAME])
        .context("the claude-code bundle must be prepared (populated and published) first")?;
    plant_sealed_vault_secrets(
        state_path,
        &HashMap::from([
            (KEY_NAME.to_owned(), KEY_VALUE.to_owned()),
            (URL_NAME.to_owned(), URL_VALUE.to_owned()),
        ]),
    )?;
    let operator = principal_of_fingerprint(&fixture.user_fp());
    let mut recipients = vec![operator.clone()];
    recipients.extend(
        holders
            .iter()
            .map(|(_, key)| principal_of_fingerprint(&fingerprint_hex(key))),
    );
    write_sealed_vault_names(state_path, &fixture.node, &recipients)?;

    let runtime_state = state_path.join(ryeos_engine::AI_DIR).join("state");
    ryeos_app::private_artifact_home::create(&runtime_state, BUNDLE_NAME, &BTreeMap::new())?;
    let store = open_daemon_state(state_path)?;
    let activation =
        || ryeos_app::runtime_db::CredentialActivation::delivered_secret([KEY_NAME, URL_NAME]);
    store.create_credential_profile(NewCredentialProfile {
        activation: activation()?,
        profile_id: CREDENTIAL_PROFILE_ID,
        owner_principal: &operator,
        owner_identity: &ryeos_engine::trust::SuccessionGraph::default()
            .ownership_of(operator.strip_prefix("fp:").unwrap_or(&operator))
            .unwrap()
            .principal,
        home_id: BUNDLE_NAME,
    })?;
    for (name, key) in holders {
        let owner = principal_of_fingerprint(&fingerprint_hex(key));
        let home_id = holder_home_id(name);
        ryeos_app::private_artifact_home::create(&runtime_state, &home_id, &BTreeMap::new())?;
        store.create_credential_profile(NewCredentialProfile {
            activation: activation()?,
            profile_id: &holder_profile_id(name),
            owner_principal: &owner,
            owner_identity: &ryeos_engine::trust::SuccessionGraph::default()
                .ownership_of(owner.strip_prefix("fp:").unwrap_or(&owner))
                .unwrap()
                .principal,
            home_id: &home_id,
        })?;
    }
    Ok(())
}

fn fingerprint_hex(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
        .trim_start_matches("fp:")
        .to_owned()
}

fn holder_profile_id(name: &str) -> String {
    format!("{CREDENTIAL_PROFILE_ID}-{name}")
}

fn holder_home_id(name: &str) -> String {
    format!("{BUNDLE_NAME}-{name}")
}

/// The graph's declared authority: the turn item, its environment, and the
fn write_graph(project: &Path, signer: &Ed25519SigningKey, name: &str, body: &str) -> Result<()> {
    let graphs = project.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs)?;
    std::fs::write(
        graphs.join(format!("{name}.yaml")),
        lillux::signature::sign_content(body, signer, "#", None),
    )?;
    Ok(())
}
fn plant_turn_graph(
    project: &Path,
    signer: &Ed25519SigningKey,
    name: &str,
    item: &str,
    session_start: Option<&Value>,
    continue_from: Option<&str>,
    stub: &Value,
) -> Result<()> {
    plant_turn_graph_on(
        project,
        signer,
        name,
        item,
        CREDENTIAL_PROFILE_ID,
        session_start,
        continue_from,
        stub,
    )
}

/// [`plant_turn_graph`] naming the credential profile `profile_id`: the same
/// declared capabilities, item, environment and turn whoever's profile it is.
#[allow(clippy::too_many_arguments)]
fn plant_turn_graph_on(
    project: &Path,
    signer: &Ed25519SigningKey,
    name: &str,
    item: &str,
    profile_id: &str,
    session_start: Option<&Value>,
    continue_from: Option<&str>,
    stub: &Value,
) -> Result<()> {
    let capability = item
        .strip_prefix("worker_execution:")
        .context("turn item is not a worker execution")?;
    let continue_line = continue_from
        .map(|id| format!("          continue_from: \"{id}\"\n"))
        .unwrap_or_default();
    let session_start_line = session_start
        .map(|payload| format!("            session_start_payload: {payload}\n"))
        .unwrap_or_default();
    let body = format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.worker_execution.{capability}
      - ryeos.execute.config.claude-code-stub-environment-fixture/environments/trusted-lane
      - ryeos.runtime.dedicated_session.start
      - ryeos.runtime.dedicated_session.command
      - ryeos.runtime.dedicated_session.terminate
config:
  start: turn
  nodes:
    turn:
      node_type: action
      follow: true
      action:
        item_id: "{item}"
        ref_bindings:
          environment: "{ENVIRONMENT_REF}"
        params:
          credential_profile_id: "{profile_id}"
{continue_line}          goal:
{session_start_line}            turn_start_payload:
              prompt: "{PROMPT}"
              stub: {stub}
      assign:
        child_thread_id: "${{result.child_thread_id}}"
        status: "${{result.status}}"
        outcome_kind: "${{result.outcome_kind}}"
        text: "${{result.result.result.text}}"
      on_error: recover
      next:
        type: unconditional
        to: done
    done:
      node_type: return
      output:
        probe:
          route: completed
          child_thread_id: "${{state.child_thread_id}}"
          status: "${{state.status}}"
          outcome_kind: "${{state.outcome_kind}}"
          text: "${{state.text}}"
    recover:
      node_type: return
      output:
        probe:
          route: recovered
          child_thread_id: "${{state._outcome.child_thread_id}}"
          status: "${{state._outcome.status}}"
          outcome_kind: "${{state._outcome.outcome_kind}}"
          outcome_dump: "${{state._outcome}}"
"#
    );
    write_graph(project, signer, name, &body)
}

/// Install [`ENVIRONMENT_REF`]: the bundle's trusted-lane environment with no
/// external content and a literal executable path, in a synthetic bundle
/// signed by the fixture publisher. The stub driver never runs the path.
fn plant_stub_environment(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    let source = common::workspace_root()
        .join("bundles")
        .join(BUNDLE_NAME)
        .join(".ryeos/config/claude-code/environments/trusted-lane.yaml");
    let body = lillux::signature::strip_signature_lines(&std::fs::read_to_string(&source)?);
    let mut item: serde_yaml::Value = serde_yaml::from_str(&body)?;
    item["category"] = serde_yaml::Value::from(format!("{ENVIRONMENT_BUNDLE}/environments"));
    item["external_content"] = serde_yaml::Value::Sequence(Vec::new());
    let executable: serde_yaml::Value =
        serde_yaml::from_str("{kind: literal, value: /stub/claude-code/bin/claude}")?;
    item["configuration"]["process_environment"]["CLAUDE_CODE_EXECUTABLE"] = executable;
    let bundle_root = state_path.join(".ryeos/bundles").join(ENVIRONMENT_BUNDLE);
    let path = bundle_root.join(format!(
        ".ryeos/config/{ENVIRONMENT_BUNDLE}/environments/trusted-lane.yaml"
    ));
    std::fs::create_dir_all(path.parent().context("item path has no parent")?)?;
    std::fs::write(
        &path,
        lillux::signature::sign_content_at(
            &serde_yaml::to_string(&item)?,
            &fixture.publisher,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )?;
    common::fast_fixture::register_fixture_bundle(
        state_path,
        ENVIRONMENT_BUNDLE,
        &bundle_root,
        fixture,
    )
}

async fn start_node() -> Result<(DaemonHarness, FastFixture)> {
    start_node_with(|_| {}).await
}

async fn start_node_with(
    tweak: impl FnOnce(&mut tokio::process::Command),
) -> Result<(DaemonHarness, FastFixture)> {
    DaemonHarness::start_fast_development_hosted_with(
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            plant_claude_code(state_path, fixture)?;
            plant_stub_environment(state_path, fixture)
        },
        tweak,
    )
    .await
}

/// How long the stub holds the turn open. The node is stopped seconds after
/// the turn starts, so a turn that ends at its own time ends long after the
/// stop; the test waits for that end.
const HOLD_MS: u64 = 90_000;

/// The events of the worker thread, in chain order.
async fn worker_events(daemon: &DaemonHarness, worker: &str) -> Vec<String> {
    daemon
        .principal_events()
        .await
        .into_iter()
        .filter(|(thread, _, _)| thread == worker)
        .map(|(_, event, _)| event)
        .collect()
}

fn terminal_events(events: &[String]) -> Vec<&str> {
    events
        .iter()
        .map(String::as_str)
        .filter(|event| ryeos_api::routes::invokers::stream_helpers::is_terminal(event))
        .collect()
}

/// The documented supervision steps, run as the page gives them:
/// `ryeos node status` until it reports `running`, `ryeos stop`, then
/// `ryeos start`. The node's first start is the fixture's (its `ryeos init`).
///
/// A worker turn is held open by the stub when the node is stopped. The
/// worker's own record shows that the run was not finished at the stop, that
/// the turn was abandoned and the run ended cancelled after the start (the
/// node was down in between, so only the new incarnation could write it), and
/// that no second turn was run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_worker_turn_is_abandoned_and_its_run_cancelled_by_the_documented_stop_and_start()
-> Result<()> {
    let (mut daemon, fixture) = start_node().await?;
    let project = common::process_scopes::tempdir()?;
    plant_turn_graph(
        project.path(),
        &fixture.publisher,
        "held",
        TURN_ITEM,
        Some(&json!({"stub": {}})),
        None,
        &json!({"duration_ms": HOLD_MS, "outcome": "completed", "text": ANSWER_TEXT}),
    )?;
    wait_ready(&daemon, "before the launch").await?;
    // `Accepted` answers once the run is accepted, not when it ends.
    let (status, body) = daemon
        .post_json(
            "/execute/launch",
            json!({
                "launch_id": format!("L-{:032x}", std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_nanos()),
                "item_ref": "graph:held",
                "ref_bindings": {},
                "project_path": project.path(),
                "parameters": {},
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_pinned_capture(
                    ryeos_app::execution_policy::ExecutionResponse::Accepted,
                )
                .retain_child_results()?,
            }),
        )
        .await?;
    anyhow::ensure!(
        status.is_success(),
        "graph launch returned {status}: {body:#}"
    );
    let deadline = Instant::now() + Duration::from_secs(90);
    let worker = loop {
        let events = daemon.principal_events().await;
        let mut per_thread: BTreeMap<&str, usize> = BTreeMap::new();
        for (thread, event, _) in &events {
            if event == "hosted_command.contacting" {
                *per_thread.entry(thread.as_str()).or_default() += 1;
            }
        }
        if let Some((thread, _)) = per_thread.into_iter().find(|(_, count)| *count >= 2) {
            break thread.to_owned();
        }
        if Instant::now() >= deadline {
            let stderr = daemon.drain_stderr_nonblocking().await;
            if stderr.contains("qualified node process-scope support") {
                common::process_scopes::skip_or_fail_unqualified(
                    "supervision suite: no qualified node process-scope support",
                );
                eprintln!("SKIPPED: the supervision proof did not run on this host");
                return Ok(());
            }
            anyhow::bail!("the held turn never started.\n--- daemon stderr ---\n{stderr}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    // The record just before the stop: the run is in flight.
    let before = worker_events(&daemon, &worker).await;
    assert!(
        terminal_events(&before).is_empty(),
        "the run must be in flight at the stop: {before:?}"
    );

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
    if !started.status.success() {
        let inhibited = std::fs::read_to_string(
            daemon
                .state_path
                .join(".ryeos/state/restart-inhibited.json"),
        )
        .unwrap_or_default();
        let doctor = ryeos(&daemon, &["node", "doctor", "--app-root", &app_root]).await?;
        anyhow::bail!(
            "ryeos start failed: {}\n--- restart-inhibited.json ---\n{inhibited}\n--- node doctor ---\n{}{}\n--- daemon stderr tail ---\n{}",
            String::from_utf8_lossy(&started.stderr),
            String::from_utf8_lossy(&doctor.stdout),
            String::from_utf8_lossy(&doctor.stderr),
            daemon.stderr_tail(300),
        );
    }
    wait_ready(&daemon, "after the start").await?;

    // The run is the same run and ends under the new incarnation.
    let deadline = Instant::now() + Duration::from_secs(240);
    let after = loop {
        let events = worker_events(&daemon, &worker).await;
        if !terminal_events(&events).is_empty() {
            break events;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "the run never ended after the start: {events:?}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    assert!(
        after.starts_with(&before),
        "the record before the stop is the start of the record after it\nbefore: {before:?}\nafter: {after:?}"
    );
    assert_eq!(
        terminal_events(&after),
        ["thread_cancelled"],
        "the cut turn ends the run once, cancelled: {after:?}"
    );
    assert!(
        after.len() > before.len(),
        "its end was written after the stop: {after:?}"
    );
    let count = |kind: &str| after.iter().filter(|event| *event == kind).count();
    assert_eq!(
        count("hosted_session.turn_started"),
        1,
        "no second turn: {after:?}"
    );
    assert_eq!(
        count("hosted_session.turn_abandoned"),
        1,
        "the turn is abandoned: {after:?}"
    );
    drop(guard);
    Ok(())
}

/// A dedicated-session command held in the daemon at the stop. The first
/// command the turn's runtime sends is parked inside its tracked request owner
/// (a feature-only hold), so the stop lands while it is open. The stop exits 0
/// with no restart record and no late task, the live tasks as the drain began
/// name the command, the command executed nothing, and after the documented
/// start the run ends once with no turn run twice.
#[cfg(feature = "crash-qualification-test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dedicated_session_command_held_at_the_stop_executes_nothing_and_the_run_ends_once()
-> Result<()> {
    let stage = "dedicated_command_held";
    let (mut gate, mut child) = common::runtime_phase_cut::RuntimePhaseCutGate::pair(stage)?;
    let (mut daemon, fixture) = start_node_with(|command| {
        child
            .configure_command(command, stage)
            .expect("configure the held-command channel");
    })
    .await?;
    let project = common::process_scopes::tempdir()?;
    plant_turn_graph(
        project.path(),
        &fixture.publisher,
        "held",
        TURN_ITEM,
        Some(&json!({"stub": {}})),
        None,
        &json!({"duration_ms": HOLD_MS, "outcome": "completed", "text": ANSWER_TEXT}),
    )?;
    wait_ready(&daemon, "before the launch").await?;
    let (status, body) = daemon
        .post_json(
            "/execute/launch",
            json!({
                "launch_id": format!("L-{:032x}", std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_nanos()),
                "item_ref": "graph:held",
                "ref_bindings": {},
                "project_path": project.path(),
                "parameters": {},
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_pinned_capture(
                    ryeos_app::execution_policy::ExecutionResponse::Accepted,
                )
                .retain_child_results()?,
            }),
        )
        .await?;
    anyhow::ensure!(
        status.is_success(),
        "graph launch returned {status}: {body:#}"
    );
    let evidence = gate
        .wait_reached_with_evidence()
        .await
        .context("the command did not reach the held boundary")?;
    assert_eq!(evidence, "tracked=true");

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
        "ryeos stop failed: {}{}",
        String::from_utf8_lossy(&stopped.stdout),
        String::from_utf8_lossy(&stopped.stderr)
    );
    let stderr = daemon.stderr_so_far();
    let live = stderr
        .lines()
        .find(|line| line.contains("state tasks live as the drain begins"))
        .unwrap_or_default();
    assert!(
        live.contains("runtime.dedicated_session_command"),
        "the held command must be live as the drain begins: {live:?}"
    );
    for refused in ["late_state_tasks", "native_custody_unresolved"] {
        assert!(
            !stderr.contains(refused),
            "the stop must close clean ({refused})\n{stderr}"
        );
    }
    assert!(
        common::restart_record::restart_inhibition_in(&daemon.state_path)?.is_none(),
        "an orderly end must not inhibit restart"
    );
    let store = open_daemon_state(&daemon.state_path)?;
    let events = daemon.principal_events().await;
    let contacted: Vec<&str> = events
        .iter()
        .filter(|(_, event, _)| event == "hosted_command.contacting")
        .map(|(thread, _, _)| thread.as_str())
        .collect();
    assert!(
        contacted.is_empty(),
        "the held command must have contacted no worker: {contacted:?}"
    );
    // The session's own command record: the held command was never settled.
    let mut threads: Vec<&str> = events
        .iter()
        .map(|(thread, _, _)| thread.as_str())
        .collect();
    threads.sort_unstable();
    threads.dedup();
    for thread in threads {
        for command in store.dedicated_session_commands(thread)? {
            assert_ne!(
                command.state, "completed",
                "the held command must not have settled: {command:?}"
            );
        }
    }
    drop(store);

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
        "ryeos start failed: {}{}",
        String::from_utf8_lossy(&started.stdout),
        String::from_utf8_lossy(&started.stderr)
    );
    wait_ready(&daemon, "after the start").await?;
    // The run the held command belonged to ends once under the new
    // incarnation, and no turn runs twice.
    let deadline = Instant::now() + Duration::from_secs(240);
    let after = loop {
        let events: Vec<(String, String)> = daemon
            .principal_events()
            .await
            .into_iter()
            .map(|(thread, event, _)| (thread, event))
            .collect();
        let terminal = events
            .iter()
            .filter(|(_, event)| ryeos_api::routes::invokers::stream_helpers::is_terminal(event))
            .count();
        if terminal >= 1 {
            break events;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "no run ended after the start: {events:?}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let turns = after
        .iter()
        .filter(|(_, event)| event == "hosted_session.turn_started")
        .count();
    assert!(turns <= 1, "no turn runs twice: {after:?}");
    drop(guard);
    Ok(())
}
