//! End-to-end: two turns in one OpenCode worker session on a real daemon.
//!
//! What this covers, and its limit:
//!
//! - The session item `worker_execution:opencode/session` and the structured
//!   session profile are used AS SHIPPED. The item resolves from the installed
//!   `opencode` bundle; the profile directory is copied from that bundle at test
//!   time, and the shipped worker's signed source digest, which the fixture
//!   worker keeps, admits only those exact bytes.
//! - The OpenCode binary is replaced by a named TEST DOUBLE of its server
//!   (`server_double.py` under the structured-session fixtures), captured as a signed bundle binary.
//! - The worker is derived at test time from the shipped
//!   `workers/opencode/hosted.yaml`, and the environment from the shipped
//!   `config/opencode/environments/default.yaml`. They differ from the shipped
//!   files only in the fields named in [`WORKER_NAMED_FIELDS`] and
//!   [`ENVIRONMENT_NAMED_FIELDS`]: the item category (the fixture bundle's
//!   namespace), the external content pins and the double, the environment's
//!   executable search (it names a removed pin) and its `worker_ref`. A test
//!   fails on any other difference.
//! - The shipped hosted and trusted-hosted workers and the default environment
//!   are load-validated as signed items here, without activation. The
//!   environment's launch-preparer validation is a unit test of that preparer.
//! - The node runs the trusted process-group lane of a hosted node. The
//!   credential profile is written to the stopped node's store.
//!
//! NOT covered: activation of the real pinned content, sign-in, the
//! `ryeos worker session` CLI verb (requests here are posted to the daemon),
//! restart recovery, and anything the real OpenCode server does.
//!
//! The Core and `opencode` bundles must be prepared, and the host must qualify
//! process scopes for a dedicated worker session: the shipped OpenCode worker
//! has no trusted lane. A host that cannot qualify them skips the session case;
//! a run in the real process-scope mode fails instead of skipping.

#![cfg(unix)]
#![recursion_limit = "256"]

use ryeosd::test_support as common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use ryeos_app::runtime_db::{CredentialActivation, NewCredentialProfile};
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_app::test_support::TestStateStore;
use ryeos_node_runtime::identity::NodeIdentity;
use serde_json::{Value, json};
use serde_yaml::Value as Yaml;

use common::DaemonHarness;
use common::fast_fixture::FastFixture;

const SESSION_ITEM: &str = "worker_execution:opencode/session";
/// The synthetic bundle holding the fixture worker, environment and double.
const BUNDLE_NAME: &str = "opencode-session-double";
const WORKER_REF: &str = "worker:opencode-session-double/hosted";
const ENVIRONMENT_REF: &str = "config:opencode-session-double/environments/default";
const DOUBLE_BINARY: &str = "opencode-server-double";
const CREDENTIAL_PROFILE_ID: &str = "credential:opencode-session-double";

const SHIPPED_WORKER: &str = "bundles/opencode/.ryeos/workers/opencode/hosted.yaml";
const SHIPPED_ENVIRONMENT: &str =
    "bundles/opencode/.ryeos/config/opencode/environments/default.yaml";
const SHIPPED_PROFILE_DIRECTORY: &str = "bundles/opencode/.ryeos/workers/opencode/lib/hosted";

/// Every field in which the fixture worker may differ from the shipped one.
const WORKER_NAMED_FIELDS: &[&str] = &["category", "external_content"];
/// Every field in which the fixture environment may differ from the shipped one.
const ENVIRONMENT_NAMED_FIELDS: &[&str] = &[
    "category",
    "worker_ref",
    "external_content",
    "configuration.executable_search",
    "configuration.process_environment",
];

/// The one delivered secret the fixture environment delivers in place of the
/// shipped environment's: the fixture's credential activation names this one.
const SECRET_NAME: &str = "OPENCODE_DOUBLE_TOKEN";

/// The double's one session id.
const SESSION_ID: &str = "ses_double00000000000000000001";
const DOUBLE_SOURCE: &str =
    include_str!("../../../tools/structured-session/fixtures/opencode/server_double.py");

const FIRST_PROMPT: &str = "first prompt for the test double";
const SECOND_PROMPT: &str = "second prompt for the test double";

fn shipped_document(relative: &str) -> Result<Yaml> {
    let path = common::workspace_root().join(relative);
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("read shipped item {}", path.display()))?;
    serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))
        .with_context(|| format!("parse shipped item {}", path.display()))
}

/// The shipped worker with its pinned OpenCode file replaced by the
/// double, under the fixture bundle's category.
fn fixture_worker_body() -> Result<String> {
    let mut document = shipped_document(SHIPPED_WORKER)?;
    document["category"] = Yaml::from(BUNDLE_NAME);
    document["external_content"] = serde_yaml::from_str(&format!(
        r#"- id: opencode
  kind: file
  bundle_binary: "bin:{DOUBLE_BINARY}"
  mode: captured
  mount_root: execution_runtime
  mount: opencode
"#
    ))?;
    Ok(serde_yaml::to_string(&document)?)
}

/// The shipped default environment without its pinned command tools, selecting
/// the fixture worker.
fn fixture_environment_body() -> Result<String> {
    let mut document = shipped_document(SHIPPED_ENVIRONMENT)?;
    document["category"] = Yaml::from(format!("{BUNDLE_NAME}/environments"));
    document["worker_ref"] = Yaml::from(WORKER_REF);
    document["external_content"] = Yaml::Sequence(Vec::new());
    document["configuration"]["executable_search"] = Yaml::Sequence(Vec::new());
    let variables = document["configuration"]["process_environment"]
        .as_mapping_mut()
        .ok_or_else(|| anyhow::anyhow!("shipped process environment is not a mapping"))?;
    // The fixture's credential activation delivers one secret, so the secrets
    // the shipped environment names give way to it.
    variables.retain(|_, value| value["kind"].as_str() != Some("delivered_secret"));
    variables.insert(
        Yaml::from(SECRET_NAME),
        serde_yaml::from_str(&format!("{{kind: delivered_secret, name: {SECRET_NAME}}}"))?,
    );
    Ok(serde_yaml::to_string(&document)?)
}

/// `document` without the named fields, each of which must be present. A dot
/// separates a nested field from its mapping.
fn without_fields(mut document: Yaml, fields: &[&str]) -> Result<Yaml> {
    for field in fields {
        let (parents, name) = match field.rsplit_once('.') {
            Some((parents, name)) => (Some(parents), name),
            None => (None, *field),
        };
        let mut target = &mut document;
        for parent in parents.into_iter().flat_map(|path| path.split('.')) {
            target = target
                .get_mut(parent)
                .with_context(|| format!("named field `{field}` has no `{parent}` mapping"))?;
        }
        target
            .as_mapping_mut()
            .and_then(|mapping| mapping.remove(name))
            .with_context(|| format!("named field `{field}` is absent"))?;
    }
    Ok(document)
}

fn assert_differs_only_in(shipped: &str, fixture_body: &str, fields: &[&str]) -> Result<()> {
    let fixture: Yaml = serde_yaml::from_str(fixture_body)?;
    let shipped_rest = without_fields(shipped_document(shipped)?, fields)?;
    let fixture_rest = without_fields(fixture, fields)?;
    anyhow::ensure!(
        shipped_rest == fixture_rest,
        "the fixture differs from {shipped} outside {fields:?}:\nshipped: {shipped_rest:#?}\nfixture: {fixture_rest:#?}"
    );
    Ok(())
}

fn copy_directory(source: &Path, destination: &Path) -> Result<()> {
    std::fs::create_dir_all(destination)?;
    for entry in std::fs::read_dir(source).with_context(|| format!("read {}", source.display()))? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            copy_directory(&entry.path(), &target)?;
        } else {
            anyhow::ensure!(
                kind.is_file(),
                "shipped profile entry {} is neither a file nor a directory",
                entry.path().display()
            );
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn write_signed(path: &Path, body: &str, fixture: &FastFixture) -> Result<()> {
    std::fs::create_dir_all(path.parent().context("fixture path has no parent")?)?;
    std::fs::write(
        path,
        lillux::signature::sign_content_at(
            body,
            &fixture.publisher,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )?;
    Ok(())
}

fn open_daemon_state(state_path: &Path) -> Result<TestStateStore> {
    let identity_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/private_key.pem");
    let identity = NodeIdentity::load(&identity_path)
        .with_context(|| format!("load daemon identity {}", identity_path.display()))?;
    let signer = Arc::new(NodeIdentitySigner::from_identity(&identity));
    let mut head_trust = ryeos_state::refs::TrustStore::new();
    head_trust.insert(
        identity.fingerprint().to_owned(),
        identity.verifying_key().clone(),
    );
    TestStateStore::open(state_path, signer, Arc::new(head_trust))
}

/// Install the fixture bundle (double, derived worker with the shipped profile
/// directory, derived environment) and an active credential profile owned by
/// the operator.
fn plant_opencode_double(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    let bundle_root = state_path.join(".ryeos/bundles").join(BUNDLE_NAME);
    let double = DOUBLE_SOURCE.replace("@@SESSION_ID@@", SESSION_ID);
    common::fast_fixture::install_signed_bundle_binary(
        &bundle_root,
        DOUBLE_BINARY,
        double.as_bytes(),
        &fixture.publisher,
    )?;

    let worker = fixture_worker_body()?;
    assert_differs_only_in(SHIPPED_WORKER, &worker, WORKER_NAMED_FIELDS)?;
    let worker_directory = bundle_root.join(format!(".ryeos/workers/{BUNDLE_NAME}"));
    copy_directory(
        &common::workspace_root().join(SHIPPED_PROFILE_DIRECTORY),
        &worker_directory.join("lib/hosted"),
    )?;
    write_signed(&worker_directory.join("hosted.yaml"), &worker, fixture)?;

    let environment = fixture_environment_body()?;
    assert_differs_only_in(SHIPPED_ENVIRONMENT, &environment, ENVIRONMENT_NAMED_FIELDS)?;
    write_signed(
        &bundle_root.join(format!(
            ".ryeos/config/{BUNDLE_NAME}/environments/default.yaml"
        )),
        &environment,
        fixture,
    )?;
    common::fast_fixture::register_fixture_bundle(state_path, BUNDLE_NAME, &bundle_root, fixture)?;

    let owner_principal = format!("fp:{}", fixture.user_fp());
    ryeos_app::private_artifact_home::create(
        &state_path.join(ryeos_engine::AI_DIR).join("state"),
        BUNDLE_NAME,
        &BTreeMap::new(),
    )?;
    let store = open_daemon_state(state_path)?;
    store.create_credential_profile(NewCredentialProfile {
        activation: CredentialActivation::delivered_secret([SECRET_NAME])?,
        profile_id: CREDENTIAL_PROFILE_ID,
        owner_principal: &owner_principal,
        owner_identity: &ryeos_engine::trust::SuccessionGraph::default()
            .ownership_of(
                owner_principal
                    .strip_prefix("fp:")
                    .unwrap_or(&owner_principal),
            )
            .unwrap()
            .principal,
        home_id: BUNDLE_NAME,
    })?;
    plant_vault_secret(state_path, fixture, &owner_principal)
}

/// The vault holds the one secret and its name ceiling admits the operator as
/// its only recipient and writer.
fn plant_vault_secret(state_path: &Path, fixture: &FastFixture, operator: &str) -> Result<()> {
    let vault_dir = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault");
    let secret_key = lillux::vault::VaultSecretKey::generate();
    lillux::vault::write_secret_key(&vault_dir.join("private_key.pem"), &secret_key)?;
    let public_key = secret_key.public_key();
    lillux::vault::write_public_key(&vault_dir.join("public_key.pem"), &public_key)?;
    ryeos_app::vault::write_sealed_secrets(
        &ryeos_app::vault::default_sealed_store_path(state_path),
        &public_key,
        &std::collections::HashMap::from([(SECRET_NAME.to_owned(), "double-token".to_owned())]),
    )?;
    let only_operator = json!({"principals": [operator], "capabilities": []});
    let body = serde_yaml::to_string(&json!({
        "schema": 1,
        "names": [{
            "name": SECRET_NAME,
            "recipients": only_operator,
            "writers": only_operator,
        }],
    }))?;
    std::fs::write(
        state_path.join(".ryeos/node/policies/sealed_vault_names.yaml"),
        lillux::signature::sign_content(&body, &fixture.node, "#", None),
    )?;
    Ok(())
}

/// What the node shows when a step of the session does not happen.
async fn evidence(daemon: &DaemonHarness, chain_root_id: &str) -> String {
    let mut text = String::new();
    if let Ok(Some(thread)) = daemon.get_thread(chain_root_id).await {
        text.push_str(&format!("thread: {thread}\n"));
    }
    if let Ok((_, status)) = daemon
        .post_execute(
            "service:worker-executions/status",
            ".",
            json!({"chain_root_id": chain_root_id}),
        )
        .await
    {
        text.push_str(&format!("status: {status}\n"));
    }
    // The worker's stderr tail reaches the thread's result only once the
    // thread settles, so cancel the session and read what it ended with.
    if daemon
        .post_execute(
            "service:worker-executions/terminate",
            ".",
            json!({"chain_root_id": chain_root_id, "reason": "cancelled"}),
        )
        .await
        .is_ok()
    {
        for _ in 0..80 {
            match daemon.get_thread(chain_root_id).await {
                Ok(Some(thread)) if thread.pointer("/thread/status") != Some(&json!("running")) => {
                    text.push_str(&format!("settled thread: {thread}\n"));
                    break;
                }
                _ => tokio::time::sleep(Duration::from_millis(250)).await,
            }
        }
    }
    if let Ok(Some(events)) = daemon.chain_events(chain_root_id).await {
        text.push_str("chain events:\n");
        for (_, kind, payload) in events {
            let mut line = format!("{kind} {payload}");
            line.truncate(600);
            text.push_str(&line);
            text.push('\n');
        }
    }
    text.push_str("daemon log, without the per-launch context lines:\n");
    for line in daemon.stderr_tail(3000).lines().filter(|line| {
        !line.contains("resolved project execution context")
            && !line.contains("cache metric aggregate")
            && !line.contains("StateStore contention")
    }) {
        text.push_str(line);
        text.push('\n');
    }
    text
}

async fn command(
    daemon: &DaemonHarness,
    chain_root_id: &str,
    key: &str,
    route_id: &str,
    payload: Value,
) -> Result<(reqwest::StatusCode, Value)> {
    daemon
        .post_execute(
            "service:worker-executions/command",
            ".",
            json!({
                "chain_root_id": chain_root_id,
                "idempotency_key": key,
                "route_id": route_id,
                "payload": payload,
            }),
        )
        .await
}

/// Retry the first session command until the worker has started and accepted
/// it.
async fn start_upstream_session(daemon: &DaemonHarness, chain_root_id: &str) -> Result<Value> {
    let mut last = None;
    // The first refusal is kept apart: later ones only say the worker is gone,
    // while the first names why the worker could not take the command.
    let mut first = None;
    for _ in 0..300 {
        let (status, body) = command(
            daemon,
            chain_root_id,
            "opencode-double-start",
            "session.start",
            json!({}),
        )
        .await?;
        if status == reqwest::StatusCode::OK {
            return Ok(body);
        }
        if first.is_none() {
            first = Some((status, body.clone()));
        }
        last = Some((status, body));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!(
        "the session never accepted its first command.\nfirst answer: {first:?}\nlast answer: {last:?}"
    )
}

fn command_sequence(response: &Value) -> Result<u64> {
    response
        .pointer("/result/command_sequence")
        .and_then(Value::as_u64)
        .with_context(|| format!("command response names no sequence: {response}"))
}

async fn observe_command(
    daemon: &DaemonHarness,
    chain_root_id: &str,
    sequence: u64,
) -> Result<(reqwest::StatusCode, Value)> {
    daemon
        .post_execute(
            "service:worker-executions/command-observation",
            ".",
            json!({
                "chain_root_id": chain_root_id,
                "placement_thread_id": chain_root_id,
                "command_sequence": sequence,
            }),
        )
        .await
}

/// Wait until the daemon has settled the command, and return its observation.
/// OpenCode's turn edges arrive from its event stream after the command
/// answers, so the turn itself is waited for through the chain's events.
async fn await_settled_command(
    daemon: &DaemonHarness,
    chain_root_id: &str,
    sequence: u64,
) -> Result<Value> {
    let mut last = None;
    for _ in 0..240 {
        let (status, observed) = observe_command(daemon, chain_root_id, sequence).await?;
        if observed
            .pointer("/result/command_state")
            .and_then(Value::as_str)
            == Some("completed")
        {
            return Ok(observed);
        }
        last = Some((status, observed));
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    anyhow::bail!("command {sequence} never settled: {last:?}")
}

/// Run one turn: the command is accepted and the turn completes. Returns the command sequence and the daemon's turn id.
async fn run_turn(
    daemon: &DaemonHarness,
    chain_root_id: &str,
    number: usize,
    prompt: &str,
) -> Result<(u64, String)> {
    let (status, response) = command(
        daemon,
        chain_root_id,
        &format!("opencode-double-turn-{number}"),
        "turn.start",
        json!({"parts": [{"type": "text", "text": prompt}]}),
    )
    .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK
            && response.pointer("/result/state") == Some(&json!("completed")),
        "turn {number} was not accepted: {status} {response}\n{}",
        evidence(daemon, chain_root_id).await
    );
    let sequence = command_sequence(&response)?;
    if let Err(error) = await_settled_command(daemon, chain_root_id, sequence).await {
        anyhow::bail!("{error:#}\n{}", evidence(daemon, chain_root_id).await);
    }
    match await_turn_completed(daemon, chain_root_id, number).await {
        Ok(turn_id) => Ok((sequence, turn_id)),
        Err(error) => anyhow::bail!("{error:#}\n{}", evidence(daemon, chain_root_id).await),
    }
}

/// Wait until the chain holds `count` completed turns and return the id of
/// the last one.
async fn await_turn_completed(
    daemon: &DaemonHarness,
    chain_root_id: &str,
    count: usize,
) -> Result<String> {
    for _ in 0..240 {
        if let Some(events) = daemon.chain_events(chain_root_id).await? {
            let completed = events
                .iter()
                .filter(|(_, kind, _)| kind == "hosted_session.turn_completed")
                .filter_map(|(_, _, payload)| payload["turn_id"].as_str().map(str::to_owned))
                .collect::<Vec<_>>();
            if completed.len() >= count {
                return Ok(completed[count - 1].clone());
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    anyhow::bail!("the chain never recorded completed turn {count}")
}

async fn await_terminal(daemon: &DaemonHarness, chain_root_id: &str) -> Result<()> {
    let mut last = None;
    for _ in 0..240 {
        let response = daemon
            .post_execute(
                "service:worker-executions/status",
                ".",
                json!({"chain_root_id": chain_root_id}),
            )
            .await?;
        if response.1.pointer("/result/state") == Some(&json!("terminal")) {
            return Ok(());
        }
        last = Some(response);
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    anyhow::bail!("the terminated session never reached its terminal state: {last:?}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_turns_in_one_session_continue_one_upstream_thread() -> Result<()> {
    let (mut daemon, _fixture) = DaemonHarness::start_fast_development_with(
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            plant_opencode_double(state_path, fixture)
        },
        |_| {},
    )
    .await?;
    let project = common::process_scopes::tempdir()?;
    std::fs::create_dir_all(project.path().join(".ryeos"))?;
    std::fs::write(project.path().join("fixture.txt"), b"opencode double\n")?;

    let (status, launch) = daemon
        .post_json(
            "/execute/launch",
            json!({
                "launch_id": "L-c0de0000000000000000000000000001",
                "item_ref": SESSION_ITEM,
                "ref_bindings": {"environment": ENVIRONMENT_REF},
                "project_path": project.path().display().to_string(),
                "parameters": {"credential_profile_id": CREDENTIAL_PROFILE_ID},
                "execution_policy":
                    ryeos_app::execution_policy::ExecutionPolicy::local_pinned_capture(
                        ryeos_app::execution_policy::ExecutionResponse::Accepted,
                    ),
            }),
        )
        .await?;
    if launch
        .to_string()
        .contains("qualified node process-scope support")
    {
        // Fails the test when the real process-scope mode is selected.
        common::process_scopes::skip_or_fail_unqualified(
            "opencode session suite: no qualified node process-scope support",
        );
        return Ok(());
    }
    anyhow::ensure!(
        matches!(
            status,
            reqwest::StatusCode::OK | reqwest::StatusCode::ACCEPTED
        ),
        "the shipped session item did not launch: {status} {launch}\n{}",
        daemon.stderr_tail(80)
    );
    let chain_root_id = launch
        .get("thread_id")
        .or_else(|| launch.get("chain_root_id"))
        .or_else(|| launch.pointer("/result/thread_id"))
        .or_else(|| launch.pointer("/result/chain_root_id"))
        .or_else(|| launch.pointer("/thread/chain_root_id"))
        .and_then(Value::as_str)
        .with_context(|| format!("session launch returned no chain root: {launch}"))?
        .to_owned();

    let started = match start_upstream_session(&daemon, &chain_root_id).await {
        Ok(started) => started,
        Err(error) => anyhow::bail!("{error:#}\n{}", evidence(&daemon, &chain_root_id).await),
    };
    assert_eq!(
        started.pointer("/result/result/response/result/id"),
        Some(&json!(SESSION_ID)),
        "{started:#}"
    );
    assert_eq!(
        started.pointer("/result/placement_thread_id"),
        Some(&json!(chain_root_id)),
        "{started:#}"
    );
    let start_sequence = command_sequence(&started)?;

    let (first_sequence, first_turn) = run_turn(&daemon, &chain_root_id, 1, FIRST_PROMPT).await?;
    let (second_sequence, second_turn) =
        run_turn(&daemon, &chain_root_id, 2, SECOND_PROMPT).await?;
    assert_ne!(first_turn, second_turn);
    assert!(
        start_sequence < first_sequence && first_sequence < second_sequence,
        "commands are not in order: {start_sequence} {first_sequence} {second_sequence}"
    );

    // Both commands stay settled once the session has moved on.
    for sequence in [first_sequence, second_sequence] {
        let settled = await_settled_command(&daemon, &chain_root_id, sequence).await?;
        assert_eq!(
            settled.pointer("/result/command_state"),
            Some(&json!("completed")),
            "{settled:#}"
        );
    }
    let (status, terminated) = daemon
        .post_execute(
            "service:worker-executions/terminate",
            ".",
            json!({"chain_root_id": chain_root_id, "reason": "cancelled"}),
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "session termination returned {status}: {terminated}\n{}",
        evidence(&daemon, &chain_root_id).await
    );
    await_terminal(&daemon, &chain_root_id).await?;

    let events = daemon
        .chain_events(&chain_root_id)
        .await?
        .context("the daemon does not know the session chain")?;
    assert_events_read_back_in_order(
        &events,
        [start_sequence, first_sequence, second_sequence],
        [&first_turn, &second_turn],
    );

    // The depth the shipped item declares, and what the daemon counted when
    // the session settled, from the events read back above.
    let declared_depth = shipped_document(SHIPPED_WORKER)?["recording_depths"][0]["depth"]
        .as_str()
        .context("the shipped worker declares no recording depth")?
        .to_owned();
    let typed_read_back = events
        .iter()
        .filter(|(_, kind, _)| ryeos_app::recording_observation::is_typed_effect(kind))
        .count() as u64;

    daemon.kill_daemon().await?;
    let store = open_daemon_state(&daemon.state_path)?;
    let session = store
        .dedicated_session(&chain_root_id)?
        .context("the session record is gone")?;
    assert_eq!(session.remote_thread_id.as_deref(), Some(SESSION_ID));
    let mut commands = store.dedicated_session_commands(&chain_root_id)?;
    commands.retain(|record| record.command_kind == "route");
    commands.sort_by_key(|record| record.command_sequence);
    let read_back = commands
        .iter()
        .map(|record| {
            (
                record.command_sequence,
                record.payload["route_id"].as_str().unwrap_or_default(),
                record.payload["payload"]["parts"][0]["text"].as_str(),
                record.state.as_str(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        read_back,
        vec![
            (start_sequence, "session.start", None, "completed"),
            (
                first_sequence,
                "turn.start",
                Some(FIRST_PROMPT),
                "completed"
            ),
            (
                second_sequence,
                "turn.start",
                Some(SECOND_PROMPT),
                "completed"
            ),
        ]
    );
    let settled = store
        .get_thread(&chain_root_id)?
        .context("the session's thread is gone")?;
    let recorded = settled
        .recording_depth
        .context("the settled session recorded no depth")?;
    assert_eq!(recorded.declared, declared_depth, "{recorded:?}");
    assert_eq!(recorded.declared, "structured");
    // A structured depth is only honest if typed actions were counted: the
    // three commands (start and two turns) each leave committed, contacting
    // and settled, and the daemon counted at least what the chain read back.
    assert!(
        recorded.observed.typed_events >= typed_read_back && typed_read_back >= 9,
        "declared structured but observed {:?}; read back {typed_read_back} typed events",
        recorded.observed
    );
    assert!(recorded.observed.typed_events <= recorded.observed.stored_events);
    Ok(())
}

/// The chain's events, in chain order, tell the two turns one after the other.
fn assert_events_read_back_in_order(
    events: &[(String, String, Value)],
    sequences: [u64; 3],
    turns: [&String; 2],
) {
    let payloads = |event_type: &str| {
        events
            .iter()
            .filter(|(_, kind, _)| kind == event_type)
            .map(|(_, _, payload)| payload)
            .collect::<Vec<_>>()
    };

    let committed = payloads("hosted_command.committed")
        .iter()
        .map(|payload| {
            (
                payload["command_sequence"].as_u64().unwrap_or_default(),
                payload["route_id"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        committed,
        vec![
            (sequences[0], "session.start".to_owned()),
            (sequences[1], "turn.start".to_owned()),
            (sequences[2], "turn.start".to_owned()),
        ],
        "{events:#?}"
    );
    let settled = payloads("hosted_command.settled")
        .iter()
        .map(|payload| {
            (
                payload["command_sequence"].as_u64().unwrap_or_default(),
                payload["succeeded"].as_bool(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        settled,
        sequences.map(|sequence| (sequence, Some(true))).to_vec(),
        "{events:#?}"
    );

    let lifecycle = events
        .iter()
        .filter(|(_, kind, _)| {
            kind == "hosted_session.turn_started" || kind == "hosted_session.turn_completed"
        })
        .map(|(_, kind, payload)| {
            (
                kind.as_str(),
                payload["turn_id"].as_str().unwrap_or_default(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        lifecycle,
        vec![
            ("hosted_session.turn_started", turns[0].as_str()),
            ("hosted_session.turn_completed", turns[0].as_str()),
            ("hosted_session.turn_started", turns[1].as_str()),
            ("hosted_session.turn_completed", turns[1].as_str()),
        ],
        "{events:#?}"
    );

    // Each turn's start edge, text delta and end edge carry the id the
    // bridge minted for that turn, in the order the server sent them.
    let read_back = payloads("hosted_worker_observation")
        .into_iter()
        .filter(|payload| {
            payload["upstream_event_type"].as_str().is_some_and(|kind| {
                matches!(
                    kind,
                    "session.next.prompted" | "session.next.text.delta" | "session.idle"
                )
            })
        })
        .map(|payload| {
            (
                payload["upstream_event_type"].as_str().unwrap_or_default(),
                payload["observation"]["turn_id"]
                    .as_str()
                    .or_else(|| payload["turn_id"].as_str())
                    .unwrap_or_default(),
            )
        })
        .collect::<Vec<_>>();
    let expected = turns
        .into_iter()
        .flat_map(|turn| {
            [
                "session.next.prompted",
                "session.next.text.delta",
                "session.idle",
            ]
            .map(|kind| (kind, turn.as_str()))
        })
        .collect::<Vec<_>>();
    assert_eq!(read_back, expected, "{events:#?}");

    // The second turn's message repeats the first prompt: the one session the
    // double holds carried it forward. The bridge keeps only a digest of each
    // text delta, so the digests are compared.
    let digests = payloads("hosted_worker_observation")
        .into_iter()
        .filter(|payload| payload["upstream_event_type"] == "session.next.text.delta")
        .map(|payload| {
            let observation = &payload["observation"];
            assert_eq!(observation["session_id"], json!(SESSION_ID), "{events:#?}");
            observation["delta_digest"].clone()
        })
        .collect::<Vec<_>>();
    let digest =
        |text: String| json!(ryeos_state::objects::canonical_value_digest(&json!(text)).unwrap());
    assert_eq!(
        digests,
        vec![
            digest(format!("turn 1; session prompts: {FIRST_PROMPT}")),
            digest(format!(
                "turn 2; session prompts: {FIRST_PROMPT} | {SECOND_PROMPT}"
            )),
        ],
        "{events:#?}"
    );
}

#[test]
fn fixtures_differ_from_the_shipped_items_only_in_named_fields() -> Result<()> {
    assert_differs_only_in(SHIPPED_WORKER, &fixture_worker_body()?, WORKER_NAMED_FIELDS)?;
    assert_differs_only_in(
        SHIPPED_ENVIRONMENT,
        &fixture_environment_body()?,
        ENVIRONMENT_NAMED_FIELDS,
    )?;
    // Each named field holds exactly its substitute, so none can drift either.
    let worker: Yaml = serde_yaml::from_str(&fixture_worker_body()?)?;
    assert_eq!(worker["category"], Yaml::from("opencode-session-double"));
    assert_eq!(
        worker["external_content"],
        serde_yaml::from_str::<Yaml>(
            r#"[{id: opencode, kind: file, bundle_binary: "bin:opencode-server-double",
                 mode: captured, mount_root: execution_runtime, mount: opencode}]"#
        )?
    );
    let environment: Yaml = serde_yaml::from_str(&fixture_environment_body()?)?;
    assert_eq!(
        environment["category"],
        Yaml::from("opencode-session-double/environments")
    );
    assert_eq!(
        environment["worker_ref"],
        Yaml::from("worker:opencode-session-double/hosted")
    );
    assert_eq!(environment["external_content"], Yaml::Sequence(Vec::new()));
    // The environment keeps every shipped process variable that is not a
    // delivered secret and delivers only the one secret its activation names.
    let mut shipped_variables =
        shipped_document(SHIPPED_ENVIRONMENT)?["configuration"]["process_environment"].clone();
    shipped_variables
        .as_mapping_mut()
        .expect("shipped process environment is a mapping")
        .retain(|_, value| value["kind"].as_str() != Some("delivered_secret"));
    shipped_variables[SECRET_NAME] =
        serde_yaml::from_str(&format!("{{kind: delivered_secret, name: {SECRET_NAME}}}"))?;
    assert_eq!(
        environment["configuration"]["process_environment"],
        shipped_variables
    );
    assert_eq!(
        environment["configuration"]["executable_search"],
        Yaml::Sequence(Vec::new())
    );
    // The comparison itself refuses a difference in any other field.
    let mut drifted: Yaml = serde_yaml::from_str(&fixture_worker_body()?)?;
    drifted["version"] = Yaml::from("0.0.0-drifted");
    assert!(
        assert_differs_only_in(
            SHIPPED_WORKER,
            &serde_yaml::to_string(&drifted)?,
            WORKER_NAMED_FIELDS,
        )
        .is_err()
    );
    Ok(())
}
