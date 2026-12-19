//! End-to-end: two turns in one Codex worker session on a real daemon.
//!
//! What this covers, and its limit:
//!
//! - The session item `worker_execution:codex/session` and the structured
//!   session profile are used AS SHIPPED. The item resolves from the installed
//!   `codex` bundle; the profile directory is copied from that bundle at test
//!   time, and the shipped worker's signed source digest, which the fixture
//!   worker keeps, admits only those exact bytes.
//! - The Codex binary is replaced by a named TEST DOUBLE of the app server
//!   (`codex_app_server_double.py`), captured as a signed bundle binary.
//! - The worker is derived at test time from the shipped
//!   `workers/codex/trusted-hosted.yaml`, and the environment from the shipped
//!   `config/codex/environments/default.yaml`. They differ from the shipped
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
//! restart recovery, and anything the real Codex server does.
//!
//! The Core and `codex` bundles must be prepared. Nothing here skips: a node
//! that cannot start the session fails the test.

use ryeosd::test_support as common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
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

const SESSION_ITEM: &str = "worker_execution:codex/session";
/// The synthetic bundle holding the fixture worker, environment and double.
const BUNDLE_NAME: &str = "codex-session-double";
const WORKER_REF: &str = "worker:codex-session-double/trusted-hosted";
const ENVIRONMENT_REF: &str = "config:codex-session-double/environments/default";
const DOUBLE_BINARY: &str = "codex-app-server-double";
const CREDENTIAL_PROFILE_ID: &str = "credential:codex-session-double";

const SHIPPED_WORKER: &str = "bundles/codex/.ryeos/workers/codex/trusted-hosted.yaml";
const SHIPPED_ENVIRONMENT: &str = "bundles/codex/.ryeos/config/codex/environments/default.yaml";
const SHIPPED_PROFILE_DIRECTORY: &str = "bundles/codex/.ryeos/workers/codex/lib/hosted";

/// Every field in which the fixture worker may differ from the shipped one.
const WORKER_NAMED_FIELDS: &[&str] = &["category", "external_content"];
/// Every field in which the fixture environment may differ from the shipped one.
const ENVIRONMENT_NAMED_FIELDS: &[&str] = &[
    "category",
    "worker_ref",
    "external_content",
    "configuration.executable_search",
];

/// The double's one thread id.
const THREAD_ID: &str = "019a0000-0000-7000-8000-00000000d0b1";
const DOUBLE_SOURCE: &str = include_str!("codex_app_server_double.py");

const FIRST_PROMPT: &str = "first prompt for the test double";
const SECOND_PROMPT: &str = "second prompt for the test double";

fn shipped_document(relative: &str) -> Result<Yaml> {
    let path = common::workspace_root().join(relative);
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("read shipped item {}", path.display()))?;
    serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))
        .with_context(|| format!("parse shipped item {}", path.display()))
}

/// The shipped trusted worker with its pinned Codex files replaced by the
/// double, under the fixture bundle's category.
fn fixture_worker_body() -> Result<String> {
    let mut document = shipped_document(SHIPPED_WORKER)?;
    document["category"] = Yaml::from(BUNDLE_NAME);
    document["external_content"] = serde_yaml::from_str(&format!(
        r#"- id: codex
  kind: file
  bundle_binary: "bin:{DOUBLE_BINARY}"
  mode: captured
  mount_root: execution_runtime
  mount: codex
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
fn plant_codex_double(state_path: &Path, fixture: &FastFixture, control: &Path) -> Result<()> {
    let bundle_root = state_path.join(".ryeos/bundles").join(BUNDLE_NAME);
    let double = DOUBLE_SOURCE
        .replace(
            "@@CONTROL@@",
            control.to_str().context("control path is not UTF-8")?,
        )
        .replace("@@THREAD_ID@@", THREAD_ID);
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
    write_signed(
        &worker_directory.join("trusted-hosted.yaml"),
        &worker,
        fixture,
    )?;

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
        activation: CredentialActivation::Ceremony,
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
    let lock_id = "credential-enrollment:codex-session-double";
    store.acquire_credential_profile(CREDENTIAL_PROFILE_ID, &owner_principal, lock_id)?;
    let login_id = "credential-login:codex-session-double";
    let epoch = store.begin_credential_enrollment(
        CREDENTIAL_PROFILE_ID,
        lock_id,
        login_id,
        lillux::time::timestamp_millis() + 60_000,
    )?;
    store.complete_credential_enrollment(
        CREDENTIAL_PROFILE_ID,
        lock_id,
        login_id,
        epoch,
        &json!({"email": "double@example.test", "type": "chatgpt"}),
    )?;
    store.release_credential_profile(CREDENTIAL_PROFILE_ID, lock_id)?;
    Ok(())
}

/// What the node shows when a step of the session does not happen.
async fn evidence(daemon: &DaemonHarness, chain_root_id: &str, control: &Path) -> String {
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
    text.push_str(&format!(
        "double transcript:\n{}\n",
        std::fs::read_to_string(control.join("transcript.jsonl")).unwrap_or_default()
    ));
    text.push_str("daemon log tail:\n");
    text.push_str(&daemon.stderr_tail(80));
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
    for _ in 0..300 {
        let (status, body) = command(
            daemon,
            chain_root_id,
            "codex-double-start",
            "session.start",
            json!({}),
        )
        .await?;
        if status == reqwest::StatusCode::OK {
            return Ok(body);
        }
        last = Some((status, body));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("the session never accepted its first command: {last:?}")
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

/// Wait until the turn the command started has completed, and return the
/// command's observation.
async fn await_completed_turn(
    daemon: &DaemonHarness,
    chain_root_id: &str,
    sequence: u64,
) -> Result<Value> {
    let mut last = None;
    for _ in 0..240 {
        let (status, observed) = observe_command(daemon, chain_root_id, sequence).await?;
        if observed
            .pointer("/result/operation/state")
            .and_then(Value::as_str)
            == Some("completed")
        {
            return Ok(observed);
        }
        last = Some((status, observed));
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    anyhow::bail!("command {sequence} never reported a completed turn: {last:?}")
}

/// Run one turn: the command is accepted, the double is released, and the turn
/// completes. Returns the command sequence and the daemon's turn id.
async fn run_turn(
    daemon: &DaemonHarness,
    chain_root_id: &str,
    control: &Path,
    number: usize,
    prompt: &str,
) -> Result<(u64, String)> {
    let (status, response) = command(
        daemon,
        chain_root_id,
        &format!("codex-double-turn-{number}"),
        "turn.start",
        json!({"input": [{"type": "text", "text": prompt}]}),
    )
    .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK
            && response.pointer("/result/state") == Some(&json!("completed")),
        "turn {number} was not accepted: {status} {response}\n{}",
        evidence(daemon, chain_root_id, control).await
    );
    let sequence = command_sequence(&response)?;
    std::fs::write(control.join(format!("release-turn-{number}")), b"")?;
    let observed = match await_completed_turn(daemon, chain_root_id, sequence).await {
        Ok(observed) => observed,
        Err(error) => anyhow::bail!(
            "{error:#}\n{}",
            evidence(daemon, chain_root_id, control).await
        ),
    };
    let turn_id = observed
        .pointer("/result/operation/id")
        .and_then(Value::as_str)
        .with_context(|| format!("completed turn has no id: {observed}"))?
        .to_owned();
    Ok((sequence, turn_id))
}

async fn await_frozen(daemon: &DaemonHarness, chain_root_id: &str) -> Result<()> {
    let mut last = None;
    for _ in 0..240 {
        let response = daemon
            .post_execute(
                "service:worker-executions/status",
                ".",
                json!({"chain_root_id": chain_root_id}),
            )
            .await?;
        if response.1.pointer("/result/state") == Some(&json!("frozen")) {
            return Ok(());
        }
        last = Some(response);
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    anyhow::bail!("the terminated session never froze its candidate: {last:?}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_turns_in_one_session_continue_one_upstream_thread() -> Result<()> {
    let control = common::process_scopes::tempdir()?;
    let control_path: PathBuf = control.path().to_path_buf();
    let planted_control = control_path.clone();
    let (mut daemon, _fixture) = DaemonHarness::start_fast_development_hosted_with(
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            plant_codex_double(state_path, fixture, &planted_control)
        },
        |_| {},
    )
    .await?;
    let project = common::process_scopes::tempdir()?;
    std::fs::create_dir_all(project.path().join(".ryeos"))?;
    std::fs::write(project.path().join("fixture.txt"), b"codex double\n")?;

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
        Err(error) => anyhow::bail!(
            "{error:#}\n{}",
            evidence(&daemon, &chain_root_id, &control_path).await
        ),
    };
    assert_eq!(
        started.pointer("/result/result/response/result/thread/id"),
        Some(&json!(THREAD_ID)),
        "{started:#}"
    );
    assert_eq!(
        started.pointer("/result/placement_thread_id"),
        Some(&json!(chain_root_id)),
        "{started:#}"
    );
    let start_sequence = command_sequence(&started)?;

    let (first_sequence, first_turn) =
        run_turn(&daemon, &chain_root_id, &control_path, 1, FIRST_PROMPT).await?;
    let (second_sequence, second_turn) =
        run_turn(&daemon, &chain_root_id, &control_path, 2, SECOND_PROMPT).await?;
    assert_ne!(first_turn, second_turn);
    assert!(
        start_sequence < first_sequence && first_sequence < second_sequence,
        "commands are not in order: {start_sequence} {first_sequence} {second_sequence}"
    );

    // Both turns stay settled once the session has moved on, and only the
    // second one's completion ends the session.
    let first = await_completed_turn(&daemon, &chain_root_id, first_sequence).await?;
    assert_eq!(
        first.pointer("/result/command_state"),
        Some(&json!("completed")),
        "{first:#}"
    );
    let second = await_completed_turn(&daemon, &chain_root_id, second_sequence).await?;
    let fence = second
        .pointer("/result/completion_fence")
        .with_context(|| format!("the second turn has no completion fence: {second}"))?;
    let (status, terminated) = daemon
        .post_execute(
            "service:worker-executions/terminate",
            ".",
            json!({
                "chain_root_id": chain_root_id,
                "reason": "completed",
                "completion": fence,
            }),
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "session termination returned {status}: {terminated}\n{}",
        evidence(&daemon, &chain_root_id, &control_path).await
    );
    await_frozen(&daemon, &chain_root_id).await?;

    assert_double_saw_one_thread(&control_path)?;

    let events = daemon
        .chain_events(&chain_root_id)
        .await?
        .context("the daemon does not know the session chain")?;
    assert_events_read_back_in_order(
        &events,
        [start_sequence, first_sequence, second_sequence],
        [&first_turn, &second_turn],
    );

    daemon.kill_daemon().await?;
    let store = open_daemon_state(&daemon.state_path)?;
    let session = store
        .dedicated_session(&chain_root_id)?
        .context("the session record is gone")?;
    assert_eq!(session.remote_thread_id.as_deref(), Some(THREAD_ID));
    let mut commands = store.dedicated_session_commands(&chain_root_id)?;
    commands.retain(|record| record.command_kind == "route");
    commands.sort_by_key(|record| record.command_sequence);
    let read_back = commands
        .iter()
        .map(|record| {
            (
                record.command_sequence,
                record.payload["route_id"].as_str().unwrap_or_default(),
                record.payload["payload"]["input"][0]["text"].as_str(),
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
    Ok(())
}

/// One process served one thread: one `thread/start`, then two `turn/start`
/// requests naming that thread, in order.
fn assert_double_saw_one_thread(control: &Path) -> Result<()> {
    let transcript = std::fs::read_to_string(control.join("transcript.jsonl"))?
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let methods = transcript
        .iter()
        .map(|message| message["method"].as_str().unwrap_or_default())
        .collect::<Vec<_>>();
    assert_eq!(
        methods,
        [
            "initialize",
            "initialized",
            "thread/start",
            "thread/name/set",
            "turn/start",
            "turn/start",
        ],
        "{transcript:#?}"
    );
    assert!(
        transcript
            .iter()
            .all(|message| message["pid"] == transcript[0]["pid"]),
        "{transcript:#?}"
    );
    for (message, prompt) in transcript[4..].iter().zip([FIRST_PROMPT, SECOND_PROMPT]) {
        assert_eq!(
            message["params"]["threadId"],
            json!(THREAD_ID),
            "{message:#}"
        );
        assert_eq!(
            message["params"]["input"][0]["text"],
            json!(prompt),
            "{message:#}"
        );
    }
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

    let observations = payloads("hosted_worker_observation")
        .into_iter()
        .filter(|payload| {
            payload["upstream_event_type"]
                .as_str()
                .is_some_and(|kind| kind.starts_with("turn.") || kind.starts_with("item."))
        })
        .collect::<Vec<_>>();
    let read_back = observations
        .iter()
        .map(|payload| {
            let observation = &payload["observation"];
            (
                payload["upstream_event_type"].as_str().unwrap_or_default(),
                observation["turn_id"].as_str().unwrap_or_default(),
                observation["upstream_turn_id"].as_str().unwrap_or_default(),
                observation["thread_id"].as_str().unwrap_or_default(),
            )
        })
        .collect::<Vec<_>>();
    let expected = [
        (turns[0].as_str(), "double-turn-1"),
        (turns[1].as_str(), "double-turn-2"),
    ]
    .into_iter()
    .flat_map(|(turn, upstream)| {
        ["turn.started", "item.agent_message_delta", "turn.completed"]
            .map(|kind| (kind, turn, upstream, THREAD_ID))
    })
    .collect::<Vec<_>>();
    assert_eq!(read_back, expected, "{events:#?}");

    // The second turn's message repeats the first prompt: the same upstream
    // thread carried it forward.
    let messages = observations
        .iter()
        .filter_map(|payload| payload["observation"]["delta"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        messages,
        vec![
            format!("turn 1; thread prompts: {FIRST_PROMPT}"),
            format!("turn 2; thread prompts: {FIRST_PROMPT} | {SECOND_PROMPT}"),
        ]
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
    assert_eq!(worker["category"], Yaml::from("codex-session-double"));
    assert_eq!(
        worker["external_content"],
        serde_yaml::from_str::<Yaml>(
            r#"[{id: codex, kind: file, bundle_binary: "bin:codex-app-server-double",
                 mode: captured, mount_root: execution_runtime, mount: codex}]"#
        )?
    );
    let environment: Yaml = serde_yaml::from_str(&fixture_environment_body()?)?;
    assert_eq!(
        environment["category"],
        Yaml::from("codex-session-double/environments")
    );
    assert_eq!(
        environment["worker_ref"],
        Yaml::from("worker:codex-session-double/trusted-hosted")
    );
    assert_eq!(environment["external_content"], Yaml::Sequence(Vec::new()));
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

/// An engine over the live bundles, trusting only the shipped signers.
fn shipped_codex_state(root: &Path) -> Result<(TestStateStore, ryeos_app::state::AppState)> {
    let (state_owner, mut state) = ryeos_app::state::test_support::build(root)?;
    let core = ryeos_engine::test_support::core_bundle_root();
    let workflow = ryeos_engine::test_support::workflow_bundle_roots();
    let codex = ryeos_engine::test_support::workspace_root().join("bundles/codex");
    let mut roots = vec![core.clone()];
    roots.extend(workflow.iter().cloned());
    roots.push(codex);
    let trust = ryeos_engine::test_support::live_trust_store();
    let mut kind_roots = vec![core.join(".ryeos/node/engine/kinds")];
    kind_roots.extend(
        workflow
            .iter()
            .map(|root| root.join(".ryeos/node/engine/kinds")),
    );
    let kinds = ryeos_engine::kind_registry::KindRegistry::load_base(&kind_roots, &trust)?;
    let (parsers, _) = ryeos_engine::parsers::ParserRegistry::load_base(&roots, &trust, &kinds)?;
    let handlers = ryeos_engine::test_support::load_live_handler_registry();
    let dispatcher = ryeos_engine::parsers::ParserDispatcher::new(parsers, Arc::clone(&handlers));
    let composers = ryeos_engine::composers::ComposerRegistry::from_kinds(&kinds, &handlers)?;
    let registered = ["core", "knowledge", "directive", "graph", "codex"]
        .into_iter()
        .zip(roots.iter().cloned())
        .map(
            |(name, canonical_root)| ryeos_engine::item_resolution::RegisteredBundleRoot {
                owned_namespaces: Vec::new(),
                name: name.to_owned(),
                canonical_root,
            },
        )
        .collect();
    state.engine = Arc::new(
        ryeos_engine::engine::Engine::new(kinds, dispatcher, roots)
            .with_trust_store(trust.clone())
            .with_node_trust_store(trust)
            .with_composers(composers)
            .with_registered_bundle_roots(registered),
    );
    Ok((state_owner, state))
}

/// Resolve one shipped item as a signed, trusted bundle item and hold its
/// external content declarations to its kind's signed contract. Returns the
/// declaration ids.
fn load_shipped_declarations(
    state: &ryeos_app::state::AppState,
    item_ref: &str,
    kind: &str,
) -> Result<Vec<String>> {
    let reference = ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref)?;
    let resolution = state.engine.with_checked_bundle_generation(|generation| {
        Ok::<_, anyhow::Error>(generation.effective_resolution_output(
            ryeos_engine::engine::EffectiveItemRequest {
                logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                    ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
                ),
                item_ref: reference,
                expected_kind: Some(kind.into()),
                project_root: None,
                subject_resolution_authority:
                    ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            },
        )?)
    })?;
    anyhow::ensure!(
        resolution.root.resolved_ref == item_ref
            && resolution.effective_trust_class
                == ryeos_engine::resolution::TrustClass::TrustedBundle,
        "{item_ref} did not resolve as a trusted bundle item"
    );
    let contract = state
        .engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.external_content_contract())
        .with_context(|| format!("kind {kind} has no external content contract"))?;
    let shape = ryeos_engine::external_content::authored_external_content_shape(
        &resolution.composed.composed,
        Some(contract),
        ryeos_engine::external_content::declaring_authority(&resolution)?,
    )?
    .with_context(|| format!("{item_ref} declares no external content"))?;
    Ok(shape
        .literal_declarations
        .into_iter()
        .map(|declaration| declaration.id)
        .collect())
}

#[test]
fn shipped_codex_workers_and_default_environment_load_as_signed_items() -> Result<()> {
    common::require_bundles_prepared(&["core", "codex"])
        .context("the codex bundle must be prepared first")?;
    let root = tempfile::tempdir()?;
    let (_state_owner, state) = shipped_codex_state(root.path())?;
    for worker_ref in ["worker:codex/hosted", "worker:codex/trusted-hosted"] {
        // Signature, trust, composition, source closure and profile compile.
        let admitted = ryeos_app::source_closure_admission::admit_bundle_structured_worker_profile(
            &state, worker_ref,
        )
        .with_context(|| format!("admit {worker_ref}"))?;
        admitted.profile.validate()?;
        let declared = load_shipped_declarations(&state, worker_ref, "worker")?;
        assert!(
            declared.iter().any(|id| id == "codex"),
            "{worker_ref}: {declared:?}"
        );
    }
    let declared =
        load_shipped_declarations(&state, "config:codex/environments/default", "config")?;
    assert_eq!(declared, ["command-tools"]);
    Ok(())
}
