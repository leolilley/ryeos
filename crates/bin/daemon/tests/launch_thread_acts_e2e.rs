//! End-to-end: a launched worker thread's read and refusals follow the acts
//! its item signed.
//!
//! The `claude-code` bundle's adapter runs in stub mode, as in the worker
//! follow suite, so no model and no network are involved. A graph follows one
//! bounded turn; the settled worker thread is then read with `threads/get` and
//! commanded over the wire.
//!
//! 1. The thread's read carries `acts` equal to the item's signed block (the
//!    shipped item declares `none` for interrupt, follow-up and decline), and
//!    the graph thread that followed it carries none.
//! 2. An interrupt and an operator follow-up on the worker thread are refused
//!    `thread_act_not_supported` with status 409 and the sealed mode `none`.
//! 3. A cancel of the settled thread is refused `command_not_allowed` with
//!    status 409.
//!
//! Prerequisites match the worker follow suite: the Core and `claude-code`
//! bundles prepared, and a host that qualifies process scopes (a host that
//! cannot skips the case rather than failing it).

#![cfg(unix)]
#![recursion_limit = "256"]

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
    start_node_with(Vec::new()).await
}

/// One holder of the rerun case: a short name, its key and its exact grant.
struct Holder {
    name: &'static str,
    key: Ed25519SigningKey,
    capabilities: Vec<String>,
}

/// [`start_node`] with each holder's key, grant, credential profile and home.
async fn start_node_with(holders: Vec<Holder>) -> Result<(DaemonHarness, FastFixture)> {
    DaemonHarness::start_fast_development_hosted_with(
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            let profiles: Vec<(&str, &Ed25519SigningKey)> = holders
                .iter()
                .map(|holder| (holder.name, &holder.key))
                .collect();
            plant_claude_code_for(state_path, fixture, &profiles)?;
            plant_stub_environment(state_path, fixture)?;
            common::fast_fixture::write_authorized_key_with_scopes(
                state_path,
                &bystander(),
                &fixture.node,
                &["ryeos.execute.service.threads/get"],
            )?;
            for holder in &holders {
                let scopes: Vec<&str> = holder.capabilities.iter().map(String::as_str).collect();
                common::fast_fixture::write_authorized_key_with_scopes(
                    state_path,
                    &holder.key,
                    &fixture.node,
                    &scopes,
                )?;
            }
            Ok(())
        },
        |_| {},
    )
    .await
}

/// A caller that holds one read capability and none of the act paths' own.
fn bystander() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x5b; 32])
}

/// Post one daemon service as the [`bystander`] and return its status and body.
async fn call_as_bystander(
    daemon: &DaemonHarness,
    project: &Path,
    service: &str,
    params: Value,
) -> Result<(reqwest::StatusCode, Value)> {
    let body = json!({
        "item_ref": service,
        "ref_bindings": {},
        "project_path": project,
        "parameters": params,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let bytes = serde_json::to_vec(&body)?;
    let node_key = daemon.node_key.as_ref().context("fast fixture node key")?;
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", daemon.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(&bystander(), node_key, "POST", "/execute", &bytes)
    {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    let value = response.json().await.unwrap_or_else(|_| json!({}));
    Ok((status, value))
}

/// Launch `graph` signed by `key` and return the status and body. The
/// launch is the operator's [`launch_and_settle`] launch, as another identity.
async fn launch_graph_as(
    daemon: &DaemonHarness,
    key: &Ed25519SigningKey,
    project: &Path,
    graph: &str,
) -> Result<(reqwest::StatusCode, Value)> {
    let body = json!({
        "item_ref": &format!("graph:{graph}"),
        "ref_bindings": {},
        "project_path": project,
        "parameters": {},
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_pinned_capture(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        )
        .retain_child_results()?,
    });
    let bytes = serde_json::to_vec(&body)?;
    let node_key = daemon.node_key.as_ref().context("fast fixture node key")?;
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", daemon.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", "/execute", &bytes)
    {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    let value = response.json().await.unwrap_or_else(|_| json!({}));
    Ok((status, value))
}

/// Post one daemon service and return its status and body.
async fn call(
    daemon: &DaemonHarness,
    project: &Path,
    service: &str,
    params: Value,
) -> Result<(reqwest::StatusCode, Value)> {
    daemon
        .post_execute(
            service,
            project.to_str().context("project path is not UTF-8")?,
            params,
        )
        .await
}

/// Launch `graph` (one followed worker turn), wait for the worker thread it
/// follows to settle and return `(graph thread, worker thread)`. `None` means
/// the host cannot qualify process scopes and the case is skipped.
async fn launch_and_settle(
    daemon: &mut DaemonHarness,
    project: &Path,
    graph: &str,
) -> Result<Option<(String, String)>> {
    let (status, body) = daemon
        .post_json(
            "/execute",
            json!({
                "item_ref": &format!("graph:{graph}"),
                "ref_bindings": {},
                "project_path": project,
                "parameters": {},
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_pinned_capture(
                    ryeos_app::execution_policy::ExecutionResponse::Wait,
                )
                .retain_child_results()?,
            }),
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "graph launch returned {status}: {body:#}"
    );
    let parent = body
        .pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .context("graph launch returned no parent thread id")?
        .to_owned();

    let Some(child) = settle_child(daemon, &parent).await? else {
        return Ok(None);
    };
    Ok(Some((parent, child)))
}

/// Wait for the worker thread the graph thread `parent` follows to settle and
/// return its id. `None` means the host cannot qualify process scopes and the
/// case is skipped.
async fn settle_child(daemon: &mut DaemonHarness, parent: &str) -> Result<Option<String>> {
    // The worker thread is the child the parent settles.
    let deadline = Instant::now() + Duration::from_secs(120);
    let child = loop {
        let events = daemon.principal_events().await;
        let settled = events.iter().find_map(|(thread, event, payload)| {
            (event == "child_thread_settled" && thread == parent)
                .then(|| payload.get("child_thread_id").and_then(Value::as_str))
                .flatten()
                .map(str::to_owned)
        });
        if let Some(child) = settled {
            break child;
        }
        if Instant::now() >= deadline {
            let stderr = daemon.drain_stderr_nonblocking().await;
            if stderr.contains("qualified node process-scope support") {
                common::process_scopes::skip_or_fail_unqualified(
                    "launch thread acts suite: no qualified node process-scope support",
                );
                return Ok(None);
            }
            anyhow::bail!("the worker turn never settled.\n--- daemon stderr ---\n{stderr}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    daemon
        .wait_for_thread_terminal_event(&child, Duration::from_secs(60))
        .await;
    Ok(Some(child))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_launched_worker_thread_reads_and_refuses_as_its_item_signed() -> Result<()> {
    let (mut daemon, fixture) = start_node().await?;
    let project = common::process_scopes::tempdir()?;
    plant_turn_graph(
        project.path(),
        &fixture.publisher,
        "acts",
        TURN_ITEM,
        Some(&json!({"stub": {}})),
        None,
        &json!({"outcome": "completed", "text": ANSWER_TEXT}),
    )?;
    let Some((parent, child)) = launch_and_settle(&mut daemon, project.path(), "acts").await?
    else {
        return Ok(());
    };

    // 1. The worker thread's read carries the acts its item signed; the graph
    //    thread that followed it carries none.
    let (status, read) = call(
        &daemon,
        project.path(),
        "service:threads/get",
        json!({"thread_id": child}),
    )
    .await?;
    anyhow::ensure!(status.is_success(), "threads/get failed: {status} {read:#}");
    assert_eq!(
        read.pointer("/result/thread/acts"),
        Some(&json!({"interrupt": "none", "followup": "none", "decline": "none"})),
        "the shipped item signs none for all three acts: {read:#}"
    );
    let (status, parent_read) = call(
        &daemon,
        project.path(),
        "service:threads/get",
        json!({"thread_id": parent}),
    )
    .await?;
    anyhow::ensure!(
        status.is_success(),
        "threads/get failed: {status} {parent_read:#}"
    );
    assert!(
        parent_read.pointer("/result/thread/acts").is_none(),
        "a thread that is not a worker execution projects no acts: {parent_read:#}"
    );

    // 2. An interrupt and an operator follow-up are refused with the typed 409
    //    and the sealed mode.
    let (status, refused) = call(
        &daemon,
        project.path(),
        "service:commands/submit",
        json!({"thread_id": child, "command_type": "interrupt"}),
    )
    .await?;
    assert_eq!(status.as_u16(), 409, "{refused:#}");
    assert_eq!(refused["code"], "thread_act_not_supported", "{refused:#}");
    assert_eq!(refused["mode"], "none", "{refused:#}");
    let (status, refused) = call(
        &daemon,
        project.path(),
        "service:threads/input",
        json!({"input": "more", "target": {"kind": "thread", "thread_id": child}}),
    )
    .await?;
    assert_eq!(status.as_u16(), 409, "{refused:#}");
    assert_eq!(refused["code"], "thread_act_not_supported", "{refused:#}");
    assert_eq!(refused["mode"], "none", "{refused:#}");

    // 3. A cancel of the settled thread is refused as a typed 409.
    let (status, refused) = call(
        &daemon,
        project.path(),
        "service:commands/submit",
        json!({"thread_id": child, "command_type": "cancel"}),
    )
    .await?;
    assert_eq!(status.as_u16(), 409, "{refused:#}");
    assert_eq!(refused["code"], "command_not_allowed", "{refused:#}");

    // 4. On every act path the grant is judged first: a caller without the
    //    path's capability gets the capability refusal, never an answer about
    //    the thread's acts.
    let paths = [
        (
            "service:commands/submit",
            json!({"thread_id": child, "command_type": "interrupt"}),
            "ryeos.execute.service.commands/submit",
        ),
        (
            "service:threads/input",
            json!({"input": "more", "target": {"kind": "thread", "thread_id": child}}),
            "ryeos.execute.service.threads/input",
        ),
        (
            "service:worker-executions/command",
            json!({
                "chain_root_id": child,
                "idempotency_key": "bystander-interrupt",
                "route_id": "interrupt",
                "payload": {},
            }),
            "ryeos.execute.service.worker-executions/command",
        ),
        (
            "service:worker-executions/resolve-approval",
            json!({
                "chain_root_id": child,
                "approval_id": "approval-1",
                "request_digest": "0".repeat(64),
                "option_set_digest": "0".repeat(64),
                "accept": false,
            }),
            "ryeos.execute.service.worker-executions/resolve-approval",
        ),
    ];
    for (service, params, capability) in paths {
        let (status, refused) = call_as_bystander(&daemon, project.path(), service, params).await?;
        assert_eq!(status.as_u16(), 403, "{service}: {refused:#}");
        assert_eq!(
            refused["error_code"], "missing_required_capability",
            "{service}: {refused:#}"
        );
        assert_eq!(
            refused["required_capability"], capability,
            "{service}: {refused:#}"
        );
    }
    Ok(())
}

const ACTS_BUNDLE: &str = "claude-code-acts-fixture";
const ACTS_ITEM: &str = "worker_execution:claude-code-acts-fixture/bounded-turn";

/// Install [`ACTS_ITEM`]: the bundle's bounded turn with its `thread_acts`
/// set to the given modes, in a synthetic bundle signed by the fixture
/// publisher. Planting again over the same bundle re-signs the item.
fn plant_acts_item(
    state_path: &Path,
    fixture: &FastFixture,
    interrupt: &str,
    followup: &str,
    decline: &str,
) -> Result<()> {
    let source = common::workspace_root()
        .join("bundles")
        .join(BUNDLE_NAME)
        .join(".ryeos/worker-executions/claude-code/bounded-turn.yaml");
    let body = lillux::signature::strip_signature_lines(&std::fs::read_to_string(&source)?);
    let mut item: serde_yaml::Value = serde_yaml::from_str(&body)?;
    item["category"] = serde_yaml::Value::from(ACTS_BUNDLE);
    // A decline that takes a reason states the limit it takes; one that takes
    // none states no limit.
    let limit = if decline == "none" {
        String::new()
    } else {
        ", max_chars: 200".to_owned()
    };
    item["config"]["thread_acts"] = serde_yaml::from_str(&format!(
        "{{interrupt: {{mode: {interrupt}}}, followup: {{mode: {followup}}}, decline: {{reason: {decline}{limit}}}}}"
    ))?;
    let bundle_root = state_path.join(".ryeos/bundles").join(ACTS_BUNDLE);
    let path = bundle_root.join(format!(
        ".ryeos/worker-executions/{ACTS_BUNDLE}/bounded-turn.yaml"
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
    common::fast_fixture::register_fixture_bundle(state_path, ACTS_BUNDLE, &bundle_root, fixture)
}

/// A thread's `acts` as `threads/get` projects them.
async fn acts_of(daemon: &DaemonHarness, project: &Path, thread: &str) -> Result<Option<Value>> {
    let (status, read) = call(
        daemon,
        project,
        "service:threads/get",
        json!({"thread_id": thread}),
    )
    .await?;
    anyhow::ensure!(status.is_success(), "threads/get failed: {status} {read:#}");
    Ok(read.pointer("/result/thread/acts").cloned())
}

/// A thread's sealed acts survive an item re-sign: the item's `thread_acts` is
/// changed and re-signed on the node, the node restarts, and the thread that
/// launched before keeps the acts it sealed while a thread launched after the
/// re-sign seals the new ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thread_that_finished_before_an_item_re_sign_keeps_its_sealed_acts() -> Result<()> {
    let (mut daemon, fixture) = DaemonHarness::start_fast_development_hosted_with(
        |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            plant_claude_code(state_path, fixture)?;
            plant_stub_environment(state_path, fixture)?;
            plant_acts_item(state_path, fixture, "none", "none", "none")
        },
        |_| {},
    )
    .await?;
    let project = common::process_scopes::tempdir()?;
    for name in ["before", "after"] {
        plant_turn_graph(
            project.path(),
            &fixture.publisher,
            name,
            ACTS_ITEM,
            Some(&json!({"stub": {}})),
            None,
            &json!({"outcome": "completed", "text": ANSWER_TEXT}),
        )?;
    }
    let Some((_, before)) = launch_and_settle(&mut daemon, project.path(), "before").await? else {
        return Ok(());
    };
    let none = json!({"interrupt": "none", "followup": "none", "decline": "none"});
    assert_eq!(
        acts_of(&daemon, project.path(), &before).await?,
        Some(none.clone())
    );

    plant_acts_item(
        &daemon.state_path.clone(),
        &fixture,
        "mid_turn",
        "between_turns",
        "in_reply",
    )?;
    daemon.restart().await?;

    assert_eq!(
        acts_of(&daemon, project.path(), &before).await?,
        Some(none),
        "a thread that finished before the re-sign keeps the acts its launch sealed"
    );
    let Some((_, after)) = launch_and_settle(&mut daemon, project.path(), "after").await? else {
        return Ok(());
    };
    assert_eq!(
        acts_of(&daemon, project.path(), &after).await?,
        Some(
            json!({"interrupt": "mid_turn", "followup": "between_turns", "decline": "in_reply", "decline_max_chars": 200})
        ),
        "a thread launched after the re-sign seals the new acts"
    );
    Ok(())
}

/// A thread's status as `threads/get` projects it.
async fn status_of(daemon: &DaemonHarness, project: &Path, thread: &str) -> Result<String> {
    let (status, read) = call(
        daemon,
        project,
        "service:threads/get",
        json!({"thread_id": thread}),
    )
    .await?;
    anyhow::ensure!(status.is_success(), "threads/get failed: {status} {read:#}");
    read.pointer("/result/thread/status")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("threads/get returned no status: {read:#}"))
}

/// Whether a thread status is one a thread no longer leaves.
fn is_terminal(status: &str) -> bool {
    matches!(
        status,
        "completed" | "failed" | "cancelled" | "killed" | "timed_out" | "continued"
    )
}

/// An act sent to a thread that is still running answers from the acts its
/// launch sealed, not from the item as it reads now: the item is re-signed
/// with other modes while the turn is held open, the node restarts, and an
/// interrupt reaches the running thread, which refuses it with the sealed
/// mode `none` even though the item now says `mid_turn`.
///
/// A finished thread is refused before its act mode is read, so the
/// finished-thread case above cannot show which facts the answer uses; this
/// one holds a stub turn open for that reason. A host that cannot qualify
/// process scopes fails here when `RYEOS_TEST_REQUIRE_PROCESS_SCOPES` is set and
/// otherwise reports that it skipped the proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_thread_answers_an_act_from_the_modes_its_launch_sealed() -> Result<()> {
    let (mut daemon, fixture) = DaemonHarness::start_fast_development_hosted_with(
        |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            plant_claude_code(state_path, fixture)?;
            plant_stub_environment(state_path, fixture)?;
            plant_acts_item(state_path, fixture, "none", "none", "none")
        },
        |_| {},
    )
    .await?;
    let project = common::process_scopes::tempdir()?;
    plant_turn_graph(
        project.path(),
        &fixture.publisher,
        "held",
        ACTS_ITEM,
        Some(&json!({"stub": {}})),
        None,
        &json!({"duration_ms": 300_000, "outcome": "completed", "text": ANSWER_TEXT}),
    )?;
    let (status, body) = daemon
        .post_json(
            "/execute",
            json!({
                "item_ref": "graph:held",
                "ref_bindings": {},
                "project_path": project.path(),
                "parameters": {},
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_pinned_capture(
                    ryeos_app::execution_policy::ExecutionResponse::Wait,
                )
                .retain_child_results()?,
            }),
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "graph launch returned {status}: {body:#}"
    );

    // The turn is in flight once a worker thread records its second contact
    // (the session start first, the turn start second), and the stub holds it.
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
                    "launch thread acts suite: no qualified node process-scope support",
                );
                eprintln!(
                    "SKIPPED: the running-thread acts proof did not run on this host (no process-scope support)"
                );
                return Ok(());
            }
            anyhow::bail!("the held turn never started.\n--- daemon stderr ---\n{stderr}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    let none = json!({"interrupt": "none", "followup": "none", "decline": "none"});
    let before = status_of(&daemon, project.path(), &worker).await?;
    assert!(
        !is_terminal(&before),
        "the worker thread must be running when the item is re-signed, found `{before}`"
    );
    assert_eq!(
        acts_of(&daemon, project.path(), &worker).await?,
        Some(none.clone())
    );

    plant_acts_item(
        &daemon.state_path.clone(),
        &fixture,
        "mid_turn",
        "between_turns",
        "in_reply",
    )?;
    daemon.restart().await?;

    let after = status_of(&daemon, project.path(), &worker).await?;
    assert!(
        !is_terminal(&after),
        "the worker thread must still be running when the act is sent, found `{after}`"
    );
    assert_eq!(
        acts_of(&daemon, project.path(), &worker).await?,
        Some(none),
        "the running thread keeps the acts its launch sealed"
    );
    let (status, refused) = call(
        &daemon,
        project.path(),
        "service:commands/submit",
        json!({"thread_id": worker, "command_type": "interrupt"}),
    )
    .await?;
    assert_eq!(status.as_u16(), 409, "{refused:#}");
    assert_eq!(refused["code"], "thread_act_not_supported", "{refused:#}");
    assert_eq!(
        refused["mode"], "none",
        "the item now signs mid_turn, the running thread's launch sealed none: {refused:#}"
    );
    Ok(())
}

/// The capabilities one holder's graph declares, bar the worker's own: the
/// environment config it binds and the dedicated-session acts it follows
/// through.
fn declared_without_the_worker() -> Vec<String> {
    vec![
        "ryeos.execute.config.claude-code-stub-environment-fixture/environments/trusted-lane"
            .to_owned(),
        "ryeos.runtime.dedicated_session.start".to_owned(),
        "ryeos.runtime.dedicated_session.command".to_owned(),
        "ryeos.runtime.dedicated_session.terminate".to_owned(),
    ]
}

/// Another identity reruns the worker item by holding its execute capability
/// and nothing wider: its worker thread carries the acts of its own launch,
/// equal to the item's signed block, and an identity holding every other
/// capability its graph declares but not the worker's own is refused at
/// admission naming that capability alone, leaving no worker thread behind.
///
/// The worker is reached through a graph that binds a credential profile, so
/// each holder has its own graph, profile and home; the graphs differ only in
/// the profile id. Nothing here has a provider ledger to count (the stub turn
/// reserves nothing), so what is counted is the node's threads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_identity_reruns_the_worker_item_by_its_execute_capability_alone() -> Result<()> {
    let worker_capability = format!(
        "ryeos.execute.worker_execution.{}",
        TURN_ITEM
            .strip_prefix("worker_execution:")
            .context("turn item is not a worker execution")?
    );
    let holder = |name: &'static str, seed: u8, with_worker: bool| {
        let mut capabilities = declared_without_the_worker();
        // The standard live environment overlays the operator vault, which
        // every launch under it needs the fixed capability for; it is not one
        // the graph declares, so the refusal below never names it.
        capabilities.push("ryeos.use.vault.operator".to_owned());
        capabilities.push(format!("ryeos.execute.graph.acts-{name}"));
        if with_worker {
            capabilities.push(worker_capability.clone());
        }
        Holder {
            name,
            key: Ed25519SigningKey::from_seed(&[seed; 32]),
            capabilities,
        }
    };
    let holders = vec![
        holder("first", 0x61, true),
        holder("second", 0x62, true),
        holder("third", 0x63, false),
    ];
    let keys: Vec<Ed25519SigningKey> = holders.iter().map(|holder| holder.key.clone()).collect();
    let (mut daemon, fixture) = start_node_with(holders).await?;
    let project = common::process_scopes::tempdir()?;
    for name in ["first", "second", "third"] {
        plant_turn_graph_on(
            project.path(),
            &fixture.publisher,
            &format!("acts-{name}"),
            TURN_ITEM,
            &holder_profile_id(name),
            Some(&json!({"stub": {}})),
            None,
            &json!({"outcome": "completed", "text": ANSWER_TEXT}),
        )?;
    }

    // Each of the two holders launches its own graph and settles its own
    // worker thread.
    let mut worker_threads = Vec::new();
    for (name, key) in [("first", &keys[0]), ("second", &keys[1])] {
        let (status, body) =
            launch_graph_as(&daemon, key, project.path(), &format!("acts-{name}")).await?;
        anyhow::ensure!(
            status == reqwest::StatusCode::OK,
            "{name}'s graph launch returned {status}: {body:#}"
        );
        let parent = body
            .pointer("/thread/thread_id")
            .and_then(Value::as_str)
            .context("graph launch returned no parent thread id")?
            .to_owned();
        let Some(child) = settle_child(&mut daemon, &parent).await? else {
            return Ok(());
        };
        worker_threads.push(child);
    }

    // Each worker thread carries the acts the item signed, and is its own
    // launch: it names the same worker item, under its own launch capsule.
    let none = json!({"interrupt": "none", "followup": "none", "decline": "none"});
    let listed = daemon.list_threads(500).await?;
    let mut capsules = Vec::new();
    for thread_id in &worker_threads {
        assert_eq!(
            acts_of(&daemon, project.path(), thread_id).await?,
            Some(none.clone()),
            "{thread_id} carries the acts its item signed"
        );
        let row = listed
            .iter()
            .find(|row| &row.thread_id == thread_id)
            .with_context(|| format!("{thread_id} is not listed"))?;
        assert_eq!(row.item_ref, TURN_ITEM, "{row:#?}");
        capsules.push(
            row.admitted_launch_capsule_hash
                .clone()
                .with_context(|| format!("{thread_id} has no admitted launch capsule"))?,
        );
    }
    assert_ne!(
        capsules[0], capsules[1],
        "the second identity's launch is its own, not the first's carried over"
    );
    let workers_before = listed
        .iter()
        .filter(|row| row.item_ref == TURN_ITEM)
        .count();
    assert_eq!(workers_before, 2, "{listed:#?}");

    // The third identity holds every declared capability but the worker's:
    // refused at admission, naming the worker's capability and no other.
    let before_refusal = daemon.list_threads(500).await?;
    let (status, refused) =
        launch_graph_as(&daemon, &keys[2], project.path(), "acts-third").await?;
    assert_eq!(status.as_u16(), 403, "{refused:#}");
    assert_eq!(
        refused["code"], "caller_capability_not_covered",
        "{refused:#}"
    );
    let text = refused["error"].as_str().unwrap_or_default();
    assert!(text.contains(&worker_capability), "{refused:#}");
    for other in declared_without_the_worker() {
        assert!(
            !text.contains(&other),
            "the refusal names only the worker's capability, not {other}: {refused:#}"
        );
    }
    let after = daemon.list_threads(500).await?;
    // The node's service reads may themselves be recorded as `service_run`
    // threads; what must not change is every other thread: the graph's own
    // thread included, not only the worker's.
    let launched =
        |rows: &[common::ListedThread]| rows.iter().filter(|row| row.kind != "service_run").count();
    assert_eq!(
        launched(&after),
        launched(&before_refusal),
        "the refused launch left no thread of any kind (a graph's own thread included): {after:#?}"
    );
    assert_eq!(
        after.iter().filter(|row| row.item_ref == TURN_ITEM).count(),
        workers_before,
        "and no worker thread, so no dedicated session (a session needs a worker thread): {after:#?}"
    );
    Ok(())
}
