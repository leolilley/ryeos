//! End-to-end: a worker session runs on its caller's own pushed head, and on
//! nobody else's.
//!
//! A worker session starts from a `worker_execution` root. The root takes the
//! pinned project generation; the session reuses the root's workspace. These
//! cases launch the `claude-code` bundle's bounded turn as that root, with the
//! adapter in stub mode (every behaviour comes from the turn goal's `stub`
//! object), so no model and no network are involved.
//!
//! Cases:
//!
//! 1. The caller pushes a head, then runs a bounded turn on
//!    `Pinned { CurrentHead, Cow { RetainResult } }`. The root's sealed project
//!    authority and its workspace row both name exactly that head's snapshot,
//!    the session's candidate is retained for review, and the head does not
//!    move.
//! 2. A second key admitted on the node names the first key's project on
//!    `CurrentHead`. The head is resolved in the second key's own namespace,
//!    where nothing was pushed, so the launch is refused as push-first before
//!    any workspace is materialised.
//! 3. The second key names the first key's head by its snapshot hash. A
//!    `worker_execution` root on a snapshot outside the caller's own head
//!    history is refused, typed, before any workspace is materialised.
//! 4. The worker item itself, dispatched directly on a pinned source, is
//!    refused typed: the worker kind is not root-executable.
//!
//! Prerequisites beyond the ordinary daemon suite: the Core and `claude-code`
//! bundles must be prepared (published with their binaries). Case 1 also needs
//! a host that qualifies process scopes for a dedicated worker session; a host
//! that cannot skips that case rather than failing it. Cases 2 to 4 are refused
//! before any worker process exists and need no process scopes.

#![cfg(unix)]
use ryeosd::test_support as common;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::execution_policy::{
    ExecutionPolicy, ExecutionResponse, PinnedRealization, PinnedSource, ProjectExecutionPolicy,
    TerminalPublication,
};
use ryeos_app::runtime_db::NewCredentialProfile;
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_app::test_support::TestStateStore;
use ryeos_node_runtime::identity::NodeIdentity;
use serde_json::{Value, json};

use common::DaemonHarness;
use common::fast_fixture::FastFixture;

const BUNDLE_NAME: &str = "claude-code";
const TURN_ITEM: &str = "worker_execution:claude-code/bounded-turn";
/// The worker item the bounded turn's session runs. Dispatched directly, it
/// bypasses the `worker_execution` root.
const WORKER_ITEM: &str = "worker:claude-code/trusted-hosted";
/// A synthetic test bundle holding one item: the bundle's trusted-lane
/// environment without its pinned Claude Code tree, which the stub-driven
/// turns never run.
const ENVIRONMENT_BUNDLE: &str = "claude-code-stub-environment-fixture";
const ENVIRONMENT_REF: &str =
    "config:claude-code-stub-environment-fixture/environments/trusted-lane";
const CREDENTIAL_PROFILE_ID: &str = "credential:worker-session-pushed-head-e2e";

const KEY_NAME: &str = "ANTHROPIC_API_KEY";
const URL_NAME: &str = "ANTHROPIC_BASE_URL";
const KEY_VALUE: &str = "stub-key-pushed-head-e2e-0123456789abcdef";
const URL_VALUE: &str = "http://127.0.0.1:9";

/// The name the pushed project declares; every head in this file is keyed by it.
const PROJECT_NAME: &str = "pushed-head-demo";
const PROMPT: &str = "Summarise the project in one short line.";

const PINNED_SNAPSHOT_NOT_REACHABLE: &str = "pinned_snapshot_not_reachable";
const NOT_ROOT_EXECUTABLE: &str = "not_root_executable";
const PROJECT_SOURCE_PUSH_FIRST: &str = "project_source_push_first";

fn principal_of_fingerprint(fingerprint: &str) -> String {
    format!("fp:{fingerprint}")
}

/// The second real key admitted on the node, holding every capability at scope
/// own: what refuses it is whose head it names, never a missing capability,
/// and a scope-any key would pass by scope instead.
fn other_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x5a; 32])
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
    operator: &str,
) -> Result<()> {
    let list = json!({"principals": [operator], "capabilities": []});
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

/// The prepared `claude-code` bundle as published, the sealed vault holding
/// its two delivered names, and an operator-owned credential profile that
/// activates from them.
fn plant_claude_code(state_path: &Path, fixture: &FastFixture) -> Result<()> {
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
    write_sealed_vault_names(state_path, &fixture.node, &operator)?;
    ryeos_app::private_artifact_home::create(
        &state_path.join(ryeos_engine::AI_DIR).join("state"),
        BUNDLE_NAME,
        &BTreeMap::new(),
    )?;
    let store = open_daemon_state(state_path)?;
    store.create_credential_profile(NewCredentialProfile {
        activation: ryeos_app::runtime_db::CredentialActivation::delivered_secret([
            KEY_NAME, URL_NAME,
        ])?,
        profile_id: CREDENTIAL_PROFILE_ID,
        owner_principal: &operator,
        owner_identity: &ryeos_engine::trust::SuccessionGraph::default()
            .ownership_of(operator.strip_prefix("fp:").unwrap_or(&operator))
            .unwrap()
            .principal,
        home_id: BUNDLE_NAME,
    })?;
    Ok(())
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

/// A hosted node with the bundle, its stub environment, and the second key.
async fn start_node() -> Result<(DaemonHarness, FastFixture)> {
    DaemonHarness::start_fast_development_hosted_with(
        |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            plant_claude_code(state_path, fixture)?;
            plant_stub_environment(state_path, fixture)?;
            common::fast_fixture::write_member_key(
                state_path,
                &other_key(),
                &fixture.node,
                &["*"],
                &[],
            )
        },
        |_| {},
    )
    .await
}

/// A live project that declares [`PROJECT_NAME`] and holds one file.
fn plant_project() -> Result<tempfile::TempDir> {
    let project = common::process_scopes::tempdir()?;
    let ai = project.path().join(ryeos_engine::AI_DIR);
    std::fs::create_dir_all(&ai)?;
    std::fs::write(ai.join("manifest.yaml"), format!("name: {PROJECT_NAME}\n"))?;
    std::fs::write(project.path().join("readme.txt"), b"pushed head fixture\n")?;
    Ok(project)
}

/// Capture the live project and publish it as the fixture user's head, through
/// the ordinary snapshot Tool. Returns the new head.
async fn push_head(h: &DaemonHarness, project: &Path) -> Result<String> {
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(150),
        h.post_json(
            "/execute",
            json!({
                "item_ref": "tool:core/snapshot-create",
                "ref_bindings": {},
                "project_path": project,
                "parameters": {"project_path": project, "message": "worker session base", "allow_empty": true},
                "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait)
                    .exclude_operator_vault(),
            }),
        ),
    )
    .await
    .context("snapshot-create timed out")??;
    anyhow::ensure!(
        status.is_success() && body.pointer("/thread/status") == Some(&json!("completed")),
        "snapshot-create did not complete: {status}: {body:#}"
    );
    let snapshot = body
        .pointer("/result/result")
        .context("snapshot-create terminal payload")?;
    anyhow::ensure!(
        snapshot["created"] == true && snapshot["snapshot_hash"] == snapshot["head_snapshot_hash"],
        "snapshot-create did not publish a new head: {snapshot:#}"
    );
    Ok(snapshot["snapshot_hash"]
        .as_str()
        .context("snapshot hash")?
        .to_owned())
}

/// The fixture user's head of [`PROJECT_NAME`].
fn head_key(fixture: &FastFixture) -> Result<ryeos_state::project_identity::ProjectHeadKey> {
    let owner = ryeos_engine::trust::SuccessionGraph::default()
        .ownership_of(&lillux::signature::compute_fingerprint(
            &fixture.user.public_key(),
        ))
        .map_err(|refusal| anyhow::anyhow!("{refusal}"))?
        .principal;
    Ok(ryeos_state::project_identity::ProjectHeadKey::owned_by(
        &owner,
        &ryeos_state::project_identity::ProjectName::new(PROJECT_NAME)?,
    ))
}

/// A private copy-on-write run on `source` whose result is retained, never
/// published, with the environment the bundle's own suites launch under.
fn pinned_policy(source: PinnedSource, response: ExecutionResponse) -> Result<ExecutionPolicy> {
    let mut policy = ExecutionPolicy::local_pinned_capture(response);
    policy.project = ProjectExecutionPolicy::Pinned {
        source,
        realization: PinnedRealization::Cow {
            terminal_publication: TerminalPublication::RetainResult,
        },
        child_policy: ryeos_app::execution_policy::ChildProjectPolicy::Inherit,
    };
    policy.validate()?;
    Ok(policy)
}

/// [`pinned_policy`] without the operator vault, for the second key: what
/// refuses it is the project it names, never vault exposure.
fn other_key_policy(source: PinnedSource) -> Result<ExecutionPolicy> {
    let policy = pinned_policy(source, ExecutionResponse::Accepted)?.exclude_operator_vault();
    policy.validate()?;
    Ok(policy)
}

fn current_head_source() -> PinnedSource {
    PinnedSource::CurrentHead {
        project: ryeos_state::project_identity::PushedProject::test_named(PROJECT_NAME),
    }
}

fn launch_id() -> String {
    format!("L-{:032x}", rand::random::<u128>())
}

/// The bounded turn's launch body on `policy`, with a completed stub turn.
fn turn_launch_body(project: &Path, policy: &ExecutionPolicy) -> Value {
    json!({
        "launch_id": launch_id(),
        "item_ref": TURN_ITEM,
        "ref_bindings": {"environment": ENVIRONMENT_REF},
        "project_path": project.display().to_string(),
        "parameters": {
            "credential_profile_id": CREDENTIAL_PROFILE_ID,
            "goal": {
                "session_start_payload": {"stub": {}},
                "turn_start_payload": {
                    "prompt": PROMPT,
                    "stub": {"outcome": "completed", "text": "answer text"},
                },
            },
        },
        "execution_policy": policy,
    })
}

/// POST `body` to `route` signed by `caller` rather than the fixture user.
async fn post_json_as(
    h: &DaemonHarness,
    caller: &Ed25519SigningKey,
    route: &str,
    body: &Value,
) -> Result<(reqwest::StatusCode, Value)> {
    let bytes = serde_json::to_vec(body)?;
    let node_key = h.node_key.as_ref().context("fast fixture node key")?;
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{route}", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(caller, node_key, "POST", route, &bytes)
    {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    let value = response.json().await.unwrap_or_else(|_| json!({}));
    Ok((status, value))
}

/// Where a copy-on-write run's private workspace is created.
fn executions_dir(h: &DaemonHarness) -> PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(h.state_path.clone())
        .cache()
        .join("executions")
}

/// The workspaces materialised so far, by name.
fn materialised_workspaces(h: &DaemonHarness) -> Result<Vec<String>> {
    let dir = executions_dir(h);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut names = std::fs::read_dir(&dir)?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>>>()?;
    names.sort();
    Ok(names)
}

/// Assert `(status, body)` is a refusal carrying `code`.
async fn assert_refused_with(
    h: &mut DaemonHarness,
    (status, body): &(reqwest::StatusCode, Value),
    code: &str,
) {
    if status.is_success() || !body.to_string().contains(code) {
        let stderr = h.drain_stderr_nonblocking().await;
        panic!(
            "expected a refusal coded {code}, got {status}: {body:#}\n--- daemon stderr ---\n{stderr}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_worker_session_runs_on_the_callers_own_pushed_head() -> Result<()> {
    let (mut daemon, fixture) = start_node().await?;
    let project = plant_project()?;
    let head = push_head(&daemon, project.path()).await?;

    let policy = pinned_policy(current_head_source(), ExecutionResponse::Accepted)?;
    let (status, launch) = daemon
        .post_json("/execute/launch", turn_launch_body(project.path(), &policy))
        .await?;
    if !matches!(
        status,
        reqwest::StatusCode::OK | reqwest::StatusCode::ACCEPTED
    ) {
        let stderr = daemon.drain_stderr_nonblocking().await;
        if stderr.contains("qualified node process-scope support") {
            common::process_scopes::skip_or_fail_unqualified(
                "worker session on pushed head: no qualified node process-scope support",
            );
            return Ok(());
        }
        panic!(
            "the turn launch was refused: {status}: {launch:#}\n--- daemon stderr ---\n{stderr}"
        );
    }
    let root = launch
        .get("thread_id")
        .or_else(|| launch.get("chain_root_id"))
        .or_else(|| launch.pointer("/result/thread_id"))
        .or_else(|| launch.pointer("/result/chain_root_id"))
        .or_else(|| launch.pointer("/thread/chain_root_id"))
        .and_then(Value::as_str)
        .with_context(|| format!("turn launch returned no chain root: {launch}"))?
        .to_owned();

    let settled = daemon
        .wait_for_thread_terminal_event(&root, Duration::from_secs(120))
        .await;
    let thread = daemon.get_thread(&root).await?.unwrap_or(Value::Null);
    let thread_status = thread
        .pointer("/thread/status")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if !settled || thread_status != "completed" {
        let stderr = daemon.drain_stderr_nonblocking().await;
        if stderr.contains("qualified node process-scope support") {
            common::process_scopes::skip_or_fail_unqualified(
                "worker session on pushed head: no qualified node process-scope support",
            );
            return Ok(());
        }
        panic!(
            "the turn did not complete (settled: {settled}): {thread:#}\n--- daemon stderr ---\n{stderr}"
        );
    }

    // The root's sealed authority is the pinned generation of the caller's
    // own head, copy-on-write, with its result retained.
    let listed = daemon
        .list_threads(200)
        .await?
        .into_iter()
        .find(|listed| listed.thread_id == root)
        .context("the turn's root thread is not listed for its owner")?;
    match listed.project_authority {
        Some(ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            base_snapshot_hash,
            snapshot_hash,
            realization,
            ..
        }) => {
            assert_eq!(
                base_snapshot_hash, head,
                "the run's base is the pushed head"
            );
            assert_eq!(
                snapshot_hash, head,
                "the run's generation is the pushed head"
            );
            assert_eq!(
                realization,
                ryeos_state::objects::PinnedProjectRealization::Cow {
                    terminal_publication:
                        ryeos_state::objects::PinnedTerminalPublication::RetainResult,
                },
            );
        }
        other => panic!("the root is not on a pinned generation: {other:#?}"),
    }

    // The session ran in that root's workspace, and its candidate is retained
    // for review.
    let (status, session) = daemon
        .post_execute(
            "service:worker-executions/status",
            ".",
            json!({ "chain_root_id": root }),
        )
        .await?;
    anyhow::ensure!(
        status.is_success(),
        "worker-executions/status failed: {status} {session:#}"
    );
    let session = session.get("result").cloned().unwrap_or(session);
    assert_eq!(
        session["candidate_disposition"],
        json!("retained_for_review"),
        "{session:#}"
    );
    let workspace_id = session["workspace_id"]
        .as_str()
        .with_context(|| format!("the session names no workspace: {session:#}"))?
        .to_owned();

    // The workspace was materialised from exactly the pushed head, and the
    // head did not move: nothing was published.
    daemon.stop_gracefully().await?;
    let store = open_daemon_state(&daemon.state_path)?;
    let workspace = store
        .execution_workspace(&workspace_id)?
        .with_context(|| format!("workspace {workspace_id} has no record"))?;
    assert_eq!(
        workspace.base_snapshot, head,
        "the session's workspace is the pushed head's snapshot"
    );
    let key = head_key(&fixture)?;
    let after = store.with_state_db(|db| db.read_project_head(&key))?;
    assert_eq!(
        after.as_deref(),
        Some(head.as_str()),
        "a retained result never moves the head"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_principals_pushed_head_cannot_be_named() -> Result<()> {
    let (mut daemon, _fixture) = start_node().await?;
    let project = plant_project()?;
    push_head(&daemon, project.path()).await?;
    let before = materialised_workspaces(&daemon)?;

    // The same project name, but resolved in the second key's own namespace.
    let policy = other_key_policy(current_head_source())?;
    let refused = post_json_as(
        &daemon,
        &other_key(),
        "/execute/launch",
        &turn_launch_body(project.path(), &policy),
    )
    .await?;
    assert_refused_with(&mut daemon, &refused, PROJECT_SOURCE_PUSH_FIRST).await;
    assert_eq!(
        materialised_workspaces(&daemon)?,
        before,
        "a refused launch materialises no workspace"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_principals_snapshot_hash_is_refused_before_materialisation() -> Result<()> {
    let (mut daemon, _fixture) = start_node().await?;
    let project = plant_project()?;
    let head = push_head(&daemon, project.path()).await?;
    let before = materialised_workspaces(&daemon)?;

    let policy = other_key_policy(PinnedSource::Snapshot { hash: head.clone() })?;
    let refused = post_json_as(
        &daemon,
        &other_key(),
        "/execute/launch",
        &turn_launch_body(project.path(), &policy),
    )
    .await?;
    assert_refused_with(&mut daemon, &refused, PINNED_SNAPSHOT_NOT_REACHABLE).await;
    assert_eq!(
        materialised_workspaces(&daemon)?,
        before,
        "a refused launch materialises no workspace"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_dispatch_of_a_worker_item_on_a_pinned_source_is_refused_typed() -> Result<()> {
    let node_started = std::time::Instant::now();
    let (mut daemon, _fixture) = start_node().await?;
    let project = plant_project()?;
    push_head(&daemon, project.path()).await?;
    let before = materialised_workspaces(&daemon)?;

    let refused = direct_pinned_dispatch(&daemon, project.path()).await?;
    assert_refused_with(&mut daemon, &refused, NOT_ROOT_EXECUTABLE).await;
    wait_for_workspaces(&daemon, &before, "a refused pinned dispatch", node_started).await
}

/// `/execute` of the worker item on the caller's pushed head, which the root
/// preflight refuses after the pinned source has been resolved.
async fn direct_pinned_dispatch(
    h: &DaemonHarness,
    project: &Path,
) -> Result<(reqwest::StatusCode, Value)> {
    let policy = pinned_policy(current_head_source(), ExecutionResponse::Wait)?;
    h.post_json(
        "/execute",
        json!({
            "item_ref": WORKER_ITEM,
            "ref_bindings": {},
            "project_path": project.display().to_string(),
            "parameters": {},
            "execution_policy": policy,
        }),
    )
    .await
}

/// The node's periodic recovery pass also retires orphaned workspaces, and
/// its first pass runs 120 s after the node starts. A refused request's own
/// guard must have retired its workspace long before that, so every wait in
/// a test ends by `RELEASE_BUDGET` after the node started: a count restored
/// inside it was restored by the request's release, not by that pass.
const RELEASE_BUDGET: Duration = Duration::from_secs(60);

/// A refused request's guard retires its workspace on its own thread, after
/// the answer is sent, so the executions directory is read until it equals
/// `expected` or `RELEASE_BUDGET` after `node_started` has passed; the
/// failure prints what it last held.
async fn wait_for_workspaces(
    h: &DaemonHarness,
    expected: &[String],
    what: &str,
    node_started: std::time::Instant,
) -> Result<()> {
    loop {
        let now = materialised_workspaces(h)?;
        if now == expected {
            return Ok(());
        }
        anyhow::ensure!(
            node_started.elapsed() < RELEASE_BUDGET,
            "{what} left the executions directory at {now:?}, expected {expected:?}, \
             {RELEASE_BUDGET:?} after the node started"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_principals_hash_and_a_missing_hash_are_refused_alike() -> Result<()> {
    let (mut daemon, _fixture) = start_node().await?;
    let project = plant_project()?;
    let head = push_head(&daemon, project.path()).await?;
    let before = materialised_workspaces(&daemon)?;

    let mut refusals = Vec::new();
    for hash in [head.clone(), "a".repeat(64)] {
        let policy = other_key_policy(PinnedSource::Snapshot { hash: hash.clone() })?;
        let refused = post_json_as(
            &daemon,
            &other_key(),
            "/execute/launch",
            &turn_launch_body(project.path(), &policy),
        )
        .await?;
        assert_refused_with(&mut daemon, &refused, PINNED_SNAPSHOT_NOT_REACHABLE).await;
        assert!(
            !refused.1.to_string().contains(&hash),
            "a refusal must not echo the hash it was given: {:#}",
            refused.1
        );
        refusals.push(refused);
    }
    assert_eq!(refusals[0].0, refusals[1].0, "one status for both refusals");
    let stable = |body: &Value| {
        let mut body = body.clone();
        if let Some(object) = body.as_object_mut() {
            for key in ["request_id", "trace_id", "launch_id"] {
                object.remove(key);
            }
        }
        body
    };
    assert_eq!(
        stable(&refusals[0].1),
        stable(&refusals[1].1),
        "one body for both refusals"
    );
    assert_eq!(
        materialised_workspaces(&daemon)?,
        before,
        "a refused launch materialises no workspace"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n_refused_pinned_requests_leave_no_workspace() -> Result<()> {
    let node_started = std::time::Instant::now();
    let (mut daemon, _fixture) = start_node().await?;
    let project = plant_project()?;
    let head = push_head(&daemon, project.path()).await?;
    let before = materialised_workspaces(&daemon)?;

    for round in 0..4 {
        // A refusal after the pinned source is resolved.
        let refused = direct_pinned_dispatch(&daemon, project.path()).await?;
        assert_refused_with(&mut daemon, &refused, NOT_ROOT_EXECUTABLE).await;

        // A refusal of a named snapshot another principal cannot reach.
        let policy = other_key_policy(PinnedSource::Snapshot { hash: head.clone() })?;
        let refused = post_json_as(
            &daemon,
            &other_key(),
            "/execute/launch",
            &turn_launch_body(project.path(), &policy),
        )
        .await?;
        assert_refused_with(&mut daemon, &refused, PINNED_SNAPSHOT_NOT_REACHABLE).await;

        wait_for_workspaces(&daemon, &before, &format!("round {round}"), node_started).await?;
    }
    Ok(())
}

/// The chain root a launch answer names.
fn launch_root(launch: &Value) -> Option<String> {
    [
        "/thread_id",
        "/chain_root_id",
        "/result/thread_id",
        "/result/chain_root_id",
        "/thread/chain_root_id",
    ]
    .iter()
    .find_map(|pointer| launch.pointer(pointer).and_then(Value::as_str))
    .map(str::to_owned)
}

/// Two requests carry one launch at the same instant. Each holds the launch's
/// pinned workspace while it runs, and the request that loses drops its hold
/// on the way out. That drop must release nothing the admitted launch still
/// binds: the admitted launch finishes on its workspace, the workspace keeps
/// its record on the pushed head, and the candidate is retained. A finished
/// launch releases its own directory, so the directory is not asserted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_requests_for_one_launch_leave_the_admitted_workspace_bound() -> Result<()> {
    let (mut daemon, _fixture) = start_node().await?;
    let project = plant_project()?;
    let head = push_head(&daemon, project.path()).await?;

    let policy = pinned_policy(current_head_source(), ExecutionResponse::Accepted)?;
    let body = turn_launch_body(project.path(), &policy);
    let (first, second) = tokio::join!(
        daemon.post_json("/execute/launch", body.clone()),
        daemon.post_json("/execute/launch", body.clone()),
    );
    let answers = [first?, second?];
    let admitted: Vec<&(reqwest::StatusCode, Value)> = answers
        .iter()
        .filter(|(status, _)| {
            matches!(
                *status,
                reqwest::StatusCode::OK | reqwest::StatusCode::ACCEPTED
            )
        })
        .collect();
    if admitted.is_empty() {
        let stderr = daemon.drain_stderr_nonblocking().await;
        if stderr.contains("qualified node process-scope support") {
            common::process_scopes::skip_or_fail_unqualified(
                "concurrent launch: no qualified node process-scope support",
            );
            return Ok(());
        }
        panic!("neither request was admitted: {answers:#?}\n--- daemon stderr ---\n{stderr}");
    }
    let roots: std::collections::BTreeSet<String> = admitted
        .iter()
        .map(|(_, launch)| launch_root(launch).context("an admitted answer names no chain root"))
        .collect::<Result<_>>()?;
    assert_eq!(
        roots.len(),
        1,
        "one launch has one root, however many requests carried it: {answers:#?}"
    );
    let root = roots.into_iter().next().context("no root")?;

    let settled = daemon
        .wait_for_thread_terminal_event(&root, Duration::from_secs(120))
        .await;
    let thread = daemon.get_thread(&root).await?.unwrap_or(Value::Null);
    if !settled || thread.pointer("/thread/status") != Some(&json!("completed")) {
        let stderr = daemon.drain_stderr_nonblocking().await;
        panic!(
            "the admitted launch did not complete (settled: {settled}): {thread:#}\n--- daemon stderr ---\n{stderr}"
        );
    }

    let (status, session) = daemon
        .post_execute(
            "service:worker-executions/status",
            ".",
            json!({ "chain_root_id": root }),
        )
        .await?;
    anyhow::ensure!(
        status.is_success(),
        "worker-executions/status failed: {status} {session:#}"
    );
    let session = session.get("result").cloned().unwrap_or(session);
    assert_eq!(
        session["candidate_disposition"],
        json!("retained_for_review"),
        "the losing request's drop must not take the admitted candidate: {session:#}"
    );
    let workspace_id = session["workspace_id"]
        .as_str()
        .with_context(|| format!("the session names no workspace: {session:#}"))?
        .to_owned();
    daemon.stop_gracefully().await?;
    let store = open_daemon_state(&daemon.state_path)?;
    let workspace = store
        .execution_workspace(&workspace_id)?
        .with_context(|| format!("workspace {workspace_id} lost its record"))?;
    assert_eq!(workspace.base_snapshot, head);
    Ok(())
}
