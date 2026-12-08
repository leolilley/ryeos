//! Two-daemon acceptance of `remote worker run`'s start under the narrow
//! placement grant, with a synthetic worker and no model.
//!
//! ORIGIN is the delegator: its operator (U1) holds a stored delegation for
//! the remote `hosted`, a `full_project` binding for a local project, and the
//! workflow Config plus a Claude Code driver graph in that project. HOSTED is
//! the target, a Development node (not the hosted class) holding the
//! `claude-code` bundle in stub mode: an U1-owned credential profile is
//! planted on HOSTED, and its two delivered values sit in the target
//! project's own `.env` (the start does not expose the operator vault). U1 is an operator
//! signer in HOSTED's registry (a principal that is not one receives none of
//! the node's secrets) but its grant on HOSTED is the exact placement list
//! below: no operator scope, no vault-operator capability and no credential
//! write. ORIGIN holds no secret, no vault and no credential profile.
//!
//! The start is accepted when the target launches the driver graph and the
//! source verifies the bound launch. The later tests drive `resume` to the
//! settled receipt, verify the target's testimony from it and restart the
//! target. The pull of the result into the delegator's project is not
//! covered here. Hosted placement (the trusted process-group lane)
//! is not covered: this node runs the local, process-scope class.
//!
//! Runs only in the process-scope job (`RYEOS_TEST_REQUIRE_PROCESS_SCOPES=1`),
//! as an administrator, with the `claude-code` bundle prepared.

#![cfg(unix)]
#![recursion_limit = "256"]

use ryeosd::test_support as common;

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use lillux::crypto::SigningKey;
use ryeos_app::runtime_db::NewCredentialProfile;
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_app::test_support::TestStateStore;
use ryeos_node_runtime::identity::NodeIdentity;
use serde_json::{Value, json};

use common::DaemonHarness;
use common::fast_fixture::FastFixture;

const HOSTED_REMOTE: &str = "hosted";
const WORKFLOW_REF: &str = "config:development/ryeos/remote-worker";
const BUNDLE_NAME: &str = "claude-code";
const ENVIRONMENT_BUNDLE: &str = "claude-code-stub-environment-fixture";
const ENVIRONMENT_REF: &str = "config:claude-code-stub-environment-fixture/environments/default";
const CREDENTIAL_PROFILE_ID: &str = "credential:remote-worker-accepted-e2e";
const KEY_NAME: &str = "ANTHROPIC_API_KEY";
const URL_NAME: &str = "ANTHROPIC_BASE_URL";
const KEY_VALUE: &str = "stub-key-remote-worker-accepted-0123456789";
const URL_VALUE: &str = "http://127.0.0.1:9";

/// The target's grant for U1: what START calls on the target, and nothing
/// else. `service:node/status` and `service:launch/status` are called through
/// `/execute`, whose route requires `ryeos.execute.service.<name>` for any item
/// it runs, whatever the service's own `required_caps`; the services called
/// by their own routes (`project/status`, `objects/*`, `system/push-head`)
/// need the capability their service item declares; `GET /threads/{id}`
/// (`threads/get`) declares none and needs no entry. Each entry and the call
/// that needs it:
const NARROW_SCOPES: &[&str] = &[
    // readiness probe (`inspect_target_readiness`), through /execute
    "ryeos.execute.service.node/status",
    // the head check before a push, and the object push of the source generation
    "ryeos.execute.service.project/status",
    "ryeos.execute.service.objects/has",
    "ryeos.execute.service.objects/put",
    // the project head the pushed generation is published under
    "ryeos.execute.service.system/push-head",
    // launch of the driver graph on the pushed generation
    "ryeos.execute.graph.ryeos/development/remote-worker",
    // what the driver graph declares: the turn, its environment and the
    // three dedicated-session operations the worker execution declares
    "ryeos.execute.worker_execution.claude-code/bounded-turn",
    "ryeos.execute.config.claude-code-stub-environment-fixture/environments/default",
    "ryeos.runtime.dedicated_session.start",
    "ryeos.runtime.dedicated_session.command",
    "ryeos.runtime.dedicated_session.terminate",
    // launch acceptance verification: the bound launch's status (through
    // /execute) and the admitted capsule object, read from the thread's
    // result root
    "ryeos.execute.service.launch/status",
    "ryeos.execute.service.objects/get",
    // completion observation (resume): the target's signed testimony of the
    // frozen candidate, called through /execute (read only)
    "ryeos.execute.service.worker-executions/candidate-result",
];

fn hosted_node_key() -> SigningKey {
    SigningKey::from_bytes(&[171_u8; 32])
}

fn hosted_operator_key() -> SigningKey {
    SigningKey::from_bytes(&[172_u8; 32])
}

fn fingerprint(key: &SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.verifying_key())
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn public_b64(key: &SigningKey) -> String {
    base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes())
}

fn authorized_keys_dir(state_path: &Path) -> std::path::PathBuf {
    state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/auth/authorized_keys")
}

fn authorize_remote_node(
    state_path: &Path,
    fixture: &FastFixture,
    node: &SigningKey,
    site_id: &str,
) -> Result<()> {
    ryeos_node_runtime::identity::write_authorized_remote_node_key_toml(
        &authorized_keys_dir(state_path),
        &fingerprint(node),
        &public_b64(node),
        &[ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE.to_owned()],
        "accepted-e2e-origin-node",
        &fixture.node_fp(),
        &lillux::time::iso8601_now(),
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        site_id,
        &fixture.node,
    )?;
    Ok(())
}

fn authorize_remote_principal(
    state_path: &Path,
    fixture: &FastFixture,
    principal: &SigningKey,
    site_id: &str,
    scopes: &[&str],
) -> Result<()> {
    let identity_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/private_key.pem");
    let identity = NodeIdentity::load(&identity_path)?;
    ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &authorized_keys_dir(state_path),
        &fingerprint(principal),
        &public_b64(principal),
        &strings(scopes),
        "accepted-e2e-placement",
        &fixture.node_fp(),
        &lillux::time::iso8601_now(),
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        &identity,
        ryeos_node_runtime::identity::WildcardPolicy::Reject,
        false,
        Some(site_id),
        false,
    )?;
    Ok(())
}

fn open_daemon_state(state_path: &Path) -> Result<TestStateStore> {
    let identity_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/private_key.pem");
    let identity = NodeIdentity::load(&identity_path)
        .with_context(|| format!("load daemon identity {}", identity_path.display()))?;
    let signer = std::sync::Arc::new(NodeIdentitySigner::from_identity(&identity));
    let mut head_trust = ryeos_state::refs::TrustStore::new();
    head_trust.insert(identity.fingerprint().to_owned(), *identity.verifying_key());
    TestStateStore::open(state_path, signer, std::sync::Arc::new(head_trust))
}

/// The shipped default environment with no external content and a literal
/// executable path, in a synthetic bundle signed by the fixture publisher.
/// The stub driver never runs the path.
fn plant_stub_environment(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    let source = common::workspace_root()
        .join("bundles")
        .join(BUNDLE_NAME)
        .join(".ryeos/config/claude-code/environments/default.yaml");
    let body = lillux::signature::strip_signature_lines(&std::fs::read_to_string(&source)?);
    let mut item: serde_yaml::Value = serde_yaml::from_str(&body)?;
    item["category"] = serde_yaml::Value::from(format!("{ENVIRONMENT_BUNDLE}/environments"));
    item["external_content"] = serde_yaml::Value::Sequence(Vec::new());
    let executable: serde_yaml::Value =
        serde_yaml::from_str("{kind: literal, value: /stub/claude-code/bin/claude}")?;
    item["configuration"]["process_environment"]["CLAUDE_CODE_EXECUTABLE"] = executable;
    let bundle_root = state_path.join(".ryeos/bundles").join(ENVIRONMENT_BUNDLE);
    let path = bundle_root.join(format!(
        ".ryeos/config/{ENVIRONMENT_BUNDLE}/environments/default.yaml"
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

/// Plant on the target, through production's own writers: an U1-owned
/// credential profile that activates from the two delivered names, and U1 as
/// an operator signer of the target's registry (a principal that is not one
/// receives none of the node's secrets). The values themselves come from the
/// target project's own `.env` (see `plant_target_manifest`): the start's
/// launch does not expose the operator vault, so the admitted environment
/// authority is the project overlay only.
fn plant_target(state_path: &Path, fixture: &FastFixture, u1: &SigningKey) -> Result<()> {
    common::require_bundles_prepared(&["core", BUNDLE_NAME])
        .context("the claude-code bundle must be prepared (populated and published) first")?;
    let recipient = format!("fp:{}", fingerprint(u1));
    common::pin_signer(
        state_path,
        &u1.verifying_key(),
        ryeos_engine::trust::SignerRole::Operator,
        ryeos_engine::trust::SignerScope::operator_default(),
    );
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
        owner_principal: &recipient,
        home_id: BUNDLE_NAME,
    })?;
    plant_stub_environment(state_path, fixture)
}

/// The shipped workflow Config and driver graph, re-signed by the fixture
/// publisher, with the driver turned from the Codex turn to the Claude Code
/// stub turn. The Config is unchanged.
fn plant_workflow_project(project: &Path, publisher: &SigningKey) -> Result<()> {
    let root = common::workspace_root().join(".ryeos");
    let read = |relative: &str| -> Result<String> {
        Ok(lillux::signature::strip_signature_lines(
            &std::fs::read_to_string(root.join(relative))?,
        ))
    };
    let mut graph = read("graphs/ryeos/development/remote-worker.yaml")?;
    for (from, to) in [
        (
            "ryeos.execute.config.development/ryeos/worker-environment",
            "ryeos.execute.config.claude-code-stub-environment-fixture/environments/default",
        ),
        (
            "ryeos.execute.worker_execution.codex/bounded-turn",
            "ryeos.execute.worker_execution.claude-code/bounded-turn",
        ),
        (
            "worker_execution:codex/bounded-turn",
            "worker_execution:claude-code/bounded-turn",
        ),
        (
            "config:development/ryeos/worker-environment",
            ENVIRONMENT_REF,
        ),
    ] {
        ensure!(
            graph.matches(from).count() == 1,
            "the shipped driver graph names `{from}` exactly once"
        );
        graph = graph.replacen(from, to, 1);
    }
    let config = read("config/development/ryeos/remote-worker.yaml")?;
    let ai = project.join(".ryeos");
    std::fs::create_dir_all(&ai)?;
    std::fs::write(ai.join("manifest.yaml"), "name: remote-worker-accepted\n")?;
    for (relative, body) in [
        ("config/development/ryeos/remote-worker.yaml", &config),
        ("graphs/ryeos/development/remote-worker.yaml", &graph),
    ] {
        let path = ai.join(relative);
        std::fs::create_dir_all(path.parent().context("signed file has a parent")?)?;
        std::fs::write(
            path,
            lillux::signature::sign_content(body, publisher, "#", None),
        )?;
    }
    Ok(())
}

struct Pair {
    origin: DaemonHarness,
    origin_fixture: FastFixture,
    hosted: DaemonHarness,
    hosted_site_id: String,
}

async fn start_pair(project: &Path, target_project: &Path) -> Result<Pair> {
    let origin_node = common::fast_fixture::node_signing_key();
    let u1 = common::fast_fixture::user_signing_key();
    let origin_site = format!("site:{}", fingerprint(&origin_node));
    let (origin, origin_fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {}).await?;
    let u1_for_target = u1.clone();
    let (hosted, hosted_fixture) = DaemonHarness::start_fast_development_with_node_and_user_keys(
        hosted_node_key(),
        hosted_operator_key(),
        move |state_path, _, fixture| {
            authorize_remote_node(state_path, fixture, &origin_node, &origin_site)?;
            plant_target(state_path, fixture, &u1_for_target)?;
            authorize_remote_principal(
                state_path,
                fixture,
                &u1_for_target,
                &origin_site,
                NARROW_SCOPES,
            )?;
            Ok(())
        },
        |_| {},
    )
    .await?;

    // The owner the target resolves for U1's key, from the target's own
    // registry (U1 is pinned there): the owner the bind-time report gives
    // and every head write is asserted against.
    let owner = ryeos_engine::trust::TrustStore::load_node_registry(&hosted.state_path)?
        .owner_for(&fingerprint(&u1))
        .map_err(|error| anyhow::anyhow!("target owner of U1: {error}"))?
        .principal
        .to_string();
    let canonical = ryeos_api::remote::config::canonical_local_project_path(project)?;
    let project_bindings = HashMap::from([(
        ryeos_api::remote::config::local_project_identity(&canonical)?.to_owned(),
        ryeos_api::remote::config::RemoteProjectBinding {
            project_name: ryeos_state::project_identity::ProjectDeclaration::declared_name(
                project,
            )?
            .context("the bound local checkout declares a project name")?,
            remote_owner: owner.parse().expect("the resolved owner is a principal id"),
            // A live directory on the target host: the target resolves and
            // opens it for `project/status`, and nothing creates it.
            // Canonical: the source compares it with the display path the
            // target seals for the launch.
            remote_project_path: target_project
                .canonicalize()?
                .to_str()
                .context("target project path is Unicode")?
                .to_owned(),
            sync_scope: ryeos_api::remote::config::ProjectSyncScope::FullProject,
        },
    )]);
    let hosted_node = hosted_node_key();
    ryeos_api::remote::config::write_remote_pin(
        &origin.state_path,
        &origin_fixture.node,
        &ryeos_api::remote::config::RemoteConfig {
            name: HOSTED_REMOTE.to_owned(),
            url: Some(format!("http://{}", hosted.bind)),
            reachability: ryeos_api::remote::config::Reachability::Outbound,
            principal_id: format!("fp:{}", fingerprint(&hosted_node)),
            signing_key: format!("ed25519:{}", public_b64(&hosted_node)),
            site_id: hosted_fixture.site_id(),
            vault_fingerprint: "sha256:accepted-e2e-vault".to_owned(),
            ingest_ignore: None,
            project_bindings,
        },
        ryeos_api::remote::config::PinSource::DescriptorWithoutContact,
        None,
    )?;
    common::remote_delegation::store_operator_delegation(
        origin.bind,
        &origin_fixture.node,
        &u1,
        HOSTED_REMOTE,
        NARROW_SCOPES,
    )
    .await?;
    Ok(Pair {
        origin,
        origin_fixture,
        hosted,
        hosted_site_id: hosted_fixture.site_id(),
    })
}

/// The stub goal the driver graph passes to the worker turn: no model, no
/// network, no credential value.
fn stub_task() -> Value {
    json!({
        "session_start_payload": {"stub": {}},
        "turn_start_payload": {
            "prompt": "Summarise the project in one short line.",
            "stub": {"outcome": "completed", "text": "answer text"},
        },
    })
}

fn start_body(project: &Path) -> Result<Value> {
    Ok(json!({
        "item_ref": "service:remote-worker-workflows/start",
        "ref_bindings": {},
        "project_path": project.to_str().context("project path is Unicode")?,
        "parameters": {
            "remote": HOSTED_REMOTE,
            "workflow_ref": WORKFLOW_REF,
            "credential_profile_id": CREDENTIAL_PROFILE_ID,
            "task": stub_task(),
            "target_product_selections": [],
        },
        "execution_policy": {
            "schema_version": 2,
            "ownership": "daemon_owned",
            "recovery": "restart_recoverable",
            "response": "wait",
            "target": { "kind": "here" },
            "environment": {
                "kind": "project_overlay",
                "include_operator_vault": true,
                "name_policy": { "kind": "declared_required" }
            },
            "project": {
                "kind": "pinned",
                "source": { "kind": "capture_live", "scope": "full_project" },
                "realization": { "kind": "read_only" },
                "child_policy": { "kind": "inherit" }
            }
        }
    }))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_worker_start_is_accepted_under_the_narrow_scope_list() -> Result<()> {
    if !common::process_scopes::required() {
        common::process_scopes::skip_or_fail_unqualified(
            "the accepted placement needs the process-scope job",
        );
        return Ok(());
    }
    let project = common::process_scopes::tempdir()?;
    plant_workflow_project(
        project.path(),
        &common::fast_fixture::publisher_signing_key(),
    )?;
    // The directory the target names the project by; the operator makes it
    // on the target host, as for `remote bind-project --remote-project`.
    let target_project = common::process_scopes::tempdir()?;
    let pair = start_pair(project.path(), target_project.path()).await?;

    // The grant is the exact list: no operator scope, no vault-operator
    // capability, no credential write, no wildcard.
    let grant =
        std::fs::read_to_string(authorized_keys_dir(&pair.hosted.state_path).join(format!(
            "{}.toml",
            fingerprint(&common::fast_fixture::user_signing_key())
        )))?;
    for scope in NARROW_SCOPES {
        assert!(grant.contains(scope), "the grant holds {scope}");
        assert!(!scope.ends_with(".operator") && !scope.contains('*'));
        assert!(!scope.contains("credential-profiles"));
        assert!(!scope.contains("use.vault"));
    }
    for forbidden in [
        "ryeos.use.vault",
        "credential-profiles/",
        ".operator",
        "ryeos.write.",
        "*",
    ] {
        assert!(
            !grant.contains(forbidden),
            "the target's grant for U1 holds nothing matching `{forbidden}`"
        );
    }

    // The delegator holds no worker credential: no sealed vault store, no
    // names, no credential profile file under its state, and its start body
    // carries only the profile id and the stub goal.
    let body = start_body(project.path())?;
    let wire = serde_json::to_string(&body)?;
    for secret in [KEY_VALUE, URL_VALUE, KEY_NAME] {
        assert!(!wire.contains(secret), "the start body carries `{secret}`");
    }
    assert!(
        !ryeos_app::vault::default_sealed_store_path(&pair.origin.state_path).exists(),
        "the delegator holds no sealed secret store"
    );

    let u1 = common::fast_fixture::user_signing_key();
    let bytes = serde_json::to_vec(&body)?;
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", pair.origin.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in common::build_signed_headers_for_bytes(
        &u1,
        &pair.origin_fixture.node,
        "POST",
        "/execute",
        &bytes,
    ) {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    let text = response.text().await?;
    let value: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"unparsed": text}));
    assert!(
        status.is_success(),
        "the start is accepted under the narrow list: {status} {value}"
    );
    let result = value.get("result").unwrap_or(&value);
    assert_eq!(result["phase"], "launch_accepted", "{value}");
    assert_eq!(result["allowed_next_action"], "resume", "{value}");
    assert!(
        result["source_work_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty()),
        "{value}"
    );
    let chain_root = result["target_chain_root_id"]
        .as_str()
        .unwrap_or_else(|| panic!("the accepted start names the target thread: {value}"));
    // The launch is bound on the target, under the target's own profile.
    assert!(
        pair.hosted
            .state_path
            .join("threads")
            .join(chain_root)
            .exists(),
        "the target holds the accepted launch's thread {chain_root}"
    );
    assert!(
        !text.contains(KEY_VALUE) && !text.contains(URL_VALUE),
        "no secret value reaches the delegator"
    );
    Ok(())
}

/// The target directory is the project the target runs the workflow in. It
/// names its project the way a checkout does (the target reads the declared
/// name from it when it answers for the candidate) and holds the worker's
/// delivered values in its own `.env`, the project overlay the launch's
/// environment authority reads. The delegator never holds them.
fn plant_target_manifest(target_project: &Path) -> Result<()> {
    let ai = target_project.join(".ryeos");
    std::fs::create_dir_all(&ai)?;
    std::fs::write(ai.join("manifest.yaml"), "name: remote-worker-accepted\n")?;
    std::fs::write(
        target_project.join(".env"),
        format!("{KEY_NAME}={KEY_VALUE}\n{URL_NAME}={URL_VALUE}\n"),
    )?;
    Ok(())
}

/// POST `body` to ORIGIN's `/execute` as U1.
async fn origin_execute(pair: &Pair, body: &Value) -> Result<(reqwest::StatusCode, String, Value)> {
    let u1 = common::fast_fixture::user_signing_key();
    let bytes = serde_json::to_vec(body)?;
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", pair.origin.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in common::build_signed_headers_for_bytes(
        &u1,
        &pair.origin_fixture.node,
        "POST",
        "/execute",
        &bytes,
    ) {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    let text = response.text().await?;
    let value: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"unparsed": text}));
    Ok((status, text, value))
}

/// A projectless call of one ORIGIN service by `service_ref`.
async fn origin_service(
    pair: &Pair,
    service_ref: &str,
    parameters: Value,
) -> Result<(reqwest::StatusCode, String, Value)> {
    origin_execute(
        pair,
        &json!({
            "item_ref": service_ref,
            "ref_bindings": {},
            "parameters": parameters,
            "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
                ryeos_app::execution_policy::ExecutionResponse::Wait,
            ),
        }),
    )
    .await
}

/// START the workflow and return its `source_work_id`; the acceptance itself
/// is asserted by the accepted-launch test.
async fn start_accepted(pair: &Pair, project: &Path) -> Result<String> {
    let (status, text, value) = origin_execute(pair, &start_body(project)?).await?;
    ensure!(status.is_success(), "start refused: {status} {text}");
    let result = value.get("result").unwrap_or(&value);
    ensure!(result["phase"] == "launch_accepted", "start: {text}");
    Ok(result["source_work_id"]
        .as_str()
        .context("the accepted start names its source_work_id")?
        .to_owned())
}

/// Drive `resume` until the target's turn is complete and return the receipt
/// the delegator settled. A drive that is still waiting answers with
/// `allowed_next_action: resume`; a settled one with `pull_result`.
async fn resume_until_complete(pair: &mut Pair, source_work_id: &str) -> Result<Value> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(240);
    loop {
        let (status, text, value) = origin_service(
            &*pair,
            "service:remote-worker-workflows/resume",
            json!({"source_work_id": source_work_id}),
        )
        .await?;
        if !status.is_success() {
            dump_target_diagnostics(
                &mut pair.hosted,
                &format!("resume refused: {status} {text}"),
            )
            .await;
            anyhow::bail!("resume refused: {status} {text}");
        }
        let result = value.get("result").unwrap_or(&value).clone();
        if result["allowed_next_action"] == "pull_result" {
            return Ok(result);
        }
        if result["state"] == "failed" || std::time::Instant::now() >= deadline {
            dump_target_diagnostics(
                &mut pair.hosted,
                &format!("resume did not complete: {text}"),
            )
            .await;
            anyhow::bail!("the workflow did not complete (failed or timed out): {text}");
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

fn clip(text: &str, limit: usize) -> String {
    let clipped: String = text.chars().take(limit).collect();
    if clipped.len() < text.len() {
        format!("{clipped} ...[clipped]")
    } else {
        clipped
    }
}

/// `text` without ANSI CSI sequences, such as the colour codes on the
/// daemon's log level column.
fn strip_ansi_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.next() == Some('[') {
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Print, for a failed run, what the TARGET recorded: every thread it knows
/// with its record, every chain's events, the worker-execution status of each
/// worker thread, the thread directories on disk and the filtered tail of the
/// daemon log. It reads through the harness's own operator key on the target,
/// never through the delegated grant, and prints no environment values.
async fn dump_target_diagnostics(target: &mut DaemonHarness, why: &str) {
    eprintln!("=== target diagnostics ({why}) ===");
    let threads = match target.list_threads(500).await {
        Ok(threads) => threads,
        Err(error) => {
            eprintln!("list_threads failed: {error:#}");
            Vec::new()
        }
    };
    let mut chains = std::collections::BTreeSet::new();
    for thread in &threads {
        eprintln!(
            "thread {} chain {} kind {} status {} item {} requested_by {:?} upstream {:?} successor {:?}",
            thread.thread_id,
            thread.chain_root_id,
            thread.kind,
            thread.status,
            thread.item_ref,
            thread.requested_by,
            thread.upstream_thread_id,
            thread.successor_thread_id,
        );
        chains.insert(thread.chain_root_id.clone());
        match target.get_thread(&thread.thread_id).await {
            Ok(record) => eprintln!("  record: {}", clip(&format!("{record:?}"), 6000)),
            Err(error) => eprintln!("  get_thread failed: {error:#}"),
        }
        if thread.item_ref.starts_with("worker_execution:") {
            match target
                .post_execute(
                    "service:worker-executions/status",
                    ".",
                    json!({"chain_root_id": thread.chain_root_id}),
                )
                .await
            {
                Ok((status, body)) => eprintln!(
                    "  worker-executions/status: {status} {}",
                    clip(&body.to_string(), 4000)
                ),
                Err(error) => eprintln!("  worker-executions/status failed: {error:#}"),
            }
        }
    }
    for chain in &chains {
        match target.chain_events(chain).await {
            Ok(Some(events)) => {
                eprintln!("--- chain {chain}: {} events ---", events.len());
                for (thread, kind, payload) in events {
                    eprintln!("  {thread} {kind} {}", clip(&payload.to_string(), 1500));
                }
            }
            Ok(None) => eprintln!("--- chain {chain}: unknown to the target ---"),
            Err(error) => eprintln!("--- chain {chain}: events failed: {error:#}"),
        }
    }
    let threads_dir = target.state_path.join("threads");
    if let Ok(entries) = std::fs::read_dir(&threads_dir) {
        for entry in entries.flatten() {
            let names: Vec<String> = std::fs::read_dir(entry.path())
                .map(|inner| {
                    inner
                        .flatten()
                        .map(|file| file.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            eprintln!("thread dir {:?}: {names:?}", entry.file_name());
        }
    }
    eprintln!(
        "stub turn records: {:?}",
        stub_turn_records(&target.state_path)
    );
    // The daemon's own records, read straight from its stopped state: the
    // listing and replay routes above answer only for the caller's own
    // threads, and a failed worker may leave nothing there.
    match target.kill_daemon().await {
        Ok(()) => print_target_state(&target.state_path),
        Err(error) => eprintln!("could not stop the target to read its state: {error:#}"),
    }
    let log = strip_ansi_escapes(&target.stderr_so_far());
    let thread_ids: Vec<String> = std::fs::read_dir(target.state_path.join("threads"))
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    let interesting = |line: &str| {
        thread_ids.iter().any(|id| line.contains(id.as_str()))
            || [
                " WARN ",
                " ERROR ",
                "error",
                "failed",
                "refus",
                "denied",
                "dedicated",
                "persistent_session",
                "isolation",
                "worker",
                "secret",
                "credential",
            ]
            .iter()
            .any(|needle| line.contains(needle))
    };
    let relevant: Vec<&str> = log
        .lines()
        .filter(|line| interesting(line))
        .filter(|line| !line.contains("contention summary"))
        .collect();
    let tail = &relevant[relevant.len().saturating_sub(400)..];
    eprintln!(
        "--- target daemon log (filtered, last {} of {}) ---\n{}",
        tail.len(),
        relevant.len(),
        tail.join("\n")
    );
}

/// Print every thread the stopped target holds (found by its execution
/// directories): status, record, events, the dedicated session row of a worker
/// thread and the small files under its directory. Reads the state store
/// directly.
fn print_target_state(state_path: &Path) {
    let store = match open_daemon_state(state_path) {
        Ok(store) => store,
        Err(error) => {
            eprintln!("cannot open the stopped target's state store: {error:#}");
            return;
        }
    };
    let mut ids: Vec<String> = std::fs::read_dir(state_path.join("threads"))
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    ids.sort();
    for id in &ids {
        match store.get_thread(id) {
            Ok(Some(detail)) => {
                eprintln!(
                    "state thread {id}: status {} kind {} item {} chain {} requested_by {:?} upstream {:?} successor {:?}",
                    detail.status,
                    detail.kind,
                    detail.item_ref,
                    detail.chain_root_id,
                    detail.requested_by,
                    detail.upstream_thread_id,
                    detail.successor_thread_id,
                );
                eprintln!(
                    "  detail: {}",
                    clip(&serde_json::to_string(&detail).unwrap_or_default(), 6000)
                );
                match store.replay_events(
                    &detail.chain_root_id,
                    Some(id),
                    None,
                    500,
                    4 * 1024 * 1024,
                ) {
                    Ok(page) => {
                        for event in page.events {
                            eprintln!(
                                "  event {} {} {}",
                                event.thread_seq,
                                event.event_type,
                                clip(&event.payload.to_string(), 1500)
                            );
                        }
                    }
                    Err(error) => eprintln!("  events unreadable: {error:#}"),
                }
            }
            Ok(None) => eprintln!("state thread {id}: not in the store"),
            Err(error) => eprintln!("state thread {id}: unreadable: {error:#}"),
        }
        match store.dedicated_session(id) {
            Ok(Some(session)) => eprintln!("  dedicated session: {session:?}"),
            Ok(None) => {}
            Err(error) => eprintln!("  dedicated session unreadable: {error:#}"),
        }
        let mut stack = vec![state_path.join("threads").join(id)];
        while let Some(directory) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&directory) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if !path.to_string_lossy().contains("launch-capsule")
                    && let Ok(text) = std::fs::read_to_string(&path)
                    && text.len() <= 4096
                {
                    eprintln!("  file {}: {}", path.display(), clip(&text, 2000));
                } else {
                    eprintln!("  file {} (binary, large or capsule)", path.display());
                }
            }
        }
    }
}

/// Read the retained operation back through `status` (the local projection).
async fn status_of(pair: &Pair, source_work_id: &str) -> Result<Value> {
    let (status, text, value) = origin_service(
        pair,
        "service:remote-worker-workflows/query",
        json!({"source_work_id": source_work_id}),
    )
    .await?;
    ensure!(status.is_success(), "status refused: {status} {text}");
    Ok(value.get("result").unwrap_or(&value).clone())
}

/// Verify the target's signed testimony carried in `receipt`, from the
/// delegator's retained bytes and the target key it pinned: the signature,
/// the owner, both sites and the exact chain root.
fn verify_testimony(pair: &Pair, receipt: &Value) -> Result<()> {
    use ryeos_app::hosted_candidate_result::{
        HostedCandidateResultRequest, HostedCandidateResultResponse, HostedCandidateState,
    };
    let candidate_thread = receipt["candidate_terminal_thread_id"]
        .as_str()
        .context("the receipt names the candidate terminal thread")?;
    let response = HostedCandidateResultResponse::from_value(receipt["candidate_result"].clone())?;
    let request = HostedCandidateResultRequest {
        chain_root_id: candidate_thread.to_owned(),
        source_site_id: pair.origin_fixture.site_id(),
    };
    let u1 = common::fast_fixture::user_signing_key();
    response.validate_against(
        &request,
        &format!("fp:{}", fingerprint(&u1)),
        &pair.hosted_site_id,
        &hosted_node_key().verifying_key(),
    )?;
    let evidence = &response.evidence;
    ensure!(
        evidence.chain_root_id == candidate_thread
            && receipt["source_snapshot_hash"] == json!(evidence.base_snapshot_hash)
            && matches!(evidence.candidate_state, HostedCandidateState::Frozen),
        "the testimony names another chain, base or state than the receipt"
    );
    Ok(())
}

/// The turn records the stub adapter left anywhere under the target's state
/// directory: one file per turn it started, in a `stub-turns` directory.
/// The adapter writes them under its workload home (the credential profile's
/// private home, `<state>/.ryeos/state/<home root>/claude-code`); the walk
/// covers the whole state so a record in another root is found and its path
/// printed rather than mistaken for "no turn".
fn stub_turn_records(target_state_path: &Path) -> Vec<std::path::PathBuf> {
    fn walk(directory: &Path, depth: usize, found: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(directory) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if depth < 10 {
                    walk(&path, depth + 1, found);
                }
            } else if kind.is_file()
                && path
                    .parent()
                    .and_then(Path::file_name)
                    .is_some_and(|name| name == "stub-turns")
            {
                found.push(path);
            }
        }
    }
    let mut found = Vec::new();
    walk(target_state_path, 0, &mut found);
    found.sort();
    found
}

/// Every stub session id that appears in the events, by name.
fn stub_session_ids(events: &[(String, String, Value)]) -> std::collections::BTreeSet<String> {
    let mut found = std::collections::BTreeSet::new();
    for (_, _, payload) in events {
        let text = payload.to_string();
        let mut rest = text.as_str();
        while let Some(at) = rest.find("stub-session-") {
            let tail = &rest[at..];
            let end = tail
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .unwrap_or(tail.len());
            found.insert(tail[..end].to_owned());
            rest = &tail[end..];
        }
    }
    found
}

/// What the target's accounting ledger holds, read from the stopped node:
/// row counts, committed and held spend, and the financial high-water marks.
/// Fields the node updates in the background (publication cursors, update
/// times) are left out on purpose.
#[derive(Debug, PartialEq, Eq)]
struct LedgerSnapshot {
    launch_gates: i64,
    gates_for_threads: i64,
    operations: i64,
    debits: Vec<(String, String, i64, i64)>,
    financial_high_water: Vec<i64>,
}

fn ledger_snapshot(target: &DaemonHarness, threads: [&str; 2]) -> LedgerSnapshot {
    let db = target
        .state_path
        .join(ryeos_engine::AI_DIR)
        .join("state")
        .join(ryeos_app::accounting_db::ACCOUNTING_DB_FILENAME);
    ryeos_app::test_support::read_existing_accounting(&db, |connection| {
        let launch_gates: i64 =
            connection.query_row("SELECT COUNT(*) FROM launch_accounting_gate", [], |row| {
                row.get(0)
            })?;
        let gates_for_threads: i64 = connection.query_row(
            "SELECT COUNT(*) FROM launch_accounting_gate WHERE thread_id IN (?1, ?2)",
            rusqlite::params![threads[0], threads[1]],
            |row| row.get(0),
        )?;
        let operations: i64 =
            connection.query_row("SELECT COUNT(*) FROM accounting_operation", [], |row| {
                row.get(0)
            })?;
        let mut statement = connection.prepare(
            "SELECT attempt_id, account_id, held_usd_nanos, committed_usd_nanos \
             FROM provider_attempt_debit ORDER BY attempt_id, account_id",
        )?;
        let debits = statement
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut statement = connection.prepare(
            "SELECT financial_high_water FROM ledger_financial_sequence ORDER BY ledger_epoch",
        )?;
        let financial_high_water = statement
            .query_map([], |row| row.get::<_, i64>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(LedgerSnapshot {
            launch_gates,
            gates_for_threads,
            operations,
            debits,
            financial_high_water,
        })
    })
}

async fn completed_pair()
-> Result<Option<(Pair, tempfile::TempDir, tempfile::TempDir, String, Value)>> {
    if !common::process_scopes::required() {
        common::process_scopes::skip_or_fail_unqualified(
            "the accepted placement needs the process-scope job",
        );
        return Ok(None);
    }
    let project = common::process_scopes::tempdir()?;
    plant_workflow_project(
        project.path(),
        &common::fast_fixture::publisher_signing_key(),
    )?;
    let target_project = common::process_scopes::tempdir()?;
    plant_target_manifest(target_project.path())?;
    let mut pair = start_pair(project.path(), target_project.path()).await?;
    let source_work_id = start_accepted(&pair, project.path()).await?;
    let receipt = resume_until_complete(&mut pair, &source_work_id).await?;
    Ok(Some((
        pair,
        project,
        target_project,
        source_work_id,
        receipt,
    )))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_worker_run_completes_and_reads_back_with_testimony() -> Result<()> {
    let Some((mut pair, _project, _target_project, source_work_id, receipt)) =
        completed_pair().await?
    else {
        return Ok(());
    };
    assert_eq!(
        receipt["source_work_id"],
        json!(source_work_id),
        "{receipt}"
    );
    assert_eq!(receipt["allowed_next_action"], "pull_result", "{receipt}");
    for field in [
        "candidate_terminal_thread_id",
        "target_workflow_terminal_thread_id",
        "target_workflow_result_digest",
        "settlement_drive_root_id",
    ] {
        assert!(
            receipt[field]
                .as_str()
                .is_some_and(|value| !value.is_empty()),
            "the receipt names {field}: {receipt}"
        );
    }
    if let Err(error) = verify_testimony(&pair, &receipt) {
        dump_target_diagnostics(
            &mut pair.hosted,
            &format!("testimony not verified: {error:#}"),
        )
        .await;
        return Err(error);
    }

    // The same receipt reads back through `status`.
    let status = status_of(&pair, &source_work_id).await?;
    assert_eq!(status["state"], "completed", "{status}");
    assert_eq!(status["allowed_next_action"], "pull_result", "{status}");
    assert_eq!(status["receipt"], receipt, "{status}");

    // The stub ran one turn, and the delegator still holds no credential.
    assert_eq!(
        stub_turn_records(&pair.hosted.state_path).len(),
        1,
        "the stub adapter started exactly one turn"
    );
    assert!(
        !ryeos_app::vault::default_sealed_store_path(&pair.origin.state_path).exists(),
        "the delegator holds no sealed secret store"
    );
    assert!(
        !receipt.to_string().contains(KEY_VALUE) && !receipt.to_string().contains(URL_VALUE),
        "no secret value reaches the delegator"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_worker_run_target_restart_repeats_no_turn_and_charges_nothing() -> Result<()> {
    let Some((mut pair, _project, _target_project, source_work_id, receipt)) =
        completed_pair().await?
    else {
        return Ok(());
    };
    let candidate_thread = receipt["candidate_terminal_thread_id"]
        .as_str()
        .context("the receipt names the candidate terminal thread")?
        .to_owned();
    let chain_root = receipt["target_chain_root_id"]
        .as_str()
        .context("the receipt names the target chain root")?
        .to_owned();

    // Positive control: exactly one turn ran, so the controls below can fail.
    let records_before = stub_turn_records(&pair.hosted.state_path);
    assert_eq!(records_before.len(), 1, "the first turn left one record");
    // Secondary (the counter above is the primary measure): the upstream
    // session ids the target's events name, as far as the target's thread
    // listing and chain events show them. CI showed the first listing carries
    // none for this run, so this is recorded, not required: an empty set
    // makes the comparison after the restart vacuous, and the counter and the
    // ledger carry the claim.
    let sessions_before = stub_session_ids(&pair.hosted.principal_events().await);
    eprintln!("secondary measure: upstream session ids on the chain: {sessions_before:?}");

    // The ledger is read from a stopped node. The first turn must have
    // written at least one accounting row for the target's threads.
    pair.hosted.kill_daemon().await?;
    let ledger_before = ledger_snapshot(
        &pair.hosted,
        [chain_root.as_str(), candidate_thread.as_str()],
    );
    assert!(
        ledger_before.gates_for_threads >= 1,
        "the first turn wrote an accounting row for its threads: {ledger_before:?}"
    );

    pair.hosted.respawn_with(|_| {}).await?;
    // Re-issue resume and status after the restart: the retained receipt
    // answers and the target is not asked to run anything.
    let again = resume_until_complete(&mut pair, &source_work_id).await?;
    assert_eq!(
        again, receipt,
        "resume after a target restart answers the same receipt"
    );
    let status = status_of(&pair, &source_work_id).await?;
    assert_eq!(status["receipt"], receipt, "{status}");
    verify_testimony(&pair, &again)?;
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;

    assert_eq!(
        stub_turn_records(&pair.hosted.state_path),
        records_before,
        "no second turn was started"
    );
    assert_eq!(
        stub_session_ids(&pair.hosted.principal_events().await),
        sessions_before,
        "no new upstream session appears on the target"
    );
    pair.hosted.kill_daemon().await?;
    assert_eq!(
        ledger_snapshot(
            &pair.hosted,
            [chain_root.as_str(), candidate_thread.as_str()]
        ),
        ledger_before,
        "the restart and the repeated resume charged nothing and wrote no ledger row"
    );
    Ok(())
}
