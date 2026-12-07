//! Two-daemon acceptance of `remote worker run`'s start under the narrow
//! placement grant, with a synthetic worker and no model.
//!
//! ORIGIN is the delegator: its operator (U1) holds a stored delegation for
//! the remote `hosted`, a `full_project` binding for a local project, and the
//! workflow Config plus a Claude Code driver graph in that project. HOSTED is
//! the target, a Development node (not the hosted class) holding the
//! `claude-code` bundle in stub mode: its sealed vault, its names and an
//! U1-owned credential profile are planted on HOSTED only. U1 is an operator
//! signer in HOSTED's registry (a principal that is not one receives none of
//! the node's secrets) but its grant on HOSTED is the exact placement list
//! below: no operator scope, no vault-operator capability and no credential
//! write. ORIGIN holds no secret, no vault and no credential profile.
//!
//! The start is accepted when the target launches the driver graph and the
//! source verifies the bound launch. Completion, the result and its testimony
//! are not read back here. Hosted placement (the trusted process-group lane)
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

/// Replace the node-signed `sealed_vault_names` section so that `recipient`
/// is the only recipient and writer of both delivered names.
fn write_sealed_vault_names(state_path: &Path, node: &SigningKey, recipient: &str) -> Result<()> {
    let list = json!({"principals": [recipient], "capabilities": []});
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

/// Plant on the target, through production's own writers: the sealed vault
/// holding the two delivered names, a names policy whose only recipient is
/// U1, an U1-owned credential profile that activates from them, and U1 as an
/// operator signer of the target's registry.
fn plant_target(state_path: &Path, fixture: &FastFixture, u1: &SigningKey) -> Result<()> {
    common::require_bundles_prepared(&["core", BUNDLE_NAME])
        .context("the claude-code bundle must be prepared (populated and published) first")?;
    plant_sealed_vault_secrets(
        state_path,
        &HashMap::from([
            (KEY_NAME.to_owned(), KEY_VALUE.to_owned()),
            (URL_NAME.to_owned(), URL_VALUE.to_owned()),
        ]),
    )?;
    let recipient = format!("fp:{}", fingerprint(u1));
    write_sealed_vault_names(state_path, &fixture.node, &recipient)?;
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
