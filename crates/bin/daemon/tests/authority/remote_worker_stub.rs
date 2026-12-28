//! The stub worker a hosted node plants for a remote worker run: the prepared
//! `claude-code` bundle, the sealed vault holding its two delivered names, an
//! operator-owned credential profile that activates from them, and the
//! bundle's trusted-lane environment without its pinned Claude Code tree,
//! which the stub-driven turns never run. No model is reached.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use anyhow::{Context, Result};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::runtime_db::NewCredentialProfile;
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_app::test_support::TestStateStore;
use ryeos_node_runtime::identity::NodeIdentity;
use serde_json::json;

use common::fast_fixture::FastFixture;
use ryeosd::test_support as common;

pub const BUNDLE_NAME: &str = "claude-code";
pub const TURN_ITEM: &str = "worker_execution:claude-code/bounded-turn";
pub const ENVIRONMENT_BUNDLE: &str = "claude-code-stub-environment-fixture";
pub const ENVIRONMENT_REF: &str =
    "config:claude-code-stub-environment-fixture/environments/trusted-lane";
pub const CREDENTIAL_PROFILE_ID: &str = "credential:claude-code-follow-e2e";
const KEY_NAME: &str = "ANTHROPIC_API_KEY";
const URL_NAME: &str = "ANTHROPIC_BASE_URL";
const KEY_VALUE: &str = "stub-key-follow-e2e-0123456789abcdef";
const URL_VALUE: &str = "http://127.0.0.1:9";

/// Plant the stub worker on a hosted node's state before it starts.
pub fn plant(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    plant_claude_code_for(state_path, fixture, &[])?;
    plant_stub_environment(state_path, fixture)
}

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
