//! End-to-end: per-name ceilings on the shared sealed vault.
//!
//! The vault is one store. The node's signed `sealed_vault_names` policy says,
//! per name, who may receive the value into a launch and who may set or
//! delete it; a name with no entry is operator-only. These tests prove, on a
//! real daemon, that a second principal holding the vault service
//! capabilities and the operator-vault capability:
//!
//! 1. cannot overwrite a name whose writers list only the operator, and the
//!    stored value is unchanged;
//! 2. cannot have that name delivered into its launch, and the provider is
//!    never contacted: it is not an operator signer, so it receives none of
//!    the node's own secrets (`principal_vault_unavailable`);
//! 3. is still refused once the operator lists it as a recipient, while an
//!    operator signer is held to the same ceiling: refused while unlisted
//!    (`vault_name_not_delivered`), delivered once listed;
//! 4. never sees a name it may neither receive nor write in `vault/list`.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::mock_provider::{MockProvider, MockResponse};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::execution_policy::{
    ExecutionPolicy, ExecutionResponse, LIVE_PROJECT_WRITE_CAPABILITY, OPERATOR_VAULT_CAPABILITY,
};
use serde_json::{Value, json};

const SECRET_NAME: &str = "ZEN_API_KEY";
const OTHER_NAME: &str = "UNLISTED_API_KEY";
const ITEM_REF: &str = "directive:test/vault_ceiling";

fn principal_of(key: &Ed25519SigningKey) -> String {
    format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&key.public_key())
    )
}

/// Replace the node-signed `sealed_vault_names` section, as
/// `ryeos node policy-apply sealed_vault_names` would on a stopped node.
/// The `sealed_vault_names` section's body: the recipients and writers of the
/// one name, as a policy body without a signature line.
fn vault_names_body(recipients: &[&str], writers: &[&str]) -> anyhow::Result<String> {
    let list = |principals: &[&str]| json!({"principals": principals, "capabilities": []});
    Ok(serde_yaml::to_string(&json!({
        "schema": 1,
        "names": [{
            "name": SECRET_NAME,
            "recipients": list(recipients),
            "writers": list(writers),
        }],
    }))?)
}

fn write_sealed_vault_names(
    state_path: &Path,
    node: &Ed25519SigningKey,
    recipients: &[&str],
    writers: &[&str],
) -> anyhow::Result<()> {
    let signed =
        lillux::signature::sign_content(&vault_names_body(recipients, writers)?, node, "#", None);
    std::fs::write(
        state_path.join(".ryeos/node/policies/sealed_vault_names.yaml"),
        signed,
    )?;
    Ok(())
}

/// Replace the `sealed_vault_names` section of the stopped node the way its
/// operator does: a signed policy-apply request the node judges and applies,
/// which logs the section and seals the completion over it.
fn apply_sealed_vault_names(
    state_path: &Path,
    operator: &Ed25519SigningKey,
    recipients: &[&str],
    writers: &[&str],
) -> anyhow::Result<()> {
    let policy = vault_names_body(recipients, writers)?.into_bytes();
    let pinned = ryeos_node::offline_operation::handlers::prospective_policy_apply_digest(
        state_path,
        "sealed_vault_names",
        &policy,
    )?;
    ryeos_node::offline_operation::apply_local(
        state_path,
        &ryeos_node::offline_operation::BareHost,
        operator,
        ryeos_node::offline_operation::LocalDraft {
            operation: "node.policy-apply".to_owned(),
            arguments: json!({ "section": "sealed_vault_names" }),
            inputs: std::collections::BTreeMap::from([("policy".to_owned(), policy)]),
            expected_result: std::collections::BTreeMap::from([(
                "policy_generation".to_owned(),
                pinned,
            )]),
        },
    )?;
    Ok(())
}

fn plant_mock_provider(
    root: &Path,
    mock_base_url: &str,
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
  base_url: "{mock_base_url}"
body_template:
  model: "{{model}}"
  messages: "{{messages}}"
  tools: "{{tools}}"
  stream: "{{stream}}"
auth:
  env_var: "{SECRET_NAME}"
  header_name: "Authorization"
  prefix: "Bearer "
headers: {{}}
schemas:
  streaming:
    mode: delta_merge
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
pricing:
  input_per_million: "0.0"
  output_per_million: "0.0"
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("mock.yaml"), signed)?;
    Ok(())
}

fn plant_project(root: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let routing = "tiers:\n  general:\n    provider: mock\n    model: mock-model\n    context_window: 200000\n";
    std::fs::write(
        dir.join("model_routing.yaml"),
        lillux::signature::sign_content(routing, signer, "#", None),
    )?;
    let directive_dir = root.join(".ryeos/directives/test");
    std::fs::create_dir_all(&directive_dir)?;
    let body = format!(
        "---\nname: vault_ceiling\ncategory: \"test\"\ndescription: \"Vault ceiling e2e fixture\"\n\
         inputs:\n  - name: name\n    type: string\n    required: true\nmodel:\n  tier: general\n\
         required_secrets:\n  - {SECRET_NAME}\n---\nSay hello to ${{inputs.name}}.\n"
    );
    std::fs::write(
        directive_dir.join("vault_ceiling.md"),
        lillux::signature::sign_content(&body, signer, "<!--", Some("-->")),
    )?;
    Ok(())
}

fn plant_sealed_vault_secrets(
    state_path: &Path,
    secrets: &std::collections::HashMap<String, String>,
) -> anyhow::Result<()> {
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

/// A signed `/execute` call as `key`, returning the status and JSON body.
async fn execute_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    body: Value,
) -> (reqwest::StatusCode, Value) {
    let bytes = serde_json::to_vec(&body).unwrap();
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", "/execute", &bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(60), request.send())
        .await
        .expect("/execute timed out")
        .expect("/execute send failed");
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

async fn service_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    service: &str,
    parameters: Value,
) -> (reqwest::StatusCode, Value) {
    execute_as(
        h,
        key,
        json!({
            "item_ref": service,
            "ref_bindings": {},
            "parameters": parameters,
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        }),
    )
    .await
}

async fn launch_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    project: &Path,
) -> (reqwest::StatusCode, Value) {
    execute_as(
        h,
        key,
        json!({
            "item_ref": ITEM_REF,
            "ref_bindings": {"model": ITEM_REF},
            "project_path": project.to_str().unwrap(),
            "parameters": {"name": "World"},
            "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
        }),
    )
    .await
}

/// The same launch as [`launch_as`], previewed only: nothing runs, and the
/// preview reports whether each declared secret would be delivered.
async fn preview_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    project: &Path,
) -> (reqwest::StatusCode, Value) {
    execute_as(
        h,
        key,
        json!({
            "item_ref": ITEM_REF,
            "ref_bindings": {"model": ITEM_REF},
            "project_path": project.to_str().unwrap(),
            "parameters": {"name": "World"},
            "validate_only": true,
            "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
        }),
    )
    .await
}

fn listed_names(body: &Value) -> Vec<String> {
    let secrets = body
        .pointer("/result/secrets")
        .or_else(|| body.get("secrets"))
        .unwrap_or_else(|| panic!("vault/list body carries no secrets: {body:#}"));
    secrets
        .as_array()
        .expect("secrets is a list")
        .iter()
        .map(|name| name.as_str().expect("name is a string").to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_principal_is_bounded_by_the_name_ceilings() {
    let initial = "sk-vault-ceiling-initial-0ddba11";
    let overwrite = "sk-vault-ceiling-overwrite-bad";
    let principal_b = Ed25519SigningKey::from_seed(&[0x5a_u8; 32]);
    let b_for_plant = principal_b.clone();
    // C is pinned as an operator signer of this node, so only the name
    // ceilings stand between it and the node's own secrets.
    let signer_c = Ed25519SigningKey::from_seed(&[0x5c_u8; 32]);
    let c_for_plant = signer_c.clone();

    let mock = MockProvider::start(vec![
        MockResponse::Text("ok".into()),
        MockResponse::Text("ok".into()),
    ])
    .await;
    let mock_url = mock.base_url.clone();

    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_config_fixture_bundle(
                state_path,
                "fixture-vault-ceiling-model-config",
                fixture,
                |bundle_root| plant_mock_provider(bundle_root, &mock_url, &fixture.publisher),
            )?;
            let mut secrets = std::collections::HashMap::new();
            secrets.insert(SECRET_NAME.to_owned(), initial.to_owned());
            secrets.insert(OTHER_NAME.to_owned(), "unlisted-value".to_owned());
            plant_sealed_vault_secrets(state_path, &secrets)?;
            // B holds every service capability, live project write and the
            // operator-vault capability: only the name ceilings stand between
            // it and the operator's secret.
            common::fast_fixture::write_authorized_key_with_scopes(
                state_path,
                &b_for_plant,
                &fixture.node,
                &[
                    "ryeos.execute.*",
                    LIVE_PROJECT_WRITE_CAPABILITY,
                    OPERATOR_VAULT_CAPABILITY,
                ],
            )?;
            common::fast_fixture::write_authorized_key_with_scopes(
                state_path,
                &c_for_plant,
                &fixture.node,
                &[
                    "ryeos.execute.*",
                    LIVE_PROJECT_WRITE_CAPABILITY,
                    OPERATOR_VAULT_CAPABILITY,
                ],
            )?;
            common::pin_signer(
                state_path,
                &c_for_plant.public_key(),
                ryeos_engine::trust::SignerRole::Operator,
                ryeos_engine::trust::SignerScope::operator_default(),
            );
            // Only the operator may receive or write the secret.
            let operator = format!("fp:{}", fixture.user_fp());
            write_sealed_vault_names(state_path, &fixture.node, &[&operator], &[&operator])
        };
    let (mut h, fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with a ceilinged vault name and a second principal");
    let operator_key = h.user_key.clone().expect("fast fixture operator key");
    let operator = format!("fp:{}", fixture.user_fp());

    let project = tempfile::tempdir().expect("project tempdir");
    plant_project(project.path(), &fixture.publisher).expect("plant project");

    // 1. B may not overwrite a name whose writers list only the operator.
    let (status, body) = service_as(
        &h,
        &principal_b,
        "service:vault/set",
        json!({"name": SECRET_NAME, "value": overwrite}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body:#}");
    assert!(
        body.to_string().contains("vault_name_not_writable"),
        "the refusal names its code: {body:#}"
    );
    // A name with no ceiling at all is not writable by B either.
    let (status, body) = service_as(
        &h,
        &principal_b,
        "service:vault/set",
        json!({"name": OTHER_NAME, "value": overwrite}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body:#}");
    assert!(
        body.to_string().contains("vault_name_has_no_ceiling"),
        "{body:#}"
    );
    let (status, body) = service_as(
        &h,
        &principal_b,
        "service:vault/delete",
        json!({"name": SECRET_NAME}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body:#}");

    // B sees none of the names; the operator sees both.
    let (status, body) = service_as(&h, &principal_b, "service:vault/list", json!({})).await;
    assert!(status.is_success(), "{body:#}");
    assert!(listed_names(&body).is_empty(), "{body:#}");
    let (status, body) = service_as(&h, &operator_key, "service:vault/list", json!({})).await;
    assert!(status.is_success(), "{body:#}");
    assert_eq!(
        listed_names(&body),
        vec![OTHER_NAME, SECRET_NAME],
        "{body:#}"
    );

    // 2. B's launch declaring the name under the operator vault is refused,
    // and the provider never sees the secret.
    // A key that is not the operator runs a live project only at a checkout
    // registered to its owner.
    h.register_checkout_for_key(&principal_b, project.path(), "vault-ceiling-project")
        .expect("register B's checkout");
    let (status, body) = launch_as(&h, &principal_b, project.path()).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body:#}");
    assert_eq!(
        body["code"], "principal_vault_unavailable",
        "a key that is not an operator signer receives none of the node's secrets: {body:#}"
    );
    // The presence preview refuses B the same way, before anything runs.
    let (status, body) = preview_as(&h, &principal_b, project.path()).await;
    assert!(
        body.to_string().contains("principal_vault_unavailable"),
        "the preview names the refusal: {status} {body:#}"
    );
    // The operator signer C is held to the name's ceiling, which lists only
    // the operator.
    h.register_checkout_for_key(&signer_c, project.path(), "vault-ceiling-project-c")
        .expect("register C's checkout");
    let (status, body) = launch_as(&h, &signer_c, project.path()).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body:#}");
    assert!(
        body.to_string().contains("vault_name_not_delivered"),
        "the refusal names its code: {body:#}"
    );
    assert!(
        mock.captured_headers().await.is_empty(),
        "a refused principal must never reach the provider with the secret"
    );

    // The value is unchanged: the operator's run delivers the original.
    let (status, body) = launch_as(&h, &operator_key, project.path()).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body:#}");
    let captured = mock.captured_headers().await;
    assert_eq!(
        captured
            .first()
            .and_then(|headers| headers.get("authorization")),
        Some(&format!("Bearer {initial}")),
        "{captured:#?}"
    );

    // 3. The operator lists B and C as recipients. After the node restarts on
    // the new policy, the operator signer C is delivered the name and B is
    // still refused: a listing never makes another owner a recipient of the
    // node's own secrets. Neither becomes a writer.
    h.kill_daemon().await.expect("stop the daemon");
    let principal_b_id = principal_of(&principal_b);
    let signer_c_id = principal_of(&signer_c);
    let mut recipients = [
        operator.as_str(),
        principal_b_id.as_str(),
        signer_c_id.as_str(),
    ];
    recipients.sort();
    // The signed init completion binds the policy generation: the policy-apply
    // operation seals it again over the new section.
    apply_sealed_vault_names(&h.state_path, &operator_key, &recipients, &[&operator])
        .expect("apply the new ceiling");
    h.respawn_with(|_| {})
        .await
        .expect("restart on the new policy");

    let (status, body) = launch_as(&h, &principal_b, project.path()).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body:#}");
    assert_eq!(body["code"], "principal_vault_unavailable", "{body:#}");
    assert_eq!(mock.captured_headers().await.len(), 1);
    let (status, body) = launch_as(&h, &signer_c, project.path()).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body:#}");
    let captured = mock.captured_headers().await;
    assert_eq!(captured.len(), 2, "{captured:#?}");
    assert_eq!(
        captured[1].get("authorization"),
        Some(&format!("Bearer {initial}")),
        "{captured:#?}"
    );
    let (status, body) = service_as(
        &h,
        &principal_b,
        "service:vault/set",
        json!({"name": SECRET_NAME, "value": overwrite}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body:#}");
    let (status, body) = service_as(&h, &principal_b, "service:vault/list", json!({})).await;
    assert!(status.is_success(), "{body:#}");
    assert_eq!(listed_names(&body), vec![SECRET_NAME], "{body:#}");

    drop(project);
    drop(mock);
}
