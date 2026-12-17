//! A forwarded `remote_principal` is an operator only through its own key.
//!
//! The controller node holds three keys that reach it as remote principals
//! bound to one origin site, each with the same grant and each carrying a
//! valid origin forwarding co-signature:
//!
//! * a key the controller operator's principal record adds, which resolves to that
//!   owner but is not registered as an operator signer: an operator-only
//!   service refuses it (the execute route's generic `service_refused`, which
//!   withholds the typed inner code from a non-operator);
//! * a key registered in the controller's signer registry as an Active
//!   Operator-role signer (what `ryeos trust pin --role operator` records):
//!   the same service admits it and answers with the operator's unshaped
//!   result;
//! * a key registered as an Operator-role signer and then retired: refused
//!   like the added key.
//!
//! `credential-profiles/list` stands for the operator-only services: it
//! answers an operator in full and refuses any other key at the operator
//! check.

use ryeosd::test_support as common;

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use base64::Engine as _;
use common::DaemonHarness;
use common::fast_fixture::FastFixture;
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use ryeos_node_runtime::identity::NodeIdentity;
use serde_json::{Value, json};

const LIST_SERVICE: &str = "service:credential-profiles/list";
const GRANT: [&str; 3] = [
    "ryeos.execute.service.credential-profiles/list",
    "ryeos.read.project.live",
    "ryeos.write.project.live",
];

fn added_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[81_u8; 32])
}

fn active_operator_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[82_u8; 32])
}

fn retired_operator_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[83_u8; 32])
}

fn fingerprint(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.verifying_key())
}

fn site_of(node_key: &Ed25519SigningKey) -> String {
    format!("site:{}", fingerprint(node_key))
}

fn authorized_keys_dir(state_path: &Path) -> PathBuf {
    state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/auth/authorized_keys")
}

fn scope_strings(scopes: &[&str]) -> Vec<String> {
    scopes.iter().map(|scope| (*scope).to_owned()).collect()
}

/// Admit `remote_node` as a remote node of its own site, holding only the
/// authority to co-sign forwarded operator requests.
fn authorize_forwarding_node(
    state_path: &Path,
    local: &FastFixture,
    remote_node: &Ed25519SigningKey,
) -> Result<()> {
    let public_key =
        base64::engine::general_purpose::STANDARD.encode(remote_node.verifying_key().as_bytes());
    ryeos_node_runtime::identity::write_authorized_remote_node_key_toml(
        &authorized_keys_dir(state_path),
        &fingerprint(remote_node),
        &public_key,
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "remote-principal-operator-key-origin-node",
            &scope_strings(&[ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE]),
        ),
        &lillux::time::iso8601_now(),
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        &site_of(remote_node),
        &local.node,
    )?;
    Ok(())
}

/// Admit `remote_principal` as a remote principal bound to `remote_site_id`
/// with the shared grant.
fn authorize_remote_principal(
    state_path: &Path,
    remote_principal: &Ed25519SigningKey,
    remote_site_id: &str,
) -> Result<()> {
    let public_key = base64::engine::general_purpose::STANDARD
        .encode(remote_principal.verifying_key().as_bytes());
    let identity = NodeIdentity::load(
        &state_path
            .join(ryeos_engine::AI_DIR)
            .join("node/identity/private_key.pem"),
    )?;
    ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &authorized_keys_dir(state_path),
        &fingerprint(remote_principal),
        &public_key,
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "remote-principal-operator-key-principal",
            &scope_strings(&GRANT),
        ),
        &lillux::time::iso8601_now(),
        &ryeos_node_runtime::identity::GrantTerms {
            issued: ryeos_node_runtime::identity::Issuance::admission(
                ryeos_node_runtime::grant_body::test_identity(),
                "test-fixture",
            ),
            ..ryeos_node_runtime::identity::GrantTerms::for_tests()
        },
        &identity,
        ryeos_node_runtime::identity::WildcardPolicy::Reject,
        false,
        Some(remote_site_id),
        false,
    )?;
    Ok(())
}

/// Pin the controller operator's record adding `added`. A key the record adds
/// resolves to that owner but holds no operator standing.
fn add_to_controller_record(
    state_path: &Path,
    fixture: &FastFixture,
    added: &Ed25519SigningKey,
) -> Result<()> {
    ryeos_engine::trust::pin_principal_record_for_tests(
        state_path,
        &fixture.node,
        &fixture.user,
        &[added],
    )
    .map_err(|error| anyhow::anyhow!("pin the record that adds the key: {error}"))?;
    Ok(())
}

/// Register `key` as an Operator-role signer in the controller's registry.
fn register_operator_signer(state_path: &Path, key: &Ed25519SigningKey) -> String {
    common::pin_signer(
        state_path,
        &key.verifying_key(),
        ryeos_engine::trust::SignerRole::Operator,
        ryeos_engine::trust::SignerScope::operator_default(),
    )
}

/// POST as an origin's client does: `key` signs the request and the origin
/// node co-signs it as the forwarding authority.
async fn post_forwarded(
    base: &str,
    audience: &str,
    key: &Ed25519SigningKey,
    origin_node: &Ed25519SigningKey,
    path: &str,
    body: &Value,
) -> Result<(reqwest::StatusCode, Value)> {
    let body_bytes = serde_json::to_vec(body)?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .to_string();
    let nonce = format!("{:016x}", rand::random::<u64>());
    let body_hash = lillux::cas::sha256_hex(&body_bytes);
    let to_sign =
        format!("ryeos-request-v1\nPOST\n{path}\n{body_hash}\n{timestamp}\n{nonce}\n{audience}");
    let content_hash = lillux::cas::sha256_hex(to_sign.as_bytes());
    let signature = lillux::crypto::Signer::sign(key, content_hash.as_bytes());
    let signature_b64 = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
    let key_id = format!("fp:{}", fingerprint(key));
    let forwarding_key_id = format!("fp:{}", fingerprint(origin_node));
    let origin_site_id = site_of(origin_node);
    let forwarded = format!(
        "ryeos-forwarded-request-v1\nPOST\n{path}\n{body_hash}\n{timestamp}\n{nonce}\n{audience}\n{key_id}\n{signature_b64}\n{forwarding_key_id}\n{origin_site_id}"
    );
    let forwarded_hash = lillux::cas::sha256_hex(forwarded.as_bytes());
    let forwarding_signature = lillux::crypto::Signer::sign(origin_node, forwarded_hash.as_bytes());
    let response = reqwest::Client::new()
        .post(format!("{base}{path}"))
        .header("content-type", "application/json")
        .header("x-ryeos-key-id", key_id)
        .header("x-ryeos-timestamp", timestamp)
        .header("x-ryeos-nonce", nonce)
        .header("x-ryeos-signature", signature_b64)
        .header("x-ryeos-forwarding-key-id", forwarding_key_id)
        .header("x-ryeos-forwarding-site-id", &origin_site_id)
        .header(
            "x-ryeos-forwarding-signature",
            base64::engine::general_purpose::STANDARD.encode(forwarding_signature.to_bytes()),
        )
        .body(body_bytes)
        .send()
        .await?;
    let status = response.status();
    let value: Value = response.json().await.unwrap_or_else(|_| json!({}));
    Ok((status, value))
}

struct Controller {
    harness: DaemonHarness,
    fixture: FastFixture,
    origin_node: Ed25519SigningKey,
}

impl Controller {
    async fn start() -> Self {
        let origin_node = common::fast_fixture::node_signing_key();
        let plant_origin = origin_node.clone();
        let (harness, fixture) = DaemonHarness::start_fast_with_node_and_user_keys(
            Ed25519SigningKey::from_seed(&[71_u8; 32]),
            Ed25519SigningKey::from_seed(&[72_u8; 32]),
            move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> Result<()> {
                authorize_forwarding_node(state_path, fixture, &plant_origin)?;
                let origin_site = site_of(&plant_origin);
                add_to_controller_record(state_path, fixture, &added_key())?;
                register_operator_signer(state_path, &active_operator_key());
                let retired = register_operator_signer(state_path, &retired_operator_key());
                ryeos_engine::test_support::set_signer_status(
                    state_path,
                    &retired,
                    ryeos_engine::trust::SignerStatus::Retired,
                );
                for key in [added_key(), active_operator_key(), retired_operator_key()] {
                    authorize_remote_principal(state_path, &key, &origin_site)?;
                }
                Ok(())
            },
            |_| {},
        )
        .await
        .expect("start the controller daemon");
        Self {
            harness,
            fixture,
            origin_node,
        }
    }

    /// Call the operator-only service as `key`, forwarded from the origin.
    async fn call_as(&self, key: &Ed25519SigningKey) -> (reqwest::StatusCode, Value) {
        let body = json!({
            "item_ref": LIST_SERVICE,
            "ref_bindings": {},
            "project_path": null,
            "parameters": {},
            "execution_policy": ExecutionPolicy::projectless(ExecutionResponse::Wait),
            "required_origin_site_id": site_of(&self.origin_node),
        });
        post_forwarded(
            &format!("http://{}", self.harness.bind),
            &format!("fp:{}", self.fixture.node_fp()),
            key,
            &self.origin_node,
            "/execute",
            &body,
        )
        .await
        .expect("post the forwarded request")
    }
}

fn is_not_operator_refusal(status: reqwest::StatusCode, body: &Value) -> bool {
    status == reqwest::StatusCode::FORBIDDEN
        && body["code"] == "service_refused"
        && !body.to_string().contains("next_cursor")
        && !body.to_string().contains("operator_key_required")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_the_operators_record_adds_is_refused_as_not_the_operator() {
    let controller = Controller::start().await;
    let (status, body) = controller.call_as(&added_key()).await;
    assert!(
        is_not_operator_refusal(status, &body),
        "a key the record adds is not the operator: {status} {body:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_active_operator_signer_is_admitted_as_the_forwarded_operator() {
    let controller = Controller::start().await;
    let (status, body) = controller.call_as(&active_operator_key()).await;
    assert!(
        status.is_success() && body.to_string().contains("next_cursor"),
        "an Active Operator signer gets the operator's unshaped answer: {status} {body:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retired_operator_signer_is_refused_as_not_the_operator() {
    let controller = Controller::start().await;
    let (status, body) = controller.call_as(&retired_operator_key()).await;
    assert!(
        status == reqwest::StatusCode::FORBIDDEN
            && body["error_code"] == "owner_key_not_active"
            && !body.to_string().contains("next_cursor"),
        "a retired Operator signer is refused by its identity before any operator check: {status} {body:#}"
    );
}
