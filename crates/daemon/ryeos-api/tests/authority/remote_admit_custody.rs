//! Where a claiming key is held, as `remote admit` states it: the node reads
//! its own key's custody and states it in a form the remote accepts, and the
//! remote judges a stated custody against its own records.

use ryeos_api::test_support as test_state;

use base64::Engine as _;
use std::sync::Arc;

use ryeos_api::handler_error::HandlerError;
use ryeos_api::handlers::{admission_claim, remote_admit};
use ryeos_node_runtime::condition::KeyCustody;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;

const SCOPE: &str = "ryeos.execute.service.objects/has";

/// A node's own key is a key file on its own volume. To a remote that is a
/// key file on the claiming device: the node states `file`, since a stated
/// `node_volume_file` names the remote's own volume and is never taken.
#[test]
fn a_node_states_its_own_key_to_a_remote_as_a_key_file() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    assert_eq!(
        remote_admit::node_key_custody(&state),
        Some(KeyCustody::File)
    );
    assert_eq!(
        remote_admit::stated_to_remote(KeyCustody::NodeVolumeFile),
        Some(KeyCustody::File)
    );
    assert_eq!(
        remote_admit::stated_to_remote(KeyCustody::HardwareStore),
        Some(KeyCustody::HardwareStore)
    );
    assert_eq!(remote_admit::stated_to_remote(KeyCustody::Unknown), None);
}

/// A claim stating a custody the admitting node knows to be false (here a
/// key it finds on its own volume, stated as a device key file) is refused,
/// typed, and the token stays unclaimed.
#[tokio::test]
async fn a_stated_custody_the_admitting_node_contradicts_is_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    let token = "conflicting-custody-token";
    let token_file = write_token(&state, token);
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let req = claim(
        &state,
        token,
        operator.signing_key(),
        Some(KeyCustody::File),
    );
    let result = admission_claim::handle(req, Arc::new(state.clone())).await;
    match result {
        Err(HandlerError::Structured { code, .. }) => {
            assert_eq!(code, "grant_custody_conflict")
        }
        other => panic!("expected a typed refusal, got {other:?}"),
    }
    assert!(token_file.is_file(), "a refused claim leaves the token");
}

/// A remote-node token file for the `full` role, signed by `state`'s node.
fn write_token(state: &ryeos_app::state::AppState, token: &str) -> std::path::PathBuf {
    let token_hash = lillux::cas::sha256_hex(token.as_bytes());
    let dir = state
        .config
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("admission")
        .join("tokens");
    std::fs::create_dir_all(&dir).unwrap();
    let minted_by = ryeos_node_runtime::identity::identity_of_key(
        &state.engine.trust_store,
        state.identity.fingerprint(),
    )
    .expect("the node's identity");
    let issued_at = lillux::time::unix_secs_now();
    let doc = format!(
        "version = 5\nminted_by = \"{minted_by}\"\nclass = \"remote_node\"\nrole = \"full\"\ntoken_hash = \"{token_hash}\"\nscopes = [\"{SCOPE}\"]\nissued_at_unix = {issued_at}\nttl_secs = 600\nexpires_at_unix = {}\n",
        issued_at + 600,
    );
    let path = dir.join(format!("{token_hash}.toml"));
    std::fs::write(
        &path,
        ryeos_node_runtime::identity::sign_node_toml(&doc, &state.identity),
    )
    .unwrap();
    path
}

/// A remote-node claim for `token` by `claimant`, stating `custody`, signed
/// over the same claim text the remote verifies.
fn claim(
    state: &ryeos_app::state::AppState,
    token: &str,
    claimant: &lillux::crypto::Ed25519SigningKey,
    custody: Option<KeyCustody>,
) -> admission_claim::Request {
    let public_key = format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(claimant.public_key().raw_bytes())
    );
    let scopes = vec![SCOPE.to_owned()];
    let signed_at = lillux::time::unix_secs_now();
    let nonce = "custody-nonce".to_owned();
    let origin_site_id = state.threads.site_id().to_owned();
    let text = admission_claim::claim_string(
        &state.identity.principal_id(),
        &lillux::cas::sha256_hex(token.as_bytes()),
        AuthorizedKeyPrincipalClass::RemoteNode,
        &public_key,
        Some(&origin_site_id),
        &scopes,
        signed_at,
        &nonce,
        custody,
    );
    let signature = claimant.sign(lillux::cas::sha256_hex(text.as_bytes()).as_bytes());
    admission_claim::Request {
        protocol_version: 4,
        token: token.to_owned(),
        public_key,
        principal_class: AuthorizedKeyPrincipalClass::RemoteNode,
        origin_site_id: Some(origin_site_id),
        forwarding_key_id: None,
        forwarding_signature: None,
        label: None,
        scopes,
        signed_at,
        nonce,
        custody,
        signature: base64::engine::general_purpose::STANDARD.encode(signature.as_bytes()),
    }
}
