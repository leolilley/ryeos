//! A grant past its recorded end holds only the leaver roles of its roles
//! until each role's data period is over, then nothing: through the real
//! request path.

use super::*;
use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;

const VAULT: &str = "ryeos.execute.service.vault/list";
const LOG_READ: &str = "ryeos.execute.service.authority-log/read";
const DAY: u64 = 86_400;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A node-space role signed by the node key.
fn plant_role(state: &AppState, name: &str, capabilities: &str, data_period: u64, leaver: &str) {
    let body = format!(
        "capabilities:{capabilities}\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: {data_period}\nallow_short_notice_end: true\nleaver_role: {leaver}\n"
    );
    crate::test_support::plant_node_role(
        state,
        name,
        &lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
    );
}

/// A grant for `key` naming the role `member` and holding `VAULT` directly,
/// ending `ended_ago` seconds ago (none: not ended).
fn grant_ended(state: &AppState, key: &Ed25519SigningKey, ended_ago: Option<u64>) -> String {
    let vk = key.public_key();
    let fp = lillux::signature::compute_fingerprint(&vk);
    let mut content =
        ryeos_node_runtime::identity::GrantContent::for_tests("leaver", &[VAULT.to_owned()]);
    content.roles = vec!["member".to_owned()];
    // A grant that names a role stands on its own: a passed-on one gives only
    // capabilities its issuer holds.
    let terms = ryeos_node_runtime::identity::GrantTerms::for_tests();
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fp,
        &base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes()),
        &content,
        "2026-01-01T00:00:00Z",
        &terms,
        state.identity.signing_key(),
    )
    .unwrap();
    if let Some(ago) = ended_ago {
        ryeos_node_runtime::identity::end_authorized_key_toml(
            &state.config.authorized_keys_dir,
            &fp,
            Some(unix_now() - ago),
            &terms.authorized_by,
            &state.identity,
            |_| Ok(()),
        )
        .unwrap();
    }
    fp
}

fn send(
    state: &AppState,
    key: &Ed25519SigningKey,
    fp: &str,
    nonce: &str,
) -> Result<Principal, RequestAuthError> {
    let uri: axum::http::Uri = "/execute".parse().unwrap();
    let timestamp = unix_now().to_string();
    let content_hash = request_content_hash(
        "POST",
        &canonical_path(&uri),
        &lillux::cas::sha256_hex(b"{}"),
        &timestamp,
        nonce,
        &state.identity.principal_id(),
    );
    let signature = key.sign(content_hash.as_bytes());
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("x-ryeos-key-id", format!("fp:{fp}").parse().unwrap());
    headers.insert("x-ryeos-timestamp", timestamp.parse().unwrap());
    headers.insert("x-ryeos-nonce", nonce.parse().unwrap());
    headers.insert(
        "x-ryeos-signature",
        base64::engine::general_purpose::STANDARD
            .encode(signature.as_bytes())
            .parse()
            .unwrap(),
    );
    verify_request_arriving(state, Arrival::Network, "POST", &uri, &headers, b"{}")
}

fn plant_member_and_leaver(state: &AppState) {
    plant_role(
        state,
        "member",
        &format!("\n  - name: {VAULT}\n    scope: any"),
        30,
        "reader",
    );
    plant_role(
        state,
        "reader",
        &format!("\n  - name: {LOG_READ}\n    scope: own"),
        0,
        "none",
    );
}

fn names(principal: &Principal) -> Vec<String> {
    let mut names: Vec<String> = principal
        .caller_grant
        .as_ref()
        .expect("a network request carries its caller grant")
        .entries
        .iter()
        .map(|entry| entry.capability.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

#[test]
fn before_its_end_a_grant_holds_what_it_and_its_roles_give() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = crate::test_support::build_test_state_with_bundles();
    plant_member_and_leaver(&state);
    let key = Ed25519SigningKey::from_seed(&[131u8; 32]);
    let fp = grant_ended(&state, &key, None);
    let principal = send(&state, &key, &fp, "nonce-whole").unwrap();
    assert_eq!(names(&principal), [VAULT]);
}

#[test]
fn inside_the_data_period_a_leaver_holds_log_read_and_nothing_else() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = crate::test_support::build_test_state_with_bundles();
    plant_member_and_leaver(&state);
    let key = Ed25519SigningKey::from_seed(&[132u8; 32]);
    let fp = grant_ended(&state, &key, Some(10 * DAY));
    let principal = send(&state, &key, &fp, "nonce-leaver").unwrap();
    assert_eq!(names(&principal), [LOG_READ], "{principal:?}");
}

#[test]
fn past_the_data_period_the_grant_holds_nothing_and_is_refused_ended() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = crate::test_support::build_test_state_with_bundles();
    plant_member_and_leaver(&state);
    let key = Ed25519SigningKey::from_seed(&[133u8; 32]);
    let fp = grant_ended(&state, &key, Some(31 * DAY));
    match send(&state, &key, &fp, "nonce-over") {
        Err(RequestAuthError::Grant(error)) => assert_eq!(error.code(), "grant_ended"),
        other => panic!("expected grant_ended, got {other:?}"),
    }
}

/// Revoking is the compromise act, never held back by a role's notice rule:
/// a grant whose role requires notice before an end, and does not allow a
/// short one, is revoked at once, and its next request is refused.
#[test]
fn a_revocation_is_accepted_at_once_under_a_role_that_requires_notice() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = crate::test_support::build_test_state_with_bundles();
    let body = "capabilities: []\nexpiry_required: false\nnotice_before_end_days: 14\ndata_period_days: 30\nallow_short_notice_end: false\nleaver_role: none\n";
    crate::test_support::plant_node_role(
        &state,
        "member",
        &lillux::signature::sign_content(body, state.identity.signing_key(), "#", None),
    );
    let key = Ed25519SigningKey::from_seed(&[135u8; 32]);
    let fp = grant_ended(&state, &key, None);
    send(&state, &key, &fp, "nonce-before-revoke").unwrap();

    let revoked = ryeos_node_runtime::identity::revoke_authorized_key_cascade(
        &state.config.authorized_keys_dir,
        &fp,
        "key compromised",
        "operator",
        false,
        &[],
        &state.identity,
    )
    .expect("a revocation is never refused for notice");
    assert_eq!(revoked.len(), 1);
    match send(&state, &key, &fp, "nonce-after-revoke") {
        Err(RequestAuthError::Refused(message)) => assert_eq!(message, "unknown principal"),
        other => panic!("expected the key refused as an unknown principal, got {other:?}"),
    }
}

/// A role in the node's own space counts at the request only as the node's
/// authority log records it: an older copy the node also signed, put back
/// while it runs, refuses the request that names the role.
#[test]
fn a_request_naming_a_node_role_put_back_from_an_older_copy_is_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = crate::test_support::build_test_state_with_bundles();
    plant_member_and_leaver(&state);
    let file = state
        .config
        .app_root
        .join(ryeos_node_runtime::authority_log::node_roles::NODE_ROLES_DIR)
        .join("member.yaml");
    let older = std::fs::read(&file).unwrap();
    plant_role(&state, "member", " []", 30, "reader");
    let key = Ed25519SigningKey::from_seed(&[134u8; 32]);
    let fp = grant_ended(&state, &key, None);
    send(&state, &key, &fp, "nonce-logged").unwrap();
    std::fs::write(&file, older).unwrap();
    match send(&state, &key, &fp, "nonce-put-back") {
        Err(RequestAuthError::Role(refusal)) => {
            assert_eq!(refusal.code(), "node_space_role_not_logged", "{refusal}")
        }
        other => panic!("expected the role refused, got {other:?}"),
    }
}
