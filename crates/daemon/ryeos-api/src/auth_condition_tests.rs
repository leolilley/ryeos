//! A grant's conditions are judged against the facts admission verified.

use super::*;
use base64::Engine as _;
use lillux::crypto::SigningKey;
use ryeos_node_runtime::condition::Condition;

const SCOPE: &str = "ryeos.execute.service.vault/list";

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A grant for `key` issued by the operator, requiring `conditions`.
fn grant_requiring(state: &AppState, key: &SigningKey, conditions: Vec<Condition>) -> String {
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let vk = key.verifying_key();
    let fp = lillux::signature::compute_fingerprint(&vk);
    let mut content =
        ryeos_node_runtime::identity::GrantContent::for_tests("conditions", &[SCOPE.to_owned()]);
    content.conditions = conditions;
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fp,
        &base64::engine::general_purpose::STANDARD.encode(vk.as_bytes()),
        &content,
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms {
            issued: ryeos_node_runtime::identity::Issuance::for_tests(&operator.principal_id()),
            ..ryeos_node_runtime::identity::GrantTerms::for_tests()
        },
        state.identity.signing_key(),
    )
    .unwrap();
    fp
}

fn send(
    state: &AppState,
    arrival: Arrival,
    key: &SigningKey,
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
    let signature = lillux::crypto::Signer::sign(key, content_hash.as_bytes());
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("x-ryeos-key-id", format!("fp:{fp}").parse().unwrap());
    headers.insert("x-ryeos-timestamp", timestamp.parse().unwrap());
    headers.insert("x-ryeos-nonce", nonce.parse().unwrap());
    headers.insert(
        "x-ryeos-signature",
        base64::engine::general_purpose::STANDARD
            .encode(signature.to_bytes())
            .parse()
            .unwrap(),
    );
    verify_request_arriving(state, arrival, "POST", &uri, &headers, b"{}")
}

fn unmet(result: Result<Principal, RequestAuthError>) -> ConditionUnmet {
    match result {
        Err(RequestAuthError::Condition(unmet)) => unmet,
        Err(other) => panic!("expected condition_unmet, got {other}"),
        Ok(principal) => panic!("expected condition_unmet, admitted {principal:?}"),
    }
}

#[test]
fn a_grant_requiring_the_local_socket_is_refused_over_the_network_naming_the_fact() {
    let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
    crate::test_support::set_membership_classes(&mut state, &[]);
    let key = SigningKey::from_bytes(&[121u8; 32]);
    let fp = grant_requiring(&state, &key, vec![Condition::LocalSocket {}]);

    let refused = unmet(send(&state, Arrival::Network, &key, &fp, "nonce-net"));
    assert_eq!(refused.code(), "condition_unmet");
    assert_eq!(refused.fact, "local_socket");

    let principal = send(&state, Arrival::LocalSocket, &key, &fp, "nonce-socket")
        .expect("the same key on the operator socket meets the condition");
    assert!(principal.facts.local_socket);
    assert_eq!(principal.scopes, [SCOPE]);
}

#[test]
fn a_request_carries_its_verified_facts_and_no_others() {
    let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
    crate::test_support::set_membership_classes(&mut state, &[]);
    let key = SigningKey::from_bytes(&[122u8; 32]);
    let fp = grant_requiring(&state, &key, Vec::new());
    let principal = send(&state, Arrival::Network, &key, &fp, "nonce-facts").unwrap();
    let facts = &principal.facts;
    assert!(!facts.local_socket && !facts.browser_session && !facts.delegation);
    assert_eq!(facts.origin_site, None);
    assert_eq!(facts.forwarded_by, None);
    assert_eq!(facts.algorithm.as_deref(), Some("ed25519"));
    // No pinned record states this key's custody, and it is not a key file
    // the node's config names.
    assert_eq!(facts.custody, None);
}

#[test]
fn a_key_with_no_stated_custody_is_refused_where_custody_is_required() {
    let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
    crate::test_support::set_membership_classes(&mut state, &[]);
    let key = SigningKey::from_bytes(&[123u8; 32]);
    let fp = grant_requiring(
        &state,
        &key,
        vec![Condition::Custody {
            accepted: vec![KeyCustody::HardwareStore],
        }],
    );
    let refused = unmet(send(&state, Arrival::Network, &key, &fp, "nonce-custody"));
    assert_eq!(refused.fact, "custody");
    assert_eq!(refused.found, "none stated");
}

#[test]
fn an_algorithm_condition_refuses_a_key_of_another_algorithm() {
    let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
    crate::test_support::set_membership_classes(&mut state, &[]);
    let key = SigningKey::from_bytes(&[124u8; 32]);
    let fp = grant_requiring(
        &state,
        &key,
        vec![Condition::Algorithm {
            accepted: vec!["p256".to_owned()],
        }],
    );
    let refused = unmet(send(&state, Arrival::Network, &key, &fp, "nonce-alg"));
    assert_eq!(
        (
            refused.fact,
            refused.wanted.as_str(),
            refused.found.as_str()
        ),
        ("algorithm", "p256", "ed25519")
    );
}

#[test]
fn the_node_key_is_found_on_the_volume_by_the_node() {
    let (_tmp, _store_owner, state) = crate::test_support::build_test_state();
    let node_fp = state.identity.fingerprint().to_owned();
    assert_eq!(
        key_custody(&state, &node_fp),
        Some((KeyCustody::NodeVolumeFile, CustodyProof::FoundByNode))
    );
    assert_eq!(key_custody(&state, &"c".repeat(64)), None);
}

#[test]
fn one_signed_request_is_spent_once_across_both_transports() {
    let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
    crate::test_support::set_membership_classes(&mut state, &[]);
    let key = SigningKey::from_bytes(&[125u8; 32]);
    let fp = grant_requiring(&state, &key, Vec::new());
    send(&state, Arrival::Network, &key, &fp, "nonce-once").expect("first send");
    match send(&state, Arrival::LocalSocket, &key, &fp, "nonce-once") {
        Err(RequestAuthError::Refused(reason)) => assert!(reason.contains("replay"), "{reason}"),
        other => panic!("the same request on the socket must be a replay, got {other:?}"),
    }
}

#[test]
fn a_request_carries_the_identity_its_key_acts_for() {
    let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
    crate::test_support::set_membership_classes(&mut state, &[]);
    let key = SigningKey::from_bytes(&[126u8; 32]);
    let fp = grant_requiring(&state, &key, Vec::new());
    let principal = send(&state, Arrival::Network, &key, &fp, "nonce-identity").unwrap();
    let expected = state
        .engine
        .trust_store
        .owner_for(&fp)
        .map(|owner| owner.principal)
        .ok();
    assert_eq!(principal.identity, expected);
}
