//! A grant's conditions are judged against the facts admission verified.

use super::*;
use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::condition::Condition;

const SCOPE: &str = "ryeos.execute.service.vault/list";

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A grant for `key` issued by the operator, requiring `conditions`.
fn grant_requiring(
    state: &AppState,
    key: &Ed25519SigningKey,
    conditions: Vec<Condition>,
) -> String {
    grant_shaped(state, key, |content| content.conditions = conditions)
}

/// A grant for `key` issued by the operator, its content shaped by `shape`.
fn grant_shaped(
    state: &AppState,
    key: &Ed25519SigningKey,
    shape: impl FnOnce(&mut ryeos_node_runtime::identity::GrantContent),
) -> String {
    let issued = crate::test_support::operator_passes_on(state);
    let vk = key.public_key();
    let fp = lillux::signature::compute_fingerprint(&vk);
    let mut content =
        ryeos_node_runtime::identity::GrantContent::for_tests("conditions", &[SCOPE.to_owned()]);
    shape(&mut content);
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fp,
        &base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes()),
        &content,
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms {
            issued,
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
    let key = Ed25519SigningKey::from_seed(&[121u8; 32]);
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
    let key = Ed25519SigningKey::from_seed(&[122u8; 32]);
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
    let key = Ed25519SigningKey::from_seed(&[123u8; 32]);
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
    let key = Ed25519SigningKey::from_seed(&[124u8; 32]);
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
        key_custody(&state, &node_fp, None),
        Some((KeyCustody::NodeVolumeFile, CustodyProof::FoundByNode))
    );
    assert_eq!(key_custody(&state, &"c".repeat(64), None), None);
}

#[test]
fn one_signed_request_is_spent_once_across_both_transports() {
    let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
    crate::test_support::set_membership_classes(&mut state, &[]);
    let key = Ed25519SigningKey::from_seed(&[125u8; 32]);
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
    let key = Ed25519SigningKey::from_seed(&[126u8; 32]);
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

/// A signer record for `key` with `status`, as the node's registry holds one.
fn signer(
    key: &Ed25519SigningKey,
    status: ryeos_engine::trust::SignerStatus,
) -> ryeos_engine::trust::SignerRecord {
    let mut record = ryeos_engine::trust::SignerRecord::new(
        &key.public_key(),
        "identity-test-signer",
        ryeos_engine::trust::SignerRole::Operator,
        ryeos_engine::trust::SignerScope {
            spaces: vec![ryeos_engine::trust::SignerSpace::Bundle],
            kinds: vec!["*".to_owned()],
            projects: Vec::new(),
        },
        status,
    );
    record.event = "e".repeat(64);
    record
}

#[test]
fn two_keys_of_one_identity_carry_that_one_identity() {
    let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
    crate::test_support::set_membership_classes(&mut state, &[]);
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let key = Ed25519SigningKey::from_seed(&[127u8; 32]);
    crate::test_support::add_key_to_operator_record(&mut state, &key);
    let fp = grant_requiring(&state, &key, Vec::new());
    let principal = send(&state, Arrival::Network, &key, &fp, "nonce-second-key").unwrap();
    let operator_owner = state
        .engine
        .trust_store
        .owner_for(operator.fingerprint())
        .unwrap()
        .principal;
    assert_eq!(principal.identity, Some(operator_owner));
}

#[test]
fn a_rotated_key_carries_its_root_identity_and_the_retired_root_is_refused_typed() {
    let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
    crate::test_support::set_membership_classes(&mut state, &[]);
    let root = Ed25519SigningKey::from_seed(&[128u8; 32]);
    let successor = Ed25519SigningKey::from_seed(&[129u8; 32]);
    let root_fp = grant_requiring(&state, &root, Vec::new());
    let successor_fp = grant_requiring(&state, &successor, Vec::new());
    let records: Vec<_> = state.engine.trust_store.records().cloned().collect();
    let before_rotation = ryeos_engine::trust::TrustStore::from_registry(
        state.identity.verifying_key().clone(),
        records
            .iter()
            .cloned()
            .chain([signer(&root, ryeos_engine::trust::SignerStatus::Active)])
            .collect(),
    )
    .unwrap()
    .with_succession_chain(&[]);
    let root_identity = before_rotation.owner_for(&root_fp).unwrap().principal;
    let mut records = records;
    records.push(signer(&root, ryeos_engine::trust::SignerStatus::Retired));
    records.push(signer(
        &successor,
        ryeos_engine::trust::SignerStatus::Active,
    ));
    let succeeded = ryeos_engine::trust::TrustEvent {
        schema: "x".into(),
        seq: 1,
        previous: None,
        kind: ryeos_engine::trust::TrustEventKind::Succeeded,
        signer: successor_fp.clone(),
        record_digest: String::new(),
        request_digest: String::new(),
        operator: String::new(),
        predecessor: Some(root_fp.clone()),
    };
    std::sync::Arc::make_mut(&mut state.engine).trust_store =
        ryeos_engine::trust::TrustStore::from_registry(
            state.identity.verifying_key().clone(),
            records,
        )
        .unwrap()
        .with_succession_chain(&[succeeded]);

    let rotated = send(
        &state,
        Arrival::Network,
        &successor,
        &successor_fp,
        "nonce-rotated",
    )
    .unwrap();
    assert_eq!(rotated.identity, Some(root_identity));

    match send(&state, Arrival::Network, &root, &root_fp, "nonce-retired") {
        Err(RequestAuthError::Owner(refusal)) => {
            assert_eq!(refusal.code(), "owner_key_not_active")
        }
        other => panic!("a retired key must be refused typed, got {other:?}"),
    }
}

#[test]
fn a_key_acting_in_its_own_right_carries_its_whole_grant_and_hands_on_only_scope_any_names() {
    const OWN: &str = "ryeos.execute.service.project/list";
    let (_tmp, _store_owner, mut state) = crate::test_support::build_test_state();
    crate::test_support::set_membership_classes(&mut state, &[]);
    let key = Ed25519SigningKey::from_seed(&[131u8; 32]);
    let fp = grant_shaped(&state, &key, |content| {
        content
            .capabilities
            .push(ryeos_node_runtime::grant_body::GrantCapability {
                name: OWN.to_owned(),
                scope: ryeos_node_runtime::grant_body::GrantScope::Own,
                resources: None,
                pass_on: true,
            });
    });
    let principal = send(&state, Arrival::Network, &key, &fp, "nonce-whole-grant").unwrap();
    assert_eq!(principal.scopes, [SCOPE]);
    let grant = principal
        .caller_grant
        .expect("a key acting in its own right carries its grant");
    assert_eq!(grant.identity, principal.identity);
    assert!(
        grant.entries.iter().any(|entry| entry.capability == OWN
            && entry.scope == ryeos_runtime::grant_check::Scope::Own)
    );
    assert_eq!(grant.unnarrowed_names(), [SCOPE]);
}
