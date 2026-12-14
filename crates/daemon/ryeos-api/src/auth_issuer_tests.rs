//! A grant passed on is judged live against its issuer's holdings, read from
//! the grant files on the node at each request; an admission stands on its
//! own.

use super::*;
use base64::Engine as _;
use lillux::crypto::SigningKey;
use ryeos_node_runtime::grant_body::{GrantCapability, GrantScope};
use ryeos_node_runtime::identity::{GrantContent, GrantTerms, Issuance};
use ryeos_runtime::grant_check::{IssuerBreak, Judged};
use ryeos_state::principal_id::PrincipalId;

const READ: &str = "ryeos.execute.service.vault/list";
const OTHER: &str = "ryeos.execute.service.health/status";

/// A node whose trust store knows `keys`, each acting for its own identity.
fn node(
    keys: &[&SigningKey],
) -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    AppState,
) {
    let (tmp, store_owner, mut state) = crate::test_support::build_test_state();
    crate::test_support::set_membership_classes(&mut state, &[]);
    let records: Vec<_> = state
        .engine
        .trust_store
        .records()
        .cloned()
        .chain(keys.iter().map(|key| {
            let mut record = ryeos_engine::trust::SignerRecord::new(
                &key.verifying_key(),
                "issuer-test-signer",
                ryeos_engine::trust::SignerRole::Operator,
                ryeos_engine::trust::SignerScope {
                    spaces: vec![ryeos_engine::trust::SignerSpace::Bundle],
                    kinds: vec!["*".to_owned()],
                    projects: Vec::new(),
                },
                ryeos_engine::trust::SignerStatus::Active,
            );
            record.event = "e".repeat(64);
            record
        }))
        .collect();
    std::sync::Arc::make_mut(&mut state.engine).trust_store =
        ryeos_engine::trust::TrustStore::from_registry(*state.identity.verifying_key(), records)
            .unwrap()
            .with_succession_chain(&[]);
    (tmp, store_owner, state)
}

fn fingerprint(key: &SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.verifying_key())
}

fn identity(state: &AppState, key: &SigningKey) -> PrincipalId {
    state
        .engine
        .trust_store
        .owner_for(&fingerprint(key))
        .unwrap()
        .principal
}

/// Write `key`'s grant, giving `capabilities`, issued as `issued`; any grant
/// the key held before is replaced.
fn grant(
    state: &AppState,
    key: &SigningKey,
    issued: Issuance,
    capabilities: &[(&str, GrantScope)],
) {
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint(key),
        &base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes()),
        &GrantContent {
            identity: identity(state, key),
            label: "issuer-test".to_owned(),
            roles: Vec::new(),
            capabilities: capabilities
                .iter()
                .map(|(name, scope)| GrantCapability {
                    name: (*name).to_owned(),
                    scope: scope.clone(),
                    resources: None,
                })
                .collect(),
            conditions: Vec::new(),
        },
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            issued,
            ..GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
}

fn admitted(state: &AppState, key: &SigningKey) -> Issuance {
    Issuance::admission(identity(state, key), "token")
}

fn passed_on_by(state: &AppState, issuer: &SigningKey) -> Issuance {
    Issuance::passed_on(identity(state, issuer), &fingerprint(issuer))
}

/// How `key`'s presented grant judges its `READ` entry now.
fn read_entry(state: &AppState, key: &SigningKey, nonce: &str) -> Judged {
    entry(state, key, nonce, READ)
}

/// How `key`'s presented grant judges its `capability` entry now.
fn entry(state: &AppState, key: &SigningKey, nonce: &str, capability: &str) -> Judged {
    let uri: axum::http::Uri = "/execute".parse().unwrap();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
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
    headers.insert(
        "x-ryeos-key-id",
        format!("fp:{}", fingerprint(key)).parse().unwrap(),
    );
    headers.insert("x-ryeos-timestamp", timestamp.parse().unwrap());
    headers.insert("x-ryeos-nonce", nonce.parse().unwrap());
    headers.insert(
        "x-ryeos-signature",
        base64::engine::general_purpose::STANDARD
            .encode(signature.to_bytes())
            .parse()
            .unwrap(),
    );
    let principal = verify_request_arriving(state, Arrival::Network, "POST", &uri, &headers, b"{}")
        .unwrap_or_else(|error| panic!("{nonce}: the request is not admitted: {error}"));
    principal
        .caller_grant
        .expect("a key acting in its own right carries its grant")
        .entries
        .into_iter()
        .find(|entry| entry.capability == capability)
        .unwrap_or_else(|| panic!("{nonce}: the grant has no {capability} entry"))
        .conditions
}

fn not_holding(judged: &Judged, link: &PrincipalId) -> bool {
    matches!(
        judged,
        Judged::IssuerBroken {
            cause: IssuerBreak::NotHolding,
            link: Some(named),
            ..
        } if *named == link.to_string()
    )
}

#[test]
fn a_passed_on_grant_stops_when_its_issuer_loses_the_capability_and_an_admission_stands() {
    let (a, b, c) = (
        SigningKey::from_bytes(&[141u8; 32]),
        SigningKey::from_bytes(&[142u8; 32]),
        SigningKey::from_bytes(&[143u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&a, &b, &c]);
    let a_id = identity(&state, &a);
    grant(
        &state,
        &a,
        admitted(&state, &a),
        &[(READ, GrantScope::Any), (OTHER, GrantScope::Any)],
    );
    grant(
        &state,
        &b,
        passed_on_by(&state, &a),
        &[(READ, GrantScope::Any)],
    );
    // C was admitted by A: an admission stands whatever A holds later.
    grant(
        &state,
        &c,
        Issuance::admission(a_id.clone(), "token"),
        &[(READ, GrantScope::Any)],
    );
    assert_eq!(read_entry(&state, &b, "b-before"), Judged::Met);
    assert_eq!(read_entry(&state, &c, "c-before"), Judged::Met);

    grant(
        &state,
        &a,
        admitted(&state, &a),
        &[(OTHER, GrantScope::Any)],
    );
    assert!(not_holding(&read_entry(&state, &b, "b-lost"), &a_id));
    assert_eq!(read_entry(&state, &c, "c-lost"), Judged::Met);

    grant(
        &state,
        &a,
        admitted(&state, &a),
        &[(READ, GrantScope::Any), (OTHER, GrantScope::Any)],
    );
    assert_eq!(read_entry(&state, &b, "b-restored"), Judged::Met);
}

#[test]
fn a_three_link_chain_breaks_for_every_link_below_the_first_that_lost_it() {
    let (a, b, c) = (
        SigningKey::from_bytes(&[144u8; 32]),
        SigningKey::from_bytes(&[145u8; 32]),
        SigningKey::from_bytes(&[146u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&a, &b, &c]);
    let a_id = identity(&state, &a);
    grant(&state, &a, admitted(&state, &a), &[(READ, GrantScope::Any)]);
    grant(
        &state,
        &b,
        passed_on_by(&state, &a),
        &[(READ, GrantScope::Any)],
    );
    grant(
        &state,
        &c,
        passed_on_by(&state, &b),
        &[(READ, GrantScope::Any)],
    );
    assert_eq!(read_entry(&state, &c, "c-whole"), Judged::Met);

    grant(
        &state,
        &a,
        admitted(&state, &a),
        &[(OTHER, GrantScope::Any)],
    );
    assert!(not_holding(&read_entry(&state, &b, "b-broken"), &a_id));
    // C's refusal names the link that broke, A, not its own issuer B.
    assert!(not_holding(&read_entry(&state, &c, "c-broken"), &a_id));

    grant(&state, &a, admitted(&state, &a), &[(READ, GrantScope::Any)]);
    assert_eq!(read_entry(&state, &b, "b-mended"), Judged::Met);
    assert_eq!(read_entry(&state, &c, "c-mended"), Judged::Met);

    // Narrow A below B's grant: A holds READ only for its own things.
    grant(&state, &a, admitted(&state, &a), &[(READ, GrantScope::Own)]);
    assert!(not_holding(&read_entry(&state, &b, "b-narrowed"), &a_id));
}

#[test]
fn a_wildcard_passed_on_does_not_reach_a_name_the_issuer_holds_more_narrowly() {
    let (a, b) = (
        SigningKey::from_bytes(&[147u8; 32]),
        SigningKey::from_bytes(&[148u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&a, &b]);
    grant(
        &state,
        &a,
        admitted(&state, &a),
        &[("*", GrantScope::Any), (READ, GrantScope::Own)],
    );
    // Written directly: the issue step refuses it, so this plants what a
    // grant file could hold.
    grant(
        &state,
        &b,
        passed_on_by(&state, &a),
        &[
            ("ryeos.execute.*", GrantScope::Any),
            (READ, GrantScope::Any),
            (OTHER, GrantScope::Any),
        ],
    );
    let a_id = identity(&state, &a);
    // B would reach READ on another's object through the wildcard with none
    // of A's restriction, so the wildcard is not held; nor is READ at any.
    let wildcard = entry(&state, &b, "b-wildcard", "ryeos.execute.*");
    assert!(not_holding(&wildcard, &a_id), "{wildcard:?}");
    assert!(not_holding(&read_entry(&state, &b, "b-exact"), &a_id));
    // A name A's narrower entry does not touch is held through `*`.
    assert_eq!(entry(&state, &b, "b-other", OTHER), Judged::Met);
}

#[test]
fn an_issuer_with_no_live_grant_is_named_missing() {
    let (a, b) = (
        SigningKey::from_bytes(&[149u8; 32]),
        SigningKey::from_bytes(&[150u8; 32]),
    );
    let (_tmp, _store_owner, state) = node(&[&a, &b]);
    grant(
        &state,
        &b,
        passed_on_by(&state, &a),
        &[(READ, GrantScope::Any)],
    );
    let judged = read_entry(&state, &b, "b-orphan");
    assert!(
        matches!(
            &judged,
            Judged::IssuerBroken {
                cause: IssuerBreak::Missing,
                link: Some(named),
                ..
            } if *named == identity(&state, &a).to_string()
        ),
        "{judged:?}"
    );
}

#[test]
fn a_key_that_acts_for_no_one_holds_nothing_and_a_node_that_cannot_tell_fails_to_read() {
    use ryeos_engine::trust::{OwnerRefusal, SignerStatus};
    for refusal in [
        OwnerRefusal::KeyNotActive {
            status: SignerStatus::Retired,
        },
        OwnerRefusal::KeyNotActive {
            status: SignerStatus::Revoked,
        },
        OwnerRefusal::NotAFingerprint("x".to_owned()),
        OwnerRefusal::RecordConflict {
            key: "k".to_owned(),
        },
    ] {
        assert_eq!(
            issuer_key_identity(Err(refusal.clone())),
            Ok(None),
            "{refusal:?}"
        );
    }
    for refusal in [
        OwnerRefusal::Unavailable,
        OwnerRefusal::ChainCorrupt {
            keys: vec!["k".to_owned()],
        },
    ] {
        let cause = issuer_key_identity(Err(refusal.clone())).unwrap_err();
        assert!(cause.starts_with(refusal.code()), "{cause}");
    }
}

#[test]
fn a_node_that_cannot_resolve_the_issuers_key_answers_unavailable_not_a_refusal_of_the_caller() {
    let (a, b) = (
        SigningKey::from_bytes(&[153u8; 32]),
        SigningKey::from_bytes(&[154u8; 32]),
    );
    let (_tmp, _store_owner, mut state) = node(&[&a, &b]);
    grant(&state, &a, admitted(&state, &a), &[(READ, GrantScope::Any)]);
    grant(
        &state,
        &b,
        passed_on_by(&state, &a),
        &[(READ, GrantScope::Any)],
    );
    // The same signers with no succession records: the node cannot resolve
    // which identity any key acts for.
    let records: Vec<_> = state.engine.trust_store.records().cloned().collect();
    std::sync::Arc::make_mut(&mut state.engine).trust_store =
        ryeos_engine::trust::TrustStore::from_registry(*state.identity.verifying_key(), records)
            .unwrap();
    let uri: axum::http::Uri = "/execute".parse().unwrap();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let content_hash = request_content_hash(
        "POST",
        &canonical_path(&uri),
        &lillux::cas::sha256_hex(b"{}"),
        &timestamp,
        "b-unresolved",
        &state.identity.principal_id(),
    );
    let signature = lillux::crypto::Signer::sign(&b, content_hash.as_bytes());
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "x-ryeos-key-id",
        format!("fp:{}", fingerprint(&b)).parse().unwrap(),
    );
    headers.insert("x-ryeos-timestamp", timestamp.parse().unwrap());
    headers.insert("x-ryeos-nonce", "b-unresolved".parse().unwrap());
    headers.insert(
        "x-ryeos-signature",
        base64::engine::general_purpose::STANDARD
            .encode(signature.to_bytes())
            .parse()
            .unwrap(),
    );
    match verify_request_arriving(&state, Arrival::Network, "POST", &uri, &headers, b"{}") {
        Err(RequestAuthError::Machine(cause)) => {
            assert!(cause.contains("owner_resolution_unavailable"), "{cause}")
        }
        Err(other) => panic!("refused for another cause: {other}"),
        Ok(_) => panic!("admitted although the issuer's key cannot be resolved"),
    }
}
