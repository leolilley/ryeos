//! A person's second key joins its owner only by a pinned principal record
//! that adds it. The record gives the key an owner and nothing else: the key
//! is not the operator, it acts only on its own grant, and that grant's expiry
//! ends what it may do even while the record still names it. A key the record
//! retires or revokes has no owner after the re-pin, and a revoked key stands
//! behind no statement the record does not vouch for.

use ryeos_api::test_support as test_state;
use ryeos_app::state::AppState;
use ryeos_engine::trust::{OwnerVia, PrincipalEventKind};
use ryeos_node_runtime::identity::{
    AuthorizedBy, AuthorizedKeyError, GrantExpiry, GrantTerms, WildcardPolicy,
};

fn key_id(key: &lillux::crypto::Ed25519SigningKey) -> String {
    format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&key.public_key())
    )
}

fn operator_key(state: &AppState) -> lillux::crypto::Ed25519SigningKey {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .signing_key()
        .clone()
}

/// Replace the operator's pinned record with one that adds `key` and then
/// applies `later` to it, as a re-pin does.
fn repin_operator_record(
    state: &mut AppState,
    key: &lillux::crypto::Ed25519SigningKey,
    later: &[PrincipalEventKind],
) {
    let operator = operator_key(state);
    let later: Vec<(PrincipalEventKind, &lillux::crypto::Ed25519SigningKey)> =
        later.iter().map(|kind| (*kind, key)).collect();
    let pin = ryeos_engine::trust::principal_pin_with_events_for_tests(&operator, &[key], &later);
    let engine = std::sync::Arc::make_mut(&mut state.engine);
    engine.trust_store = engine
        .trust_store
        .clone()
        .with_succession_chain(&[])
        .with_principal_records(vec![pin]);
}

#[test]
fn a_key_the_operators_record_adds_resolves_by_the_record_and_is_not_the_operator() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let added = lillux::crypto::Ed25519SigningKey::from_seed(&[71u8; 32]);
    let added_key = test_state::add_key_to_operator_record(&mut state, &added);
    let trust = &state.engine.trust_store;
    let owner = trust.owner_for(&added_key).unwrap();
    assert!(
        matches!(owner.via, OwnerVia::Record { .. }),
        "{:?}",
        owner.via
    );
    assert_eq!(
        owner.principal,
        trust
            .owner_for(&key_id(&operator_key(&state)))
            .unwrap()
            .principal,
        "the added key resolves to the operator's principal"
    );
    assert!(!ryeos_app::operator_authority::is_operator_key(
        &state.config.app_root,
        trust,
        &added_key,
    ));
}

#[test]
fn a_key_the_record_retires_or_revokes_has_no_owner_after_the_repin() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let added = lillux::crypto::Ed25519SigningKey::from_seed(&[72u8; 32]);
    repin_operator_record(&mut state, &added, &[]);
    assert!(state.engine.trust_store.owner_for(&key_id(&added)).is_ok());
    for later in [PrincipalEventKind::RetireKey, PrincipalEventKind::RevokeKey] {
        repin_operator_record(&mut state, &added, &[later]);
        assert_eq!(
            state
                .engine
                .trust_store
                .owner_for(&key_id(&added))
                .unwrap_err()
                .code(),
            "owner_key_not_active",
            "{later:?}"
        );
    }
}

/// A browser launch is owned by the key that minted its token. When that key
/// is revoked or retired before the token is redeemed, the launch is refused
/// with the typed 403 `owner_key_not_active` and no run is stored, never owned
/// by a key that no longer acts: the launch path takes the minter's key to
/// `owner_for`, and the root's owner lookup answers its refusal with
/// `owner_refusal_answer`.
#[test]
fn a_launch_minted_by_a_revoked_or_retired_key_is_refused_typed() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let minter = lillux::crypto::Ed25519SigningKey::from_seed(&[74u8; 32]);
    repin_operator_record(&mut state, &minter, &[]);
    assert!(state.engine.trust_store.owner_for(&key_id(&minter)).is_ok());
    for later in [PrincipalEventKind::RetireKey, PrincipalEventKind::RevokeKey] {
        repin_operator_record(&mut state, &minter, &[later]);
        let refusal = state
            .engine
            .trust_store
            .owner_for(&key_id(&minter))
            .unwrap_err();
        match ryeos_app::handler_context::owner_refusal_answer(&refusal) {
            ryeos_app::handler_error::HandlerError::Structured { status, code, .. } => {
                assert_eq!(
                    (status, code.as_str()),
                    (403, "owner_key_not_active"),
                    "{later:?}"
                );
            }
            other => panic!("typed 403 for {later:?}, got {other:?}"),
        }
    }
}

#[test]
fn a_key_the_record_revokes_stands_behind_no_unvouched_statement() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let added = lillux::crypto::Ed25519SigningKey::from_seed(&[73u8; 32]);
    let statement = lillux::sha256_hex(b"an item the revoked key signed");
    repin_operator_record(&mut state, &added, &[]);
    state
        .engine
        .trust_store
        .signer_standing(&key_id(&added), &statement)
        .expect("an active key in the record stands");
    repin_operator_record(&mut state, &added, &[PrincipalEventKind::RevokeKey]);
    let refused = state
        .engine
        .trust_store
        .signer_standing(&key_id(&added), &statement)
        .unwrap_err();
    assert_eq!(refused.code(), "principal_key_revoked");
}

#[test]
fn the_added_keys_own_grant_expiry_ends_what_it_may_do_while_the_record_names_it() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let added = lillux::crypto::Ed25519SigningKey::from_seed(&[74u8; 32]);
    let added_key = test_state::add_key_to_operator_record(&mut state, &added);
    let verifying = added.public_key();
    let fingerprint = lillux::signature::compute_fingerprint(&verifying);
    use base64::Engine as _;
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(verifying.raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "record key test",
            &["ryeos.fetch.item.read".to_owned()],
        ),
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            expires_at: GrantExpiry::At(1_000),
            authorized_by: AuthorizedBy::principal_request(&"9".repeat(64), None),
            issued: ryeos_node_runtime::identity::Issuance::passed_on(
                ryeos_node_runtime::grant_body::test_identity(),
                &"9".repeat(64),
            ),
        },
        state.identity.signing_key(),
        WildcardPolicy::Reject,
    )
    .unwrap();
    let refused = ryeos_node_runtime::identity::load_verified_authorized_key(
        &fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap_err();
    assert_eq!(
        refused
            .downcast_ref::<AuthorizedKeyError>()
            .expect("a typed grant refusal")
            .code(),
        "grant_expired"
    );
    // The record still names the key: ownership is not authority.
    assert!(state.engine.trust_store.owner_for(&added_key).is_ok());
}
