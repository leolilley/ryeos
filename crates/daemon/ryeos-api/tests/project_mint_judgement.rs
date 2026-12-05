//! Who may mint runtime authority from a project's own signed manifest is
//! judged by key alone: the node's configured operator key or an active
//! Operator-role signer. A key linked to the operator's owner is not, since a
//! linked device key acts only on its own grant; nor is anything else,
//! including a failure to establish the operator.

use ryeos_api::test_support as test_state;
use ryeos_app::runtime_capability_admission::ProjectMint;

#[test]
fn only_the_operator_key_and_an_active_operator_signer_mint() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    // Signers first: the link is pinned onto the store as it then stands.
    let signer = lillux::crypto::Ed25519SigningKey::from_seed(&[32u8; 32]);
    let retired = lillux::crypto::Ed25519SigningKey::from_seed(&[33u8; 32]);
    test_state::add_operator_role_signer(
        &mut state,
        &signer,
        ryeos_engine::trust::SignerStatus::Active,
    );
    test_state::add_operator_role_signer(
        &mut state,
        &retired,
        ryeos_engine::trust::SignerStatus::Retired,
    );
    let linked = lillux::crypto::Ed25519SigningKey::from_seed(&[31u8; 32]);
    let linked_key = test_state::link_key_into_operator_owner(&mut state, &linked, 3_600);
    let key_of = |key: &lillux::crypto::Ed25519SigningKey| {
        format!("fp:{}", lillux::sha256_hex(key.public_key().raw_bytes()))
    };
    let app_root = state.config.app_root.clone();
    let trust_store = &state.engine.trust_store;
    assert_eq!(
        trust_store.owner_for(&linked_key).unwrap().principal,
        trust_store
            .owner_for(&operator.principal_id())
            .unwrap()
            .principal,
        "the linked key resolves to the operator's owner"
    );

    for (key, expected, what) in [
        (
            operator.principal_id(),
            ProjectMint::OperatorKey,
            "the configured operator key",
        ),
        (
            key_of(&signer),
            ProjectMint::OperatorKey,
            "an active Operator-role signer",
        ),
        (
            linked_key,
            ProjectMint::NoProjectMint,
            "a key with a live link into the operator's owner",
        ),
        (
            key_of(&retired),
            ProjectMint::NoProjectMint,
            "a retired Operator-role signer",
        ),
        (
            format!("fp:{}", "b".repeat(64)),
            ProjectMint::NoProjectMint,
            "a key with its own owner",
        ),
    ] {
        assert_eq!(
            ProjectMint::for_requesting_key(&app_root, trust_store, &key),
            expected,
            "{what}"
        );
    }
    let requested_by =
        ryeos_engine::contracts::EffectivePrincipal::Local(ryeos_engine::contracts::Principal {
            fingerprint: format!("fp:{}", "c".repeat(64)),
            scopes: vec!["*".to_owned()],
        });
    assert_eq!(
        ProjectMint::for_requested_by(&app_root, trust_store, &requested_by),
        ProjectMint::NoProjectMint,
        "a plan requested by a key that is not the operator, whatever its scopes"
    );
}

#[test]
fn a_node_whose_operator_cannot_be_established_mints_for_no_key() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let no_operator = tempfile::tempdir().unwrap();
    assert_eq!(
        ProjectMint::for_requesting_key(
            no_operator.path(),
            &state.engine.trust_store,
            &operator.principal_id()
        ),
        ProjectMint::NoProjectMint,
        "an app root with no operator genesis establishes no operator"
    );
}
