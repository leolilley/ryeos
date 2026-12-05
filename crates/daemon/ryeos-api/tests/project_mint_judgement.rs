//! Who may mint runtime authority from a project's own signed manifest is
//! judged by key alone: the node's configured operator key or an active
//! Operator-role signer. A key linked to the operator's owner is not, since a
//! linked device key acts only on its own grant; nor is anything else,
//! including a failure to establish the operator.

use ryeos_api::test_support as test_state;
use ryeos_app::runtime_capability_admission::ProjectMint;

/// Pin a link adding `added` to the operator's owner for `lifetime_secs`, and
/// return the added key's `fp:` id.
fn link_into_operator_owner(
    state: &mut ryeos_app::state::AppState,
    added: &lillux::crypto::Ed25519SigningKey,
    lifetime_secs: u64,
) -> String {
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let engine = std::sync::Arc::make_mut(&mut state.engine);
    engine.trust_store = engine.trust_store.clone().with_succession_chain(&[]);
    let owner = engine
        .trust_store
        .owner_for(&operator.principal_id())
        .unwrap()
        .principal
        .to_string();
    let link = ryeos_engine::trust::pin_link_for_tests(
        &state.config.app_root,
        state.identity.signing_key(),
        operator.signing_key(),
        added,
        &owner,
        lifetime_secs,
    )
    .unwrap();
    engine.trust_store = engine.trust_store.clone().with_key_links(vec![link]);
    format!("fp:{}", lillux::sha256_hex(added.public_key().raw_bytes()))
}

fn operator_signer(
    key: &lillux::crypto::Ed25519SigningKey,
    status: ryeos_engine::trust::SignerStatus,
) -> ryeos_engine::trust::SignerRecord {
    let mut record = ryeos_engine::trust::SignerRecord::new(
        &key.public_key(),
        "project-mint-test-key",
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

fn with_signers(
    state: &mut ryeos_app::state::AppState,
    extra: Vec<ryeos_engine::trust::SignerRecord>,
) {
    let mut records: Vec<_> = state.engine.trust_store.records().cloned().collect();
    records.extend(extra);
    let store = ryeos_engine::trust::TrustStore::from_registry(
        state.identity.verifying_key().clone(),
        records,
    )
    .unwrap()
    .with_succession_chain(&[]);
    std::sync::Arc::make_mut(&mut state.engine).trust_store = store;
}

#[test]
fn only_the_operator_key_and_an_active_operator_signer_mint() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    // Signers first: the link is pinned onto the store as it then stands.
    let signer = lillux::crypto::Ed25519SigningKey::from_seed(&[32u8; 32]);
    let retired = lillux::crypto::Ed25519SigningKey::from_seed(&[33u8; 32]);
    with_signers(
        &mut state,
        vec![
            operator_signer(&signer, ryeos_engine::trust::SignerStatus::Active),
            operator_signer(&retired, ryeos_engine::trust::SignerStatus::Retired),
        ],
    );
    let linked = lillux::crypto::Ed25519SigningKey::from_seed(&[31u8; 32]);
    let linked_key = link_into_operator_owner(&mut state, &linked, 3_600);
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
