//! One key judgement answers "is this key the operator?" at every place the
//! node asks it: the configured operator key or an active Operator-role
//! signer in this node's registry, and nothing else. A key linked into the
//! operator's owner, and a key the operator's pinned record holds, are never
//! the operator at any point: a linked device acts only on its own grant. A
//! retired or revoked signer is not the operator either, locally or forwarded.
//!
//! These tests pin that rule at every point: the key judgement
//! (`is_operator_key`), the local-client and remote-principal operator checks
//! (`require_admitted_operator`), the launch plan's project mint, and the
//! resume's live-root readmission.

use ryeos_api::test_support as test_state;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::runtime_capability_admission::ProjectMint;
use ryeos_app::state::AppState;
use ryeos_engine::trust::{
    PrincipalEventKind, PrincipalPinEntry, SignerRecord, SignerRole, SignerScope, SignerSpace,
    SignerStatus, TrustStore,
};
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;

fn key_id(key: &lillux::crypto::SigningKey) -> String {
    format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&key.verifying_key())
    )
}

fn operator_signing_key(state: &AppState) -> lillux::crypto::SigningKey {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .signing_key()
        .clone()
}

/// Replace the node's trust store with one built from its own registry plus
/// `extra` records, its owner graph, `links` and `pins`.
fn rebuild_store(
    state: &mut AppState,
    extra: Vec<SignerRecord>,
    links: Vec<ryeos_engine::trust::KeyLinkEntry>,
    pins: Vec<PrincipalPinEntry>,
) {
    let mut records: Vec<SignerRecord> = state.engine.trust_store.records().cloned().collect();
    records.extend(extra);
    let store = TrustStore::from_registry(*state.identity.verifying_key(), records)
        .unwrap()
        .with_succession_chain(&[])
        .with_key_links(links)
        .with_principal_records(pins);
    std::sync::Arc::make_mut(&mut state.engine).trust_store = store;
}

/// A registry record for `key` with `status`.
fn registry_record(key: &lillux::crypto::SigningKey, status: SignerStatus) -> SignerRecord {
    let mut record = SignerRecord::new(
        &key.verifying_key(),
        "linked-test-key",
        SignerRole::Publisher,
        SignerScope {
            spaces: vec![SignerSpace::Bundle],
            kinds: vec!["*".to_owned()],
            projects: Vec::new(),
            namespaces: Vec::new(),
            runtime_authority: std::collections::BTreeMap::new(),
        },
        status,
    );
    record.event = "e".repeat(64);
    record
}

/// The operator's principal record, pinned, adding `key` and then applying
/// `later` to it.
fn operator_record_with(
    state: &AppState,
    key: &lillux::crypto::SigningKey,
    later: &[PrincipalEventKind],
) -> PrincipalPinEntry {
    let operator = operator_signing_key(state);
    let mut events = vec![(PrincipalEventKind::AddKey, &operator, key)];
    events.extend(later.iter().map(|kind| (*kind, &operator, key)));
    let record = ryeos_engine::trust::principal_record_for_tests(&operator, &events)
        .verify()
        .unwrap();
    PrincipalPinEntry {
        principal: record.principal().clone(),
        pin_id: "pin".to_owned(),
        record,
    }
}

fn remote_principal(key: &str) -> HandlerContext {
    HandlerContext::new_with_authority(
        key.to_owned(),
        vec!["*".to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some(format!("site:{}", "c".repeat(64))),
    )
}

fn local_client(key: &str) -> HandlerContext {
    HandlerContext::new_with_authority(
        key.to_owned(),
        vec!["*".to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
}

/// Every place the node judges a key as its operator, for `key`: the key
/// judgement, the local-client operator check, the remote-principal operator
/// check, the launch plan, and the resume.
fn judged_operator_at_every_point(state: &AppState, key: &str) -> [bool; 5] {
    let request_key = ryeos_app::operator_authority::is_operator_key(
        &state.config.app_root,
        &state.engine.trust_store,
        key,
    );
    let request_local =
        ryeos_app::operator_authority::require_admitted_operator(state, &local_client(key)).is_ok();
    let request_remote =
        ryeos_app::operator_authority::require_admitted_operator(state, &remote_principal(key))
            .is_ok();
    let plan =
        ProjectMint::for_requesting_key(&state.config.app_root, &state.engine.trust_store, key)
            == ProjectMint::OperatorKey;
    // An operator is readmitted to any existing live directory; any other key
    // only to a checkout registered to it, and this one is registered to no
    // one.
    let unregistered = tempfile::tempdir().unwrap();
    let requested_by =
        ryeos_engine::contracts::EffectivePrincipal::Local(ryeos_engine::contracts::Principal {
            fingerprint: key.to_owned(),
            scopes: vec!["*".to_owned()],
        });
    let resume = ryeos_executor::execution::runner::readmit_live_project(
        state,
        &requested_by,
        unregistered.path(),
    )
    .is_ok();
    [request_key, request_local, request_remote, plan, resume]
}

#[test]
fn the_operator_key_and_an_active_operator_signer_are_the_operator_everywhere() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let signer = lillux::crypto::SigningKey::from_bytes(&[40u8; 32]);
    let signer_key =
        test_state::add_operator_role_signer(&mut state, &signer, SignerStatus::Active);
    let operator = key_id(&operator_signing_key(&state));
    assert_eq!(
        judged_operator_at_every_point(&state, &operator),
        [true; 5],
        "the configured operator key"
    );
    assert_eq!(
        judged_operator_at_every_point(&state, &signer_key),
        [true; 5],
        "an active Operator-role signer, locally and forwarded"
    );
}

#[test]
fn a_retired_or_revoked_operator_signer_is_never_the_operator() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    for (seed, status) in [(44u8, SignerStatus::Retired), (45u8, SignerStatus::Revoked)] {
        let signer = lillux::crypto::SigningKey::from_bytes(&[seed; 32]);
        let key = test_state::add_operator_role_signer(&mut state, &signer, status);
        assert_eq!(
            judged_operator_at_every_point(&state, &key),
            [false; 5],
            "{status:?}, locally too"
        );
    }
}

#[test]
fn an_active_linked_key_is_never_the_operator() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let linked = lillux::crypto::SigningKey::from_bytes(&[41u8; 32]);
    let linked_key = test_state::link_key_into_operator_owner(&mut state, &linked, 3_600);
    assert_eq!(
        judged_operator_at_every_point(&state, &linked_key),
        [false; 5],
        "a link carries ownership, not authority"
    );
}

#[test]
fn a_registry_retired_linked_key_is_never_the_operator() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let linked = lillux::crypto::SigningKey::from_bytes(&[42u8; 32]);
    for status in [SignerStatus::Retired, SignerStatus::Revoked] {
        rebuild_store(
            &mut state,
            vec![registry_record(&linked, status)],
            Vec::new(),
            Vec::new(),
        );
        let key = test_state::link_key_into_operator_owner(&mut state, &linked, 3_600);
        assert_eq!(
            judged_operator_at_every_point(&state, &key),
            [false; 5],
            "{status:?}"
        );
    }
}

#[test]
fn a_key_the_operators_pinned_record_holds_is_never_the_operator() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let key = lillux::crypto::SigningKey::from_bytes(&[43u8; 32]);

    // Active in the operator's record: still not the operator.
    let active = operator_record_with(&state, &key, &[]);
    rebuild_store(&mut state, Vec::new(), Vec::new(), vec![active]);
    assert_eq!(
        judged_operator_at_every_point(&state, &key_id(&key)),
        [false; 5],
        "a pinned record carries ownership, not authority"
    );

    for later in [PrincipalEventKind::RetireKey, PrincipalEventKind::RevokeKey] {
        let pin = operator_record_with(&state, &key, &[later]);
        rebuild_store(&mut state, Vec::new(), Vec::new(), vec![pin]);
        assert_eq!(
            judged_operator_at_every_point(&state, &key_id(&key)),
            [false; 5],
            "{later:?}"
        );
    }
    // The configured operator key itself is unchanged by its record.
    let operator = operator_signing_key(&state);
    assert!(ryeos_app::operator_authority::is_operator_key(
        &state.config.app_root,
        &state.engine.trust_store,
        &key_id(&operator),
    ));
}

/// A refusal of a key that is not an operator key is the typed
/// `operator_key_required`, locally and forwarded.
#[test]
fn a_key_that_is_not_an_operator_key_is_refused_with_the_typed_code() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let linked = lillux::crypto::SigningKey::from_bytes(&[46u8; 32]);
    let key = test_state::link_key_into_operator_owner(&mut state, &linked, 3_600);
    for context in [local_client(&key), remote_principal(&key)] {
        let error = ryeos_app::operator_authority::require_admitted_operator(&state, &context)
            .expect_err("a linked key is not an operator");
        assert!(
            format!("{error:#}").contains("operator_key_required"),
            "{error:#}"
        );
    }
}

#[test]
fn the_narrow_judge_names_a_key_with_or_without_its_fp_prefix() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let operator = key_id(&operator_signing_key(&state));
    let signer = lillux::crypto::SigningKey::from_bytes(&[61u8; 32]);
    let signer_key = key_id(&signer);
    test_state::add_operator_role_signer(&mut state, &signer, SignerStatus::Active);
    let judge = |key: &str| {
        ryeos_app::operator_authority::is_operator_key(
            &state.config.app_root,
            &state.engine.trust_store,
            key,
        )
    };
    // Request authentication passes the bare fingerprint; other callers pass
    // `fp:<hex>`. Both forms of the same key are judged alike.
    for key in [&operator, &signer_key] {
        let bare = key.strip_prefix("fp:").unwrap();
        assert!(judge(key), "{key}");
        assert!(judge(bare), "{bare}");
    }
    let stranger = format!("fp:{}", "b".repeat(64));
    assert!(!judge(&stranger));
    assert!(!judge(stranger.strip_prefix("fp:").unwrap()));
    assert!(!judge(""));
    assert!(!judge("fp:"));
}
