//! A key other than the configured operator key is the node's operator only
//! while it is active: active in this node's signer registry and active in any
//! pinned principal record that names it. A retired key is never the
//! operator, at request time, at the launch plan or at resume, while an
//! active key linked into the operator's owner still is.
//!
//! These tests pin that rule at every place the node asks "is this key the
//! operator?": the request-time key judgement and the remote-principal
//! operator check (`is_admitted_operator_key`, `require_admitted_operator`),
//! and the resume's live-root readmission. The launch plan's project mint is
//! narrower: only the configured operator key or an active Operator-role
//! signer mints from a project's own manifest, so a linked or pinned key that
//! is the operator elsewhere is not the operator there.

use ryeos_api::test_support as test_state;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::runtime_capability_admission::ProjectMint;
use ryeos_app::state::AppState;
use ryeos_engine::trust::{
    PrincipalEventKind, PrincipalPinEntry, SignerRecord, SignerRole, SignerScope, SignerSpace,
    SignerStatus, TrustStore,
};
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;

fn key_id(key: &lillux::crypto::Ed25519SigningKey) -> String {
    format!("fp:{}", key.fingerprint().to_hex())
}

fn operator_signing_key(state: &AppState) -> lillux::crypto::Ed25519SigningKey {
    lillux::crypto::load_signing_key(
        &ryeos_engine::roots::RuntimeRoot::new(state.config.app_root.clone())
            .operator_signing_key_path(),
    )
    .unwrap()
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
    let store = TrustStore::from_registry(state.identity.verifying_key().clone(), records)
        .unwrap()
        .with_succession_chain(&[])
        .with_key_links(links)
        .with_principal_records(pins);
    std::sync::Arc::make_mut(&mut state.engine).trust_store = store;
}

/// A live key link adding `added` to the operator's owner.
fn link_into_operator_owner(
    state: &mut AppState,
    added: &lillux::crypto::Ed25519SigningKey,
) -> ryeos_engine::trust::KeyLinkEntry {
    rebuild_store(state, Vec::new(), Vec::new(), Vec::new());
    let operator = operator_signing_key(state);
    let owner = state
        .engine
        .trust_store
        .owner_for(&key_id(&operator))
        .unwrap()
        .principal
        .to_string();
    ryeos_engine::trust::pin_link_for_tests(
        &state.config.app_root,
        state.identity.signing_key(),
        &operator,
        added,
        &owner,
        3_600,
    )
    .unwrap()
}

/// A registry record for `key` with `status`.
fn registry_record(key: &lillux::crypto::Ed25519SigningKey, status: SignerStatus) -> SignerRecord {
    let mut record = SignerRecord::new(
        &key.public_key(),
        "linked-test-key",
        SignerRole::Publisher,
        SignerScope {
            spaces: vec![SignerSpace::Bundle],
            kinds: vec!["*".to_owned()],
            projects: Vec::new(),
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
    key: &lillux::crypto::Ed25519SigningKey,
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

/// Every place the node judges a key as its operator, for `key`: request-time
/// key judgement, request-time remote-principal operator check, launch plan,
/// resume.
fn judged_operator_at_every_point(state: &AppState, key: &str) -> [bool; 4] {
    let now = lillux::time::unix_secs_now();
    let request_key = ryeos_app::operator_authority::is_admitted_operator_key(
        &state.config.app_root,
        &state.engine.trust_store,
        key,
        now,
    );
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
    [request_key, request_remote, plan, resume]
}

#[test]
fn an_active_linked_key_is_the_operator_everywhere_but_the_project_mint() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let linked = lillux::crypto::Ed25519SigningKey::from_seed(&[41u8; 32]);
    let link = link_into_operator_owner(&mut state, &linked);
    rebuild_store(&mut state, Vec::new(), vec![link], Vec::new());
    assert_eq!(
        judged_operator_at_every_point(&state, &key_id(&linked)),
        [true, true, false, true],
        "the operator at request and resume; never the project mint, which a link does not reach"
    );
}

#[test]
fn a_registry_retired_linked_key_is_never_the_operator() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let linked = lillux::crypto::Ed25519SigningKey::from_seed(&[42u8; 32]);
    let link = link_into_operator_owner(&mut state, &linked);
    for status in [SignerStatus::Retired, SignerStatus::Revoked] {
        rebuild_store(
            &mut state,
            vec![registry_record(&linked, status)],
            vec![link.clone()],
            Vec::new(),
        );
        assert_eq!(
            judged_operator_at_every_point(&state, &key_id(&linked)),
            [false; 4],
            "{status:?}"
        );
    }
}

#[test]
fn a_key_the_operators_pinned_record_retired_is_never_the_operator() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[43u8; 32]);

    // While the operator's record holds the key active, it is the operator.
    let active = operator_record_with(&state, &key, &[]);
    rebuild_store(&mut state, Vec::new(), Vec::new(), vec![active]);
    assert_eq!(
        judged_operator_at_every_point(&state, &key_id(&key)),
        [true, true, false, true],
        "the operator at request and resume; never the project mint, which a pinned record does not reach"
    );

    for later in [PrincipalEventKind::RetireKey, PrincipalEventKind::RevokeKey] {
        let pin = operator_record_with(&state, &key, &[later]);
        rebuild_store(&mut state, Vec::new(), Vec::new(), vec![pin]);
        assert_eq!(
            judged_operator_at_every_point(&state, &key_id(&key)),
            [false; 4],
            "{later:?}"
        );
    }
    // The configured operator key itself is unchanged by its record.
    let operator = operator_signing_key(&state);
    assert!(ryeos_app::operator_authority::is_admitted_operator_key(
        &state.config.app_root,
        &state.engine.trust_store,
        &key_id(&operator),
        lillux::time::unix_secs_now(),
    ));
}
