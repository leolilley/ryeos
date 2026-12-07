//! Who may receive the node's own secrets: the configured operator key, or a
//! key this node's signer registry holds as an active `Operator`-role signer.
//! A retired or revoked signer is refused, and so is a key that reaches the
//! operator's principal only by a key link or a pinned record without its own
//! signer entry: a link carries ownership, not authority. A refused key gets
//! `principal_vault_unavailable` from every delivery path, never a value.

use ryeos_api::test_support as test_state;
use ryeos_app::operator_authority::may_receive_node_secrets;
use ryeos_app::route_handler_principal::RouteHandlerPrincipal;
use ryeos_app::state::AppState;
use ryeos_app::vault::{NodeSecretRecipients, RecipientLineage, SecretRecipient};
use ryeos_engine::trust::{
    PrincipalEventKind, PrincipalPinEntry, SignerRecord, SignerRole, SignerScope, SignerSpace,
    SignerStatus, TrustStore,
};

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

fn signer_record(
    key: &lillux::crypto::SigningKey,
    role: SignerRole,
    status: SignerStatus,
) -> SignerRecord {
    let mut record = SignerRecord::new(
        &key.verifying_key(),
        "node-secret-test-key",
        role,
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

fn judged(state: &AppState, key: &str) -> bool {
    may_receive_node_secrets(&state.config.app_root, &state.engine.trust_store, key)
}

#[test]
fn the_configured_operator_key_and_an_active_operator_signer_receive_node_secrets() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let operator = operator_signing_key(&state);
    assert!(
        judged(&state, &key_id(&operator)),
        "the configured operator"
    );

    let signer = lillux::crypto::SigningKey::from_bytes(&[51u8; 32]);
    rebuild_store(
        &mut state,
        vec![signer_record(
            &signer,
            SignerRole::Operator,
            SignerStatus::Active,
        )],
        Vec::new(),
        Vec::new(),
    );
    assert!(
        judged(&state, &key_id(&signer)),
        "an active operator signer"
    );
}

#[test]
fn a_retired_or_revoked_operator_signer_and_a_non_operator_signer_are_refused() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let signer = lillux::crypto::SigningKey::from_bytes(&[52u8; 32]);
    for (role, status) in [
        (SignerRole::Operator, SignerStatus::Retired),
        (SignerRole::Operator, SignerStatus::Revoked),
        (SignerRole::Publisher, SignerStatus::Active),
    ] {
        rebuild_store(
            &mut state,
            vec![signer_record(&signer, role, status)],
            Vec::new(),
            Vec::new(),
        );
        assert!(!judged(&state, &key_id(&signer)), "{role:?} {status:?}");
    }
    assert!(
        !judged(&state, &format!("fp:{}", "b".repeat(64))),
        "a key the node does not know"
    );
}

#[test]
fn a_key_linked_or_pinned_into_the_operators_principal_is_refused_node_secrets() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let operator = operator_signing_key(&state);

    // A live key link into the operator's owner: ownership, not authority.
    let linked = lillux::crypto::SigningKey::from_bytes(&[53u8; 32]);
    rebuild_store(&mut state, Vec::new(), Vec::new(), Vec::new());
    let owner_principal = state
        .engine
        .trust_store
        .owner_for(&key_id(&operator))
        .unwrap()
        .principal;
    let owner = owner_principal.to_string();
    let link = ryeos_engine::trust::pin_link_for_tests(
        &state.config.app_root,
        state.identity.signing_key(),
        &operator,
        &linked,
        &owner,
        3_600,
    )
    .unwrap();
    rebuild_store(&mut state, Vec::new(), vec![link], Vec::new());
    assert_eq!(
        state
            .engine
            .trust_store
            .owner_for(&key_id(&linked))
            .unwrap()
            .principal,
        owner_principal,
        "the linked key resolves to the operator's owner"
    );
    assert!(!judged(&state, &key_id(&linked)), "a linked key");

    // A key the operator's pinned record holds active, with no signer entry.
    let pinned = lillux::crypto::SigningKey::from_bytes(&[54u8; 32]);
    let record = ryeos_engine::trust::principal_record_for_tests(
        &operator,
        &[(PrincipalEventKind::AddKey, &operator, &pinned)],
    )
    .verify()
    .unwrap();
    let pin = PrincipalPinEntry {
        principal: record.principal().clone(),
        pin_id: "pin".to_owned(),
        record,
    };
    rebuild_store(&mut state, Vec::new(), Vec::new(), vec![pin]);
    assert!(!judged(&state, &key_id(&pinned)), "a pinned-record key");
    assert!(
        judged(&state, &key_id(&operator)),
        "the operator is unchanged"
    );
}

fn delivery_judged(state: &AppState, principal: &str, lineage: RecipientLineage) -> bool {
    <AppState as NodeSecretRecipients>::may_receive_node_secrets(
        state,
        SecretRecipient { principal, lineage },
    )
}

#[test]
fn a_registered_handler_route_receives_node_secrets_only_in_its_own_root_dispatch() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let route = RouteHandlerPrincipal::for_installed_route("mail", "mail.track");
    let principal = route.principal_id();

    // Unregistered: no route receives anything by its name alone.
    assert!(!delivery_judged(
        &state,
        &principal,
        RecipientLineage::RootExecution
    ));

    state.route_handlers.replace(vec![route]).unwrap();
    assert!(delivery_judged(
        &state,
        &principal,
        RecipientLineage::RootExecution
    ));
    // A thread launched under the route's principal is refused.
    assert!(!delivery_judged(
        &state,
        &principal,
        RecipientLineage::Child
    ));
    // Another route of the same bundle, or the same route id under another
    // bundle, does not match.
    assert!(!delivery_judged(
        &state,
        "route-handler:mail:mail.other",
        RecipientLineage::RootExecution
    ));
    assert!(!delivery_judged(
        &state,
        "route-handler:other:mail.track",
        RecipientLineage::RootExecution
    ));

    // Once the route is gone from the table, delivery refuses at once.
    state.route_handlers.replace(Vec::new()).unwrap();
    assert!(!delivery_judged(
        &state,
        &principal,
        RecipientLineage::RootExecution
    ));
}

#[test]
fn a_registered_routes_principal_named_outside_its_own_dispatch_is_refused() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let route = RouteHandlerPrincipal::for_installed_route("mail", "mail.track");
    let principal = route.principal_id();
    state.route_handlers.replace(vec![route]).unwrap();
    assert!(delivery_judged(
        &state,
        &principal,
        RecipientLineage::RootExecution
    ));
    // A service answering a caller whose principal string is the route's id
    // (a callback, a validation, a session) is not the route's own dispatch.
    assert!(!delivery_judged(
        &state,
        &principal,
        RecipientLineage::ServiceCall
    ));
    assert!(!delivery_judged(
        &state,
        &principal,
        RecipientLineage::Child
    ));
    let refused = ryeos_app::vault::read_node_secret_for(
        &state.secret_sources(),
        SecretRecipient {
            principal: &principal,
            lineage: RecipientLineage::ServiceCall,
        },
        "OPENAI_API_KEY",
    )
    .unwrap_err();
    assert!(
        refused
            .to_string()
            .starts_with(ryeos_app::vault::PRINCIPAL_VAULT_UNAVAILABLE),
        "{refused}"
    );
}

#[test]
fn a_member_key_is_refused_whatever_its_lineage() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let member = format!("fp:{}", "d".repeat(64));
    for lineage in [RecipientLineage::RootExecution, RecipientLineage::Child] {
        assert!(!delivery_judged(&state, &member, lineage), "{lineage:?}");
    }
}
