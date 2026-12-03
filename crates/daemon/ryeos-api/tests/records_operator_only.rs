//! records/get, records/list and records/kinds judge a caller by its key
//! first: only the node's operator key or an active Operator-role signer is
//! answered. Every other key, whatever scopes it holds and whatever kind or
//! record it names, gets one typed refusal, the same bytes every time, so it
//! learns nothing about which kinds or records exist. A browser seat's
//! compiled binding call to records/get or records/kinds is the one exception:
//! it is narrowed by the seat read policy instead. records/list has no seat
//! path.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use ryeos_api::registry::build_service_registry;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::{HandlerError, extract_handler_error};
use ryeos_app::operator_authority::OPERATOR_KEY_OR_SIGNER_REQUIRED;
use ryeos_app::state::AppState;
use ryeos_engine::trust::{
    SignerRecord, SignerRole, SignerScope, SignerSpace, SignerStatus, TrustStore,
};
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use serde_json::{Value, json};

const SCOPES: [&str; 3] = [
    "ryeos.execute.service.records/get",
    "ryeos.execute.service.records/list",
    "ryeos.execute.service.records/kinds",
];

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
) {
    let mut records: Vec<SignerRecord> = state.engine.trust_store.records().cloned().collect();
    records.extend(extra);
    let store = TrustStore::from_registry(*state.identity.verifying_key(), records)
        .unwrap()
        .with_succession_chain(&[])
        .with_key_links(links)
        .with_principal_records(Vec::new());
    std::sync::Arc::make_mut(&mut state.engine).trust_store = store;
}

fn operator_signer(key: &lillux::crypto::SigningKey, status: SignerStatus) -> SignerRecord {
    let mut record = SignerRecord::new(
        &key.verifying_key(),
        "records-operator-test-key",
        SignerRole::Operator,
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

fn caller(key: &str, class: AuthorizedKeyPrincipalClass, origin: Option<String>) -> HandlerContext {
    HandlerContext::new_with_authority(
        key.to_owned(),
        SCOPES.iter().map(|scope| (*scope).to_owned()).collect(),
        true,
        Some(class),
        origin,
    )
}

async fn call(
    state: &Arc<AppState>,
    endpoint: &str,
    ctx: HandlerContext,
    params: Value,
) -> Result<Value, HandlerError> {
    let registry = build_service_registry();
    let handler = registry
        .get(endpoint)
        .unwrap_or_else(|| panic!("{endpoint} registered"));
    handler(params, ctx, Arc::clone(state))
        .await
        .map_err(|error| extract_handler_error(&error).unwrap_or_else(|| panic!("{error:#}")))
}

/// Every records call, naming kinds and records that exist and that do not.
fn calls() -> Vec<(&'static str, Value)> {
    vec![
        ("records.kinds", json!({})),
        ("records.list", json!({"record_kind": "capability_report"})),
        (
            "records.list",
            json!({"record_kind": "no_such_kind_anywhere"}),
        ),
        ("records.get", json!({"record_kind": "capability_report"})),
        (
            "records.get",
            json!({"record_kind": "no_such_kind_anywhere", "key": "no-such-record"}),
        ),
    ]
}

fn refusal_bytes(error: &HandlerError) -> String {
    match error {
        HandlerError::Structured { code, status, body } => {
            assert_eq!(code, OPERATOR_KEY_OR_SIGNER_REQUIRED, "{body}");
            assert_eq!(*status, 403, "{body}");
            format!("{status} {body}")
        }
        other => panic!("expected the typed operator refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn every_records_call_by_a_key_that_is_not_the_operator_gets_one_identical_refusal() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let operator = operator_signing_key(&state);

    // A key linked into the operator's owner: ownership, not authority.
    let linked = lillux::crypto::SigningKey::from_bytes(&[61u8; 32]);
    let retired = lillux::crypto::SigningKey::from_bytes(&[62u8; 32]);
    rebuild_store(&mut state, Vec::new(), Vec::new());
    let owner = state
        .engine
        .trust_store
        .owner_for(&key_id(&operator))
        .unwrap()
        .principal
        .to_string();
    let link = ryeos_engine::trust::pin_link_for_tests(
        &state.config.app_root,
        state.identity.signing_key(),
        &operator,
        &linked,
        &owner,
        3_600,
    )
    .unwrap();
    rebuild_store(
        &mut state,
        vec![operator_signer(&retired, SignerStatus::Retired)],
        vec![link],
    );
    let state = Arc::new(state);

    let member = format!("fp:{}", "b".repeat(64));
    let callers = [
        (
            "a member key",
            caller(&member, AuthorizedKeyPrincipalClass::LocalClient, None),
        ),
        (
            "a key linked into the operator's owner",
            caller(
                &key_id(&linked),
                AuthorizedKeyPrincipalClass::LocalClient,
                None,
            ),
        ),
        (
            "the linked key forwarded as a remote principal",
            caller(
                &key_id(&linked),
                AuthorizedKeyPrincipalClass::RemotePrincipal,
                Some(format!("site:{}", "c".repeat(64))),
            ),
        ),
        (
            "a retired operator signer",
            caller(
                &key_id(&retired),
                AuthorizedKeyPrincipalClass::LocalClient,
                None,
            ),
        ),
        (
            "a remote node",
            caller(&member, AuthorizedKeyPrincipalClass::RemoteNode, None),
        ),
    ];

    let mut answers = Vec::new();
    for (who, ctx) in &callers {
        for (endpoint, params) in calls() {
            let error = call(&state, endpoint, ctx.clone(), params.clone())
                .await
                .expect_err(&format!("{who} must be refused {endpoint} {params}"));
            answers.push((format!("{who}: {endpoint} {params}"), refusal_bytes(&error)));
        }
    }
    let first = answers[0].1.clone();
    for (label, bytes) in &answers {
        assert_eq!(bytes, &first, "{label} answered differently");
    }
    assert!(!first.contains("capability_report"), "{first}");
    assert!(!first.contains("no_such_kind"), "{first}");
}

#[tokio::test]
async fn the_operator_key_and_an_active_operator_signer_pass_the_records_check() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let operator = operator_signing_key(&state);
    let signer = lillux::crypto::SigningKey::from_bytes(&[63u8; 32]);
    rebuild_store(
        &mut state,
        vec![operator_signer(&signer, SignerStatus::Active)],
        Vec::new(),
    );
    let state = Arc::new(state);
    for key in [key_id(&operator), key_id(&signer)] {
        for (endpoint, params) in calls() {
            let ctx = caller(&key, AuthorizedKeyPrincipalClass::LocalClient, None);
            if let Err(HandlerError::Structured { code, .. }) =
                call(&state, endpoint, ctx, params.clone()).await
            {
                assert_ne!(
                    code, OPERATOR_KEY_OR_SIGNER_REQUIRED,
                    "{key} was refused {endpoint} {params}"
                );
            }
        }
    }
}

fn seat_reader(key: &str) -> ryeos_app::seat_authority::ThreadReader {
    ryeos_app::seat_authority::ThreadReader::for_sealed_seat(
        key,
        false,
        &ryeos_state::project_identity::LogicalProject::Absent(
            ryeos_state::project_identity::LogicalProjectAbsence::NotStated,
        ),
        false,
    )
}

#[tokio::test]
async fn a_seats_compiled_binding_call_passes_to_the_seat_policy_for_get_and_kinds_only() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    let member = format!("fp:{}", "b".repeat(64));
    let seat = || {
        caller(&member, AuthorizedKeyPrincipalClass::LocalClient, None)
            .with_seat_reader(seat_reader(&member))
    };
    for (endpoint, params) in calls() {
        let result = call(&state, endpoint, seat(), params.clone()).await;
        if endpoint == "records.list" {
            refusal_bytes(&result.expect_err(&format!("a seat must be refused {params}")));
        } else if let Err(HandlerError::Structured { code, .. }) = result {
            assert_ne!(
                code, OPERATOR_KEY_OR_SIGNER_REQUIRED,
                "a seat was refused {endpoint} {params} by the key check"
            );
        }
    }
}

#[tokio::test]
async fn a_caller_with_no_verified_key_that_is_not_a_seat_is_refused_alike() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap()
            .principal_id();
    let unverified = [
        // Claims the operator's key without a verified signature.
        HandlerContext::new_with_authority(
            operator,
            SCOPES.iter().map(|scope| (*scope).to_owned()).collect(),
            false,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        ),
        // A raw browser session principal, with no compiled binding.
        HandlerContext::new_with_authority(
            "session:raw-browser-session".to_owned(),
            SCOPES.iter().map(|scope| (*scope).to_owned()).collect(),
            false,
            None,
            None,
        ),
    ];
    let reference = refusal_bytes(
        &call(
            &state,
            "records.kinds",
            caller(
                &format!("fp:{}", "b".repeat(64)),
                AuthorizedKeyPrincipalClass::LocalClient,
                None,
            ),
            json!({}),
        )
        .await
        .expect_err("a member key is refused"),
    );
    for ctx in unverified {
        for (endpoint, params) in calls() {
            let error = call(&state, endpoint, ctx.clone(), params.clone())
                .await
                .expect_err(&format!("{} must be refused {endpoint}", ctx.fingerprint));
            assert_eq!(
                refusal_bytes(&error),
                reference,
                "{} {endpoint} {params}",
                ctx.fingerprint
            );
        }
    }
}
