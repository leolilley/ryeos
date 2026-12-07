//! The daemon's known-public admission helper over a real node state: a node
//! whose registry holds an Active known-public key refuses a person with a
//! typed 403, a rehearsal node admits, and the node's status carries the trust
//! notice exactly while the key is trusted.

use std::sync::Arc;

use ryeos_app::handler_error::HandlerError;
use ryeos_engine::trust::{SignerRecord, SignerRole, SignerScope, SignerStatus, TrustStore};
use ryeos_node_runtime::known_public_admission::{
    AdmissionSubject, KNOWN_PUBLIC_ADMISSION_REFUSED_CODE, TRUST_NOTICE,
};
use ryeos_node_runtime::node_policy::NodePolicySnapshot;
use ryeos_node_runtime::node_policy::sections::known_public_trust::KnownPublicTrust;

const PERSON: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn publisher() -> lillux::crypto::SigningKey {
    lillux::crypto::SigningKey::from_bytes(&[11u8; 32])
}

fn engine_trusting(status: SignerStatus) -> Arc<ryeos_engine::engine::Engine> {
    let record = SignerRecord::new(
        &publisher().verifying_key(),
        "publisher",
        SignerRole::Publisher,
        SignerScope::publisher_default(),
        status,
    );
    Arc::new(
        ryeos_engine::engine::Engine::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
            ryeos_engine::parsers::ParserDispatcher::new(
                ryeos_engine::parsers::ParserRegistry::empty(),
                Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
            ),
            Vec::new(),
        )
        .with_trust_store(
            TrustStore::empty()
                .with_succession_chain(&[])
                .with_registry_record_for_tests(record),
        ),
    )
}

fn publisher_fp() -> String {
    ryeos_engine::trust::compute_fingerprint(&publisher().verifying_key())
}

#[test]
fn a_person_is_refused_typed_and_a_rehearsal_node_admits() {
    let _known = ryeos_engine::trust::treat_as_known_public(&publisher_fp());
    let (_tmp, _owner, mut state) =
        crate::test_support::build_test_state_with_engine(engine_trusting(SignerStatus::Active));
    state.node_policy = Arc::new(NodePolicySnapshot::from_test_records(Vec::new()));
    let refused = ryeos_app::known_public_admission::refuse_unless_admissible(
        &state,
        AdmissionSubject::Key(PERSON),
    )
    .expect_err("a person is refused while the key is trusted");
    match refused {
        HandlerError::Structured { code, status, body } => {
            assert_eq!(code, KNOWN_PUBLIC_ADMISSION_REFUSED_CODE);
            assert_eq!(status, 403);
            assert_eq!(body["code"], KNOWN_PUBLIC_ADMISSION_REFUSED_CODE);
        }
        other => panic!("not a typed refusal: {other:?}"),
    }
    assert_eq!(
        ryeos_app::known_public_admission::trust_notice(&state),
        Some(TRUST_NOTICE)
    );
    assert_eq!(state.status().unwrap().trust_notice, Some(TRUST_NOTICE));

    state.node_policy = Arc::new(NodePolicySnapshot::from_test_records(vec![Arc::new(
        KnownPublicTrust::Rehearsal,
    )]));
    ryeos_app::known_public_admission::refuse_unless_admissible(
        &state,
        AdmissionSubject::Key(PERSON),
    )
    .expect("a rehearsal node admits");
    // A rehearsal node still tells every principal.
    assert_eq!(state.status().unwrap().trust_notice, Some(TRUST_NOTICE));
}

#[test]
fn a_node_without_an_active_known_public_key_admits_and_shows_no_notice() {
    let _known = ryeos_engine::trust::treat_as_known_public(&publisher_fp());
    let (_tmp, _owner, mut state) =
        crate::test_support::build_test_state_with_engine(engine_trusting(SignerStatus::Retired));
    state.node_policy = Arc::new(NodePolicySnapshot::from_test_records(Vec::new()));
    ryeos_app::known_public_admission::refuse_unless_admissible(
        &state,
        AdmissionSubject::Key(PERSON),
    )
    .expect("a retired known-public key does not count");
    assert_eq!(
        ryeos_app::known_public_admission::trust_notice(&state),
        None
    );
    assert_eq!(state.status().unwrap().trust_notice, None);
}
