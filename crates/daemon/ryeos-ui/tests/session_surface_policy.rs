//! Which Surfaces a seat may open. The admitted operator (the configured
//! operator key, or an active operator signer) opens any Surface; any other
//! key opens none, whatever its grant holds.

use ryeos_ui::session_surface_policy::{SURFACE_NOT_IN_SESSION_POLICY, require_surface_admitted};
use ryeos_ui::test_support as test_state;

const BASE_OBSERVE: &str = "surface:ryeos/ui/base-observe";
const MEMBER_HOME: &str = "surface:ryeos/ui/member-home";

fn refusal(result: anyhow::Result<()>) -> String {
    let error = result.expect_err("refused");
    let message = format!("{error:#}");
    assert!(
        matches!(
            ryeos_app::handler_error::extract_handler_error(&error),
            Some(ryeos_app::handler_error::HandlerError::Forbidden(_))
        ),
        "a Forbidden refusal: {message}"
    );
    assert!(message.contains(SURFACE_NOT_IN_SESSION_POLICY), "{message}");
    message
}

#[test]
fn the_operator_opens_any_surface() {
    let (_tmp, _store, state) = test_state::build_test_state();
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    for surface in [MEMBER_HOME, BASE_OBSERVE] {
        require_surface_admitted(&state, &operator.principal_id(), surface)
            .expect("the operator opens any Surface");
    }
}

#[test]
fn a_key_that_is_not_the_operator_opens_nothing() {
    let (_tmp, _store, state) = test_state::build_test_state();
    // A key admitted by token, even holding every capability.
    let admitted = ryeos_api::test_support::admit_key(
        &state,
        &lillux::crypto::Ed25519SigningKey::from_seed(&[0x51; 32]),
        &["*"],
    );
    // A grant the operator issued directly.
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[0x52; 32]);
    let fp = lillux::signature::compute_fingerprint(&key.verifying_key());
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fp,
        &base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            key.public_key().raw_bytes(),
        ),
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "direct",
            &["ryeos.fetch.item.read".to_owned()],
        ),
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms {
            issued: ryeos_node_runtime::identity::Issuance::for_tests(&operator.principal_id()),
            ..ryeos_node_runtime::identity::GrantTerms::for_tests()
        },
        state.identity.signing_key(),
    )
    .unwrap();
    // And a key with no grant at all.
    let stranger = format!("fp:{}", "cd".repeat(32));
    for key in [admitted, format!("fp:{fp}"), stranger] {
        for surface in [MEMBER_HOME, BASE_OBSERVE] {
            let message = refusal(require_surface_admitted(&state, &key, surface));
            assert!(message.contains("not the node's operator"), "{message}");
        }
    }
}

#[test]
fn a_device_key_the_record_adds_opens_nothing_and_an_active_signer_opens_any() {
    let (_tmp, _store, mut state) = test_state::build_test_state();
    let signer = lillux::crypto::Ed25519SigningKey::from_seed(&[55u8; 32]);
    let retired = lillux::crypto::Ed25519SigningKey::from_seed(&[56u8; 32]);
    let signer_key = ryeos_api::test_support::add_operator_role_signer(
        &mut state,
        &signer,
        ryeos_engine::trust::SignerStatus::Active,
    );
    let retired_key = ryeos_api::test_support::add_operator_role_signer(
        &mut state,
        &retired,
        ryeos_engine::trust::SignerStatus::Retired,
    );
    let added = lillux::crypto::Ed25519SigningKey::from_seed(&[54u8; 32]);
    let device = ryeos_api::test_support::add_key_to_operator_record(&mut state, &added);

    // A device key the record adds resolves to the operator's owner but is
    // not the operator: it opens nothing, admitted or not.
    refusal(require_surface_admitted(&state, &device, BASE_OBSERVE));
    let admitted = ryeos_api::test_support::admit_key(&state, &added, &[]);
    assert_eq!(admitted, device);
    refusal(require_surface_admitted(&state, &device, MEMBER_HOME));

    // An active operator signer opens any Surface; a retired one opens none.
    require_surface_admitted(&state, &signer_key, BASE_OBSERVE)
        .expect("an active operator signer is the operator");
    refusal(require_surface_admitted(&state, &retired_key, BASE_OBSERVE));
}
