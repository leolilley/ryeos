//! Which Surfaces a seat may open is data: the seat key's membership class
//! names them. The admitted operator opens any Surface, a key in a class opens
//! its class's Surfaces, and any other key opens none.

use ryeos_ui::session_surface_policy::{SURFACE_NOT_IN_SESSION_POLICY, require_surface_admitted};
use ryeos_ui::test_support as test_state;

const BASE_OBSERVE: &str = "surface:ryeos/ui/base-observe";
const MEMBER_HOME: &str = "surface:ryeos/ui/member-home";

fn member_state() -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    ryeos_app::state::AppState,
) {
    let (tmp, store, mut state) = test_state::build_test_state();
    ryeos_api::test_support::set_membership_classes_with_surfaces(
        &mut state,
        &[("guest", &["ryeos.fetch.item.*"], &[MEMBER_HOME])],
    );
    (tmp, store, state)
}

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
fn a_member_opens_only_the_surfaces_its_class_names() {
    let (_tmp, _store, state) = member_state();
    let member = ryeos_api::test_support::admit_key_into_class(
        &state,
        &lillux::crypto::Ed25519SigningKey::from_seed(&[0x51; 32]),
        "guest",
        &[],
    );
    require_surface_admitted(&state, &member, MEMBER_HOME).expect("its class names member-home");
    let message = refusal(require_surface_admitted(&state, &member, BASE_OBSERVE));
    assert!(
        message.contains("guest") && message.contains("membership"),
        "{message}"
    );
}

#[test]
fn the_operator_opens_any_surface() {
    let (_tmp, _store, state) = member_state();
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    require_surface_admitted(&state, &operator.principal_id(), BASE_OBSERVE)
        .expect("the operator is not judged by membership");
}

#[test]
fn a_key_in_no_class_that_is_not_the_operator_opens_nothing() {
    let (_tmp, _store, state) = member_state();
    // A grant the operator issued directly: no class judges it, and it is not
    // the operator.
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
            key.verifying_key().as_bytes(),
        ),
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "classless",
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
    for surface in [MEMBER_HOME, BASE_OBSERVE] {
        let message = refusal(require_surface_admitted(
            &state,
            &format!("fp:{fp}"),
            surface,
        ));
        assert!(message.contains("no membership class"), "{message}");
    }
    // A key with no grant at all opens nothing either.
    refusal(require_surface_admitted(
        &state,
        &format!("fp:{}", "cd".repeat(32)),
        MEMBER_HOME,
    ));
}

#[test]
fn a_class_the_membership_section_no_longer_declares_opens_nothing() {
    let (_tmp, _store, mut state) = member_state();
    let member = ryeos_api::test_support::admit_key_into_class(
        &state,
        &lillux::crypto::Ed25519SigningKey::from_seed(&[0x53; 32]),
        "guest",
        &[],
    );
    ryeos_api::test_support::set_membership_classes_with_surfaces(
        &mut state,
        &[("other", &["ryeos.fetch.item.*"], &[MEMBER_HOME])],
    );
    refusal(require_surface_admitted(&state, &member, MEMBER_HOME));
}

#[test]
fn a_device_key_the_record_adds_opens_only_what_its_own_class_names() {
    let (_tmp, _store, mut state) = member_state();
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

    // An unnamed Surface is refused for a device key the record adds: it is
    // not the operator, and it has no class of its own.
    refusal(require_surface_admitted(&state, &device, BASE_OBSERVE));

    // Admitted into a class, the same device opens exactly that class's
    // Surfaces and no other.
    let admitted = ryeos_api::test_support::admit_key_into_class(&state, &added, "guest", &[]);
    assert_eq!(admitted, device);
    require_surface_admitted(&state, &device, MEMBER_HOME).expect("its class names member-home");
    refusal(require_surface_admitted(&state, &device, BASE_OBSERVE));

    // An active operator signer opens any Surface; a retired one opens none.
    require_surface_admitted(&state, &signer_key, BASE_OBSERVE)
        .expect("an active operator signer is the operator");
    refusal(require_surface_admitted(&state, &retired_key, BASE_OBSERVE));
}

/// The policy is judged on every dispatch, not only when the Surface was
/// opened: once the seat key no longer judges into a class (its retained
/// admission record is gone), the next call to the Surface is refused with
/// the same code.
#[tokio::test]
async fn a_dispatch_to_a_surface_the_class_no_longer_names_is_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store, state) = test_state::build_test_state_with_live_bundles();
    let (session_id, ctx, producer, _root) = test_state::live_shipped_presentation(&state).await;
    let session = ryeos_ui::state::get_ui_state(&state)
        .unwrap()
        .browser_sessions
        .get_session(&session_id)
        .unwrap();
    let observe = session
        .attachments
        .values()
        .find(|attachment| {
            attachment.compiled_binding.binding.surface.canonical_ref == BASE_OBSERVE
        })
        .expect("the shipped presentation opens base-observe")
        .coordinate();
    std::fs::remove_dir_all(state.config.app_root.join(".ryeos/node/admission/tokens"))
        .expect("remove the retained admission records");
    let refused = ryeos_app::state::test_support::call_service(
        &ryeos_ui::handlers::ui_invocations_dispatch::DESCRIPTOR,
        serde_json::json!({
            "producer": producer,
            "binding": {
                "binding_attachment_id": observe.binding_attachment_id,
                "binding_generation": observe.binding_generation,
                "binding_digest": observe.binding_digest,
                "coordinate": {
                    "kind": "source",
                    "view_ref": "view:ryeos/projects/list",
                    "channel": "default"
                },
                "payload": {"kind": "source_parameters", "params": {}}
            }
        }),
        ctx,
        std::sync::Arc::new(state),
    )
    .await;
    refusal(refused.map(|_| ()));
}
