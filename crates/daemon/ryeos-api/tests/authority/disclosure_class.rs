//! The class that shapes a service's answer is the class the node admits the
//! key as: an admitted operator is the operator and every other key is not.

use ryeos_api::test_support as test_state;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::operator_authority::{disclosure_class_for, require_admitted_operator};
use ryeos_node_runtime::disclosure::DisclosureClass;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;

fn remote(class: AuthorizedKeyPrincipalClass, origin: Option<&str>) -> HandlerContext {
    HandlerContext::new_with_authority(
        format!("fp:{}", "a".repeat(64)),
        vec![],
        true,
        Some(class),
        origin.map(str::to_owned),
    )
}

#[test]
fn the_class_is_operator_exactly_when_the_node_admits_the_key_as_operator() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let local =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let configured = HandlerContext::new_with_authority(
        local.principal_id(),
        vec![],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    );
    let forwarded_operator = HandlerContext::new_with_authority(
        local.principal_id(),
        vec![],
        true,
        Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some("site:source".to_owned()),
    );
    let other_local = HandlerContext::new_with_authority(
        format!("fp:{}", "b".repeat(64)),
        vec![],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    );
    let cases: Vec<(&str, HandlerContext, DisclosureClass)> = vec![
        (
            "configured local operator",
            configured,
            DisclosureClass::Operator,
        ),
        (
            "the operator's own key forwarded from another of its nodes",
            forwarded_operator,
            DisclosureClass::Operator,
        ),
        (
            "another key forwarded with origin proof, not an operator key",
            remote(
                AuthorizedKeyPrincipalClass::RemotePrincipal,
                Some("site:source"),
            ),
            DisclosureClass::Principal,
        ),
        (
            "remote principal without origin proof",
            remote(AuthorizedKeyPrincipalClass::RemotePrincipal, None),
            DisclosureClass::Principal,
        ),
        (
            "remote node",
            remote(AuthorizedKeyPrincipalClass::RemoteNode, Some("site:source")),
            DisclosureClass::Principal,
        ),
        ("another local key", other_local, DisclosureClass::Principal),
        (
            "no verified key",
            HandlerContext::anonymous(),
            DisclosureClass::Public,
        ),
    ];
    for (label, context, expected) in cases {
        assert_eq!(disclosure_class_for(&state, &context), expected, "{label}");
        if expected == DisclosureClass::Operator {
            assert!(
                require_admitted_operator(&state, &context).is_ok(),
                "{label}"
            );
        } else if expected == DisclosureClass::Principal {
            assert!(
                require_admitted_operator(&state, &context).is_err(),
                "{label}"
            );
        }
    }
}

/// A remote principal whose key is not an operator key is refused
/// with a typed code, so no operator-only act can be reached through it.
#[test]
fn a_remote_principal_that_is_not_an_operator_key_is_refused_with_a_typed_code() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let stranger = remote(
        AuthorizedKeyPrincipalClass::RemotePrincipal,
        Some("site:source"),
    );
    let error = require_admitted_operator(&state, &stranger)
        .expect_err("a key that is not an operator key is not an operator");
    assert!(
        format!("{error:#}").contains("operator_key_required")
            || ryeos_app::handler_error::extract_handler_error(&error).is_some(),
        "{error:#}"
    );
    assert_eq!(
        disclosure_class_for(&state, &stranger),
        DisclosureClass::Principal
    );
}

/// A key the operator's principal record adds, forwarded as a remote principal
/// is a principal under both judges; an active operator signer is the operator
/// under both; a retired one is a principal under both.
#[test]
fn the_two_disclosure_judges_agree_on_record_signer_and_retired_keys() {
    use ryeos_app::operator_authority::disclosure_class_for_key;
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let signer = lillux::crypto::Ed25519SigningKey::from_seed(&[61u8; 32]);
    let retired = lillux::crypto::Ed25519SigningKey::from_seed(&[62u8; 32]);
    let signer_id = test_state::add_operator_role_signer(
        &mut state,
        &signer,
        ryeos_engine::trust::SignerStatus::Active,
    );
    let retired_id = test_state::add_operator_role_signer(
        &mut state,
        &retired,
        ryeos_engine::trust::SignerStatus::Retired,
    );
    let added = lillux::crypto::Ed25519SigningKey::from_seed(&[63u8; 32]);
    let added_id = test_state::add_key_to_operator_record(&mut state, &added);
    let operator_id =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap()
            .principal_id();
    for (label, key, expected) in [
        (
            "the operator's own key",
            operator_id,
            DisclosureClass::Operator,
        ),
        (
            "an active operator signer",
            signer_id,
            DisclosureClass::Operator,
        ),
        (
            "a retired operator signer",
            retired_id,
            DisclosureClass::Principal,
        ),
        (
            "a key the record adds",
            added_id,
            DisclosureClass::Principal,
        ),
    ] {
        let forwarded = HandlerContext::new_with_authority(
            key.clone(),
            vec![],
            true,
            Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
            Some("site:source".to_owned()),
        );
        assert_eq!(
            disclosure_class_for(&state, &forwarded),
            expected,
            "{label}"
        );
        assert_eq!(disclosure_class_for_key(&state, &key), expected, "{label}");
    }
}
