use ryeos_api::test_support as test_state;

use std::sync::Arc;

use ryeos_api::handlers::external_content_activate::{Request, handle};
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::managed_external_content_operation::AcquisitionMode;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;

const ACTIVATE: &str = "ryeos.execute.service.external-content/activate";

/// The proof the service gate gives a call it admitted for `required`.
fn gate_proof(required: &str) -> ryeos_runtime::grant_check::Proof {
    let scopes = vec![required.to_owned()];
    ryeos_runtime::authorizer::Authorizer::new()
        .check(
            &ryeos_runtime::grant_check::CallerGrant::at_gate(None, &scopes),
            &ryeos_runtime::authorizer::AuthorizationPolicy::require(required),
            &ryeos_runtime::grant_check::Target::undeclared(),
        )
        .unwrap()
}

fn context(
    owner: String,
    class: AuthorizedKeyPrincipalClass,
    origin_site_id: Option<String>,
    proof: Option<ryeos_runtime::grant_check::Proof>,
) -> HandlerContext {
    let context = HandlerContext::new_with_authority(
        owner,
        vec![ACTIVATE.to_owned()],
        true,
        Some(class),
        origin_site_id,
    );
    match proof {
        Some(proof) => context.with_gate_proof(proof),
        None => context,
    }
}

fn missing_activation() -> Request {
    Request {
        activation_ref: "config:fixture/missing-activation".to_owned(),
        mode: AcquisitionMode::Offline,
        offline_archive_root: None,
    }
}

/// A call the gate admitted for activation reaches the activation itself,
/// whoever's key it is: no operator test stands in front of it. The missing
/// recipe stops it there.
#[tokio::test]
async fn managed_activation_with_the_gate_proof_reaches_the_activation() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    for (owner, class, origin) in [
        (
            format!("fp:{}", "a".repeat(64)),
            AuthorizedKeyPrincipalClass::RemotePrincipal,
            Some(format!("site:{}", "b".repeat(64))),
        ),
        (
            format!("fp:{}", "c".repeat(64)),
            AuthorizedKeyPrincipalClass::LocalClient,
            None,
        ),
    ] {
        let error = handle(
            missing_activation(),
            context(owner, class, origin, Some(gate_proof(ACTIVATE))),
            Arc::clone(&state),
        )
        .await
        .expect_err("the empty test registry must reject the missing recipe");
        let detail = format!("{error:#}");
        assert!(
            !detail.contains("gate_proof_required")
                && !detail.contains("operator_key_required")
                && !detail.contains("operator_class_required"),
            "{detail}"
        );
    }
}

/// A call with no gate proof, or with the proof of another service, is
/// refused before the activation is read.
#[tokio::test]
async fn managed_activation_needs_the_gate_proof_for_activation() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    for proof in [
        None,
        Some(gate_proof("ryeos.execute.service.external-content/product")),
    ] {
        let error = handle(
            missing_activation(),
            context(
                format!("fp:{}", "a".repeat(64)),
                AuthorizedKeyPrincipalClass::LocalClient,
                None,
                proof,
            ),
            Arc::clone(&state),
        )
        .await
        .expect_err("no gate proof for activation");
        assert!(
            format!("{error:#}").contains("gate_proof_required"),
            "{error:#}"
        );
    }
}
