use super::*;

#[test]
fn each_kind_names_one_execute_service_capability() {
    let kinds = [
        OwnedOperation::ManagedActivation,
        OwnedOperation::ProductQualification,
        OwnedOperation::ContentQualification,
        OwnedOperation::ProductOwner,
        OwnedOperation::ProductCapture,
        OwnedOperation::GuestOwnerMaterialization,
    ];
    let mut seen = std::collections::BTreeSet::new();
    for kind in kinds {
        let capability = kind.capability();
        assert!(
            capability.starts_with("ryeos.execute.service.external-content/"),
            "{kind:?}: {capability}"
        );
        assert!(!capability.contains('*'), "{kind:?}: {capability}");
        assert!(seen.insert(capability), "{kind:?} shares {capability}");
    }
}

#[test]
fn a_context_with_no_gate_proof_for_the_capability_is_refused_typed() {
    let fingerprint = "a".repeat(64);
    let capability = "ryeos.execute.service.external-content/activate";
    let other = "ryeos.execute.service.external-content/product";
    let proof_for = |required: &str| {
        let scopes = vec![required.to_owned()];
        ryeos_runtime::authorizer::Authorizer::new()
            .check(
                &ryeos_runtime::grant_check::CallerGrant::at_gate(None, &scopes),
                &ryeos_runtime::authorizer::AuthorizationPolicy::require(required),
                &ryeos_runtime::grant_check::Target::undeclared(),
            )
            .unwrap()
    };
    let context = |proof: Option<ryeos_runtime::grant_check::Proof>| {
        let context = crate::handler_context::HandlerContext::new(
            format!("fp:{fingerprint}"),
            vec![capability.to_owned(), other.to_owned()],
            true,
        );
        match proof {
            Some(proof) => context.with_gate_proof(proof),
            None => context,
        }
    };
    assert_eq!(
        require_gate_admitted(&context(Some(proof_for(capability))), capability).unwrap(),
        fingerprint
    );
    for refused in [context(None), context(Some(proof_for(other)))] {
        let error = require_gate_admitted(&refused, capability).unwrap_err();
        let Some(crate::handler_error::HandlerError::Structured { code, status, .. }) =
            error.downcast_ref::<crate::handler_error::HandlerError>()
        else {
            panic!("a typed refusal: {error:#}");
        };
        assert_eq!((code.as_str(), *status), ("gate_proof_required", 403));
    }
}
