use ryeos_api::test_support as test_state;

use std::sync::Arc;

use ryeos_api::handlers::bundle_verify::{DESCRIPTOR, Request};
use ryeos_app::handler_context::HandlerContext;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use serde_json::{Value, json};

const CAP: &str = "ryeos.execute.service.bundle/verify";

#[test]
fn signed_command_and_service_use_the_same_dual_mode_node_endpoint() {
    let command: ryeos_runtime::CommandDef = serde_yaml::from_str(include_str!(
        "../../../../../bundles/core/.ryeos/node/commands/bundle-verify.yaml"
    ))
    .unwrap();
    let service: Value = serde_yaml::from_str(include_str!(
        "../../../../../bundles/core/.ryeos/services/bundle/verify.yaml"
    ))
    .unwrap();
    let ryeos_runtime::CommandDispatch::ExecuteRef {
        execute,
        availability,
    } = &command.dispatch
    else {
        panic!("expected ordinary service dispatch")
    };
    assert_eq!(execute, DESCRIPTOR.service_ref);
    assert_eq!(*availability, ryeos_runtime::CommandAvailability::Both);
    assert_eq!(service["availability"], "both");
    assert_eq!(service["endpoint"], DESCRIPTOR.endpoint);
    assert_eq!(service["record_thread"], false);
    assert_eq!(service["state_access"], "read_only_existing");
    assert!(service.get("local_execute").is_none());
    assert_eq!(service["required_caps"], json!([CAP]));
    assert_eq!(
        DESCRIPTOR.availability,
        ryeos_api::ServiceAvailability::Both
    );

    let contract =
        ryeos_runtime::InvocationInputContract::from_lightweight_schema_value(&service["schema"])
            .unwrap()
            .unwrap();
    let argv = ["/source", "--registry-root", "/dependency"].map(str::to_owned);
    let params = ryeos_runtime::arg_binder::bind_argv_with_command(&argv, Some(&command)).unwrap();
    let params =
        ryeos_runtime::arg_binder::normalize_params_with_contract(params, Some(&contract)).unwrap();
    let request: Request = serde_json::from_value(params).unwrap();
    assert_eq!(request.source, std::path::Path::new("/source"));
    assert_eq!(
        request.registry_root.as_deref(),
        Some(std::path::Path::new("/dependency"))
    );
}

#[tokio::test]
async fn the_handler_does_not_rejudge_a_caller_the_gate_admitted() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    let local =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let contexts = [
        // The gate admits a holder of the capability and refuses everyone
        // else before the handler runs; the handler judges no caller of its
        // own, so each admitted context reaches the request's validation.
        {
            let mut unverified = HandlerContext::anonymous();
            unverified.scopes = vec![CAP.into()];
            unverified
        },
        HandlerContext::new_with_authority(
            local.principal_id(),
            vec![CAP.into()],
            true,
            Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
            Some("site:remote".into()),
        ),
        HandlerContext::new_with_authority(
            local.principal_id(),
            vec![CAP.into()],
            true,
            Some(AuthorizedKeyPrincipalClass::RemoteNode),
            Some("site:remote".into()),
        ),
        HandlerContext::new_with_authority(
            state.identity.principal_id(),
            vec![CAP.into()],
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        ),
    ];
    for context in contexts {
        // Deliberately invalid: the source is refused by validation, not by a
        // second authority check.
        let error = ryeos_app::state::test_support::call_service(
            &ryeos_api::handlers::bundle_verify::DESCRIPTOR,
            json!({"source":"relative"}),
            context,
            state.clone(),
        )
        .await
        .unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("source must be an absolute path"), "{error}");
    }
}

#[tokio::test]
async fn a_holder_of_the_capability_reaches_strict_request_validation() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let local =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let context = HandlerContext::new_with_authority(
        local.principal_id(),
        vec![CAP.into()],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    );
    let error = ryeos_app::state::test_support::call_service(
        &ryeos_api::handlers::bundle_verify::DESCRIPTOR,
        json!({"source":"relative"}),
        context,
        Arc::new(state),
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("source must be an absolute path"));
}
