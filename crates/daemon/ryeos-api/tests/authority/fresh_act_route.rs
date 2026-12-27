//! A service whose item requires a fresh act, called through the real
//! compiled service route (not the test helper): a verified caller whose
//! request carries no signed-request digest is refused
//! `fresh_request_required` before its capability is judged, and the same
//! caller with the digest the signed invokers record passes that step.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use axum::http::{HeaderMap, Method};
use ryeos_api::routes::invocation::{
    CompiledRouteInvocation, RouteInvocationContext, RoutePrincipal,
};
use ryeos_api::routes::invokers::service_invocation::CompiledServiceInvocation;
use ryeos_api::routes::webhook_dedupe::WebhookDedupeStore;
use serde_json::json;

fn principal(digest: Option<&str>) -> RoutePrincipal {
    let mut principal = RoutePrincipal::anonymous("route:fresh-act".to_owned(), "ryeos_signed");
    principal.scopes = vec!["*".to_owned()];
    principal.verified = true;
    principal.authorized_key_class =
        Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient);
    if let Some(digest) = digest {
        principal
            .metadata
            .insert("signed_request_digest".to_owned(), digest.to_owned());
    }
    principal
}

async fn revoke_key(state: ryeos_app::state::AppState, principal: RoutePrincipal) -> String {
    let invoker = CompiledServiceInvocation {
        service_ref: "service:identity/revoke-key".to_string(),
        subject_kind: "service".to_string(),
        endpoint: "identity.revoke-key".to_string(),
    };
    match invoker
        .invoke(RouteInvocationContext {
            route_id: "identity/revoke-key".into(),
            method: Method::POST,
            uri: "/identity/revoke-key".parse().unwrap(),
            captures: Default::default(),
            headers: HeaderMap::new(),
            body_raw: Vec::new(),
            input: json!({"fingerprint": "0".repeat(64)}),
            principal: Some(principal),
            workspace_lifeline: None,
            launch_timings: None,
            state,
            publication: None,
            webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
            arrival: Default::default(),
        })
        .await
    {
        Ok(_) => "ok".to_owned(),
        Err(error) => format!("{error:?}"),
    }
}

#[tokio::test]
async fn a_fresh_act_service_on_the_real_route_refuses_a_caller_whose_request_is_not_its_own() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) = test_state::build_test_state_with_bundles();
    let refused = revoke_key(state.clone(), principal(None)).await;
    assert!(
        refused.contains(ryeos_app::service_registry::FRESH_REQUEST_REQUIRED),
        "a verified caller with no signed request of its own is refused the fresh act: {refused}"
    );
    let signed = revoke_key(state, principal(Some(&"a".repeat(64)))).await;
    assert!(
        !signed.contains(ryeos_app::service_registry::FRESH_REQUEST_REQUIRED),
        "the caller whose own signed request this is passes the fresh step: {signed}"
    );
}
