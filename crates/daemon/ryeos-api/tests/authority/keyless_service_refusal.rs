//! A request that carries no key, sent to a service the shipped no-key role
//! does not hold, is asked to authenticate before anything runs: the route
//! answers unauthorized and the service's handler is never reached. The
//! handlers of these services no longer ask what kind of caller they have,
//! so this is the fact that keeps a keyless caller out of them.

use std::sync::Arc;

use axum::http::{HeaderMap, Method};
use ryeos_api::routes::invocation::{
    CompiledRouteInvocation, RouteInvocationContext, RoutePrincipal,
};
use ryeos_api::routes::invokers::service_invocation::CompiledServiceInvocation;
use ryeos_api::routes::webhook_dedupe::WebhookDedupeStore;
use ryeos_api::test_support as test_state;
use serde_json::json;

async fn keyless_call(
    state: ryeos_app::state::AppState,
    service: &str,
    endpoint: &str,
) -> Result<(), String> {
    let invoker = CompiledServiceInvocation {
        service_ref: format!("service:{service}"),
        subject_kind: "service".to_string(),
        endpoint: endpoint.to_string(),
    };
    let principal = RoutePrincipal::anonymous("route:keyless".to_owned(), "none");
    invoker
        .invoke(RouteInvocationContext {
            route_id: service.into(),
            method: Method::POST,
            uri: format!("/{service}").parse().unwrap(),
            captures: Default::default(),
            headers: HeaderMap::new(),
            body_raw: Vec::new(),
            input: json!({}),
            principal: Some(principal),
            workspace_lifeline: None,
            launch_timings: None,
            state,
            publication: None,
            webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
            arrival: Default::default(),
        })
        .await
        .map(|_| ())
        .map_err(|error| format!("{error:?}"))
}

#[tokio::test]
async fn a_keyless_request_to_a_service_whose_handler_asks_no_caller_kind_is_unauthorized() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) = test_state::build_test_state_with_bundles();
    for (service, endpoint) in [
        ("external-content/activation", "external-content.activation"),
        (
            "external-execution/settle-unknown-allocation",
            "external-execution.settle-unknown-allocation",
        ),
    ] {
        let refused = keyless_call(state.clone(), service, endpoint).await;
        assert_eq!(
            refused,
            Err("Unauthorized".to_owned()),
            "{service}: a keyless caller is asked to authenticate before the handler runs"
        );
    }
}
