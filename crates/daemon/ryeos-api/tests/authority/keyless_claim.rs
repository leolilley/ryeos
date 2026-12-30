//! A keyless claim through the shipped `admission/claim` route: a request
//! that carries no key reaches the claim through the node's no-key role,
//! and the claim itself decides. A minted token is admitted once; a spent,
//! an unknown and an expired token each get the same refusal. The admitted
//! answer carries exactly the claim's public fields.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use ryeos_api::api_state::ApiState;
use ryeos_api::routes::dispatcher::route_dispatcher;
use ryeos_api::routes::response_modes::ResponseModeRegistry;
use ryeos_api::routes::webhook_dedupe::WebhookDedupeStore;
use ryeos_api::test_support as test_state;
use ryeos_engine::route_raw::RawRouteSpec;
use serde_json::Value;

use super::admission::{
    PUSH_SCOPES, now_unix, signed_claim_request, write_admission_token_file,
    write_admission_token_file_with_issued_at,
};

const ROUTE_YAML: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../bundles/core/.ryeos/node/routes/admission-claim.yaml"
);

async fn post_claim(api: &ApiState, body: &impl serde::Serialize) -> (StatusCode, Value) {
    let response = route_dispatcher(
        State(api.clone()),
        Request::builder()
            .method(Method::POST)
            .uri("/admission/claim")
            .header("content-type", "application/json")
            .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                40_000,
            ))))
            .body(Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap(),
    )
    .await;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_keyless_claim_through_the_route_admits_a_minted_token_once_and_refuses_the_rest_alike() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    let raw: RawRouteSpec = serde_yaml::from_str(&lillux::signature::strip_signature_lines(
        &std::fs::read_to_string(ROUTE_YAML).unwrap(),
    ))
    .unwrap();
    assert_eq!(raw.auth, "none", "the claim is reached without a key");
    let modes = ResponseModeRegistry::with_builtins(Arc::new(state.engine.kinds.clone()));
    let table = ryeos_api::routes::build_route_table(&[raw], &modes).expect("compile the route");

    write_admission_token_file(&state, "keyless-claim-token", PUSH_SCOPES, None, 600);
    write_admission_token_file_with_issued_at(
        &state,
        "keyless-expired-token",
        PUSH_SCOPES,
        None,
        now_unix() - 1000,
        600,
    );
    // The refused claims come from another key, so each is judged on its
    // token alone, as the handler's own refusal test does.
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let other = lillux::crypto::Ed25519SigningKey::generate();
    let valid = signed_claim_request(&state, "keyless-claim-token", &claimant, PUSH_SCOPES, None);
    let claim = |token: &str| signed_claim_request(&state, token, &other, PUSH_SCOPES, None);
    let (spent, unknown, expired) = (
        claim("keyless-claim-token"),
        claim("keyless-unknown-token"),
        claim("keyless-expired-token"),
    );

    let (mut composition, _) = ryeos_executor::SelectedInvocationCompositionBarrier::bootstrap();
    composition.arm_from_app_generation(&state).unwrap();
    let publication = composition.publication(Arc::new(state.clone())).unwrap();
    let api = ApiState {
        app: publication.app().clone(),
        public_routes: Arc::new(
            ryeos_api::routes::public_limits::PublicRouteLimiter::naming_every_keyless_route(
                &table,
            ),
        ),
        route_table: Arc::new(table),
        publication: Some(publication),
        webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
    };

    let (status, body) = post_claim(&api, &valid).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // A keyless caller gets the claim's public fields and nothing else: the
    // grant's label and its granter stay with the node.
    let keys: std::collections::BTreeSet<&str> = body
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    let expected: std::collections::BTreeSet<&str> = [
        "admitted",
        "fingerprint",
        "scopes",
        "created_at",
        "principal_class",
        "origin_site_id",
        "expires_at",
    ]
    .into_iter()
    .collect();
    assert_eq!(keys, expected, "{body}");
    assert_eq!(body["admitted"], true, "{body}");

    let mut refusals = Vec::new();
    for (name, request) in [
        ("spent", &spent),
        ("unknown", &unknown),
        ("expired", &expired),
    ] {
        let (status, body) = post_claim(&api, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {body}");
        refusals.push(body);
    }
    assert_eq!(refusals[0], refusals[1], "spent and unknown differ");
    assert_eq!(refusals[0], refusals[2], "spent and expired differ");
    assert_eq!(
        composition.close(),
        ryeos_executor::SelectedRootClose::Closed
    );
}
