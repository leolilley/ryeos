//! The route dispatcher resolves the request's source address after
//! authentication, from the socket peer and the node's client-address policy,
//! and hands it to the service handler through its `HandlerContext`.

use ryeos_api::test_support as test_state;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{Method, Request};
use ryeos_api::api_state::ApiState;
use ryeos_api::routes::dispatcher::route_dispatcher;
use ryeos_api::routes::response_modes::ResponseModeRegistry;
use ryeos_api::routes::webhook_dedupe::WebhookDedupeStore;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::service_registry::ServiceRegistry;
use ryeos_app::state::AppState;
use ryeos_engine::route_raw::{
    RawLimits, RawRequest, RawRequestBody, RawResponseSpec, RawRouteSpec,
};
use ryeos_node_runtime::node_policy::sections::client_address::{
    ClientAddressHeader, ClientAddressPolicy, SourceAddress,
};
use ryeos_node_runtime::node_policy::sections::public_routes::{
    PublicRouteLimits, PublicRoutesPolicy,
};
use serde_json::{Value, json};

/// What the last handler invocation saw: outer `None` means the handler did
/// not run, inner is the context's `source_address`.
static OBSERVED: Mutex<Option<Option<SourceAddress>>> = Mutex::new(None);

fn recording_handler(
    _params: Value,
    context: HandlerContext,
    _proof: ryeos_runtime::grant_check::Proof,
    _state: Arc<AppState>,
) -> Pin<Box<dyn Future<Output = Result<Value>> + Send>> {
    *OBSERVED.lock().unwrap() = Some(context.source_address);
    Box::pin(async { Ok(json!({"ok": true})) })
}

/// Dispatch one request through a route backed by the recording handler and
/// return the source address the handler saw.
async fn observed_source_address(
    policy: ClientAddressPolicy,
    peer: Option<SocketAddr>,
    forwarded_for: Option<&str>,
) -> Option<SourceAddress> {
    let (status, body, observed) = dispatch_probe(policy, peer, forwarded_for).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    observed.expect("the route handler ran")
}

/// Dispatch one request through the probe route: the status, the body, and
/// the source address the handler saw (`None` when the handler did not run).
async fn dispatch_probe(
    policy: ClientAddressPolicy,
    peer: Option<SocketAddr>,
    forwarded_for: Option<&str>,
) -> (axum::http::StatusCode, Value, Option<Option<SourceAddress>>) {
    let (_owners, api_state) = probe_api_state(policy, None);
    send_probe(&api_state, peer, forwarded_for).await
}

/// The probe route's API state. With `limits` the keyless limiter is built
/// from that policy, so its buckets persist across `send_probe` calls.
fn probe_api_state(
    policy: ClientAddressPolicy,
    limits: Option<PublicRoutesPolicy>,
) -> (impl Sized, ApiState) {
    let (_tmp, _state_owner, mut state) = test_state::build_test_state_with_bundles();
    let mut services = ServiceRegistry::new();
    // A ruled keyless service, so the keyless probe route discloses its
    // answer rather than hiding it.
    services.register_raw("admission.claim", recording_handler);
    state.services = Arc::new(services);
    state.node_policy = Arc::new(
        (*state.node_policy)
            .clone()
            .with_test_record(Arc::new(policy)),
    );

    let raw = RawRouteSpec {
        id: "probe/source-address".to_string(),
        path: "/probe".to_string(),
        methods: ["GET".to_string()].into_iter().collect(),
        auth: "none".to_string(),
        auth_config: None,
        limits: RawLimits::default(),
        response: RawResponseSpec {
            mode: "json".to_string(),
            source: Some("service:admission/claim".to_string()),
            source_config: Value::Null,
            status: None,
            content_type: None,
            body_b64: None,
            frame_policy: false,
        },
        execute: None,
        request: RawRequest {
            body: RawRequestBody::None,
        },
        source_file: "/test/probe-source-address.yaml".into(),
        required_caps: Vec::new(),
        authority: None,
    };
    let modes = ResponseModeRegistry::with_builtins(Arc::new(state.engine.kinds.clone()));
    let table = ryeos_api::routes::build_route_table(&[raw], &modes).expect("compile probe route");
    let (mut composition, _) = ryeos_executor::SelectedInvocationCompositionBarrier::bootstrap();
    composition.arm_from_app_generation(&state).unwrap();
    let publication = composition.publication(Arc::new(state.clone())).unwrap();
    let public_routes = Arc::new(match limits {
        Some(limits) => ryeos_api::routes::public_limits::PublicRouteLimiter::build(
            std::path::Path::new("/nonexistent"),
            &limits,
            0,
        ),
        None => {
            ryeos_api::routes::public_limits::PublicRouteLimiter::naming_every_keyless_route(&table)
        }
    });
    let api_state = ApiState {
        app: publication.app().clone(),
        route_table: Arc::new(table),
        publication: Some(publication),
        webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
        public_routes,
    };
    // The state owner closes the store, so it drops before the directory.
    ((_state_owner, _tmp), api_state)
}

/// One request to the probe route through `api_state`.
async fn send_probe(
    api_state: &ApiState,
    peer: Option<SocketAddr>,
    forwarded_for: Option<&str>,
) -> (axum::http::StatusCode, Value, Option<Option<SourceAddress>>) {
    let mut builder = Request::builder().method(Method::GET).uri("/probe");
    if let Some(value) = forwarded_for {
        builder = builder.header("x-forwarded-for", value);
    }
    let mut request = builder.body(Body::empty()).unwrap();
    if let Some(peer) = peer {
        request.extensions_mut().insert(ConnectInfo(peer));
    }

    *OBSERVED.lock().unwrap() = None;
    let response = route_dispatcher(State(api_state.clone()), request).await;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("response body");
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body, OBSERVED.lock().unwrap().take())
}

fn policy(trusted: &[&str]) -> ClientAddressPolicy {
    ClientAddressPolicy {
        schema: 1,
        trusted_proxies: trusted.iter().map(|cidr| (*cidr).to_string()).collect(),
        header: ClientAddressHeader::XForwardedFor,
    }
}

// One test function: the observation slot is process-global, so the cases
// run strictly in sequence, the limit cases after the resolution ones.
#[tokio::test(flavor = "multi_thread")]
async fn dispatcher_resolves_the_source_address_from_peer_and_policy() {
    ryeos_engine::skip_without_live_bundles!();
    // An untrusted peer cannot choose its address with a forged header.
    let peer: SocketAddr = "192.0.2.50:4433".parse().unwrap();
    assert_eq!(
        observed_source_address(policy(&[]), Some(peer), Some("203.0.113.7")).await,
        Some(SourceAddress::Network("192.0.2.50".parse().unwrap())),
        "an untrusted peer's forwarding header must be ignored"
    );

    // A trusted proxy's header names the client: the right-most address that
    // is not itself a trusted proxy.
    let proxy: SocketAddr = "10.1.2.3:4433".parse().unwrap();
    assert_eq!(
        observed_source_address(
            policy(&["10.0.0.0/8"]),
            Some(proxy),
            Some("198.51.100.9, 10.1.2.3"),
        )
        .await,
        Some(SourceAddress::Network("198.51.100.9".parse().unwrap())),
    );

    // A keyless request with no socket peer has no resolvable source: it is
    // refused, never counted against a shared bucket or let through free.
    let (status, body, observed) = dispatch_probe(policy(&[]), None, Some("203.0.113.7")).await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "client_address_unresolved", "{body}");
    assert!(observed.is_none(), "the handler ran without a source");

    // A trusted proxy that sends no usable forwarding header is refused,
    // and the handler never runs: the proxy's own address is never the
    // client's.
    for header in [None, Some("garbage"), Some("10.9.9.9, 10.1.2.3")] {
        let (status, body, observed) =
            dispatch_probe(policy(&["10.0.0.0/8"]), Some(proxy), header).await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "{header:?}: {body}"
        );
        assert_eq!(
            body["code"], "client_address_unresolved",
            "{header:?}: {body}"
        );
        assert!(observed.is_none(), "{header:?}: the handler ran");
    }
    clients_behind_a_trusted_proxy_are_limited_by_their_own_address().await;
    a_flood_of_addresses_stays_bounded_and_a_limited_address_stays_limited().await;
}

fn limits(capacity: u32, tracked_max: u32) -> PublicRoutesPolicy {
    let mut limits = PublicRoutesPolicy::as_shipped();
    limits.keyless_in_flight_max = 64;
    limits.per_address_capacity = capacity;
    limits.per_address_refill_millis = 3_600_000;
    limits.per_address_tracked_max = tracked_max;
    limits.routes.insert(
        "probe/source-address".to_owned(),
        PublicRouteLimits {
            daily_bytes: None,
            concurrent_max: 8,
        },
    );
    limits
}

// Clients behind one trusted proxy are limited one by one, by the address the
// proxy forwards; the proxy's own address is never the key.
async fn clients_behind_a_trusted_proxy_are_limited_by_their_own_address() {
    let proxy: SocketAddr = "10.1.2.3:4433".parse().unwrap();
    let (_owners, api_state) = probe_api_state(policy(&["10.0.0.0/8"]), Some(limits(1, 16)));
    let first = send_probe(&api_state, Some(proxy), Some("198.51.100.9")).await;
    assert_eq!(first.0, axum::http::StatusCode::OK, "{}", first.1);
    // The same client again: its bucket is spent.
    let again = send_probe(&api_state, Some(proxy), Some("198.51.100.9")).await;
    assert_eq!(again.0, axum::http::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(again.1["code"], "public_route_address_limited");
    // A different client through the same proxy is not limited by it.
    let other = send_probe(&api_state, Some(proxy), Some("198.51.100.10")).await;
    assert_eq!(other.0, axum::http::StatusCode::OK, "{}", other.1);
}

// A flood of source addresses keeps the table at its cap, and an address that
// is limited stays limited after it.
async fn a_flood_of_addresses_stays_bounded_and_a_limited_address_stays_limited() {
    let (_owners, api_state) = probe_api_state(policy(&[]), Some(limits(1, 8)));
    let first: SocketAddr = "192.0.2.1:1000".parse().unwrap();
    assert_eq!(
        send_probe(&api_state, Some(first), None).await.0,
        axum::http::StatusCode::OK
    );
    assert_eq!(
        send_probe(&api_state, Some(first), None).await.0,
        axum::http::StatusCode::TOO_MANY_REQUESTS
    );
    let mut refused_for_room = 0;
    for n in 0..200u32 {
        let peer: SocketAddr = format!("198.51.{}.{}:1000", n / 250, n % 250 + 1)
            .parse()
            .unwrap();
        let (status, body, _) = send_probe(&api_state, Some(peer), None).await;
        if status == axum::http::StatusCode::TOO_MANY_REQUESTS
            && body["per_address_tracked_max"] == 8
        {
            refused_for_room += 1;
        }
    }
    assert!(
        refused_for_room > 0,
        "a full table of spent buckets refuses a new address, naming per_address_tracked_max"
    );
    let (status, body, _) = send_probe(&api_state, Some(first), None).await;
    assert_eq!(status, axum::http::StatusCode::TOO_MANY_REQUESTS, "{body}");
}
