//! What a node tells a browser about a page from another site: read from the
//! signed `ui_browser_sessions` policy of the generation the request is served
//! under; the pre-request answered without running a route; `Vary: Origin` on
//! every answer; and never `Allow-Credentials`.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ryeos_api::api_state::ApiState;
use ryeos_api::route_error::{RouteConfigError, RouteDispatchError};
use ryeos_api::routes::compile::{
    CompiledResponseMode, CompiledRoute, ResponseMode, RouteDispatchContext,
};
use ryeos_api::routes::dispatcher::route_dispatcher;
use ryeos_api::routes::response_modes::ResponseModeRegistry;
use ryeos_api::routes::webhook_dedupe::WebhookDedupeStore;
use ryeos_engine::route_raw::RawRouteSpec;
use ryeos_node_runtime::node_policy::NodePolicySnapshot;
use ryeos_node_runtime::node_policy::sections::ui_browser_sessions::{
    SeatPolicy, SharedPresentationPolicyLimits, UiBrowserSessionPolicy,
};
use serde_json::json;

const PAGE: &str = "https://page.example";
const OTHER: &str = "https://other.example";

/// A response mode whose handler must never run for a pre-request.
struct MustNotRun;

impl ResponseMode for MustNotRun {
    fn key(&self) -> &'static str {
        "must_not_run"
    }
    fn compile(
        &self,
        _raw: &RawRouteSpec,
    ) -> Result<Arc<dyn CompiledResponseMode>, RouteConfigError> {
        Ok(Arc::new(MustNotRunCompiled))
    }
}

struct MustNotRunCompiled;

#[axum::async_trait]
impl CompiledResponseMode for MustNotRunCompiled {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    async fn handle(
        &self,
        _compiled: &CompiledRoute,
        _ctx: RouteDispatchContext,
    ) -> Result<Response, RouteDispatchError> {
        panic!("a pre-request ran a route's handler");
    }
}

/// A response mode that answers a plain 200: a page for the headers to ride.
struct Plain;

impl ResponseMode for Plain {
    fn key(&self) -> &'static str {
        "plain"
    }
    fn compile(
        &self,
        _raw: &RawRouteSpec,
    ) -> Result<Arc<dyn CompiledResponseMode>, RouteConfigError> {
        Ok(Arc::new(PlainCompiled))
    }
}

struct PlainCompiled;

#[axum::async_trait]
impl CompiledResponseMode for PlainCompiled {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    async fn handle(
        &self,
        _compiled: &CompiledRoute,
        _ctx: RouteDispatchContext,
    ) -> Result<Response, RouteDispatchError> {
        Ok(StatusCode::OK.into_response())
    }
}

/// A response mode that records what a route is handed: the principal, the
/// captures, the body and nothing the request's headers say.
struct Probe;

static PROBED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

impl ResponseMode for Probe {
    fn key(&self) -> &'static str {
        "probe"
    }
    fn compile(
        &self,
        _raw: &RawRouteSpec,
    ) -> Result<Arc<dyn CompiledResponseMode>, RouteConfigError> {
        Ok(Arc::new(ProbeCompiled))
    }
}

struct ProbeCompiled;

#[axum::async_trait]
impl CompiledResponseMode for ProbeCompiled {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    async fn handle(
        &self,
        _compiled: &CompiledRoute,
        ctx: RouteDispatchContext,
    ) -> Result<Response, RouteDispatchError> {
        let mut captures: Vec<_> = ctx.captures.iter().collect();
        captures.sort();
        PROBED.lock().unwrap().push(format!(
            "{:?}|{captures:?}|{:?}|{}",
            ctx.principal, ctx.body_raw, ctx.request_parts.method
        ));
        Ok(StatusCode::OK.into_response())
    }
}

fn policy(pages: &[&str], max_age: u64) -> UiBrowserSessionPolicy {
    UiBrowserSessionPolicy {
        schema: 8,
        session_ttl_secs: 28800,
        session_idle_secs: 3600,
        launch_token_ttl_secs: 60,
        session_scopes: vec!["*".to_owned()],
        max_session_bootstrap_bytes: 4194304,
        max_live_binding_attachments_per_session: 16,
        max_presentations_per_session: 16,
        max_surface_instances_per_presentation: 16,
        max_art_grants: 256,
        shared_presentation: SharedPresentationPolicyLimits {
            max_declaration_bytes: 65536,
            max_dialogs: 16,
            max_initial_surfaces: 16,
            max_label_bytes: 128,
            max_mount_id_bytes: 64,
        },
        seat: SeatPolicy {
            kind: "seat_session".to_owned(),
            max_replay_frame_events: 64,
            max_replay_frame_bytes: 4194304,
        },
        public_origin: None,
        frame_ancestors: Vec::new(),
        page_origins: pages.iter().map(|o| (*o).to_owned()).collect(),
        preflight_max_age_secs: max_age,
    }
}

fn generation(base: &NodePolicySnapshot, pages: &[&str], max_age: u64) -> Arc<NodePolicySnapshot> {
    Arc::new(
        base.clone()
            .with_test_record(Arc::new(policy(pages, max_age))),
    )
}

fn route(id: &str, path: &str, methods: &[&str], response: serde_json::Value) -> RawRouteSpec {
    serde_json::from_value(json!({
        "id": id, "path": path, "methods": methods, "auth": "none",
        "limits": {"body_bytes_max": 1024},
        "response": response, "request": {"body": "none"},
    }))
    .unwrap()
}

fn api_state(pages: &[&str], max_age: u64) -> (tempfile::TempDir, impl Sized, ApiState) {
    let (tmp, owner, mut state) = test_state::build_test_state_with_bundles();
    state.node_policy = generation(&state.node_policy, pages, max_age);
    let mut modes = ResponseModeRegistry::with_builtins(Arc::new(state.engine.kinds.clone()));
    modes.register(Arc::new(MustNotRun));
    modes.register(Arc::new(Probe));
    modes.register(Arc::new(Plain));
    let routes = [
        route("t/page", "/page", &["GET"], json!({"mode":"plain"})),
        route("t/call", "/call", &["POST"], json!({"mode":"must_not_run"})),
        route("t/probe", "/probe", &["POST"], json!({"mode":"probe"})),
    ];
    let table = ryeos_api::routes::build_route_table(&routes, &modes)
        .unwrap_or_else(|errors| panic!("routes do not compile: {errors:?}"));
    let api = ApiState {
        app: Arc::new(state),
        public_routes: Arc::new(
            ryeos_api::routes::public_limits::PublicRouteLimiter::naming_every_keyless_route(
                &table,
            ),
        ),
        route_table: Arc::new(table),
        publication: None,
        webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
    };
    (tmp, owner, api)
}

async fn send(api: &ApiState, method: Method, path: &str, headers: &[(&str, &str)]) -> Response {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request = request.extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
        [127, 0, 0, 1],
        40_000,
    ))));
    route_dispatcher(State(api.clone()), request.body(Body::empty()).unwrap()).await
}

fn preflight_headers<'a>(origin: &'a str, method: &'a str) -> Vec<(&'static str, &'a str)> {
    vec![
        ("origin", origin),
        ("access-control-request-method", method),
        (
            "access-control-request-headers",
            "x-ryeos-signature, content-type",
        ),
    ]
}

fn cors(headers: &HeaderMap) -> Vec<String> {
    headers
        .keys()
        .map(|name| name.as_str().to_owned())
        .filter(|name| name.starts_with("access-control-"))
        .collect()
}

fn vary(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::VARY)
        .iter()
        .map(|value| value.to_str().unwrap().to_ascii_lowercase())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listed_origin_gets_the_pre_request_answered_with_no_handler_run() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, api) = api_state(&[PAGE], 600);
    let response = send(
        &api,
        Method::OPTIONS,
        "/call",
        &preflight_headers(PAGE, "POST"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let headers = response.headers();
    assert_eq!(headers["access-control-allow-origin"], PAGE);
    assert_eq!(headers["access-control-allow-methods"], "POST");
    assert_eq!(headers["access-control-max-age"], "600");
    let allowed = headers["access-control-allow-headers"].to_str().unwrap();
    for name in ryeos_api::auth::SIGNED_REQUEST_HEADERS {
        assert!(allowed.contains(name), "{allowed}");
    }
    assert!(allowed.contains("content-type"), "{allowed}");
    assert!(!allowed.contains("cookie") && !allowed.contains("authorization"));
    assert!(vary(headers).iter().any(|v| v.contains("origin")));
    assert!(headers.get("access-control-allow-credentials").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_added_for_an_unlisted_origin_an_undeclared_method_or_an_unserved_path() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, api) = api_state(&[PAGE], 600);
    for (origin, method, path, expected) in [
        (OTHER, "POST", "/call", StatusCode::METHOD_NOT_ALLOWED),
        ("null", "POST", "/call", StatusCode::METHOD_NOT_ALLOWED),
        (PAGE, "DELETE", "/call", StatusCode::METHOD_NOT_ALLOWED),
        (PAGE, "GET", "/call", StatusCode::METHOD_NOT_ALLOWED),
        (PAGE, "POST", "/nowhere", StatusCode::NOT_FOUND),
    ] {
        let response = send(
            &api,
            Method::OPTIONS,
            path,
            &preflight_headers(origin, method),
        )
        .await;
        assert_eq!(response.status(), expected, "{origin} {method} {path}");
        let headers = response.headers();
        let names = cors(headers);
        let allowed_for_listed = origin == PAGE;
        // A listed origin still reads the refusal; no other cors header is on it.
        assert!(
            names.iter().all(|n| n == "access-control-allow-origin")
                && (allowed_for_listed || names.is_empty()),
            "{origin} {method} {path}: {names:?}"
        );
        assert!(headers.get("access-control-allow-methods").is_none());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pre_request_with_no_requested_method_is_today_s_answer() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, api) = api_state(&[PAGE], 600);
    let response = send(&api, Method::OPTIONS, "/call", &[("origin", PAGE)]).await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(
        response
            .headers()
            .get("access-control-allow-methods")
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listed_origin_reads_the_answer_and_every_answer_varies_by_origin() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, api) = api_state(&[PAGE], 600);
    let listed = send(&api, Method::GET, "/page", &[("origin", PAGE)]).await;
    if listed.status() != StatusCode::OK {
        let status = listed.status();
        let body = axum::body::to_bytes(listed.into_body(), 4096)
            .await
            .unwrap();
        panic!("{status}: {}", String::from_utf8_lossy(&body));
    }
    assert_eq!(listed.status(), StatusCode::OK);
    assert_eq!(listed.headers()["access-control-allow-origin"], PAGE);
    assert!(vary(listed.headers()).iter().any(|v| v.contains("origin")));
    assert!(
        listed
            .headers()
            .get("access-control-allow-credentials")
            .is_none()
    );

    for headers in [vec![("origin", OTHER)], vec![("origin", "null")], vec![]] {
        let response = send(&api, Method::GET, "/page", &headers).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(cors(response.headers()).is_empty(), "{headers:?}");
        assert!(
            vary(response.headers())
                .iter()
                .any(|v| v.contains("origin"))
        );
    }
    // 404 and 405 vary too.
    let missing = send(&api, Method::GET, "/nowhere", &[]).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert!(vary(missing.headers()).iter().any(|v| v.contains("origin")));
    let wrong = send(&api, Method::DELETE, "/page", &[]).await;
    assert_eq!(wrong.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(vary(wrong.headers()).iter().any(|v| v.contains("origin")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_policy_generation_changes_the_next_answer_with_no_restart() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, mut api) = api_state(&[], 600);
    let ask = |api: &ApiState| {
        let api = api.clone();
        async move {
            send(
                &api,
                Method::OPTIONS,
                "/call",
                &preflight_headers(PAGE, "POST"),
            )
            .await
        }
    };
    assert_eq!(ask(&api).await.status(), StatusCode::METHOD_NOT_ALLOWED);
    let mut state = (*api.app).clone();
    state.node_policy = generation(&state.node_policy, &[PAGE], 120);
    api.app = Arc::new(state);
    let answer = ask(&api).await;
    assert_eq!(answer.status(), StatusCode::NO_CONTENT);
    assert_eq!(answer.headers()["access-control-max-age"], "120");
    let mut state = (*api.app).clone();
    state.node_policy = generation(&state.node_policy, &[], 120);
    api.app = Arc::new(state);
    assert_eq!(ask(&api).await.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_answer_carries_allow_credentials() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, api) = api_state(&[PAGE], 600);
    for (method, path, headers) in [
        (Method::OPTIONS, "/call", preflight_headers(PAGE, "POST")),
        (Method::GET, "/page", vec![("origin", PAGE)]),
        (Method::GET, "/page", vec![("origin", OTHER)]),
        (Method::DELETE, "/page", vec![("origin", PAGE)]),
    ] {
        let response = send(&api, method.clone(), path, &headers).await;
        assert!(
            response
                .headers()
                .get("access-control-allow-credentials")
                .is_none(),
            "{method} {path}"
        );
    }
    let _ = StatusCode::OK.into_response();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listed_origin_and_a_made_up_one_hand_the_route_equal_request_facts() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, api) = api_state(&[PAGE], 600);
    for origin in [None, Some(PAGE), Some(OTHER), Some("null")] {
        let headers: Vec<(&str, &str)> = origin.map(|o| ("origin", o)).into_iter().collect();
        let response = send(&api, Method::POST, "/probe", &headers).await;
        assert_eq!(response.status(), StatusCode::OK, "{origin:?}");
        // Only what the answer says about the page differs.
        let listed = response
            .headers()
            .contains_key("access-control-allow-origin");
        assert_eq!(listed, origin == Some(PAGE), "{origin:?}");
    }
    let seen = PROBED.lock().unwrap().clone();
    assert_eq!(seen.len(), 4, "{seen:?}");
    assert!(seen.windows(2).all(|pair| pair[0] == pair[1]), "{seen:?}");
}
