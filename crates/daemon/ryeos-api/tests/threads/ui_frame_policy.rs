//! The frame policy on the pages the node serves for the UI: read from the
//! signed `ui_browser_sessions` policy of the generation the request is served
//! under, on every UI page, and on no other route.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use axum::http::{HeaderMap, StatusCode, header};
use ryeos_api::route_error::RouteDispatchError;
use ryeos_api::routes::compile::{
    CompiledLimits, CompiledRoute, ResponseMode, RouteDispatchContext,
};
use ryeos_api::routes::invocation::RoutePrincipal;
use ryeos_api::routes::response_modes::static_mode::{
    StaticAsset, StaticAssetProvider, StaticMode,
};
use ryeos_app::state::AppState;
use ryeos_node_runtime::node_policy::NodePolicySnapshot;
use ryeos_node_runtime::node_policy::sections::ui_browser_sessions::{
    SeatPolicy, SharedPresentationPolicyLimits, UiBrowserSessionPolicy,
};
use serde_json::json;

/// The directives every static page carries; the frame policy only appends.
const BASE_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:";

struct Assets;

impl StaticAssetProvider for Assets {
    fn get(&self, path: &str) -> Option<StaticAsset> {
        (path.trim_start_matches('/') == "main.js").then(|| StaticAsset {
            bytes: std::borrow::Cow::Borrowed(b"// main"),
            content_type: "application/javascript; charset=utf-8",
            content_encoding: None,
            etag: "\"main\"".to_owned(),
            cache_control: "no-cache",
        })
    }
}

fn policy(frame_ancestors: &[&str]) -> UiBrowserSessionPolicy {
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
        frame_ancestors: frame_ancestors.iter().map(|o| (*o).to_owned()).collect(),
        page_origins: Vec::new(),
        preflight_max_age_secs: 600,
    }
}

fn generation(frame_ancestors: &[&str]) -> Arc<NodePolicySnapshot> {
    Arc::new(NodePolicySnapshot::from_test_records(vec![Arc::new(
        policy(frame_ancestors),
    )]))
}

/// A static route; `declared` says whether it declares `response.frame_policy`.
fn route(id: &str, source: Option<&str>, declared: bool) -> CompiledRoute {
    let mut response = json!({"mode": "static", "status": 200, "content_type": "text/html"});
    if declared {
        response["frame_policy"] = json!(true);
    }
    match source {
        Some(path) => {
            response["source"] = json!("assets");
            response["source_config"] = json!({ "path": path });
        }
        None => response["body_b64"] = json!("aGVsbG8="),
    }
    let raw: ryeos_engine::route_raw::RawRouteSpec = serde_json::from_value(json!({
        "id": id, "path": "/x", "methods": ["GET"], "auth": "none",
        "limits": {"body_bytes_max": 0},
        "response": response, "request": {"body": "none"},
    }))
    .unwrap();
    let mut mode = StaticMode::default();
    mode.register_provider("assets", Arc::new(Assets));
    let response_mode = mode.compile(&raw).unwrap();
    CompiledRoute {
        id: id.to_owned(),
        source_file: "test/route.yaml".into(),
        path_pattern: "/x".to_owned(),
        methods: vec![axum::http::Method::GET],
        auth_invoker: ryeos_api::routes::invokers::compile_auth_invoker("none", None, id).unwrap(),
        limits: CompiledLimits {
            body_bytes_max: 0,
            timeout_ms: 5000,
            concurrent_max: 1,
        },
        response_mode,
        raw_response: raw,
        semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
    }
}

async fn serve(route: &CompiledRoute, state: &AppState) -> Result<HeaderMap, RouteDispatchError> {
    let (status, headers) = serve_with(route, state, None).await?;
    assert_eq!(status, StatusCode::OK);
    Ok(headers)
}

async fn serve_if_none_match(
    route: &CompiledRoute,
    state: &AppState,
    etag: &str,
) -> (StatusCode, HeaderMap) {
    serve_with(route, state, Some(etag)).await.unwrap()
}

async fn serve_with(
    route: &CompiledRoute,
    state: &AppState,
    if_none_match: Option<&str>,
) -> Result<(StatusCode, HeaderMap), RouteDispatchError> {
    let mut request = axum::http::Request::builder().method("GET").uri("/x");
    if let Some(etag) = if_none_match {
        request = request.header(header::IF_NONE_MATCH, etag);
    }
    let (request_parts, _) = request.body(()).unwrap().into_parts();
    let response = route
        .response_mode
        .handle(
            route,
            RouteDispatchContext {
                captures: Default::default(),
                request_parts,
                body_raw: Vec::new(),
                principal: RoutePrincipal::anonymous("anonymous".to_owned(), "none"),
                state: state.clone(),
                launch_timings: None,
                publication: None,
                webhook_dedupe: Arc::new(
                    ryeos_api::routes::webhook_dedupe::WebhookDedupeStore::new(),
                ),
            },
        )
        .await?;
    Ok((response.status(), response.headers().clone()))
}

fn csp(headers: &HeaderMap) -> &str {
    headers["content-security-policy"].to_str().unwrap()
}

#[tokio::test]
async fn an_empty_list_forbids_framing_on_the_index_and_on_an_asset() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    state.node_policy = generation(&[]);
    for route in [
        route("ui/index", None, true),
        route("ui/assets", Some("main.js"), true),
    ] {
        let headers = serve(&route, &state).await.unwrap();
        assert_eq!(csp(&headers), format!("{BASE_CSP}; frame-ancestors 'none'"));
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    }
}

#[tokio::test]
async fn a_listed_origin_may_frame_and_sends_no_frame_options() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    state.node_policy = generation(&["https://app.example.org"]);
    for route in [
        route("ui/index", None, true),
        route("ui/assets", Some("main.js"), true),
    ] {
        let headers = serve(&route, &state).await.unwrap();
        assert_eq!(
            csp(&headers),
            format!("{BASE_CSP}; frame-ancestors https://app.example.org")
        );
        assert!(headers.get(header::X_FRAME_OPTIONS).is_none());
    }
}

#[tokio::test]
async fn a_new_policy_generation_changes_the_next_response_without_a_restart() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let index = route("ui/index", None, true);
    state.node_policy = generation(&[]);
    assert!(csp(&serve(&index, &state).await.unwrap()).ends_with("frame-ancestors 'none'"));
    state.node_policy = generation(&["https://a.example.org", "https://b.example.org"]);
    let headers = serve(&index, &state).await.unwrap();
    assert!(csp(&headers).ends_with("frame-ancestors https://a.example.org https://b.example.org"));
    assert!(headers.get(header::X_FRAME_OPTIONS).is_none());
}

#[tokio::test]
async fn a_route_outside_the_ui_keeps_its_own_policy() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    state.node_policy = generation(&[]);
    let headers = serve(&route("public/page", None, false), &state)
        .await
        .unwrap();
    assert_eq!(csp(&headers), BASE_CSP);
    assert!(headers.get(header::X_FRAME_OPTIONS).is_none());
}

#[tokio::test]
async fn a_ui_page_without_the_policy_is_refused_not_served_unframed() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    state.node_policy = Arc::new(NodePolicySnapshot::from_test_records(Vec::new()));
    let error = serve(&route("ui/index", None, true), &state)
        .await
        .unwrap_err();
    assert!(
        matches!(error, RouteDispatchError::Internal(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_not_modified_answer_carries_the_whole_current_policy() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let assets = route("ui/assets", Some("main.js"), true);
    // The page the browser holds was served when no origin could frame it.
    state.node_policy = generation(&[]);
    let first = serve(&assets, &state).await.unwrap();
    assert!(csp(&first).ends_with("frame-ancestors 'none'"));
    // The operator then lists an origin; the browser revalidates by ETag.
    state.node_policy = generation(&["https://app.example.org"]);
    let revalidated = serve_if_none_match(&assets, &state, "\"main\"").await;
    assert_eq!(revalidated.0, StatusCode::NOT_MODIFIED);
    assert_eq!(
        csp(&revalidated.1),
        format!("{BASE_CSP}; frame-ancestors https://app.example.org")
    );
    assert!(revalidated.1.get(header::X_FRAME_OPTIONS).is_none());
    // And when it is listed no longer, the 304 says so too.
    state.node_policy = generation(&[]);
    let revoked = serve_if_none_match(&assets, &state, "\"main\"").await;
    assert_eq!(revoked.0, StatusCode::NOT_MODIFIED);
    assert_eq!(
        csp(&revoked.1),
        format!("{BASE_CSP}; frame-ancestors 'none'")
    );
    assert_eq!(revoked.1[header::X_FRAME_OPTIONS], "DENY");
}

#[test]
fn a_response_with_no_policy_of_its_own_gets_exactly_the_frame_directive() {
    let mut headers = HeaderMap::new();
    ryeos_api::routes::response_modes::frame_policy::apply(&mut headers, &policy(&[])).unwrap();
    assert_eq!(csp(&headers), "frame-ancestors 'none'");
    let mut headers = HeaderMap::new();
    ryeos_api::routes::response_modes::frame_policy::apply(
        &mut headers,
        &policy(&["https://app.example.org"]),
    )
    .unwrap();
    assert_eq!(csp(&headers), "frame-ancestors https://app.example.org");
}

#[tokio::test]
async fn the_route_declares_the_policy_not_its_id() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    state.node_policy = generation(&[]);
    // An id under `ui/` that does not declare it is not a UI page.
    let headers = serve(&route("ui/other", None, false), &state)
        .await
        .unwrap();
    assert_eq!(csp(&headers), BASE_CSP);
    // An id elsewhere that declares it is.
    let headers = serve(&route("pages/home", None, true), &state)
        .await
        .unwrap();
    assert!(csp(&headers).ends_with("frame-ancestors 'none'"));
}

/// The signed routes of the UI bundle: its static pages and its launch
/// redirect declare the frame policy, and nothing else does.
#[test]
fn the_shipped_ui_routes_declare_the_policy_on_the_pages_only() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/ryeos-ui/.ryeos/node/routes/ui");
    let mut declared = Vec::new();
    let mut walk = vec![dir.clone()];
    while let Some(directory) = walk.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk.push(path);
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let route: serde_json::Value =
                serde_yaml::from_str(&lillux::signature::strip_signature_lines(&text)).unwrap();
            if route["response"]["frame_policy"] == json!(true) {
                declared.push(route["id"].as_str().unwrap().to_owned());
            }
        }
    }
    declared.sort();
    assert_eq!(declared, ["ui/assets", "ui/index", "ui/launch"]);
}
