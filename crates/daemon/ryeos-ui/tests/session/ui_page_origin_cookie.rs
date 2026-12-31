//! A request that names another site's origin never rides the session cookie,
//! and no launch is answered to it. Run through the node's real router with
//! the shipped launch and session routes.

use ryeos_ui::test_support::{
    build_test_state_with_live_bundles, launch_context, mint_launch, set_page_origins,
};

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use ryeos_api::api_state::ApiState;
use ryeos_api::routes::dispatcher::route_dispatcher;
use ryeos_api::routes::webhook_dedupe::WebhookDedupeStore;
use ryeos_engine::route_raw::RawRouteSpec;

const OWN: &str = "https://node.example";
const PAGE: &str = "https://page.example";

fn raw(route: &str) -> RawRouteSpec {
    let path = format!(
        "{}/../../../bundles/ryeos-ui/.ryeos/node/routes/ui/{route}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The node's services: the API's and the UI's, held for the process.
fn service_descriptors() -> &'static [ryeos_api::registry::ServiceDescriptor] {
    static DESCRIPTORS: std::sync::OnceLock<Vec<ryeos_api::registry::ServiceDescriptor>> =
        std::sync::OnceLock::new();
    DESCRIPTORS
        .get_or_init(|| {
            ryeos_api::handlers::ALL
                .iter()
                .chain(ryeos_ui::handlers::ALL.iter())
                .copied()
                .collect()
        })
        .as_slice()
}

fn router(state: ryeos_app::state::AppState) -> ApiState {
    let ui = ryeos_ui::state::get_ui_state(&state).expect("UI state");
    // As the daemon wires it: a launch's run is the identity whose key minted
    // the token.
    let launch_ui = ui.clone();
    state.extensions.insert(Arc::new(
        ryeos_app::launch_token_minter::LaunchTokenMinterReader::new(move |token| {
            launch_ui.browser_sessions.peek_launch_minter(token)
        }),
    ));
    let descriptors = service_descriptors();
    let mut modes = ryeos_api::routes::response_modes::ResponseModeRegistry::with_api_builtins_from(
        descriptors,
        Arc::new(state.engine.kinds.clone()),
    );
    let mut extensions = ryeos_api::routes::RouteExtensionRegistry::default();
    ryeos_ui::register_extensions(&mut extensions, &mut modes, ui);
    let table = ryeos_api::routes::build_route_table_with_extensions(
        &[raw("launch/launch.yaml"), raw("session/current.yaml")],
        &modes,
        &extensions,
    )
    .unwrap_or_else(|errors| panic!("routes do not compile: {errors:?}"));
    ApiState {
        app: Arc::new(state),
        public_routes: Arc::new(
            ryeos_api::routes::public_limits::PublicRouteLimiter::naming_every_keyless_route(
                &table,
            ),
        ),
        route_table: Arc::new(table),
        publication: None,
        webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
    }
}

async fn get(api: &ApiState, path: &str, headers: &[(&str, &str)]) -> Response {
    let mut request = Request::builder().method(Method::GET).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request = request.extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
        [127, 0, 0, 1],
        40_000,
    ))));
    route_dispatcher(State(api.clone()), request.body(Body::empty()).unwrap()).await
}

fn context() -> ryeos_ui::browser_session::LaunchContext {
    launch_context(
        "surface:ryeos/ui/base",
        None,
        ryeos_ui::compiled_binding::EffectiveUiPosture::Interactive,
        None,
    )
}

fn set_cookie(response: &Response) -> Option<String> {
    response
        .headers()
        .get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().to_owned())
}

/// A session made by launching from the node's own page: its cookie value.
async fn live_session(api: &ApiState, state: &ryeos_app::state::AppState) -> String {
    let (session_id, token) = mint_launch(state, context());
    let response = get(api, &format!("/ui/launch/{token}"), &[]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(
        set_cookie(&response)
            .unwrap()
            .contains(&format!("ryeos_session={session_id}"))
    );
    session_id
}

#[tokio::test(flavor = "multi_thread")]
async fn the_session_cookie_is_taken_only_from_no_origin_or_the_nodes_own() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, mut state) = build_test_state_with_live_bundles();
    set_page_origins(&mut state, OWN, &[PAGE]);
    let api = router(state.clone());
    let session = live_session(&api, &state).await;
    let cookie = format!("ryeos_session={session}");

    // No origin and the node's own origin ride the cookie.
    for origin in [None, Some(OWN)] {
        let mut headers = vec![("cookie", cookie.as_str())];
        headers.extend(origin.map(|o| ("origin", o)));
        let response = get(&api, "/ui/api/session/current", &headers).await;
        assert_eq!(response.status(), StatusCode::OK, "{origin:?}");
        assert!(set_cookie(&response).is_none(), "{origin:?}");
    }
    // Another site's page never does: a made-up origin, `null`, and a listed
    // one, which may read answers but never carries the cookie.
    for origin in ["https://elsewhere.example", "null", PAGE] {
        let response = get(
            &api,
            "/ui/api/session/current",
            &[("cookie", cookie.as_str()), ("origin", origin)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{origin}");
        assert!(set_cookie(&response).is_none(), "{origin}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launch_from_another_sites_page_is_refused_and_leaves_the_token_unspent() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, mut state) = build_test_state_with_live_bundles();
    set_page_origins(&mut state, OWN, &[PAGE]);
    let api = router(state.clone());
    let (session_id, token) = mint_launch(&state, context());
    let path = format!("/ui/launch/{token}");

    for origin in ["https://elsewhere.example", "null", PAGE] {
        let response = get(&api, &path, &[("origin", origin)]).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{origin}");
        assert!(set_cookie(&response).is_none(), "{origin}");
    }
    // The token is as good as before: the node's own page launches with it.
    let response = get(&api, &path, &[("origin", OWN)]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(
        set_cookie(&response)
            .unwrap()
            .contains(&format!("ryeos_session={session_id}"))
    );
    // And only once.
    let again = get(&api, &path, &[]).await;
    assert_ne!(again.status(), StatusCode::SEE_OTHER);
}
