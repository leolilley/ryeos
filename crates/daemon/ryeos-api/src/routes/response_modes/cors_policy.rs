//! What a node tells a browser about a page from another site, and the one
//! rule about cookies.
//!
//! The listed origins are the `page_origins` field of the signed
//! `ui_browser_sessions` node policy, read from the policy generation the
//! request is served under: a new generation changes the next answer, with no
//! restart and no copy of the list in a route.
//!
//! The `Origin` header is unsigned: any program that is not a browser can send
//! any value. It is never one of the request facts and never decides who may
//! do what. The list tells a browser which pages may read an answer and gives
//! no one authority. The only thing the node decides from it itself is
//! [`session_cookie_admitted`]: a request that names another site's origin
//! (anything present and not the node's own, `null` included) is never
//! admitted by the session cookie and is never answered with `Set-Cookie`.
//!
//! This file is the one reader of the header: a guard test keeps every other
//! file under `crates/daemon` and `crates/bin/daemon/src` from reading it.

use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ryeos_app::state::AppState;
use ryeos_node_runtime::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy;
use ryeos_node_runtime::node_policy::sections::ui_page_origin::OriginClass;

/// The request's `Origin` header text. A header that is not text is returned
/// as the empty string, which classifies as another site.
pub fn request_origin(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::ORIGIN)
        .map(|value| value.to_str().unwrap_or("").to_owned())
}

fn policy(state: &AppState) -> Option<&UiBrowserSessionPolicy> {
    state.node_policy.require::<UiBrowserSessionPolicy>().ok()
}

/// The class of the request's `Origin` under the current policy generation.
/// A node whose policy cannot be read treats a present header as another
/// site's.
pub fn classify(state: &AppState, headers: &HeaderMap) -> OriginClass {
    let origin = request_origin(headers);
    match policy(state) {
        Some(policy) => policy.classify_origin(&state.config.bind, origin.as_deref()),
        None if origin.is_some() => OriginClass::Foreign,
        None => OriginClass::Absent,
    }
}

/// Whether the request may ride the session cookie and be answered with
/// `Set-Cookie`: it names no origin or the node's own. The one rule both the
/// `browser_session` auth and the launch redirect call.
pub fn session_cookie_admitted(state: &AppState, headers: &HeaderMap) -> bool {
    classify(state, headers).admits_session_cookie()
}

/// The answer to a browser's pre-request (`OPTIONS`) for a path the routes
/// serve under other methods, or `None` for today's answer. Given only for a
/// listed origin that asks for a method the path declares; no route, handler
/// or auth runs and no credential is allowed.
pub fn preflight(
    state: &AppState,
    method: &Method,
    headers: &HeaderMap,
    allowed: &[Method],
) -> Option<Response> {
    if method != Method::OPTIONS {
        return None;
    }
    let policy = policy(state)?;
    let origin = request_origin(headers)?;
    policy.listed_page_origin(&origin)?;
    let requested = headers
        .get(header::ACCESS_CONTROL_REQUEST_METHOD)?
        .to_str()
        .ok()?;
    let declared = allowed.iter().find(|m| m.as_str() == requested)?;
    let methods = HeaderValue::from_str(declared.as_str()).ok()?;
    let allow_headers = HeaderValue::from_str(&allowed_request_headers()).ok()?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    let out = response.headers_mut();
    out.insert(header::ACCESS_CONTROL_ALLOW_METHODS, methods);
    out.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, allow_headers);
    out.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from(policy.preflight_max_age_secs),
    );
    Some(response)
}

/// The request headers a listed page may send: the signed-request headers and
/// the body's content type. Nothing else, and never a credential.
fn allowed_request_headers() -> String {
    let mut names: Vec<&str> = crate::auth::SIGNED_REQUEST_HEADERS.to_vec();
    names.push("content-type");
    names.join(", ")
}

/// Finish an answer from the router: `Vary: Origin` on every one, because a
/// route's answer depends on the origin (the same cookie is admitted from the
/// node's own origin and refused from another), and for a listed origin the
/// header that lets that page read it, naming exactly that origin.
pub fn finish(state: &AppState, request_origin: Option<&str>, response: &mut Response) {
    response
        .headers_mut()
        .append(header::VARY, HeaderValue::from_static("origin"));
    let Some(origin) = request_origin else {
        return;
    };
    let Some(listed) = policy(state).and_then(|policy| policy.listed_page_origin(origin)) else {
        return;
    };
    if let Ok(value) = HeaderValue::from_str(listed) {
        response
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
}
