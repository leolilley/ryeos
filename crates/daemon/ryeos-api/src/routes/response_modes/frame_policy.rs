//! The frame policy of the pages the node serves for the UI.
//!
//! The allowed origins are the `frame_ancestors` field of the signed
//! `ui_browser_sessions` node policy, read from the policy generation the
//! request is served under: a new generation changes the next response, with
//! no restart and no copy of the list in a route.

use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use ryeos_app::state::AppState;
use ryeos_node_runtime::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy;

use crate::route_error::RouteDispatchError;

/// The id prefix of the routes the UI bundle serves its pages under.
const UI_ROUTE_ID_PREFIX: &str = "ui/";

/// Whether the route with this id serves a page of the UI.
pub fn is_ui_route(route_id: &str) -> bool {
    route_id.starts_with(UI_ROUTE_ID_PREFIX)
}

/// The frame policy of the current policy generation.
pub fn current(state: &AppState) -> Result<&UiBrowserSessionPolicy, RouteDispatchError> {
    state
        .node_policy
        .require::<UiBrowserSessionPolicy>()
        .map_err(|error| RouteDispatchError::Internal(format!("{error:#}")))
}

/// Add the frame policy to a response's headers: `frame-ancestors` appended to
/// the response's own `Content-Security-Policy` directives, which stay as they
/// are, and `X-Frame-Options: DENY` when no origin may frame the page.
pub fn apply(
    headers: &mut HeaderMap,
    policy: &UiBrowserSessionPolicy,
) -> Result<(), RouteDispatchError> {
    let csp = HeaderName::from_static("content-security-policy");
    let base = headers
        .get(&csp)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let value = match base {
        Some(base) => policy.content_security_policy(&base),
        None => policy
            .content_security_policy("")
            .trim_start_matches("; ")
            .to_owned(),
    };
    headers.insert(
        csp,
        HeaderValue::from_str(&value).map_err(|error| {
            RouteDispatchError::Internal(format!("frame policy header: {error}"))
        })?,
    );
    match policy.x_frame_options() {
        Some(value) => {
            headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static(value));
        }
        None => {
            headers.remove(header::X_FRAME_OPTIONS);
        }
    }
    Ok(())
}
