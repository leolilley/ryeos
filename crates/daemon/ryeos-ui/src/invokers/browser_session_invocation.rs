//! `browser_session` auth invoker — validates the `ryeos_session` cookie.
//!
//! When a route declares `auth: browser_session`, this verifier extracts the
//! `ryeos_session` cookie from the request, looks it up in the
//! `BrowserSessionStore`, and produces the browser-session transport
//! principal. The launch principal and its grants remain server-side in the
//! compiled binding; cookie-authenticated routes cannot reuse them directly.

use std::collections::BTreeMap;
use std::sync::Arc;

use ryeos_api::route_error::{RouteConfigError, RouteDispatchError};
use ryeos_api::routes::invocation::{
    CompiledRouteInvocation, PrincipalPolicy, RouteInvocationContext, RouteInvocationContract,
    RouteInvocationOutput, RouteInvocationResult, RoutePrincipal,
};
use ryeos_api::routes::invokers::AuthVerifierFactory;

use crate::state::UiState;

pub struct CompiledBrowserSessionVerifier {
    pub ui: Arc<UiState>,
}

/// Factory that creates `CompiledBrowserSessionVerifier` instances.
///
/// Registered as `"browser_session"` in the auth verifier registry by
/// the UI composition root.
pub struct BrowserSessionAuthFactory {
    pub ui: Arc<UiState>,
}

impl AuthVerifierFactory for BrowserSessionAuthFactory {
    fn compile(
        &self,
        _auth_config: Option<&serde_json::Value>,
        _route_id: &str,
    ) -> Result<Arc<dyn CompiledRouteInvocation>, RouteConfigError> {
        Ok(Arc::new(CompiledBrowserSessionVerifier {
            ui: self.ui.clone(),
        }))
    }
}

static BROWSER_SESSION_CONTRACT: RouteInvocationContract = RouteInvocationContract {
    output: RouteInvocationOutput::Principal,
    principal: PrincipalPolicy::Forbidden,
};

#[axum::async_trait]
impl CompiledRouteInvocation for CompiledBrowserSessionVerifier {
    fn contract(&self) -> &'static RouteInvocationContract {
        &BROWSER_SESSION_CONTRACT
    }

    async fn invoke(
        &self,
        ctx: RouteInvocationContext,
    ) -> Result<RouteInvocationResult, RouteDispatchError> {
        let session_id =
            extract_session_cookie(&ctx.headers).ok_or(RouteDispatchError::Unauthorized)?;

        let session = match self.ui.browser_sessions.get_session(&session_id) {
            Some(session) => session,
            None if self.ui.browser_sessions.is_revoked(&session_id) => {
                return Err(session_revoked());
            }
            None => return Err(RouteDispatchError::Unauthorized),
        };

        crate::bound_session::enforce(
            &ctx.state,
            &self.ui,
            &session,
            ctx.method.as_str(),
            &ctx.uri,
            &ctx.headers,
            &ctx.body_raw,
        )
        .map_err(bound_session_refused)?;

        Ok(RouteInvocationResult::Principal(session_route_principal(
            &session.session_id,
            session.user_principal_id.as_deref(),
            &session.granted_caps,
        )))
    }
}

/// The principal a live browser session is admitted as. It holds no signed
/// key and no scopes of its own; it carries the grant the node minted for the
/// session so the class of what it may read comes from that grant. Shared by
/// the verifier and by test fixtures, so a fixture holds exactly the context
/// production does.
pub fn session_route_principal(
    session_id: &str,
    user_principal_id: Option<&str>,
    granted_caps: &[String],
) -> RoutePrincipal {
    RoutePrincipal {
        id: format!("session:{session_id}"),
        scopes: Vec::new(),
        verifier_key: "browser_session",
        verified: false,
        authorized_key_class: None,
        authenticated_origin_site_id: None,
        authenticated_grant_authority: None,
        minted_session_grant: Some(ryeos_app::handler_context::MintedSessionGrant {
            session_id: session_id.to_owned(),
            granted_caps: granted_caps.to_vec(),
        }),
        source_address: None,
        metadata: {
            let mut m = BTreeMap::new();
            if let Some(principal_id) = user_principal_id {
                m.insert("user_principal_id".into(), principal_id.to_owned());
            }
            m
        },
    }
}

/// The answer to a request carrying the cookie of a session an operator
/// revoked: 401 with a stable code the browser can branch on.
pub fn session_revoked() -> RouteDispatchError {
    let body = serde_json::json!({
        "error": "browser session revoked; launch a new session",
        "error_code": "browser_session_revoked",
    });
    RouteDispatchError::Structured {
        code: "browser_session_revoked".into(),
        status: 401,
        body,
        thread_id: None,
    }
}

/// The answer to a request on a key-bound session that did not carry a
/// valid signature by the bound key, or whose key lost its standing: 401 with
/// a stable code the browser can branch on.
pub fn bound_session_refused(
    refusal: crate::bound_session::BoundSessionRefusal,
) -> RouteDispatchError {
    let code = refusal.code();
    RouteDispatchError::Structured {
        code: code.into(),
        status: 401,
        body: serde_json::json!({
            "error": refusal.message(),
            "error_code": code,
        }),
        thread_id: None,
    }
}

/// Extract the `ryeos_session` cookie value from request headers.
fn extract_session_cookie(headers: &axum::http::HeaderMap) -> Option<String> {
    extract_session_cookie_impl(headers)
}

/// Visible for testing.
pub fn extract_session_cookie_for_test(headers: &axum::http::HeaderMap) -> Option<String> {
    extract_session_cookie_impl(headers)
}

fn extract_session_cookie_impl(headers: &axum::http::HeaderMap) -> Option<String> {
    let cookie_header = headers.get("cookie")?.to_str().ok()?;
    for cookie in cookie_header.split(';') {
        let trimmed = cookie.trim();
        if let Some(value) = trimmed.strip_prefix("ryeos_session=") {
            return Some(value.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;
    use axum::http::header::COOKIE;

    #[test]
    fn extract_session_cookie_found() {
        let mut headers = HeaderMap::new();
        headers.insert(
            COOKIE,
            "other=val; ryeos_session=abc-123; foo=bar".parse().unwrap(),
        );
        assert_eq!(
            extract_session_cookie(&headers),
            Some("abc-123".to_string())
        );
    }

    #[test]
    fn extract_session_cookie_first() {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, "ryeos_session=first".parse().unwrap());
        assert_eq!(extract_session_cookie(&headers), Some("first".to_string()));
    }

    #[test]
    fn extract_session_cookie_missing() {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, "other=val".parse().unwrap());
        assert_eq!(extract_session_cookie(&headers), None);
    }

    #[test]
    fn extract_session_cookie_no_cookie_header() {
        let headers = HeaderMap::new();
        assert_eq!(extract_session_cookie(&headers), None);
    }
}
