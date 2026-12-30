//! `browser_launch` response mode — consume a browser launch token, set the
//! session cookie, and redirect to the browser shell.
//!
//! This is intentionally separate from `json`: `service:ui/launch` returns a
//! structured envelope so tests and service callers can inspect it, while the
//! HTTP browser route must translate that envelope into `Set-Cookie` + redirect.
//! A cookie with `max_age: 0` clears the cookie, which is how a session end
//! reaches the browser.

use std::sync::Arc;

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;

use super::{cors_policy, frame_policy};
use crate::route_error::{RouteConfigError, RouteDispatchError};
use crate::routes::compile::{
    CompiledResponseMode, CompiledRoute, ResponseMode, RouteDispatchContext,
};
use crate::routes::interpolation;
use crate::routes::invocation::{
    CompiledRouteInvocation, InvocationCheck, RouteInvocationContext, RouteInvocationOutput,
    RouteInvocationResult, attach_recorded_thread_header,
};
use ryeos_engine::route_raw::RawRouteSpec;

pub struct BrowserLaunchMode {
    pub service_descriptors: &'static [crate::registry::ServiceDescriptor],
    pub kinds: std::sync::Arc<ryeos_engine::kind_registry::KindRegistry>,
}

pub struct CompiledBrowserLaunchMode {
    invoker: Arc<dyn CompiledRouteInvocation>,
    source_config_template: serde_json::Value,
    /// The route declares `response.frame_policy`.
    frame_policy: bool,
}

impl ResponseMode for BrowserLaunchMode {
    fn key(&self) -> &'static str {
        "browser_launch"
    }

    fn carries_frame_policy(&self) -> bool {
        true
    }

    fn compile(
        &self,
        raw: &RawRouteSpec,
    ) -> Result<Arc<dyn CompiledResponseMode>, RouteConfigError> {
        if raw.execute.is_some() {
            return Err(RouteConfigError::InvalidResponseSpec {
                id: raw.id.clone(),
                mode: self.key().into(),
                reason: "browser_launch mode must not have a top-level 'execute' block".into(),
            });
        }
        if raw.response.status.is_some()
            || raw.response.content_type.is_some()
            || raw.response.body_b64.is_some()
        {
            return Err(RouteConfigError::InvalidResponseSpec {
                id: raw.id.clone(),
                mode: self.key().into(),
                reason: "browser_launch mode must not set static-mode fields \
                    (status / content_type / body_b64)"
                    .into(),
            });
        }

        let source_str = raw.response.source.as_deref().ok_or_else(|| {
            RouteConfigError::InvalidSourceConfig {
                id: raw.id.clone(),
                src: self.key().into(),
                reason: "browser_launch mode requires `response.source`".into(),
            }
        })?;

        let (invoker, _) = crate::routes::invokers::compile_canonical_ref_invoker_with_descriptors(
            source_str,
            &raw.id,
            self.service_descriptors,
            &self.kinds,
        )?;

        interpolation::require_literal_project_path(
            &raw.response.source_config,
            &raw.id,
            self.key(),
        )?;
        if !raw.response.source_config.is_null() {
            let declared = extract_path_captures(&raw.path);
            interpolation::validate_path_templates(
                &raw.response.source_config,
                &declared,
                &raw.id,
                self.key(),
            )?;
        }

        Ok(Arc::new(CompiledBrowserLaunchMode {
            invoker,
            source_config_template: raw.response.source_config.clone(),
            frame_policy: raw.response.frame_policy,
        }))
    }
}

#[axum::async_trait]
impl CompiledResponseMode for CompiledBrowserLaunchMode {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    async fn handle(
        &self,
        compiled: &CompiledRoute,
        ctx: RouteDispatchContext,
    ) -> Result<axum::response::Response, RouteDispatchError> {
        // The launch answer sets the session cookie: never for a request that
        // names another site's origin. Refused before the single-use token is
        // spent.
        if !cors_policy::session_cookie_admitted(&ctx.state, &ctx.request_parts.headers) {
            return Err(RouteDispatchError::Forbidden(
                "a launch cannot be answered to another site's page".to_owned(),
            ));
        }
        let frame_policy = if self.frame_policy {
            Some(frame_policy::current(&ctx.state)?.clone())
        } else {
            None
        };
        let input = if !self.source_config_template.is_null() {
            interpolation::interpolate_path(&self.source_config_template, &ctx.captures)?
        } else {
            serde_json::Value::Object(serde_json::Map::new())
        };

        // The activation's recorded run belongs to the identity whose key
        // minted the token: the token is read, not spent.
        let mut principal = ctx.principal;
        if let Some(reader) = ctx
            .state
            .extensions
            .get::<ryeos_app::launch_token_minter::LaunchTokenMinterReader>()
        {
            let token = input
                .get("token")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            // A token no one holds keeps the caller as it came: the service
            // gate then asks a keyless caller to authenticate (401) or
            // refuses the token, and a caller with no identity starts no run.
            if let Some(minter) = reader.minter_of(token) {
                principal.id = minter;
            }
        }

        let inv_ctx = RouteInvocationContext {
            route_id: compiled.id.clone().into(),
            method: ctx.request_parts.method,
            uri: ctx.request_parts.uri,
            captures: std::collections::BTreeMap::from_iter(ctx.captures),
            headers: ctx.request_parts.headers,
            body_raw: ctx.body_raw,
            input,
            principal: Some(principal),
            workspace_lifeline: None,
            launch_timings: None,
            state: ctx.state,
            publication: ctx.publication,
            webhook_dedupe: ctx.webhook_dedupe,
            arrival: crate::auth::RequestArrival::of(&ctx.request_parts.extensions),
        };

        let result = crate::routes::invocation::invoke_checked(
            self.invoker.as_ref(),
            InvocationCheck {
                expected_output: RouteInvocationOutput::Json,
            },
            inv_ctx,
        )
        .await?;

        let RouteInvocationResult::Json { value, thread_id } = result else {
            unreachable!("invoke_checked enforces Json")
        };

        let mut response = launch_response(&value)?;
        if let Some(policy) = &frame_policy {
            frame_policy::apply(response.headers_mut(), policy)?;
        }
        attach_recorded_thread_header(&mut response, thread_id.as_deref())?;
        Ok(response)
    }
}

/// The redirect that carries the session cookie. The launch URL holds the
/// token, so the answer tells the browser never to send it on as a referrer and
/// never to keep the answer.
fn launch_response(
    value: &serde_json::Value,
) -> Result<axum::response::Response, RouteDispatchError> {
    let redirect = value
        .get("redirect")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            RouteDispatchError::Internal("browser_launch response missing redirect".to_string())
        })?;
    let cookie = value.get("cookie").ok_or_else(|| {
        RouteDispatchError::Internal("browser_launch response missing cookie".to_string())
    })?;
    let cookie_header = cookie_header(cookie)?;

    let mut response = StatusCode::SEE_OTHER.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::LOCATION,
        HeaderValue::from_str(redirect).map_err(|e| {
            RouteDispatchError::Internal(format!("invalid browser_launch redirect: {e}"))
        })?,
    );
    headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie_header).map_err(|e| {
            RouteDispatchError::Internal(format!("invalid browser_launch cookie: {e}"))
        })?,
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

fn cookie_header(cookie: &serde_json::Value) -> Result<String, RouteDispatchError> {
    let name = cookie.get("name").and_then(|v| v.as_str()).ok_or_else(|| {
        RouteDispatchError::Internal("browser_launch cookie missing name".to_string())
    })?;
    let value = cookie
        .get("value")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            RouteDispatchError::Internal("browser_launch cookie missing value".to_string())
        })?;
    let path = cookie.get("path").and_then(|v| v.as_str()).unwrap_or("/");
    let same_site = cookie
        .get("same_site")
        .and_then(|v| v.as_str())
        .unwrap_or("Lax");
    let http_only = cookie
        .get("http_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let secure = cookie
        .get("secure")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut header = format!("{name}={value}; Path={path}; SameSite={same_site}");
    if let Some(max_age) = cookie.get("max_age").and_then(|v| v.as_u64()) {
        header.push_str(&format!("; Max-Age={max_age}"));
    }
    if http_only {
        header.push_str("; HttpOnly");
    }
    if secure {
        header.push_str("; Secure");
    }
    Ok(header)
}

fn extract_path_captures(path: &str) -> Vec<String> {
    let mut captures = Vec::new();
    let mut chars = path.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '{' {
            continue;
        }
        let mut name = String::new();
        while let Some(&next) = chars.peek() {
            chars.next();
            if next == '}' {
                break;
            }
            name.push(next);
        }
        if !name.is_empty() {
            captures.push(name);
        }
    }
    captures
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_launch_answer_forbids_referrers_and_caching_and_hides_the_token() {
        let token = "0123456789abcdef-launch-token";
        // The service answer never holds the token, so the redirect cannot.
        let response = launch_response(&serde_json::json!({
            "session_id": "s",
            "redirect": "/ui",
            "cookie": {
                "name": "ryeos_session",
                "value": "session-value",
                "path": "/ui",
                "same_site": "Strict",
                "http_only": true,
            },
        }))
        .unwrap();

        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let headers = response.headers();
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers[header::LOCATION], "/ui");
        assert!(!headers[header::LOCATION].to_str().unwrap().contains(token));
        // The session cookie is the only cookie the answer sets.
        assert_eq!(headers.get_all(header::SET_COOKIE).iter().count(), 1);
    }

    #[test]
    fn cookie_header_clears_a_cookie_with_zero_max_age() {
        let header = cookie_header(&serde_json::json!({
            "name": "ryeos_session",
            "value": "",
            "path": "/ui",
            "same_site": "Strict",
            "http_only": true,
            "max_age": 0,
        }))
        .unwrap();

        assert_eq!(
            header,
            "ryeos_session=; Path=/ui; SameSite=Strict; Max-Age=0; HttpOnly"
        );
    }

    #[test]
    fn cookie_header_formats_browser_session_cookie() {
        // Mirrors the production envelope from `service:ui/launch`,
        // which sets SameSite=Strict.
        let header = cookie_header(&serde_json::json!({
            "name": "ryeos_session",
            "value": "abc",
            "path": "/ui",
            "same_site": "Strict",
            "http_only": true,
            "secure": true,
        }))
        .unwrap();

        assert_eq!(
            header,
            "ryeos_session=abc; Path=/ui; SameSite=Strict; HttpOnly; Secure"
        );
    }
}
