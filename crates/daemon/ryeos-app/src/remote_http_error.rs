//! A remote node's HTTP refusal, kept typed from the outbound client to the local service boundary.
//!
//! [`RemoteHttpError`] is what the outbound client returns when an authenticated remote node answers
//! with a non-success status. [`crate::handler_error::extract_handler_error`] finds it by type in an
//! error chain and answers with [`remote_http_handler_error`], so every handler that lets the error
//! bubble reports the same typed refusal, and none of them turns the peer's decision into a local 500.

use serde_json::Value;

use crate::handler_error::HandlerError;

/// HTTP error from a remote-node call, carrying the status code and the **full
/// request URL** so callers can react to a specific failure and so an operator
/// can see *which host* answered. A bare path hides the most common cause of a
/// confusing 404: the remote URL in config points at the wrong node, so the
/// route truly isn't there at that URL even though it exists on the real node.
#[derive(Debug)]
pub struct RemoteHttpError {
    pub method: &'static str,
    /// Full URL hit (base_url + path), e.g. `https://node.example.com/project/apply-snapshot`.
    pub url: String,
    pub status: reqwest::StatusCode,
    pub body: String,
}

impl std::fmt::Display for RemoteHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} returned {}: {}",
            self.method, self.url, self.status, self.body
        )
    }
}

impl std::error::Error for RemoteHttpError {}

/// Preserve an authenticated remote node's bounded HTTP failure at the local
/// service boundary. A remote 4xx is not a local 500, and callers need the
/// exact status to distinguish an admission refusal from an uncertain
/// transport failure. Non-HTTP failures remain internal because no remote
/// application decision was received.
///
/// The peer's own typed code, when its body is a typed error, is carried as
/// `remote.code` beside the status; it is absent when the body has none.
pub fn remote_http_handler_error(http: &RemoteHttpError, context: &str) -> HandlerError {
    let status = http.status.as_u16();
    let remote_body = serde_json::from_str::<Value>(&http.body)
        .unwrap_or_else(|_| Value::String(http.body.clone()));
    // The remote's own typed refusal says whether reissuing can succeed; the
    // wrapper follows it. Only a body that does not say falls back to the
    // status class.
    let retryable = remote_body
        .get("retryable")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            http.status.is_server_error() || http.status == reqwest::StatusCode::TOO_MANY_REQUESTS
        });
    let mut remote = serde_json::json!({
        "method": http.method,
        "url": http.url,
        "status": status,
        "body": remote_body,
    });
    if let Some(code) = remote_body_code(&remote["body"]) {
        remote["code"] = Value::String(code);
    }
    HandlerError::Structured {
        code: "remote_http_error".to_owned(),
        status,
        body: serde_json::json!({
            "code": "remote_http_error",
            "error": format!("{context}: remote node returned HTTP {status}"),
            "remote": remote,
            "retryable": retryable,
        }),
    }
}

/// The peer's typed code: the string `code` of a JSON object body. Never read from text.
fn remote_body_code(body: &Value) -> Option<String> {
    body.get("code")
        .and_then(Value::as_str)
        .filter(|code| !code.is_empty())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests;
