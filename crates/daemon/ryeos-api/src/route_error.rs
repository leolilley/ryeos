//! Route-config and route-dispatch errors.
//!
//! Extracted from the unified `dispatch_error` module so the daemon
//! retains its route-specific error types while the executor crate
//! owns `DispatchError`. Move target for Phase D: relocate alongside
//! the route compilation surface.

#[derive(thiserror::Error, Debug)]
pub enum RouteConfigError {
    #[error("duplicate route id '{id}': first at {first_source}, second at {second_source}")]
    DuplicateRouteId {
        id: String,
        first_source: String,
        second_source: String,
    },
    #[error("invalid methods for route '{id}': {reason}")]
    InvalidMethods { id: String, reason: String },
    #[error("route '{id}' uses reserved path '{path}' (conflicts with '{reserved}')")]
    ReservedPathPrefix {
        id: String,
        path: String,
        reserved: String,
    },
    #[error("unknown auth verifier '{name}' for route '{id}'")]
    UnknownVerifier { id: String, name: String },
    #[error("unknown response mode '{name}' for route '{id}'")]
    UnknownResponseMode { id: String, name: String },
    #[error("invalid limits for route '{id}': {reason}")]
    InvalidLimits { id: String, reason: String },
    #[error(
        "path collision between routes '{id_a}' and '{id_b}' on pattern '{pattern}' method {method}"
    )]
    PathCollision {
        id_a: String,
        id_b: String,
        pattern: String,
        method: String,
    },
    #[error("invalid path template: {reason}")]
    InvalidPathTemplate { id: String, reason: String },
    #[error("source '{src}' for route '{id}' requires auth '{required}', got '{got}'")]
    SourceAuthRequirement {
        id: String,
        src: String,
        required: String,
        got: String,
    },
    #[error("invalid source config for source '{src}' on route '{id}': {reason}")]
    InvalidSourceConfig {
        id: String,
        src: String,
        reason: String,
    },
    #[error("invalid response spec for route '{id}' in mode '{mode}': {reason}")]
    InvalidResponseSpec {
        id: String,
        mode: String,
        reason: String,
    },
    #[error("invalid authority declaration for route '{id}': {reason}")]
    InvalidRouteAuthority { id: String, reason: String },
    #[error("unknown streaming source '{src}' for route '{id}'")]
    UnknownStreamingSource { id: String, src: String },
    #[error("{0}")]
    Other(String),
}

#[derive(thiserror::Error, Debug)]
pub enum RouteDispatchError {
    #[error("not found")]
    NotFound,
    #[error("bad Last-Event-ID header")]
    BadLastEventId,
    #[error("unauthorized")]
    Unauthorized,
    /// Authenticated but denied — the caller's scopes don't include
    /// a required capability. Maps to 403 (not 401, since the identity
    /// is verified).
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    /// State conflict — collides with existing state the caller cannot
    /// override but is entitled to be told about. Maps to 409.
    #[error("conflict: {0}")]
    Conflict(String),
    /// A bounded daemon resource refused new work. The stable public code and
    /// generic message deliberately disclose neither resource occupancy nor
    /// whether any caller-selected identifier exists.
    #[error("service unavailable: {message}")]
    ServiceUnavailable { code: String, message: String },
    #[error("internal: {0}")]
    Internal(String),
    /// Structured error with a pre-built JSON body.
    /// The stable code is carried through the route boundary for
    /// dispatchers/observability; the body is emitted as-is and should
    /// include the public error code. The originating typed boundary carries
    /// the exact HTTP status; it is never reconstructed from the message.
    #[error("structured error: {code}")]
    Structured {
        code: String,
        status: u16,
        body: serde_json::Value,
        /// Durable service invocation identity, present only after an
        /// authoritative recorded root exists.
        thread_id: Option<String>,
    },
}

/// The body a handler route returns when it fails internally. A handler
/// route's caller may be unauthenticated, so the body names no path, digest,
/// item or cause; the detail goes to the daemon log.
pub(crate) const HANDLER_ROUTE_FAILURE: &str = "handler route failed";

impl RouteDispatchError {
    /// The answer for a selected item's input contract that could not be
    /// applied: a signer-standing refusal keeps its own status (403) and code,
    /// and everything else is a bad request as before.
    pub fn from_parameter_normalization(
        error: ryeos_app::command_invocation::ParameterNormalizationError,
    ) -> Self {
        match error.trust_code {
            Some(code) => Self::Structured {
                code: code.to_owned(),
                status: error.trust_status,
                body: ryeos_executor::structured_error::StructuredErrorPayload::generic(
                    code,
                    error.message,
                )
                .to_value(),
                thread_id: None,
            },
            None => Self::BadRequest(error.message),
        }
    }

    /// The typed 403 for a route run whose principal acts for no identity,
    /// answered before anything is stored.
    pub fn no_identity_refusal() -> Self {
        let refusal = ryeos_app::handler_error::typed_refusal(
            "route_principal_has_no_identity",
            403,
            "the caller acts for no identity on this node, so no run is started for it",
        );
        match refusal {
            ryeos_app::handler_error::HandlerError::Structured { status, code, body } => {
                Self::Structured {
                    code,
                    status,
                    body,
                    thread_id: None,
                }
            }
            other => Self::Internal(other.to_string()),
        }
    }

    /// The answer for a run the node refused to start because the caller acts
    /// for no identity: it keeps its own typed 403 and code, and nothing was
    /// stored for it. Any other failure is an internal one, as before.
    pub fn from_dispatch_failure(error: &ryeos_executor::dispatch_error::DispatchError) -> Self {
        if let ryeos_executor::dispatch_error::DispatchError::Internal(cause) = error
            && let Some(ryeos_app::handler_error::HandlerError::Structured { status, code, body }) =
                ryeos_app::handler_error::extract_handler_error(cause).as_ref()
            && code == "route_principal_has_no_identity"
        {
            return Self::Structured {
                code: code.clone(),
                status: *status,
                body: body.clone(),
                thread_id: None,
            };
        }
        Self::Internal(format!("dispatch failed: {error}"))
    }

    /// Replace an internal failure's detail with the fixed handler-route body
    /// and log the detail. Every other variant already carries a body chosen
    /// for the caller and passes through unchanged.
    pub(crate) fn conceal_handler_detail(self, route_id: &str, source_ref: &str) -> Self {
        match self {
            Self::Internal(detail) => {
                tracing::error!(
                    route = route_id,
                    source = source_ref,
                    %detail,
                    "handler route failed"
                );
                Self::Internal(HANDLER_ROUTE_FAILURE.to_owned())
            }
            other => other,
        }
    }
}

impl axum::response::IntoResponse for RouteDispatchError {
    fn into_response(self) -> axum::response::Response {
        use axum::http::StatusCode;
        match self {
            Self::Structured {
                status,
                body,
                thread_id,
                ..
            } => {
                let status =
                    StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                let mut response = (status, axum::Json(body)).into_response();
                if let Err(error) = crate::routes::invocation::attach_recorded_thread_header(
                    &mut response,
                    thread_id.as_deref(),
                ) {
                    return error.into_response();
                }
                response
            }
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                axum::Json(serde_json::json!({ "error": "not found" })),
            )
                .into_response(),
            Self::BadLastEventId => (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({ "error": "bad Last-Event-ID header" })),
            )
                .into_response(),
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({ "error": "unauthorized" })),
            )
                .into_response(),
            Self::Forbidden(msg) => (
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({ "error": msg })),
            )
                .into_response(),
            Self::BadRequest(msg) => (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({ "error": msg })),
            )
                .into_response(),
            Self::Conflict(msg) => (
                StatusCode::CONFLICT,
                axum::Json(serde_json::json!({ "error": msg })),
            )
                .into_response(),
            Self::ServiceUnavailable { code, message } => (
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(serde_json::json!({
                    "error": message,
                    "error_code": code,
                })),
            )
                .into_response(),
            Self::Internal(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({ "error": msg })),
            )
                .into_response(),
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use serde_json::json;

    use super::RouteDispatchError;

    #[tokio::test]
    async fn structured_error_response_emits_body_as_is() {
        let body = json!({
            "error": "contract_violation: `surface:test` (1 error, 0 warnings)",
            "error_code": "contract_violation",
            "details": {
                "errors": [{
                    "path": "launch.mode",
                    "code": "enum_mismatch",
                    "expected": "one of [\"cli_exec\", \"daemon_ui\"]",
                    "found": "\"ladnch_browser\"",
                }],
                "warnings": [],
            },
        });

        let response = RouteDispatchError::Structured {
            code: "contract_violation".into(),
            status: StatusCode::BAD_REQUEST.as_u16(),
            body: body.clone(),
            thread_id: Some("svc-failed-test".to_string()),
        }
        .into_response();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get("x-ryeos-thread-id")
                .and_then(|value| value.to_str().ok()),
            Some("svc-failed-test")
        );
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let actual: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(actual, body);
    }

    #[tokio::test]
    async fn every_signer_standing_refusal_answers_its_code_and_mapped_status_and_other_failures_stay_400()
     {
        use ryeos_app::command_invocation::ParameterNormalizationError;
        for refusal in ryeos_engine::trust::TrustError::signer_standing_samples() {
            let response = RouteDispatchError::from_parameter_normalization(
                ParameterNormalizationError::for_tests(
                    "resolve command input contract: x",
                    Some(&refusal),
                ),
            )
            .into_response();
            assert_eq!(
                response.status().as_u16(),
                refusal.signer_standing_status(),
                "{}",
                refusal.code()
            );
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["code"], refusal.code());
        }
        let plain = RouteDispatchError::from_parameter_normalization(
            ParameterNormalizationError::for_tests("bad input", None),
        )
        .into_response();
        assert_eq!(plain.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn conflict_maps_to_409_with_error_body() {
        let msg = "schedule 'snap-track-feed' in this project is registered by a \
                   different principal; deregister it on the remote or run the sync as \
                   its owner";
        let response = RouteDispatchError::Conflict(msg.to_string()).into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let actual: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(actual, json!({ "error": msg }));
    }

    #[tokio::test]
    async fn handler_internal_failure_body_is_fixed() {
        let detail = "canonicalize /srv/node/.ryeos/bundles/x/.ryeos/tools/x/t.py: no such file";
        let response = RouteDispatchError::Internal(detail.to_owned())
            .conceal_handler_detail("probe/anonymous", "tool:x/t")
            .into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let actual: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(actual, json!({ "error": super::HANDLER_ROUTE_FAILURE }));
    }

    #[test]
    fn handler_concealment_keeps_caller_facing_refusals() {
        match RouteDispatchError::BadRequest("invalid JSON body: eof".to_owned())
            .conceal_handler_detail("probe/anonymous", "tool:x/t")
        {
            RouteDispatchError::BadRequest(message) => {
                assert_eq!(message, "invalid JSON body: eof")
            }
            other => panic!("expected the caller-facing refusal unchanged, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn typed_service_unavailable_maps_to_503_without_resource_details() {
        let response = RouteDispatchError::ServiceUnavailable {
            code: "launch_planning_capacity_exceeded".to_string(),
            message: "launch planning capacity is temporarily unavailable".to_string(),
        }
        .into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let actual: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            actual,
            json!({
                "error": "launch planning capacity is temporarily unavailable",
                "error_code": "launch_planning_capacity_exceeded",
            })
        );
        assert!(actual.get("launch_id").is_none());
        assert!(actual.get("requested_by").is_none());
        assert!(actual.get("pending_rows").is_none());
    }
}
