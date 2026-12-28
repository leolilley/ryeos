use anyhow::Result;
use serde_json::json;

use crate::uds::protocol::{RpcRequest, RpcResponse};
use ryeos_app::state::AppState;

#[cfg(test)]
pub(crate) async fn dispatch(request: RpcRequest, state: &AppState) -> RpcResponse {
    dispatch_on(request, state, None, super::SocketSurface::Operator).await
}

#[cfg(test)]
pub(crate) async fn dispatch_on(
    request: RpcRequest,
    state: &AppState,
    peer: Option<&super::AuthenticatedUnixPeer>,
    surface: super::SocketSurface,
) -> RpcResponse {
    let lifecycle = super::ready_lifecycle_response(state);
    dispatch_with_state(request, Some(state), None, &lifecycle, peer, None, surface).await
}

/// The dynamic server's routing without peer credentials, as the tests drive
/// it; the transport always passes the credentials it read.
#[cfg(test)]
pub(super) async fn dispatch_dynamic(
    request: RpcRequest,
    state: &super::DynamicServerState,
    peer: Option<&super::AuthenticatedUnixPeer>,
    surface: super::SocketSurface,
) -> RpcResponse {
    dispatch_dynamic_with_credentials(request, state, peer, None, surface).await
}

/// Route one request on the dynamic server, with the peer credentials the
/// transport read; `lifecycle.identity_proof` names them in what it signs.
pub(super) async fn dispatch_dynamic_with_credentials(
    request: RpcRequest,
    state: &super::DynamicServerState,
    peer: Option<&super::AuthenticatedUnixPeer>,
    credentials: Option<lillux::PeerCredentials>,
    surface: super::SocketSurface,
) -> RpcResponse {
    if request.method == ryeos_api::operator_socket::SERVICE_REQUEST_METHOD {
        // The callback-only socket answers it as it answers any method it
        // does not serve.
        if surface != super::SocketSurface::Operator {
            return unknown_method(request.request_id, &request.method);
        }
        return match state.signed_requests() {
            Some(service) => service_request(request, service).await,
            None => application_unavailable(request.request_id, &state.lifecycle()),
        };
    }
    let lifecycle = state.lifecycle();
    let application = state.application();
    let app = application
        .as_ref()
        .map(|publication| publication.app().as_ref());
    let response = dispatch_with_state(
        request,
        app,
        application.as_deref(),
        &lifecycle,
        peer,
        credentials,
        surface,
    )
    .await;
    drop(application);
    response
}

async fn dispatch_with_state(
    request: RpcRequest,
    state: Option<&AppState>,
    publication: Option<&ryeos_executor::SelectedApplicationPublication>,
    lifecycle: &ryeos_node::LifecycleResponse,
    peer: Option<&super::AuthenticatedUnixPeer>,
    credentials: Option<lillux::PeerCredentials>,
    surface: super::SocketSurface,
) -> RpcResponse {
    // The surface gate precedes routing for both sockets. A refused method is
    // answered exactly like an unknown one, so the callback-only socket does
    // not confirm which unauthenticated methods the control socket serves.
    if !surface.admits(&request.method) {
        return unknown_method(request.request_id, &request.method);
    }
    match request.method.as_str() {
        // Local lifecycle control has no public HTTP surface.
        "lifecycle.status" => lifecycle_status(request.request_id, lifecycle, state),

        // A signed answer to a challenge, proving to a pinned local client
        // that this process holds the node key. The control socket only: the
        // callback-only socket admits `runtime.*` alone.
        "lifecycle.identity_proof" => {
            identity_proof(request.request_id, &request.params, credentials, state).await
        }

        // The UDS-only health read remains available to ready clients, but it
        // is not a bootstrap alias for lifecycle.status. Before Ready,
        // only lifecycle.status is externally admitted.
        "system.health" => {
            if lifecycle.status == ryeos_node::LifecycleWireState::Running && lifecycle.ready {
                system_health(request.request_id, state, lifecycle)
            } else {
                application_unavailable(request.request_id, lifecycle)
            }
        }

        // Runtime callbacks retain their token-gated service dispatcher.
        other if other.starts_with("runtime.") => {
            if lifecycle.status == ryeos_node::LifecycleWireState::Failed {
                application_unavailable(request.request_id, lifecycle)
            } else {
                match state {
                    Some(state) => rpc_result(
                        request.request_id,
                        super::dispatch_runtime_method_with_publication(
                            other,
                            &request.params,
                            state,
                            peer,
                            publication,
                        )
                        .await,
                    ),
                    None => application_unavailable(request.request_id, lifecycle),
                }
            }
        }
        other => unknown_method(request.request_id, other),
    }
}

/// SHA-256 of this process's own executable image, computed at most once.
///
/// A digest taken once stays true for the life of the process: the kernel
/// refuses writes to the file of an executing image (ETXTBSY), and replacing
/// that file on disk by rename or unlink, as an upgrade does, leaves
/// `/proc/self/exe` pointing at the original inode. The bytes of the running
/// image therefore never change after start. Hashing a large binary on every
/// proof made a proof slower than a caller's deadline on a loaded host.
static OWN_EXECUTABLE_SHA256: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The cached digest of this process's own executable image. Only a
/// successful read is kept: a failed read is reported to its caller and tried
/// again on the next call, so a transient error at start does not leave every
/// later proof unavailable.
pub(crate) fn own_executable_sha256() -> Result<String> {
    cache_successful_digest(&OWN_EXECUTABLE_SHA256, lillux::current_executable_sha256)
}

/// Return the cached value, or compute it and keep it only when it succeeds.
fn cache_successful_digest(
    cell: &std::sync::OnceLock<String>,
    compute: impl FnOnce() -> Result<String>,
) -> Result<String> {
    if let Some(digest) = cell.get() {
        return Ok(digest.clone());
    }
    let digest = compute()?;
    Ok(cell.get_or_init(|| digest).clone())
}

/// Compute the executable digest now, so the first identity proof does not
/// pay for it. A failure is logged and does not stop the daemon: each proof
/// tries the read again, and reports it unavailable while it still fails.
pub fn prime_own_executable_sha256() {
    if let Err(error) = own_executable_sha256() {
        tracing::warn!(
            error = %format!("{error:#}"),
            "cannot digest the daemon executable yet; each identity proof tries again"
        );
    }
}

/// Answer `lifecycle.identity_proof`. The daemon builds the whole signed body
/// itself from the kernel's peer credentials, its own pid and image, and the
/// caller's challenge; nothing else of the request is signed. Before the node
/// signing key is available (no application published yet) the answer is the
/// unsigned `locked` form.
async fn identity_proof(
    request_id: u64,
    params: &serde_json::Value,
    credentials: Option<lillux::PeerCredentials>,
    state: Option<&AppState>,
) -> RpcResponse {
    let Some(client) = credentials else {
        return RpcResponse::err(
            request_id,
            ryeos_node::daemon_identity::CODE_PROOF_UNAVAILABLE,
            "the connection's peer credentials are unavailable",
        );
    };
    let signer = state.map(|state| state.identity.clone());
    let params = params.clone();
    let answered = tokio::task::spawn_blocking(move || {
        ryeos_node::daemon_identity::answer_identity_proof(
            &params,
            client,
            lillux::current_process_credentials().pid,
            signer.as_deref(),
            own_executable_sha256,
        )
    })
    .await;
    match answered {
        Ok(Ok(response)) => RpcResponse::ok(request_id, json!(response)),
        Ok(Err(refusal)) => RpcResponse::err(request_id, refusal.code, refusal.message),
        Err(error) => RpcResponse::err(
            request_id,
            ryeos_node::daemon_identity::CODE_PROOF_UNAVAILABLE,
            format!("identity proof task failed: {error}"),
        ),
    }
}

fn system_health(
    request_id: u64,
    state: Option<&AppState>,
    lifecycle: &ryeos_node::LifecycleResponse,
) -> RpcResponse {
    if lifecycle.status == ryeos_node::LifecycleWireState::Failed {
        return RpcResponse::ok(
            request_id,
            json!({
                "status": "failed",
                "ready": false,
                "startup": &lifecycle.startup,
            }),
        );
    }
    let Some(state) = state else {
        return RpcResponse::ok(
            request_id,
            json!({
                "status": "starting",
                "ready": false,
                "startup": &lifecycle.startup,
            }),
        );
    };
    let thread_projection = state.state_store.projection_health_snapshot();
    let status = if thread_projection.status
        == ryeos_app::projection_health::ThreadProjectionState::Current
    {
        "ok"
    } else {
        "degraded"
    };
    RpcResponse::ok(
        request_id,
        json!({
            "status": status,
            "ready": lifecycle.ready,
            "startup": &lifecycle.startup,
            "thread_projection": thread_projection,
        }),
    )
}

fn lifecycle_status(
    request_id: u64,
    lifecycle: &ryeos_node::LifecycleResponse,
    state: Option<&AppState>,
) -> RpcResponse {
    if lifecycle.status != ryeos_node::LifecycleWireState::Running {
        return RpcResponse::ok(request_id, json!(lifecycle));
    }
    let window = state.and_then(live_service_window);
    let waiting = live_capacity_waiting();
    if window.is_none() && waiting.is_none() {
        return RpcResponse::ok(request_id, json!(lifecycle));
    }
    let mut lifecycle = lifecycle.clone();
    lifecycle.service_window = window;
    lifecycle.capacity_waiting = waiting;
    RpcResponse::ok(request_id, json!(lifecycle))
}

/// The launches held waiting for a free process scope, read live from the
/// queue itself; nothing is read from the database.
fn live_capacity_waiting() -> Option<ryeos_node::CapacityWaiting> {
    ryeos_app::execution_resources::capacity_gate()
        .waiting()
        .map(
            |(launches, longest_wait_seconds)| ryeos_node::CapacityWaiting {
                launches,
                longest_wait_seconds,
            },
        )
}

/// The running incarnation's headroom before its planned rollover, read live
/// from the same reader admission uses. A node without a native service has
/// none; a factory that already refuses service is past its window, so it
/// reports none either.
fn live_service_window(state: &AppState) -> Option<ryeos_node::ServiceWindow> {
    let reader = state
        .extensions
        .get::<ryeos_app::native_headroom::NativeServiceHeadroomReader>()?;
    let headroom = reader.current().ok()?;
    Some(service_window_at(
        headroom,
        u64::try_from(lillux::time::timestamp_millis()).unwrap_or(0) / 1_000,
    ))
}

fn service_window_at(
    headroom: ryeos_app::native_headroom::NativeServiceHeadroom,
    now_unix_secs: u64,
) -> ryeos_node::ServiceWindow {
    ryeos_node::ServiceWindow {
        seconds_until_rollover: headroom.service_seconds,
        work_steps_until_rollover: headroom.work_steps,
        rolls_at: lillux::time::iso8601_from_unix_secs(
            now_unix_secs.saturating_add(headroom.service_seconds),
        ),
    }
}

/// One signed service request carried as data: `method`, `path` (with its
/// query), `headers` (signed-request headers and content type only) and
/// `body` (base64). It goes to the HTTP listener's own admission and router;
/// the answer carries the status, the same header allow-list and the body.
async fn service_request(request: RpcRequest, service: super::SignedRequestService) -> RpcResponse {
    use base64::Engine as _;
    let id = request.request_id;
    let refuse = |message: String| RpcResponse::err(id, "service_request_invalid", message);
    let params = &request.params;
    let text = |name: &str| params.get(name).and_then(serde_json::Value::as_str);
    let (Some(method), Some(path)) = (text("method"), text("path")) else {
        return refuse("service.request names a method and a path".to_owned());
    };
    let body = match text("body").map(|body| base64::engine::general_purpose::STANDARD.decode(body))
    {
        None => Vec::new(),
        Some(Ok(body)) => body,
        Some(Err(_)) => return refuse("body is not base64".to_owned()),
    };
    let mut builder = axum::http::Request::builder().method(method).uri(path);
    if let Some(headers) = params.get("headers").and_then(serde_json::Value::as_object) {
        for (name, value) in headers {
            let Ok(header) = axum::http::HeaderName::from_bytes(name.as_bytes()) else {
                return refuse(format!("header {name:?} is not a header name"));
            };
            if !ryeos_api::operator_socket::header_allowed(&header) {
                return refuse(format!("header {name:?} may not travel on the socket"));
            }
            let Some(value) = value.as_str() else {
                return refuse(format!("header {name:?} is not text"));
            };
            builder = builder.header(header, value);
        }
    }
    let http_request = match builder.body(axum::body::Body::from(body)) {
        Ok(http_request) => http_request,
        Err(error) => return refuse(format!("not a request: {error}")),
    };
    let response = service(http_request).await;
    let status = response.status().as_u16();
    let headers: serde_json::Map<String, serde_json::Value> = response
        .headers()
        .iter()
        .filter(|(name, _)| ryeos_api::operator_socket::header_allowed(name))
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_owned(), json!(value)))
        })
        .collect();
    match axum::body::to_bytes(response.into_body(), super::MAX_UDS_IN_FLIGHT_FRAME_BYTES).await {
        Ok(body) => RpcResponse::ok(
            id,
            json!({
                "status": status,
                "headers": headers,
                "body": base64::engine::general_purpose::STANDARD.encode(body),
            }),
        ),
        Err(error) => RpcResponse::err(id, "service_response_too_large", error.to_string()),
    }
}

fn unknown_method(request_id: u64, method: &str) -> RpcResponse {
    RpcResponse::err(
        request_id,
        "unknown_method",
        format!("unknown rpc method: {method}"),
    )
}

fn application_unavailable(
    request_id: u64,
    lifecycle: &ryeos_node::LifecycleResponse,
) -> RpcResponse {
    let failed = lifecycle.status == ryeos_node::LifecycleWireState::Failed;
    RpcResponse::classified_err(
        request_id,
        if failed {
            "node_startup_failed"
        } else {
            "node_starting"
        },
        if failed {
            lifecycle
                .error
                .as_deref()
                .unwrap_or("daemon startup failed")
        } else {
            "daemon application state is not ready"
        },
        !failed,
        json!({
            "phase": lifecycle.startup.phase,
            "sequence": lifecycle.startup.sequence,
            "elapsed_ms": lifecycle.startup.elapsed_ms,
            "retry_after_ms": if failed { None } else { Some(250u64) },
            "startup": &lifecycle.startup,
        }),
    )
}

/// The answer to a callback that arrives after shutdown closed admission, or
/// that was waiting when it closed: typed, retryable at the next start, and
/// written before the request did anything durable.
pub(super) fn shutting_down(
    request_id: u64,
    closed: &ryeos_app::app_state_tasks::AppStateTasksClosed,
) -> RpcResponse {
    RpcResponse::classified_err(
        request_id,
        ryeos_app::app_state_tasks::SHUTDOWN_REFUSAL_CODE,
        closed.to_string(),
        true,
        json!({ "code": ryeos_app::app_state_tasks::SHUTDOWN_REFUSAL_CODE }),
    )
}

fn rpc_result(request_id: u64, result: Result<serde_json::Value>) -> RpcResponse {
    match result {
        Ok(value) => RpcResponse::ok(request_id, value),
        // `{:#}` walks the anyhow cause chain so callers see the root cause,
        // not only a top-level handler context line.
        Err(err) => {
            if let Some(closed) =
                err.downcast_ref::<ryeos_app::app_state_tasks::AppStateTasksClosed>()
            {
                return shutting_down(request_id, closed);
            }
            if let Some(dispatch) =
                err.downcast_ref::<ryeos_executor::dispatch_error::DispatchError>()
            {
                return RpcResponse::classified_err(
                    request_id,
                    dispatch.code(),
                    dispatch.to_string(),
                    dispatch.retryable(),
                    json!({ "code": dispatch.code() }),
                );
            }
            // A launch refused while preparing carries its typed refusal inside
            // the launch error a handler propagates with `?`; the code must
            // survive that wrapper, not fall to `request_failed` text.
            if let Some(
                ryeos_executor::execution::launch::BuildAndLaunchError::LaunchPreparation(dispatch),
            ) = err.downcast_ref::<ryeos_executor::execution::launch::BuildAndLaunchError>()
            {
                return RpcResponse::classified_err(
                    request_id,
                    dispatch.code(),
                    dispatch.to_string(),
                    dispatch.retryable(),
                    json!({ "code": dispatch.code() }),
                );
            }
            if let Some(refusal) =
                err.downcast_ref::<ryeos_app::runtime_item_author_service::AuthorItemRefusal>()
            {
                return RpcResponse::classified_err(
                    request_id,
                    refusal.code(),
                    refusal.to_string(),
                    false,
                    json!({ "code": refusal.code() }),
                );
            }
            if let Some(refusal) =
                err.downcast_ref::<ryeos_app::event_store_service::AttachmentRefusal>()
            {
                return RpcResponse::classified_err(
                    request_id,
                    refusal.code(),
                    refusal.to_string(),
                    false,
                    json!({ "code": refusal.code() }),
                );
            }
            if let Some(refusal) =
                ryeos_app::native_headroom::NativeHeadroomInsufficient::find(&err)
            {
                let mut details = refusal.details();
                details["code"] = json!(refusal.code());
                return RpcResponse::classified_err(
                    request_id,
                    refusal.code(),
                    refusal.to_string(),
                    false,
                    details,
                );
            }
            if let Some(refusal) = ryeos_app::accounting_db::ProviderOutcomeUnknown::find(&err) {
                return RpcResponse::classified_err(
                    request_id,
                    refusal.code(),
                    refusal.to_string(),
                    false,
                    json!({ "code": refusal.code() }),
                );
            }
            RpcResponse::err(
                request_id,
                ryeos_runtime::callback::UNCLASSIFIED_CALLBACK_CODE,
                format!("{err:#}"),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_executable_digest_is_computed_once_and_repeated() {
        let first = own_executable_sha256().unwrap();
        let second = own_executable_sha256().unwrap();
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);
        let cached = OWN_EXECUTABLE_SHA256
            .get()
            .expect("the first call fills the cache");
        assert_eq!(cached, &first);
    }

    #[test]
    fn a_failed_digest_read_is_not_cached_and_a_success_is() {
        let cell = std::sync::OnceLock::new();
        let failed = cache_successful_digest(&cell, || Err(anyhow::anyhow!("transient")));
        assert!(failed.is_err());
        assert!(cell.get().is_none(), "a failure must not fill the cache");
        let read = cache_successful_digest(&cell, || Ok("a".repeat(64))).unwrap();
        assert_eq!(read, "a".repeat(64));
        let cached = cache_successful_digest(&cell, || -> Result<String> {
            panic!("a cached digest is never recomputed")
        })
        .unwrap();
        assert_eq!(cached, "a".repeat(64));
    }

    #[test]
    fn unknown_method_preserves_code_message_and_request_id() {
        let response = unknown_method(41, "nonexistent.method");
        assert_eq!(response.request_id, 41);
        let error = response.error.expect("unknown method error");
        assert_eq!(error.code, "unknown_method");
        assert_eq!(error.message, "unknown rpc method: nonexistent.method");
    }

    #[test]
    fn an_unknown_provider_outcome_keeps_its_typed_code_through_the_rpc_layer() {
        let error = anyhow::Error::new(ryeos_app::accounting_db::ProviderOutcomeUnknown {
            thread_id: "T-1".to_string(),
            turn: 3,
            attempt_number: 1,
            predecessor_generation: "G-1".to_string(),
            detail: "settled".to_string(),
        })
        .context("handler context");
        let response = rpc_result(7, Err(error));
        let error = response.error.expect("typed refusal");
        assert_eq!(error.code, "provider_attempt_outcome_unknown");
        assert!(
            error.message.contains("this turn was not resumed"),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_launch_preparation_refusal_keeps_its_code_through_the_launch_error_wrapper() {
        use ryeos_executor::dispatch_error::DispatchError;
        use ryeos_executor::execution::launch::BuildAndLaunchError;
        let launch_error = BuildAndLaunchError::from(DispatchError::LaunchPolicyForbidden {
            code: "executor_identity_changed".to_owned(),
            message: "binary `worker` hash mismatch".to_owned(),
            binding: None,
        });
        let error = anyhow::Error::new(launch_error).context("follow child preparation");
        let response = rpc_result(9, Err(error));
        let error = response.error.expect("typed refusal");
        assert_eq!(error.code, "executor_identity_changed");
        assert!(error.message.contains("hash mismatch"), "{}", error.message);
        // Any other launch error stays an ordinary request failure.
        let internal = anyhow::Error::new(BuildAndLaunchError::Internal(anyhow::anyhow!("boom")));
        let response = rpc_result(10, Err(internal));
        assert_eq!(response.error.expect("failure").code, "request_failed");
    }

    #[test]
    fn runtime_failure_preserves_full_error_chain() {
        let error = anyhow::anyhow!("root cause").context("handler context");
        let response = rpc_result(42, Err(error));
        assert_eq!(response.request_id, 42);
        let error = response.error.expect("request failure");
        assert_eq!(error.code, "request_failed");
        assert_eq!(error.message, "handler context: root cause");
    }

    #[test]
    fn service_window_reports_the_headroom_and_its_wall_clock_point() {
        let window = service_window_at(
            ryeos_app::native_headroom::NativeServiceHeadroom {
                work_steps: 61_000_000,
                service_seconds: 3_600,
            },
            0,
        );
        assert_eq!(window.seconds_until_rollover, 3_600);
        assert_eq!(window.work_steps_until_rollover, 61_000_000);
        assert_eq!(window.rolls_at, "1970-01-01T01:00:00Z");
    }

    #[test]
    fn native_headroom_refusal_keeps_its_typed_code_and_fields() {
        let error = anyhow::Error::new(ryeos_app::native_headroom::NativeHeadroomInsufficient {
            what: "external qualification start".to_owned(),
            dimension: ryeos_app::native_headroom::NativeHeadroomDimension::WorkSteps,
            declared: 9,
            remaining: 4,
        })
        .context("start the qualification");
        let response = rpc_result(44, Err(error));
        let error = response.error.expect("headroom refusal");
        assert_eq!(error.code, "native_headroom_insufficient");
        assert!(
            error.message.contains("before its planned rollover"),
            "{}",
            error.message
        );
    }

    #[test]
    fn author_item_refusal_keeps_its_typed_code() {
        let error = anyhow::Error::from(
            ryeos_app::runtime_item_author_service::AuthorItemRefusal::UpsertOverUnauthoredItem {
                item_ref: "knowledge:notes/x".to_string(),
                path: "/p/.ryeos/knowledge/notes/x.md".to_string(),
            },
        );
        let response = rpc_result(43, Err(error));
        let error = response.error.expect("author_item refusal");
        assert_eq!(error.code, "author_item_expected_digest_required");
        assert!(
            error.message.contains("knowledge:notes/x"),
            "{}",
            error.message
        );
    }

    #[test]
    fn authored_capability_refusal_keeps_its_typed_code() {
        let error = anyhow::Error::from(
            ryeos_app::runtime_item_author_service::AuthorItemRefusal::AuthoredCapabilityNotCovered {
                capability: "ryeos.execute.tool.x".to_string(),
                item_ref: "directive:a/b".to_string(),
                thread_id: "T-1".to_string(),
            },
        )
        .context("runtime.author_item");
        let response = rpc_result(44, Err(error));
        let error = response.error.expect("authored capability refusal");
        assert_eq!(error.code, "authored_capability_not_covered");
    }
}
