use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use lillux::time::Duration;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::net::UnixStream;

use crate::framing;

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Default bound on one request/response roundtrip (connect + write + read).
/// Its job is to convert a callback the daemon never answers into a loud,
/// attributable error — the client holds the shared connection mutex across
/// the roundtrip, so an unbounded wait silently stalls every later callback
/// in the process. Generous relative to any healthy control-plane RPC; the
/// calls whose response is itself an authoritative lifecycle boundary opt out
/// through a dedicated connection: inline dispatch waits for its leaf, while
/// follow suspension waits for durable cohort and successor handoff. Those
/// calls remain bounded by admitted execution/cancellation policy rather than
/// by this transport timer.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    #[error("{code}: {message}")]
    RequestFailed {
        code: String,
        message: String,
        retryable: bool,
        details: Option<Value>,
    },
    #[error("no response to {method} within {timeout_secs}s; connection discarded")]
    Timeout { method: String, timeout_secs: u64 },
    #[error("response request_id {actual:?} did not match {expected}")]
    InvalidResponseRequestId { expected: u64, actual: Option<u64> },
    #[error("daemon closed the socket mid-frame")]
    ConnectionClosed,
    #[error("messagepack encode failed: {0}")]
    Encode(#[from] rmp_serde::encode::Error),
    #[error("messagepack decode failed: {0}")]
    Decode(#[from] rmp_serde::decode::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Serialize)]
struct RpcRequestFrame<'a> {
    request_id: u64,
    method: &'a str,
    params: &'a Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RpcResponseFrame {
    request_id: Option<u64>,
    result: Option<Value>,
    error: Option<RpcErrorPayload>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RpcErrorPayload {
    code: String,
    message: String,
    #[serde(default)]
    retryable: bool,
    #[serde(default)]
    details: Option<Value>,
}

#[derive(Clone, Debug)]
pub struct DaemonRpcClient {
    socket_path: PathBuf,
    /// Cached connection, shared across clones. The daemon serves many
    /// frames per connection, so callbacks reuse one socket instead of
    /// paying connect/teardown per RPC (streaming runtimes issue one
    /// RPC per event). Requests serialize on the lock, which also keeps
    /// request/response frames paired.
    conn: Arc<tokio::sync::Mutex<Option<UnixStream>>>,
}

enum RoundtripFailure {
    /// The request write failed: the daemon saw none of this request.
    Send(std::io::Error),
    /// The request was (at least partially) delivered; the response is
    /// unknown. Never retried — appends are not idempotent.
    Recv(std::io::Error),
    Closed,
    /// The bound elapsed with the response still outstanding. Like `Recv`,
    /// the response is unknown, so never retried; the connection is
    /// discarded (a late response would desync request/response pairing).
    TimedOut(Duration),
}

impl RoundtripFailure {
    fn into_rpc_error(self, method: &str) -> RpcError {
        match self {
            RoundtripFailure::Send(e) | RoundtripFailure::Recv(e) => RpcError::Io(e),
            RoundtripFailure::Closed => RpcError::ConnectionClosed,
            RoundtripFailure::TimedOut(limit) => RpcError::Timeout {
                method: method.to_string(),
                timeout_secs: limit.as_secs(),
            },
        }
    }
}

/// Non-blocking probe for a connection the daemon already closed (or
/// desynchronized by sending unsolicited bytes). Healthy idle
/// connections report `WouldBlock`.
fn connection_is_broken(stream: &UnixStream) -> bool {
    let mut buf = [0u8; 1];
    match stream.try_read(&mut buf) {
        Ok(_) => true, // EOF or unsolicited bytes — either way unusable
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
        Err(_) => true,
    }
}

impl DaemonRpcClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            conn: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    async fn roundtrip(
        stream: &mut UnixStream,
        payload: &[u8],
    ) -> Result<Vec<u8>, RoundtripFailure> {
        framing::send_frame(stream, payload)
            .await
            .map_err(RoundtripFailure::Send)?;
        let bytes = framing::recv_frame(stream)
            .await
            .map_err(RoundtripFailure::Recv)?;
        if bytes.is_empty() {
            return Err(RoundtripFailure::Closed);
        }
        Ok(bytes)
    }

    async fn roundtrip_bounded(
        stream: &mut UnixStream,
        payload: &[u8],
        limit: Option<Duration>,
    ) -> Result<Vec<u8>, RoundtripFailure> {
        match limit {
            None => Self::roundtrip(stream, payload).await,
            Some(d) => match tokio::time::timeout(d, Self::roundtrip(stream, payload)).await {
                Ok(result) => result,
                Err(_) => Err(RoundtripFailure::TimedOut(d)),
            },
        }
    }

    async fn connect_bounded(
        socket_path: &Path,
        limit: Option<Duration>,
    ) -> std::io::Result<UnixStream> {
        match limit {
            None => UnixStream::connect(socket_path).await,
            Some(d) => tokio::time::timeout(d, UnixStream::connect(socket_path))
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("daemon socket connect timed out after {d:?}"),
                    )
                })?,
        }
    }

    /// One RPC bounded by [`DEFAULT_RPC_TIMEOUT`]. Use
    /// [`Self::request_with_timeout`] with `None` only for a call whose
    /// response is legitimately unbounded (an inline dispatch awaiting a
    /// leaf run).
    pub async fn request(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.request_with_timeout(method, params, Some(DEFAULT_RPC_TIMEOUT))
            .await
    }

    pub async fn request_with_timeout(
        &self,
        method: &str,
        params: Value,
        limit: Option<Duration>,
    ) -> Result<Value, RpcError> {
        let request_id = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let frame = RpcRequestFrame {
            request_id,
            method,
            params: &params,
        };
        let payload = rmp_serde::to_vec_named(&frame)?;

        let mut conn = self.conn.lock().await;

        // Discard a cached connection the daemon has since closed.
        if conn.as_ref().is_some_and(connection_is_broken) {
            *conn = None;
        }
        let reused = conn.is_some();
        if conn.is_none() {
            *conn = Some(Self::connect_bounded(&self.socket_path, limit).await?);
        }
        let stream = conn.as_mut().expect("connection just ensured");

        let response_bytes = match Self::roundtrip_bounded(stream, &payload, limit).await {
            Ok(bytes) => bytes,
            Err(RoundtripFailure::Send(_)) if reused => {
                // The write itself failed on a reused connection, so the
                // daemon received none of this request; one retry on a
                // fresh connection cannot double-apply.
                *conn = None;
                let mut fresh = Self::connect_bounded(&self.socket_path, limit).await?;
                let bytes = match Self::roundtrip_bounded(&mut fresh, &payload, limit).await {
                    Ok(bytes) => bytes,
                    Err(failure) => return Err(failure.into_rpc_error(method)),
                };
                *conn = Some(fresh);
                bytes
            }
            Err(failure) => {
                *conn = None;
                return Err(failure.into_rpc_error(method));
            }
        };

        Self::parse_response(&response_bytes, request_id)
    }

    /// One RPC on its OWN connection, bypassing the shared cached one — for
    /// calls that legitimately hold the wire (an inline dispatch awaiting a
    /// leaf run). The daemon serves each connection on its own task, so
    /// dedicated connections run concurrently daemon-side AND keep a slow
    /// call from serializing every other callback behind the shared
    /// connection's mutex. Connect cost is one UDS handshake per call —
    /// negligible next to any dispatch that warrants this path.
    pub async fn request_dedicated(
        &self,
        method: &str,
        params: Value,
        limit: Option<Duration>,
    ) -> Result<Value, RpcError> {
        let request_id = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let frame = RpcRequestFrame {
            request_id,
            method,
            params: &params,
        };
        let payload = rmp_serde::to_vec_named(&frame)?;

        let mut stream = Self::connect_bounded(&self.socket_path, limit).await?;
        let response_bytes = Self::roundtrip_bounded(&mut stream, &payload, limit)
            .await
            .map_err(|failure| failure.into_rpc_error(method))?;
        Self::parse_response(&response_bytes, request_id)
    }

    /// One dedicated RPC with an explicit response allocation ceiling and
    /// the caller's original deadline. Oversized/partial responses discard
    /// this one-use connection; request bytes are never replayed.
    pub async fn request_dedicated_with_response_limit(
        &self,
        method: &str,
        params: Value,
        deadline: lillux::time::MonotonicDeadline,
        maximum_response_bytes: usize,
    ) -> Result<Value, RpcError> {
        let remaining = deadline.remaining();
        if remaining.is_zero() {
            return Err(RpcError::Timeout {
                method: method.into(),
                timeout_secs: 0,
            });
        }
        let operation = async {
            let request_id = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let frame = RpcRequestFrame {
                request_id,
                method,
                params: &params,
            };
            let payload = rmp_serde::to_vec_named(&frame)?;
            let mut stream = UnixStream::connect(&self.socket_path).await?;
            framing::send_frame(&mut stream, &payload).await?;
            let response_bytes =
                framing::recv_frame_with_limit(&mut stream, maximum_response_bytes).await?;
            if response_bytes.is_empty() {
                return Err(RpcError::ConnectionClosed);
            }
            Self::parse_response(&response_bytes, request_id)
        };
        let result = tokio::time::timeout(remaining, operation).await;
        // Synchronous decoding is bounded by bytes but cannot be preempted by
        // an async timer. Recheck the original clock before exposing a result.
        if deadline.has_elapsed() {
            return Err(RpcError::Timeout {
                method: method.into(),
                timeout_secs: remaining.as_secs(),
            });
        }
        match result {
            Ok(result) => result,
            Err(_) => Err(RpcError::Timeout {
                method: method.into(),
                timeout_secs: remaining.as_secs(),
            }),
        }
    }

    /// One authoritative lifecycle handoff on a dedicated connection.
    ///
    /// Once the daemon begins applying such a request, a transport timeout
    /// cannot distinguish refusal from a durable commit still in progress.
    /// Returning a timeout would let the runtime terminally fail its caller
    /// while the daemon later publishes the requested successor or child. The
    /// connection still reports daemon death/EOF immediately; admitted
    /// execution and cancellation policy provide the operation's real bound.
    pub async fn request_authoritative_handoff(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.request_dedicated(method, params, None).await
    }

    /// One RPC whose work takes as long as its input is large and still
    /// completes after the caller stops waiting, on a dedicated connection
    /// with no transport timer: a project snapshot of a large export. A
    /// transport timeout there reports failure for a snapshot the daemon goes
    /// on to write, and a retry then meets "project head changed". A genuine
    /// failure still returns as one: the daemon's own error, or the
    /// connection closing. What bounds the wait is the admitted execution
    /// policy of the caller, as for an inline dispatch.
    pub async fn request_long_running(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.request_dedicated(method, params, None).await
    }

    fn parse_response(response_bytes: &[u8], request_id: u64) -> Result<Value, RpcError> {
        let response: RpcResponseFrame = rmp_serde::from_slice(response_bytes)?;

        if let Some(actual_id) = response.request_id
            && actual_id != request_id
        {
            return Err(RpcError::InvalidResponseRequestId {
                expected: request_id,
                actual: Some(actual_id),
            });
        }

        if let Some(err) = response.error {
            return Err(RpcError::RequestFailed {
                code: err.code,
                message: err.message,
                retryable: err.retryable,
                details: err.details,
            });
        }

        Ok(response.result.unwrap_or(Value::Null))
    }
}

pub fn resolve_daemon_socket_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(p) = std::env::var("RYEOSD_SOCKET_PATH") {
        return PathBuf::from(p);
    }
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(dir).join("ryeosd.sock");
        if p.exists() {
            return p;
        }
    }
    #[cfg(unix)]
    {
        let uid = lillux::process_probe::real_user_id();
        PathBuf::from(format!("/tmp/ryeosd-{uid}/ryeosd.sock"))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from("/tmp/ryeosd.sock")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn spawn_one_shot_server<F>(
        handler: F,
    ) -> (tempfile::TempDir, PathBuf, tokio::task::JoinHandle<()>)
    where
        F: FnOnce(Value) -> Value + Send + 'static,
    {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("ryeosd.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req_bytes = framing::recv_frame(&mut stream).await.unwrap();
            let request: Value = rmp_serde::from_slice(&req_bytes).unwrap();
            let response = handler(request);
            let resp_bytes = rmp_serde::to_vec_named(&response).unwrap();
            framing::send_frame(&mut stream, &resp_bytes).await.unwrap();
        });
        (dir, socket_path, task)
    }

    #[tokio::test]
    async fn request_round_trips_msgpack() {
        let (_dir, socket_path, task) = spawn_one_shot_server(|req| {
            assert_eq!(req["method"], "system.health");
            serde_json::json!({"request_id": req["request_id"].clone(), "result": {"ok": true}})
        })
        .await;
        let client = DaemonRpcClient::new(socket_path);
        let result = client
            .request("system.health", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(result, serde_json::json!({"ok": true}));
        task.await.unwrap();
    }

    #[tokio::test]
    async fn request_maps_error_to_rpc_error() {
        let (_dir, socket_path, task) = spawn_one_shot_server(|req| {
            serde_json::json!({
                "request_id": req["request_id"].clone(),
                "error": {"code": "bad", "message": "nope"}
            })
        })
        .await;
        let client = DaemonRpcClient::new(socket_path);
        let err = client
            .request("system.health", serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(matches!(err, RpcError::RequestFailed { ref code, .. } if code == "bad"));
        task.await.unwrap();
    }

    #[tokio::test]
    async fn request_times_out_when_daemon_never_responds() {
        // A live daemon that consumes the request but never answers must
        // surface as a classified Timeout (with the connection discarded),
        // never an unbounded silent wait.
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("ryeosd.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _req = framing::recv_frame(&mut stream).await.unwrap();
            // Hold the connection open without ever writing a response.
            std::future::pending::<()>().await;
        });

        let client = DaemonRpcClient::new(socket_path);
        let err = client
            .request_with_timeout(
                "system.health",
                serde_json::json!({"thread_id": "t-1"}),
                Some(Duration::from_millis(50)),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, RpcError::Timeout { ref method, .. } if method == "system.health"),
            "expected Timeout, got: {err:?}"
        );
        task.abort();
    }

    #[tokio::test]
    async fn dedicated_response_limit_discards_oversized_prefix_without_replay() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("bounded.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = framing::recv_frame(&mut stream).await.unwrap();
            assert!(!request.is_empty());
            stream.write_all(&1025u32.to_be_bytes()).await.unwrap();
            // No response body is sent. Refusal must close this dedicated
            // connection rather than await the body or send another request.
            let mut byte = [0u8; 1];
            assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
        });
        let client = DaemonRpcClient::new(socket_path);
        let error = client
            .request_dedicated_with_response_limit(
                "runtime.consumer_verification_observe",
                serde_json::json!({}),
                lillux::time::MonotonicDeadline::after(Duration::from_secs(1)),
                1024,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, RpcError::Io(ref error) if error.kind() == std::io::ErrorKind::InvalidData)
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn authoritative_handoff_waits_for_the_daemon_response() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("ryeosd.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req_bytes = framing::recv_frame(&mut stream).await.unwrap();
            let request: Value = rmp_serde::from_slice(&req_bytes).unwrap();
            tokio::time::sleep(Duration::from_millis(25)).await;
            let response = serde_json::json!({
                "request_id": request["request_id"].clone(),
                "result": {"phase": "waiting", "child_thread_id": "T-child"}
            });
            let bytes = rmp_serde::to_vec_named(&response).unwrap();
            framing::send_frame(&mut stream, &bytes).await.unwrap();
        });

        let client = DaemonRpcClient::new(socket_path);
        let result = client
            .request_authoritative_handoff(
                "runtime.spawn_follow_child",
                serde_json::json!({"thread_id": "T-parent"}),
            )
            .await
            .unwrap();
        assert_eq!(result["phase"], "waiting");
        assert_eq!(result["child_thread_id"], "T-child");
        task.await.unwrap();
    }

    /// A daemon that answers after the default-style bound has passed: the
    /// bounded call reports a timeout, the long-running call returns the
    /// result.
    async fn spawn_slow_server(
        delay: Duration,
        answer: fn(&Value) -> Value,
    ) -> (tempfile::TempDir, PathBuf, tokio::task::JoinHandle<()>) {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("ryeosd.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let req_bytes = framing::recv_frame(&mut stream).await.unwrap();
                    let request: Value = rmp_serde::from_slice(&req_bytes).unwrap();
                    tokio::time::sleep(delay).await;
                    let mut response = answer(&request);
                    response["request_id"] = request["request_id"].clone();
                    let bytes = rmp_serde::to_vec_named(&response).unwrap();
                    let _ = framing::send_frame(&mut stream, &bytes).await;
                });
            }
        });
        (dir, socket_path, task)
    }

    #[tokio::test]
    async fn a_long_running_call_returns_the_result_a_bounded_call_gave_up_on() {
        let (_dir, socket_path, task) = spawn_slow_server(
            Duration::from_millis(300),
            |_| serde_json::json!({"result": {"created": true}}),
        )
        .await;
        let client = DaemonRpcClient::new(socket_path);
        let bounded = client
            .request_with_timeout(
                "runtime.project_snapshot",
                serde_json::json!({}),
                Some(Duration::from_millis(50)),
            )
            .await
            .unwrap_err();
        assert!(matches!(bounded, RpcError::Timeout { .. }), "{bounded:?}");
        let result = client
            .request_long_running("runtime.project_snapshot", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(result["created"], true);
        task.abort();
    }

    #[tokio::test]
    async fn a_long_running_call_that_fails_is_still_a_failure() {
        let (_dir, socket_path, task) = spawn_slow_server(
            Duration::from_millis(100),
            |_| serde_json::json!({"error": {"code": "snapshot_failed", "message": "no"}}),
        )
        .await;
        let client = DaemonRpcClient::new(socket_path);
        let err = client
            .request_long_running("runtime.project_snapshot", serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(
            matches!(err, RpcError::RequestFailed { ref code, .. } if code == "snapshot_failed"),
            "{err:?}"
        );
        task.abort();
    }

    #[test]
    fn resolve_daemon_socket_path_uses_explicit() {
        let p = Path::new("/custom/sock");
        let result = resolve_daemon_socket_path(Some(p));
        assert_eq!(result, PathBuf::from("/custom/sock"));
    }
}
