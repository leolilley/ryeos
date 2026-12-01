//! A remote run's live stream, relayed by the node that forwarded it.
//!
//! A streamed forward executes at the destination in accepted mode and hands
//! its caller a descriptor naming the destination thread's own signed event
//! stream. The caller signs a request for exactly that stream path with the
//! destination as audience; this node co-signs it as the forwarding node,
//! opens the destination's stream with it and relays each frame unchanged,
//! wrapped only with the destination's site id. This node never opens a
//! caller's stream on its own authority, never re-opens one after a drop, and
//! neither keeps nor logs a frame.
//!
//! The binding of a forward job to its destination thread, owned by the caller
//! that launched it, lives in memory exactly as long as the forward that made
//! it. The relay refuses every open that does not match a live binding.
//!
//! Once the relayed stream has carried the thread's terminal event, the
//! forward sends a second descriptor: the destination's signed read of the
//! launch's result. The caller signs that read the same way and hands it to
//! the same relay route; this node co-signs it, fetches the answer and hands
//! it to the forward, which pulls nothing until the destination's signature
//! over it verifies.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc;

use ryeos_app::state::AppState;
use ryeos_app::stream_envelope::RouteStreamEnvelope;

/// Event type of the first frame a streamed forward sends its caller.
pub const DESCRIPTOR_EVENT: &str = "remote_stream_descriptor";
/// Event type of the last frame of a successful streamed forward: the same
/// body `POST /execute` returns for the forward.
pub const SUMMARY_EVENT: &str = "remote_execute_completed";

/// No live forward job of that id is owned by the caller.
pub const BINDING_UNKNOWN: &str = "remote_stream_binding_unknown";
/// The open names another destination site or audience than the job's.
pub const TARGET_MISMATCH: &str = "remote_stream_target_mismatch";
/// The signed path is not the stream of the thread the job launched.
pub const PATH_REFUSED: &str = "remote_stream_path_refused";
/// The stream request is signed by another key than the caller's.
pub const SIGNER_MISMATCH: &str = "remote_stream_signer_mismatch";
/// The stream request's timestamp is outside the freshness window.
pub const OPEN_STALE: &str = "remote_stream_open_stale";
/// The stream request's signature does not verify under the caller's key.
pub const OPEN_SIGNATURE_INVALID: &str = "remote_stream_open_signature_invalid";
/// This node already co-signed that exact stream request.
pub const OPEN_REPLAYED: &str = "remote_stream_open_replayed";
/// The resume cursor is malformed.
pub const OPEN_CURSOR_INVALID: &str = "remote_stream_open_cursor_invalid";
/// The destination refused the stream request.
pub const OPEN_REFUSED: &str = "remote_stream_open_refused";
/// The destination could not be reached to open the stream.
pub const TARGET_UNREACHABLE: &str = "remote_stream_target_unreachable";
/// The destination stream ended before the thread's terminal event; the
/// caller signs a fresh open after the last sequence it holds.
pub const DROPPED: &str = "remote_stream_dropped";
/// The destination stopped while the forward waited for its terminal event;
/// the sync job is left for sync-job recovery.
pub const LOST: &str = "remote_stream_lost";
/// A streamed forward accepts `launch_mode = wait` only.
pub const LAUNCH_MODE_UNSUPPORTED: &str = "remote_stream_launch_mode_unsupported";

/// Thread-stream terminal event types. A relayed stream that carries one of
/// these has delivered the thread's last event.
pub fn is_terminal_event(event_type: &str) -> bool {
    crate::routes::invokers::stream_helpers::is_terminal(event_type)
}

/// The first frame of a streamed forward: where the destination thread's
/// stream is and whom to sign the request for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamDescriptor {
    /// The forward's sync job on this node.
    pub job_id: String,
    /// The destination's site id.
    pub target_site_id: String,
    /// The destination's principal id: the audience the stream request is
    /// signed for.
    pub audience: String,
    /// The destination thread the forward launched.
    pub thread_id: String,
    /// Transport of the stream (`sse`).
    pub transport: String,
    /// Method of the stream request (`GET`).
    pub method: String,
    /// The destination thread's stream path.
    pub path: String,
    /// Completion policy: `thread`, this one thread to its terminal event.
    pub follow: String,
    /// The sequence to start after; `None` from the beginning.
    pub after: Option<i64>,
    /// The relay route on this node that takes the signed stream request.
    pub relay_path: String,
}

impl StreamDescriptor {
    pub fn envelope(&self) -> RouteStreamEnvelope {
        RouteStreamEnvelope::new(
            DESCRIPTOR_EVENT,
            serde_json::to_value(self).expect("stream descriptor serializes"),
        )
    }
}

/// The relay route path on the forwarding node.
pub const RELAY_PATH: &str = "/remote/stream-relay";

/// Event type of the descriptor of the destination's signed result read,
/// sent after the relayed thread's terminal event.
pub const RESULT_DESCRIPTOR_EVENT: &str = "remote_stream_result_descriptor";
/// Event type of the relay's answer to a result read it fetched and handed to
/// the forward.
pub const RESULT_FETCHED_EVENT: &str = "remote_stream_result_fetched";
/// The result read was opened before the thread's terminal event.
pub const RESULT_NOT_READY: &str = "remote_stream_result_not_ready";
/// The destination's result read was missing, refused, or its signature did
/// not verify; nothing is pulled.
pub const RESULT_UNATTESTED: &str = "remote_stream_result_unattested";

/// The second descriptor of a streamed forward: the destination's signed read
/// of the launch's result, for the caller to sign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultDescriptor {
    pub job_id: String,
    pub target_site_id: String,
    pub audience: String,
    pub launch_id: String,
    pub thread_id: String,
    pub method: String,
    pub path: String,
    pub relay_path: String,
}

impl ResultDescriptor {
    pub fn envelope(&self) -> RouteStreamEnvelope {
        RouteStreamEnvelope::new(
            RESULT_DESCRIPTOR_EVENT,
            serde_json::to_value(self).expect("result descriptor serializes"),
        )
    }
}

/// Largest result read answer the relay accepts.
const RESULT_READ_MAX_BYTES: usize = 4 * 1024 * 1024;

/// What the relay learns that the forward waits on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelaySignal {
    /// The relayed stream carried the thread's terminal event.
    Terminal,
    /// The destination stream ended before the terminal event.
    Dropped,
    /// The destination could not be reached to open the stream.
    Unreachable(String),
    /// The destination answered the caller's signed result read. `body` is
    /// unverified; `request_digest` is the read's own signed request.
    ResultFetched { body: Value, request_digest: String },
    /// The destination refused or could not answer the result read.
    ResultRefused(String),
}

struct Binding {
    owner: String,
    target_site_id: String,
    audience: String,
    base_url: String,
    path: String,
    result_path: String,
    /// Set once the forward has seen the thread's terminal event; the result
    /// read is refused before.
    result_open: bool,
    signals: mpsc::UnboundedSender<RelaySignal>,
}

static BINDINGS: LazyLock<Mutex<HashMap<String, Binding>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn bindings() -> std::sync::MutexGuard<'static, HashMap<String, Binding>> {
    match BINDINGS.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Removes its binding when the forward that made it ends, however it ends.
pub struct BindingGuard {
    job_id: String,
}

impl Drop for BindingGuard {
    fn drop(&mut self) {
        bindings().remove(&self.job_id);
    }
}

/// The facts a streamed forward binds once its destination accepted the
/// launch.
pub struct NewBinding<'a> {
    pub job_id: &'a str,
    /// The caller's principal id (`fp:<fingerprint>`).
    pub owner: &'a str,
    pub target_site_id: &'a str,
    pub audience: &'a str,
    pub base_url: &'a str,
    pub path: &'a str,
    /// The destination's signed read of the launch's result.
    pub result_path: &'a str,
}

/// Bind a forward job to its destination thread stream for its owner. The
/// receiver yields what the relay learns; the guard ends the binding.
pub fn bind(new: NewBinding<'_>) -> (BindingGuard, mpsc::UnboundedReceiver<RelaySignal>) {
    let (signals, receiver) = mpsc::unbounded_channel();
    bindings().insert(
        new.job_id.to_owned(),
        Binding {
            owner: new.owner.to_owned(),
            target_site_id: new.target_site_id.to_owned(),
            audience: new.audience.to_owned(),
            base_url: new.base_url.to_owned(),
            path: new.path.to_owned(),
            result_path: new.result_path.to_owned(),
            result_open: false,
            signals,
        },
    );
    (
        BindingGuard {
            job_id: new.job_id.to_owned(),
        },
        receiver,
    )
}

/// Let the caller open the result read of `job_id`: its relayed stream has
/// carried the thread's terminal event.
pub fn open_result_read(job_id: &str) {
    if let Some(binding) = bindings().get_mut(job_id) {
        binding.result_open = true;
    }
}

/// The request a caller signs for the destination stream, as carried in the
/// relay request body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOpen {
    pub key_id: String,
    pub timestamp: String,
    pub nonce: String,
    pub signature: String,
}

/// Body of `POST /remote/stream-relay`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayOpenRequest {
    pub job_id: String,
    pub target_site_id: String,
    pub audience: String,
    /// The exact path the caller signed (`GET`, empty body).
    pub path: String,
    /// Resume after this sequence; the caller's last delivered one.
    #[serde(default)]
    pub after: Option<i64>,
    pub signed: SignedOpen,
}

/// A refused relay open: a stable code, its HTTP status and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayRefusal {
    pub code: &'static str,
    pub status: u16,
    pub message: String,
}

impl RelayRefusal {
    fn new(code: &'static str, status: u16, message: impl Into<String>) -> Self {
        Self {
            code,
            status,
            message: message.into(),
        }
    }

    pub fn body(&self) -> Value {
        serde_json::json!({
            "code": self.code,
            "error": self.message,
            "retryable": false,
        })
    }
}

/// An admitted relay open: the destination request to send, already
/// co-signed by this node.
pub struct AdmittedOpen {
    pub target_site_id: String,
    pub url: String,
    pub after: Option<i64>,
    pub headers: Vec<(&'static str, String)>,
    pub kind: OpenKind,
    signals: mpsc::UnboundedSender<RelaySignal>,
}

/// Which of the forward's two destination reads an open is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenKind {
    /// The thread's event stream, relayed frame by frame.
    Stream,
    /// The launch's signed result, handed to the forward to verify.
    /// `request_digest` is the read's own signed request.
    Result { request_digest: String },
}

impl AdmittedOpen {
    fn signal(&self, signal: RelaySignal) {
        // The forward may already have ended; nothing then waits.
        let _ = self.signals.send(signal);
    }
}

/// Admit one relay open from the caller `caller_id`: it must match a live
/// binding the caller owns, name exactly that binding's destination and
/// thread stream, be signed by the caller's own key for the destination, be
/// fresh, and never have been co-signed before. Only then does this node
/// co-sign it as the forwarding node.
pub fn admit_open(
    state: &AppState,
    caller_id: &str,
    request: &RelayOpenRequest,
) -> Result<AdmittedOpen, RelayRefusal> {
    let (target_site_id, audience, base_url, path, result_path, result_open, signals) = {
        let map = bindings();
        let binding = map
            .get(&request.job_id)
            .filter(|binding| binding.owner == caller_id)
            .ok_or_else(|| {
                RelayRefusal::new(
                    BINDING_UNKNOWN,
                    404,
                    "no live streamed forward of this job is yours",
                )
            })?;
        (
            binding.target_site_id.clone(),
            binding.audience.clone(),
            binding.base_url.clone(),
            binding.path.clone(),
            binding.result_path.clone(),
            binding.result_open,
            binding.signals.clone(),
        )
    };
    if request.target_site_id != target_site_id || request.audience != audience {
        return Err(RelayRefusal::new(
            TARGET_MISMATCH,
            403,
            "the stream request names another destination than the forward's",
        ));
    }
    let result_read = request.path == result_path;
    if request.path != path && !result_read {
        return Err(RelayRefusal::new(
            PATH_REFUSED,
            403,
            "the signed path is neither the stream of the thread this forward launched nor its result read",
        ));
    }
    if result_read && !result_open {
        return Err(RelayRefusal::new(
            RESULT_NOT_READY,
            409,
            "the result read opens only after the thread's terminal event",
        ));
    }
    if result_read && request.after.is_some() {
        return Err(RelayRefusal::new(
            OPEN_CURSOR_INVALID,
            400,
            "the result read takes no cursor",
        ));
    }
    let path = request.path.clone();
    if request.signed.key_id != caller_id {
        return Err(RelayRefusal::new(
            SIGNER_MISMATCH,
            403,
            "the stream request must be signed by the caller's own key",
        ));
    }
    if request.after.is_some_and(|after| after < 0) {
        return Err(RelayRefusal::new(
            OPEN_CURSOR_INVALID,
            400,
            "after must be a non-negative sequence",
        ));
    }
    if !crate::auth::request_timestamp_is_fresh(&request.signed.timestamp) {
        return Err(RelayRefusal::new(
            OPEN_STALE,
            401,
            "the stream request is outside the freshness window; sign it again",
        ));
    }
    let canonical_path = ryeos_request_signing::canonical_path_and_query(&path);
    let body_hash = lillux::cas::sha256_hex(b"");
    let content_hash = crate::auth::request_content_hash(
        "GET",
        &canonical_path,
        &body_hash,
        &request.signed.timestamp,
        &request.signed.nonce,
        &audience,
    );
    crate::auth::verify_signature_by_grant(
        state,
        &request.signed.key_id,
        &content_hash,
        &request.signed.signature,
    )
    .map_err(|reason| RelayRefusal::new(OPEN_SIGNATURE_INVALID, 401, reason))?;
    if !crate::auth::record_cosigned_nonce(&request.signed.key_id, &request.signed.nonce) {
        return Err(RelayRefusal::new(
            OPEN_REPLAYED,
            409,
            "this stream request was already relayed; sign a fresh one",
        ));
    }

    let forwarding_key_id = state.identity.principal_id();
    let forwarding_site_id = state.threads.site_id().to_owned();
    let forwarding_hash = crate::auth::forwarding_request_content_hash(
        "GET",
        &canonical_path,
        &body_hash,
        &request.signed.timestamp,
        &request.signed.nonce,
        &audience,
        &request.signed.key_id,
        &request.signed.signature,
        &forwarding_key_id,
        &forwarding_site_id,
    );
    let forwarding_signature =
        lillux::crypto::Signer::sign(state.identity.signing_key(), forwarding_hash.as_bytes());
    let mut headers = vec![
        ("x-ryeos-key-id", request.signed.key_id.clone()),
        ("x-ryeos-timestamp", request.signed.timestamp.clone()),
        ("x-ryeos-nonce", request.signed.nonce.clone()),
        ("x-ryeos-signature", request.signed.signature.clone()),
        ("x-ryeos-forwarding-key-id", forwarding_key_id),
        ("x-ryeos-forwarding-site-id", forwarding_site_id),
        (
            "x-ryeos-forwarding-signature",
            base64::engine::general_purpose::STANDARD.encode(forwarding_signature.to_bytes()),
        ),
    ];
    let kind = if result_read {
        headers.push(("accept", "application/json".to_owned()));
        OpenKind::Result {
            request_digest: content_hash,
        }
    } else {
        headers.push(("accept", "text/event-stream".to_owned()));
        if let Some(after) = request.after {
            headers.push(("last-event-id", after.to_string()));
        }
        OpenKind::Stream
    };
    Ok(AdmittedOpen {
        target_site_id,
        url: format!("{}{}", base_url.trim_end_matches('/'), path),
        after: request.after,
        headers,
        kind,
        signals,
    })
}

/// One relayed frame: the destination's event type and id unchanged, and its
/// data whole under `frame`, beside the destination's `site_id`.
pub fn relayed_envelope(target_site_id: &str, frame: &SseFrame) -> RouteStreamEnvelope {
    let data = serde_json::from_str::<Value>(&frame.data)
        .unwrap_or_else(|_| Value::String(frame.data.clone()));
    let payload = serde_json::json!({
        "site_id": target_site_id,
        "frame": data,
    });
    match &frame.id {
        Some(id) => RouteStreamEnvelope::with_id(id.clone(), frame.event.clone(), payload),
        None => RouteStreamEnvelope::new(frame.event.clone(), payload),
    }
}

fn relay_error(code: &str, message: &str, extras: Value) -> RouteStreamEnvelope {
    crate::routes::invokers::stream_helpers::error_envelope_with(code, message, Some(extras))
}

const RELAY_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Open the destination stream for an admitted open and relay its frames
/// until the thread's terminal event or the stream's end. A stream that ends
/// before the terminal event ends with a typed `remote_stream_dropped` naming
/// the last sequence relayed, which the caller resumes after.
pub fn relay(
    admitted: AdmittedOpen,
) -> impl futures_util::Stream<Item = Result<RouteStreamEnvelope, std::convert::Infallible>> + Send
{
    async_stream::stream! {
        let client = match ryeos_http_egress::client_builder()
            .connect_timeout(RELAY_CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
        {
            Ok(client) => client,
            Err(error) => {
                yield Ok(relay_error(
                    TARGET_UNREACHABLE,
                    &format!("build relay client: {error}"),
                    serde_json::json!({"retryable": false}),
                ));
                return;
            }
        };
        let mut request = client.get(&admitted.url);
        for (name, value) in &admitted.headers {
            request = request.header(*name, value);
        }
        let mut response = match request.send().await {
            Ok(response) => response,
            Err(error) => {
                admitted.signal(RelaySignal::Unreachable(error.to_string()));
                yield Ok(relay_error(
                    TARGET_UNREACHABLE,
                    &format!("the destination could not be reached: {error}"),
                    serde_json::json!({"retryable": false}),
                ));
                return;
            }
        };
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            let body = serde_json::from_str::<Value>(&body).unwrap_or(Value::String(body));
            if matches!(admitted.kind, OpenKind::Result { .. }) {
                admitted.signal(RelaySignal::ResultRefused(format!(
                    "the destination refused the result read with status {}",
                    status.as_u16()
                )));
            }
            yield Ok(relay_error(
                OPEN_REFUSED,
                "the destination refused the request",
                serde_json::json!({
                    "retryable": false,
                    "status": status.as_u16(),
                    "target": body,
                }),
            ));
            return;
        }

        // The result read: its answer goes to the forward, unverified, and
        // never to the caller; the forward verifies it before any pull.
        if let OpenKind::Result { request_digest } = &admitted.kind {
            let mut bytes = Vec::new();
            let mut fault = None;
            loop {
                match response.chunk().await {
                    Ok(Some(chunk)) => {
                        bytes.extend_from_slice(&chunk);
                        if bytes.len() > RESULT_READ_MAX_BYTES {
                            fault = Some("the result read answer is too large".to_owned());
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        fault = Some(format!("the result read answer was cut: {error}"));
                        break;
                    }
                }
            }
            let body = match fault {
                Some(fault) => Err(fault),
                None => serde_json::from_slice::<Value>(&bytes)
                    .map_err(|error| format!("the result read answer is not JSON: {error}")),
            };
            match body {
                Ok(body) => {
                    admitted.signal(RelaySignal::ResultFetched {
                        body,
                        request_digest: request_digest.clone(),
                    });
                    yield Ok(RouteStreamEnvelope::new(
                        RESULT_FETCHED_EVENT,
                        serde_json::json!({"site_id": admitted.target_site_id}),
                    ));
                }
                Err(detail) => {
                    admitted.signal(RelaySignal::ResultRefused(detail.clone()));
                    yield Ok(relay_error(
                        RESULT_UNATTESTED,
                        &detail,
                        serde_json::json!({"retryable": false}),
                    ));
                }
            }
            return;
        }

        let mut reader = SseReader::default();
        let mut last = admitted.after;
        loop {
            let chunk = match response.chunk().await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(_) => break,
            };
            for frame in reader.push(&chunk) {
                if frame.event.is_empty() {
                    continue;
                }
                if let Some(sequence) = frame.id.as_deref().and_then(|id| id.parse::<i64>().ok()) {
                    last = Some(sequence);
                }
                let terminal = is_terminal_event(&frame.event);
                yield Ok(relayed_envelope(&admitted.target_site_id, &frame));
                if terminal {
                    admitted.signal(RelaySignal::Terminal);
                    return;
                }
            }
        }
        admitted.signal(RelaySignal::Dropped);
        yield Ok(relay_error(
            DROPPED,
            "the destination stream ended before the thread's terminal event; sign a fresh open after the last sequence",
            serde_json::json!({"retryable": true, "after": last}),
        ));
    }
}

/// One server-sent event frame.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseFrame {
    pub event: String,
    pub data: String,
    pub id: Option<String>,
}

/// Splits a server-sent event byte stream into frames. Comment lines
/// (keep-alives) and unknown fields are skipped; a partial frame waits for the
/// next chunk.
#[derive(Default)]
pub struct SseReader {
    buffer: Vec<u8>,
}

impl SseReader {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<SseFrame> {
        self.buffer.extend_from_slice(chunk);
        let mut frames = Vec::new();
        while let Some(end) = frame_end(&self.buffer) {
            let block: Vec<u8> = self.buffer.drain(..end).collect();
            if let Some(frame) = parse_frame(&block) {
                frames.push(frame);
            }
        }
        frames
    }
}

fn line_terminator(buffer: &[u8], at: usize) -> Option<usize> {
    match (buffer.get(at), buffer.get(at + 1)) {
        (Some(b'\r'), Some(b'\n')) => Some(2),
        (Some(b'\n' | b'\r'), _) => Some(1),
        _ => None,
    }
}

fn frame_end(buffer: &[u8]) -> Option<usize> {
    let mut at = 0;
    while at < buffer.len() {
        if let Some(first) = line_terminator(buffer, at) {
            if let Some(second) = line_terminator(buffer, at + first) {
                return Some(at + first + second);
            }
            at += first;
        } else {
            at += 1;
        }
    }
    None
}

fn parse_frame(block: &[u8]) -> Option<SseFrame> {
    let text = String::from_utf8_lossy(block);
    let mut frame = SseFrame::default();
    let mut data = Vec::new();
    let mut saw_field = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("event:") {
            frame.event = rest.trim().to_owned();
            saw_field = true;
        } else if let Some(rest) = line.strip_prefix("data:") {
            data.push(rest.strip_prefix(' ').unwrap_or(rest));
            saw_field = true;
        } else if let Some(rest) = line.strip_prefix("id:") {
            frame.id = Some(rest.trim().to_owned());
            saw_field = true;
        }
    }
    if !saw_field {
        return None;
    }
    frame.data = data.join("\n");
    Some(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_split_across_chunks_and_keep_alives_are_skipped() {
        let mut reader = SseReader::default();
        assert!(
            reader
                .push(b": keep-alive\n\nid: 4\nevent: tool_call")
                .is_empty()
        );
        let frames =
            reader.push(b"_start\ndata: {\"a\":1}\n\nevent: thread_completed\r\ndata: {}\r\n\r\n");
        assert_eq!(
            frames,
            vec![
                SseFrame {
                    event: "tool_call_start".into(),
                    data: "{\"a\":1}".into(),
                    id: Some("4".into()),
                },
                SseFrame {
                    event: "thread_completed".into(),
                    data: "{}".into(),
                    id: None,
                },
            ]
        );
    }

    #[test]
    fn a_relayed_frame_keeps_its_type_id_and_data_and_adds_only_the_site() {
        let frame = SseFrame {
            event: "cognition_out".into(),
            data: "{\"chain_seq\":7,\"payload\":{\"delta\":\"hi\"}}".into(),
            id: Some("7".into()),
        };
        let envelope = relayed_envelope("site:target", &frame);
        assert_eq!(envelope.id.as_deref(), Some("7"));
        assert_eq!(envelope.event_type, "cognition_out");
        assert_eq!(
            envelope.payload,
            serde_json::json!({
                "site_id": "site:target",
                "frame": {"chain_seq": 7, "payload": {"delta": "hi"}},
            })
        );
        let object = envelope.payload.as_object().unwrap();
        assert_eq!(object.len(), 2, "only the site is added: {object:?}");
    }

    #[test]
    fn a_binding_lives_exactly_as_long_as_its_guard() {
        let job_id = format!("remote-execute:{}", uuid::Uuid::new_v4());
        let (guard, _signals) = bind(NewBinding {
            job_id: &job_id,
            owner: "fp:caller",
            target_site_id: "site:target",
            audience: "fp:target",
            base_url: "http://127.0.0.1:1",
            path: "/threads/T-1/events/stream",
            result_path: "/launches/L-0123456789abcdef0123456789abcdef/result",
        });
        assert!(bindings().contains_key(&job_id));
        drop(guard);
        assert!(!bindings().contains_key(&job_id));
    }

    #[test]
    fn the_descriptor_names_one_thread_stream_and_the_relay_route() {
        let descriptor = StreamDescriptor {
            job_id: "remote-execute:1".into(),
            target_site_id: "site:target".into(),
            audience: "fp:target".into(),
            thread_id: "T-1".into(),
            transport: "sse".into(),
            method: "GET".into(),
            path: "/threads/T-1/events/stream".into(),
            follow: "thread".into(),
            after: None,
            relay_path: RELAY_PATH.into(),
        };
        let envelope = descriptor.envelope();
        assert_eq!(envelope.event_type, DESCRIPTOR_EVENT);
        let back: StreamDescriptor = serde_json::from_value(envelope.payload).unwrap();
        assert_eq!(back, descriptor);
    }
}
