//! Mock LLM provider for V5.4 P3b directive-runtime e2e tests.
//!
//! Spins a tiny axum HTTP server on an ephemeral port that mimics the
//! chat-completions surface that
//! `crates/runtimes/directive/src/adapter.rs::call_provider` POSTs to
//! (`<base_url>/chat/completions`).
//!
//! The server is fed a `Vec<MockResponse>` at start time and pops one
//! response per incoming request (sequential, FIFO). When the canned
//! list is exhausted, additional requests get HTTP 500 — useful for
//! pinning that a test-under-test didn't loop more times than expected.
//! A metered provider may also carry keyed responses, chosen by a marker in
//! the request body rather than by arrival order.
//!
//! The chat-completions shape we emit (only fields the adapter actually reads —
//! see `parse_response` in `adapter.rs`):
//!
//! ```json
//! {
//!   "choices": [{
//!     "message": {
//!       "role": "assistant",
//!       "content": "...",
//!       "tool_calls": [...]
//!     },
//!     "finish_reason": "stop" | "tool_calls" | "length"
//!   }],
//!   "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
//! }
//! ```
//!
//! Auth is disabled — the harness expects directives under test to
//! configure `model-providers/mock.yaml` with `auth: {}` so the
//! adapter at `adapter.rs:38-43` skips its `Authorization` header.
//! See V5.4-PLAN P3b.1 commentary for the env-injection gap that
//! makes a real-provider test impossible to write without changing
//! the daemon's runtime spawn env.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::post;
use serde_json::{Value, json};
use tokio::sync::{Mutex, oneshot, watch};
use tokio::task::JoinHandle;

/// One canned LLM response. The mock pops these FIFO.
#[derive(Debug, Clone)]
pub enum MockResponse {
    /// Provider-owned HTTP failure before any response stream begins.
    HttpError { status: u16, body: String },
    /// Plain assistant text — `finish_reason = "stop"`.
    Text(String),
    /// Tool-call response — `finish_reason = "tool_calls"`. `arguments`
    /// is the raw JSON string the adapter forwards into
    /// `parse_tool_arguments` (see `adapter.rs:166`).
    ToolCall {
        id: String,
        name: String,
        arguments: String,
    },
    /// One assistant message carrying SEVERAL tool calls — the shape a
    /// batching model emits and the runner's concurrent dispatch consumes.
    ToolCalls(Vec<MockToolCallSpec>),
    /// Several tool calls in a reply the provider cut off at its output
    /// limit: `finish_reason = "length"`.
    LengthCutToolCalls(Vec<MockToolCallSpec>),
}

#[derive(Debug, Clone)]
pub struct MockToolCallSpec {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

impl MockResponse {
    fn into_choice(self) -> Value {
        match self {
            MockResponse::HttpError { .. } => {
                unreachable!("HTTP errors are returned before provider-body rendering")
            }
            MockResponse::Text(text) => json!({
                "message": {
                    "role": "assistant",
                    "content": text,
                },
                "finish_reason": "stop",
            }),
            MockResponse::ToolCall {
                id,
                name,
                arguments,
            } => json!({
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": id,
                        "type": "function",
                        "function": {
                            "name": name,
                            "arguments": arguments,
                        }
                    }]
                },
                "finish_reason": "tool_calls",
            }),
            MockResponse::LengthCutToolCalls(calls) => {
                let mut choice = MockResponse::ToolCalls(calls).into_choice();
                choice["finish_reason"] = json!("length");
                choice
            }
            MockResponse::ToolCalls(calls) => json!({
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": calls
                        .into_iter()
                        .map(|call| json!({
                            "id": call.id,
                            "type": "function",
                            "function": {
                                "name": call.name,
                                "arguments": call.arguments,
                            }
                        }))
                        .collect::<Vec<_>>(),
                },
                "finish_reason": "tool_calls",
            }),
        }
    }
}

/// Shared mock-provider state. The queue is popped FIFO per request;
/// each request's headers are appended to `captured_headers` so a
/// test can assert that env-var-injected secrets reach the wire.
struct MockState {
    queue: Vec<MockResponse>,
    captured_headers: Vec<HashMap<String, String>>,
    /// Every request body received, in arrival order, so a test can assert
    /// the exact transcript the NEXT turn was given (tool-result ordering).
    captured_bodies: Vec<Value>,
    /// Lillux wall-clock observation for each accepted request, paired by
    /// index with `captured_bodies`.
    captured_request_times_ms: Vec<i64>,
    /// Artificial latency applied before each response is served. Lets a
    /// test keep a thread observably `running` long enough to attach an SSE
    /// subscriber before the thread settles. Zero by default.
    response_delay: std::time::Duration,
    /// Optional deterministic gate used by concurrency tests that must prove
    /// an operation occurs while the provider request remains in flight.
    response_gate: Option<watch::Receiver<bool>>,
    /// Optional counted gate: each response waits for one permit, so a test
    /// can let exactly N held requests through. See
    /// [`MockProvider::start_metered`].
    response_permits: Option<Arc<ResponseMeter>>,
    /// `(marker, response)` pairs: a request whose body contains `marker` is
    /// answered with a clone of `response` instead of popping the queue.
    keyed: Vec<(String, MockResponse)>,
    /// Every request body that was answered (its response released), in
    /// the order the answers were released.
    answered_bodies: Vec<Value>,
}

/// Permits [`MockProvider::release_responses`] grants a metered provider:
/// far more than any test sends, so every later request is answered at once.
const OPEN_METERED_PERMITS: usize = 1 << 20;

/// The count of answers a metered provider may still give. Held requests take
/// one each, in the order they arrived; a request that goes away while waiting
/// takes none.
struct ResponseMeter {
    turn: Mutex<()>,
    available: watch::Sender<usize>,
}

impl ResponseMeter {
    fn new() -> Self {
        Self {
            turn: Mutex::new(()),
            available: watch::Sender::new(0),
        }
    }

    fn release(&self, count: usize) {
        self.available
            .send_modify(|available| *available = available.saturating_add(count));
    }

    async fn take_one(&self) {
        // The lock queues waiters fairly, so only the oldest one watches the
        // count and nothing else can take what it saw.
        let _turn = self.turn.lock().await;
        self.available
            .subscribe()
            .wait_for(|available| *available > 0)
            .await
            .expect("the meter owns the sender it watches");
        self.available.send_modify(|available| *available -= 1);
    }
}

/// A live mock provider. Drop signals shutdown to the server task.
pub struct MockProvider {
    /// Base URL clients should POST `/chat/completions` to. NB the
    /// adapter at `adapter.rs:24` appends `/chat/completions`, so
    /// `base_url` itself is the bare `http://127.0.0.1:<port>`.
    pub base_url: String,
    state: Arc<Mutex<MockState>>,
    response_gate_tx: Option<watch::Sender<bool>>,
    response_permits: Option<Arc<ResponseMeter>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<JoinHandle<()>>,
}

impl MockProvider {
    /// Spawn a mock provider with the given canned responses (popped
    /// FIFO). Returns once the server is bound and listening.
    ///
    /// Binds `127.0.0.1:0` directly and reads back the kernel-assigned
    /// port, avoiding the race between a separate port selection and bind.
    pub async fn start(canned: Vec<MockResponse>) -> Self {
        Self::start_with_response_delay(canned, std::time::Duration::ZERO).await
    }

    /// Like [`start`] but sleeps `response_delay` before serving each
    /// response, so the thread under test stays `running` long enough for a
    /// test to attach an SSE subscriber before it settles.
    pub async fn start_with_response_delay(
        canned: Vec<MockResponse>,
        response_delay: std::time::Duration,
    ) -> Self {
        Self::start_with_response_control(
            canned,
            Vec::new(),
            response_delay,
            ResponseRelease::Immediate,
        )
        .await
    }

    /// Hold every provider response until [`Self::release_responses`] is
    /// called. Requests are still captured immediately, making live-runtime
    /// concurrency tests deterministic without relying on wall-clock delays.
    pub async fn start_blocked(canned: Vec<MockResponse>) -> Self {
        Self::start_with_response_control(
            canned,
            Vec::new(),
            std::time::Duration::ZERO,
            ResponseRelease::Gated,
        )
        .await
    }

    /// Hold every provider response until a permit is granted for it:
    /// [`Self::release_response_permits`] lets exactly that many held
    /// requests through, in arrival order, and [`Self::release_responses`]
    /// opens the provider for good. Requests are still captured immediately.
    ///
    /// A request whose body contains one of `keyed`'s markers is answered
    /// with that marker's response, reused for every match, instead of
    /// popping the canned queue. Concurrent callers can then be answered by
    /// what they send rather than by the order in which they arrive.
    pub async fn start_metered(
        canned: Vec<MockResponse>,
        keyed: Vec<(String, MockResponse)>,
    ) -> Self {
        Self::start_with_response_control(
            canned,
            keyed,
            std::time::Duration::ZERO,
            ResponseRelease::Metered,
        )
        .await
    }

    async fn start_with_response_control(
        canned: Vec<MockResponse>,
        keyed: Vec<(String, MockResponse)>,
        response_delay: std::time::Duration,
        release: ResponseRelease,
    ) -> Self {
        let (response_gate_tx, response_gate) = if release == ResponseRelease::Gated {
            let (tx, rx) = watch::channel(false);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let response_permits =
            (release == ResponseRelease::Metered).then(|| Arc::new(ResponseMeter::new()));
        let state = Arc::new(Mutex::new(MockState {
            queue: canned,
            captured_headers: Vec::new(),
            captured_bodies: Vec::new(),
            captured_request_times_ms: Vec::new(),
            response_delay,
            response_gate,
            response_permits: response_permits.clone(),
            keyed,
            answered_bodies: Vec::new(),
        }));

        let app = Router::new()
            .route("/chat/completions", post(handle_chat_completions))
            .with_state(state.clone());

        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = tokio::net::TcpListener::bind(bind)
            .await
            .expect("mock provider bind 127.0.0.1:0");
        let actual_port = listener
            .local_addr()
            .expect("mock provider local_addr")
            .port();
        let base_url = format!("http://127.0.0.1:{actual_port}");

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let join = tokio::spawn(async move {
            let server = axum::serve(listener, app).with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            });
            let _ = server.await;
        });

        Self {
            base_url,
            state,
            response_gate_tx,
            response_permits,
            shutdown_tx: Some(shutdown_tx),
            join: Some(join),
        }
    }

    /// Permanently open a response gate created by [`Self::start_blocked`]
    /// or [`Self::start_metered`].
    pub fn release_responses(&self) {
        if let Some(gate) = &self.response_gate_tx {
            gate.send_replace(true);
        }
        if let Some(permits) = &self.response_permits {
            permits.release(OPEN_METERED_PERMITS);
        }
    }

    /// Let `count` more held requests of a provider created by
    /// [`Self::start_metered`] be answered, oldest first.
    pub fn release_response_permits(&self, count: usize) {
        self.response_permits
            .as_ref()
            .expect("release_response_permits needs a metered mock provider")
            .release(count);
    }

    /// Bodies of the requests whose responses have been released, in the
    /// order they were released.
    pub async fn answered_bodies(&self) -> Vec<Value> {
        self.state.lock().await.answered_bodies.clone()
    }

    /// Snapshot of all request-header maps observed since startup,
    /// in arrival order. Header names are lowercased and values are
    /// taken from the first occurrence (axum's `HeaderMap`
    /// preserves order; this helper flattens to `String -> String`).
    pub async fn captured_headers(&self) -> Vec<HashMap<String, String>> {
        self.state.lock().await.captured_headers.clone()
    }

    pub async fn captured_bodies(&self) -> Vec<Value> {
        self.state.lock().await.captured_bodies.clone()
    }

    pub async fn captured_request_times_ms(&self) -> Vec<i64> {
        self.state.lock().await.captured_request_times_ms.clone()
    }
}

/// How a mock provider releases the responses it has chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseRelease {
    /// Answer as soon as any response delay has passed.
    Immediate,
    /// Hold every answer until the one-shot gate opens.
    Gated,
    /// Hold every answer until a permit is granted for it.
    Metered,
}

impl Drop for MockProvider {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            join.abort();
        }
    }
}

fn flatten_headers(headers: &HeaderMap) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    for (k, v) in headers.iter() {
        let name = k.as_str().to_ascii_lowercase();
        let value = v.to_str().unwrap_or("").to_string();
        out.entry(name).or_insert(value);
    }
    out
}

async fn handle_chat_completions(
    State(state): State<Arc<Mutex<MockState>>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let (next, response_delay, response_gate, response_permits) = {
        let mut g = state.lock().await;
        g.captured_headers.push(flatten_headers(&headers));
        g.captured_bodies.push(body.clone());
        g.captured_request_times_ms
            .push(lillux::time::timestamp_millis());
        let serialized_body = body.to_string();
        let keyed = g
            .keyed
            .iter()
            .find(|(marker, _)| serialized_body.contains(marker.as_str()))
            .map(|(_, response)| response.clone());
        let next = match keyed {
            Some(response) => response,
            None => {
                if g.queue.is_empty() {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "mock_provider: canned response queue exhausted".to_string(),
                    )
                        .into_response();
                }
                g.queue.remove(0)
            }
        };
        let delay = g.response_delay;
        (
            next,
            delay,
            g.response_gate.clone(),
            g.response_permits.clone(),
        )
    };
    // Sleep WITHOUT holding the state lock so concurrent requests aren't
    // serialized by one slow response.
    if !response_delay.is_zero() {
        tokio::time::sleep(response_delay).await;
    }
    if let Some(mut response_gate) = response_gate {
        while !*response_gate.borrow() {
            if response_gate.changed().await.is_err() {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "mock_provider: response gate closed".to_string(),
                )
                    .into_response();
            }
        }
    }
    if let Some(response_permits) = response_permits {
        response_permits.take_one().await;
    }
    state.lock().await.answered_bodies.push(body.clone());
    let next = match next {
        MockResponse::HttpError { status, body } => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            return (status, body).into_response();
        }
        response => response,
    };
    let streaming = body
        .get("stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if streaming {
        // Chat-completions-compatible SSE chunked response. The directive
        // runtime defaults to `delta_merge` mode (see
        // streaming.rs::stream_mode), which expects
        // `choices[0].delta.{content,tool_calls}` per chunk and
        // optional `usage` on the final chunk. The runtime's tool-use
        // accumulator threads tool-call args across chunks via index;
        // for the mock we emit the whole tool-call in a single chunk
        // (id + name + arguments together) to keep the harness
        // minimal.
        sse_response(next).into_response()
    } else {
        let choice = next.into_choice();
        let resp = json!({
            "choices": [choice],
            "usage": {
                "prompt_tokens": 10,
                "completion_tokens": 5,
            }
        });
        Json(resp).into_response()
    }
}

/// The streamed chunk carrying `calls`: whole calls in a single chunk (id,
/// name and arguments together), one accumulator index per call, to keep the
/// harness minimal.
fn tool_calls_delta(calls: Vec<MockToolCallSpec>) -> Value {
    json!({
        "choices": [{
            "index": 0,
            "delta": {
                "role": "assistant",
                "tool_calls": calls
                    .into_iter()
                    .enumerate()
                    .map(|(index, call)| json!({
                        "index": index,
                        "id": call.id,
                        "type": "function",
                        "function": {
                            "name": call.name,
                            "arguments": call.arguments,
                        }
                    }))
                    .collect::<Vec<_>>(),
            },
            "finish_reason": null,
        }]
    })
}

/// Build a chat-completions-style streaming SSE response from a single
/// canned mock response. Two `data:` events: the assistant content
/// (or tool call) chunk, then the final chunk carrying `usage` +
/// `finish_reason`. Closes with `data: [DONE]`.
fn sse_response(resp: MockResponse) -> Response {
    let resp = match resp {
        MockResponse::HttpError { .. } => {
            unreachable!("HTTP errors are returned before SSE rendering")
        }
        // Normalize the single-call form into the list form so the SSE
        // construction below has one shape to build.
        MockResponse::ToolCall {
            id,
            name,
            arguments,
        } => MockResponse::ToolCalls(vec![MockToolCallSpec {
            id,
            name,
            arguments,
        }]),
        other => other,
    };
    let (delta_payload, finish_reason) = match resp {
        MockResponse::HttpError { .. } => {
            unreachable!("HTTP errors are returned before SSE rendering")
        }
        MockResponse::Text(text) => (
            json!({
                "choices": [{
                    "index": 0,
                    "delta": {
                        "role": "assistant",
                        "content": text,
                    },
                    "finish_reason": null,
                }]
            }),
            "stop",
        ),
        MockResponse::ToolCall { .. } => {
            unreachable!("normalized into ToolCalls above")
        }
        MockResponse::LengthCutToolCalls(calls) => (tool_calls_delta(calls), "length"),
        MockResponse::ToolCalls(calls) => (tool_calls_delta(calls), "tool_calls"),
    };
    let final_payload = json!({
        "choices": [{
            "index": 0,
            "delta": {},
            "finish_reason": finish_reason,
        }],
        "usage": {
            "prompt_tokens": 10,
            "completion_tokens": 5,
        }
    });
    let body = format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        delta_payload, final_payload
    );
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .body(Body::from(body))
        .expect("build sse response")
}
