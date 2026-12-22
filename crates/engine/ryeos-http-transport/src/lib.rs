//! Bounded HTTP/1.1 over explicit Lillux network and TLS authorities.
//!
//! This crate does not choose provider routes, credential policy, or retry
//! behavior. Callers must authorize the URL and provide the exact TLS roots
//! for that authority. It never follows redirects or discovers proxies, roots,
//! credentials, or endpoints from the process environment.

mod http1;
mod sse;
mod tls;

use lillux::network::NetworkContext;
use lillux::time::{Duration, MonotonicDeadline};
use std::io;

pub use http1::{
    Header, HttpRequest, HttpResponse, RequestBodySource, ResponseBody, TlsStream, open_tls_stream,
};
pub use sse::{SseEvent, SseLimits, SseReader};

/// Whether the HTTP mutator may have reached the remote peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactState {
    /// No HTTP request bytes were submitted to the TLS stream.
    NoRequestSent,
    /// Request transmission began; remote commit is unknown.
    RequestMayHaveBeenSent,
}

/// Redacted transport failure that retains remote-contact state.
#[derive(Debug)]
pub struct HttpError {
    contact: ContactState,
    kind: io::ErrorKind,
    message: &'static str,
    response_refused: bool,
}

impl HttpError {
    pub(crate) fn before(kind: io::ErrorKind, message: &'static str) -> Self {
        Self {
            contact: ContactState::NoRequestSent,
            kind,
            message,
            response_refused: false,
        }
    }

    pub(crate) fn ambiguous(kind: io::ErrorKind, message: &'static str) -> Self {
        Self {
            contact: ContactState::RequestMayHaveBeenSent,
            kind,
            message,
            response_refused: false,
        }
    }

    /// A response was received and this transport refused it: its status,
    /// framing, header or body bounds, or its parse. The request was sent, so
    /// the peer's commit stays unknown, but repeating the same exchange
    /// against the same peer cannot cure the refusal.
    pub(crate) fn refused(message: &'static str) -> Self {
        Self {
            contact: ContactState::RequestMayHaveBeenSent,
            kind: io::ErrorKind::InvalidData,
            message,
            response_refused: true,
        }
    }

    /// Get the request's remote-contact classification.
    pub fn contact_state(&self) -> ContactState {
        self.contact
    }

    /// Get the underlying I/O error category without exposing transport data.
    pub fn kind(&self) -> io::ErrorKind {
        self.kind
    }

    /// Whether a received response was refused by this transport. Every
    /// other failure, including request-side and TLS-record failures that
    /// share the `InvalidData` kind, reports false.
    pub fn response_refused(&self) -> bool {
        self.response_refused
    }
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for HttpError {}

/// The error payload a [`ResponseBody`] read carries when this transport
/// refuses the received body: its framing or a decoded, wire or framing
/// bound. Detect it with [`is_response_refusal`]; any other read failure,
/// including a TLS-record failure of kind `InvalidData`, is not a refusal.
#[derive(Debug)]
pub struct ResponseRefusal {
    message: &'static str,
}

impl ResponseRefusal {
    pub(crate) fn io(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, Self { message })
    }
}

impl std::fmt::Display for ResponseRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for ResponseRefusal {}

/// Whether a response body read failed because this transport refused the
/// received body rather than because the stream failed.
pub fn is_response_refusal(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<ResponseRefusal>())
}

/// Immutable operation deadlines and the per-I/O idle bound.
#[derive(Clone, Copy, Debug)]
pub struct Deadlines {
    /// Shared DNS, TCP connect, and TLS setup window.
    pub setup_timeout: Duration,
    /// Maximum silence for one underlying network I/O operation.
    pub idle_timeout: Duration,
    /// Maximum wait from the end of request transmission to the first response
    /// byte. It is peer processing time, not line silence, and applies to
    /// nothing else: once a response byte arrives, reads return to the idle
    /// bound. It never extends the absolute deadline.
    pub response_wait: Duration,
    /// Absolute request deadline. Progress never extends it.
    pub absolute: MonotonicDeadline,
}

impl Deadlines {
    /// Construct a deadline policy from Lillux clock authorities. The response
    /// wait equals the idle bound.
    pub fn new(
        setup_timeout: Duration,
        idle_timeout: Duration,
        absolute: MonotonicDeadline,
    ) -> Self {
        Self {
            setup_timeout,
            idle_timeout,
            response_wait: idle_timeout,
            absolute,
        }
    }

    /// The same policy with a longer wait for the first response byte after
    /// the request is fully transmitted. A zero wait is refused when the
    /// request is validated.
    pub fn with_response_wait(mut self, response_wait: Duration) -> Self {
        // The wait for the first response byte is never narrower than the idle
        // bound every later read gets, so a small value cannot make a request
        // stricter before the response than during it.
        self.response_wait = response_wait.max(self.idle_timeout);
        self
    }
}

/// Independent byte ceilings for one exchange.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum exact-length request body bytes. In-memory bodies are hard-capped
    /// at 64 MiB; exact registered-inode streams are hard-capped at 4 GiB.
    pub request_body_bytes: u64,
    /// Maximum serialized request line and header bytes, hard-capped at 1 MiB.
    pub request_header_bytes: usize,
    /// Maximum cumulative response status line and header bytes, hard-capped at 1 MiB.
    pub response_header_bytes: usize,
    /// Maximum cumulative decoded response body bytes, hard-capped at 64 MiB.
    pub response_body_bytes: u64,
    /// Maximum transferred response-body bytes, including HTTP chunk framing, hard-capped at 128 MiB.
    pub response_body_wire_bytes: u64,
}

impl Limits {
    /// Finite defaults suitable for small control-plane requests.
    pub const fn control_plane() -> Self {
        Self {
            request_body_bytes: 1024 * 1024,
            request_header_bytes: 64 * 1024,
            response_header_bytes: 64 * 1024,
            response_body_bytes: 1024 * 1024,
            response_body_wire_bytes: 2 * 1024 * 1024,
        }
    }
}

/// A bounded HTTPS exchange with explicit network inputs, roots and budgets.
pub struct HttpClient {
    network: NetworkContext,
}

impl HttpClient {
    /// Create a client over captured Lillux resolver/hosts inputs.
    pub fn new(network: NetworkContext) -> Self {
        Self { network }
    }

    /// Execute one request. This method performs no retry and returns a
    /// streaming body; callers must keep their operation pending if its read
    /// fails after `RequestMayHaveBeenSent`.
    pub fn execute(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        http1::execute(&self.network, request)
    }
}

// X-90 throwaway: whole-repository timing proof, not for merge.
