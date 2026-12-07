//! Bounded reads of untrusted HTTP response bodies.
//!
//! A client talks to a node it did not author policy for: the node may be a
//! remote one, or a hostile server at a configured URL. Nothing the client
//! holds says how large that node's answers may be, so the limits here are
//! fixed constants, each with its reason, and every body is read through
//! [`read_body_bounded`] before any of it is parsed.

use std::error::Error;

use crate::error::TransportError;

/// Largest audience-discovery answer read: 64 KiB. The answer is one small
/// JSON object naming the node's principal; a node that sends more is not
/// answering the question.
pub const MAX_DISCOVERY_RESPONSE_BYTES: usize = 64 * 1024;

/// Largest JSON answer to a signed call read: 16 MiB. The client has no node
/// policy to size answers by, and every real control-plane answer is far
/// smaller; the bound only has to stop a body that would exhaust memory
/// before it is parsed.
pub const MAX_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Largest part of an error body read: 64 KiB. An error body is only ever
/// shown as an excerpt, so the rest is never read; the excerpt is cut, not
/// refused.
pub const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Largest buffered, not yet complete server-sent event: 16 MiB. A stream is
/// long-lived and has no total size, but one event that never ends would grow
/// the buffer without limit.
pub const MAX_SSE_EVENT_BYTES: usize = 16 * 1024 * 1024;

/// The structured code of [`ResponseTooLarge`].
pub const RESPONSE_TOO_LARGE_CODE: &str = "response_too_large";

/// A response body larger than its fixed read limit, refused before any of it
/// was parsed. The code, the URL (without query or fragment) and the limit are
/// fields, so a caller judges the refusal from them and never from the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseTooLarge {
    /// Always [`RESPONSE_TOO_LARGE_CODE`].
    pub code: &'static str,
    /// The URL that answered, with its query and fragment removed.
    pub url: String,
    /// The limit the body exceeded, in bytes.
    pub limit_bytes: u64,
}

impl std::fmt::Display for ResponseTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: the response from {} is larger than the {}-byte limit",
            self.code, self.url, self.limit_bytes
        )
    }
}

impl Error for ResponseTooLarge {}

/// The too-large refusal in `error`'s cause chain (the error itself included),
/// if it carries one. Found by type, never by message text.
pub fn response_refusal<'a>(error: &'a (dyn Error + 'static)) -> Option<&'a ResponseTooLarge> {
    let mut current: Option<&(dyn Error + 'static)> = Some(error);
    while let Some(cause) = current {
        if let Some(refusal) = cause.downcast_ref::<ResponseTooLarge>() {
            return Some(refusal);
        }
        current = cause.source();
    }
    None
}

/// Why a bounded read stopped.
#[derive(Debug)]
pub enum BoundedReadError {
    /// The body is over the limit.
    TooLarge(ResponseTooLarge),
    /// The connection failed while reading.
    Read(String),
}

impl From<BoundedReadError> for TransportError {
    fn from(error: BoundedReadError) -> Self {
        match error {
            BoundedReadError::TooLarge(refusal) => Self::ResponseTooLarge(refusal),
            BoundedReadError::Read(detail) => Self::BodyDecode {
                detail: format!("read body: {detail}"),
            },
        }
    }
}

/// The response's URL without its query and fragment, for the refusal.
pub(crate) fn display_url(response: &reqwest::Response) -> String {
    let mut url = response.url().clone();
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

/// A refusal for `response` over `limit` bytes.
pub(crate) fn too_large(response: &reqwest::Response, limit: usize) -> ResponseTooLarge {
    ResponseTooLarge {
        code: RESPONSE_TOO_LARGE_CODE,
        url: display_url(response),
        limit_bytes: u64::try_from(limit).unwrap_or(u64::MAX),
    }
}

/// Read a whole response body of at most `limit` bytes. A declared
/// Content-Length over the limit is refused before any of the body is read,
/// and the chunk loop stops as soon as the running total passes the limit, so
/// memory never grows past the limit plus one chunk.
pub async fn read_body_bounded(
    response: &mut reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    if response
        .content_length()
        .is_some_and(|declared| declared > limit_u64)
    {
        return Err(BoundedReadError::TooLarge(too_large(response, limit)));
    }
    let mut body = Vec::with_capacity(
        response
            .content_length()
            .and_then(|declared| usize::try_from(declared).ok())
            .unwrap_or(0)
            .min(limit),
    );
    loop {
        let chunk = response
            .chunk()
            .await
            .map_err(|error| BoundedReadError::Read(error.to_string()))?;
        let Some(chunk) = chunk else {
            return Ok(body);
        };
        if chunk.len() > limit.saturating_sub(body.len()) {
            return Err(BoundedReadError::TooLarge(too_large(response, limit)));
        }
        body.extend_from_slice(&chunk);
    }
}

/// Read at most [`MAX_ERROR_BODY_BYTES`] of an error body as text. The rest is
/// not read: an error body is only shown as an excerpt. A read failure yields
/// what was read so far.
pub async fn read_error_excerpt(response: &mut reqwest::Response) -> String {
    let mut body: Vec<u8> = Vec::new();
    while body.len() < MAX_ERROR_BODY_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let room = MAX_ERROR_BODY_BYTES - body.len();
                body.extend_from_slice(&chunk[..chunk.len().min(room)]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&body).into_owned()
}
