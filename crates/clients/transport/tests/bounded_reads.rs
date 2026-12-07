//! Response bodies are bounded before they are parsed. Each test runs a local
//! server that answers with a canned body, so the bound is exercised through
//! the public entry points a client really calls.

use std::time::Duration;

use ryeos_client_transport::TransportError;
use ryeos_client_transport::bounded::{
    MAX_DISCOVERY_RESPONSE_BYTES, MAX_ERROR_BODY_BYTES, MAX_JSON_RESPONSE_BYTES,
    RESPONSE_TOO_LARGE_CODE, response_refusal,
};
use ryeos_client_transport::discovery::discover_audience;
use ryeos_client_transport::http::get_json;
use ryeos_client_transport::signing::SignHeaders;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How the canned answer frames its body.
#[derive(Clone)]
enum Framing {
    /// A true Content-Length, then the body.
    Exact,
    /// No Content-Length; the body ends when the connection closes.
    UntilClose,
    /// A Content-Length of this many bytes, but only the body given is sent and
    /// the connection is then held open: a client that waits for the declared
    /// body hangs.
    Declared(u64),
}

#[derive(Clone)]
struct Canned {
    status: &'static str,
    body: Vec<u8>,
    framing: Framing,
}

async fn serve(canned: Canned) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let canned = canned.clone();
            tokio::spawn(async move {
                let mut request = vec![0u8; 4096];
                let _ = stream.read(&mut request).await;
                let length = match canned.framing {
                    Framing::Exact => format!("content-length: {}\r\n", canned.body.len()),
                    Framing::UntilClose => String::new(),
                    Framing::Declared(declared) => format!("content-length: {declared}\r\n"),
                };
                let head = format!(
                    "HTTP/1.1 {}\r\ncontent-type: application/json\r\n{length}connection: close\r\n\r\n",
                    canned.status
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&canned.body).await;
                let _ = stream.flush().await;
                if matches!(canned.framing, Framing::Declared(_)) {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
            });
        }
    });
    port
}

fn headers() -> SignHeaders {
    SignHeaders {
        key_id: "k".into(),
        timestamp: "1".into(),
        nonce: "n".into(),
        signature: "s".into(),
    }
}

/// A body of `size` bytes that is not JSON, so a parse would leave its own
/// error text.
fn not_json(size: usize) -> Vec<u8> {
    vec![b'x'; size]
}

/// A JSON string document of exactly `size` bytes.
fn json_string_of(size: usize) -> Vec<u8> {
    let mut body = vec![b'a'; size];
    body[0] = b'"';
    body[size - 1] = b'"';
    body
}

async fn within<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), future)
        .await
        .expect("the read must not wait for a body it refuses")
}

fn assert_refused(error: &TransportError, limit: usize, url_ends_with: &str) {
    let refusal = response_refusal(error).expect("a typed refusal found by downcast");
    assert_eq!(refusal.code, RESPONSE_TOO_LARGE_CODE);
    assert_eq!(refusal.code, "response_too_large");
    assert_eq!(refusal.limit_bytes, limit as u64);
    assert!(refusal.url.ends_with(url_ends_with), "{}", refusal.url);
    let text = error.to_string();
    assert!(!text.contains("decode"), "{text}");
    assert!(!text.contains("expected"), "{text}");
}

#[tokio::test(flavor = "current_thread")]
async fn an_oversized_json_body_is_refused_before_any_parse() {
    let port = serve(Canned {
        status: "200 OK",
        body: not_json(MAX_JSON_RESPONSE_BYTES + 1),
        framing: Framing::UntilClose,
    })
    .await;
    let error = within(get_json(
        &format!("http://127.0.0.1:{port}/big"),
        &headers(),
    ))
    .await
    .unwrap_err();
    assert_refused(&error, MAX_JSON_RESPONSE_BYTES, "/big");
}

#[tokio::test(flavor = "current_thread")]
async fn a_json_body_exactly_at_the_limit_is_accepted() {
    let port = serve(Canned {
        status: "200 OK",
        body: json_string_of(MAX_JSON_RESPONSE_BYTES),
        framing: Framing::UntilClose,
    })
    .await;
    let value = within(get_json(
        &format!("http://127.0.0.1:{port}/limit"),
        &headers(),
    ))
    .await
    .unwrap();
    assert_eq!(
        value.as_str().map(str::len),
        Some(MAX_JSON_RESPONSE_BYTES - 2)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_content_length_over_the_limit_is_refused_without_reading_the_body() {
    let port = serve(Canned {
        status: "200 OK",
        body: b"{".to_vec(),
        framing: Framing::Declared(MAX_JSON_RESPONSE_BYTES as u64 + 1),
    })
    .await;
    let error = within(get_json(
        &format!("http://127.0.0.1:{port}/lying"),
        &headers(),
    ))
    .await
    .unwrap_err();
    assert_refused(&error, MAX_JSON_RESPONSE_BYTES, "/lying");
}

#[tokio::test(flavor = "current_thread")]
async fn an_oversized_discovery_answer_is_refused_before_any_parse() {
    let port = serve(Canned {
        status: "200 OK",
        body: not_json(MAX_DISCOVERY_RESPONSE_BYTES + 1),
        framing: Framing::Exact,
    })
    .await;
    let error = within(discover_audience(&format!("http://127.0.0.1:{port}")))
        .await
        .unwrap_err();
    assert_refused(&error, MAX_DISCOVERY_RESPONSE_BYTES, "/public-key");
}

#[tokio::test(flavor = "current_thread")]
async fn a_discovery_answer_exactly_at_the_limit_is_accepted() {
    let head = br#"{"principal_id":"fp:limit","pad":""#;
    let tail = br#""}"#;
    let mut body = head.to_vec();
    body.resize(MAX_DISCOVERY_RESPONSE_BYTES - tail.len(), b'a');
    body.extend_from_slice(tail);
    assert_eq!(body.len(), MAX_DISCOVERY_RESPONSE_BYTES);
    let port = serve(Canned {
        status: "200 OK",
        body,
        framing: Framing::Exact,
    })
    .await;
    let discovered = within(discover_audience(&format!("http://127.0.0.1:{port}")))
        .await
        .unwrap();
    assert_eq!(discovered.principal_id, "fp:limit");
}

#[tokio::test(flavor = "current_thread")]
async fn an_error_body_is_cut_to_its_excerpt_not_read_whole() {
    let port = serve(Canned {
        status: "500 Internal Server Error",
        body: not_json(MAX_ERROR_BODY_BYTES * 4),
        framing: Framing::Exact,
    })
    .await;
    let error = within(get_json(
        &format!("http://127.0.0.1:{port}/err"),
        &headers(),
    ))
    .await
    .unwrap_err();
    match error {
        TransportError::HttpError { status, body } => {
            assert_eq!(status, 500);
            assert_eq!(body.len(), MAX_ERROR_BODY_BYTES);
        }
        other => panic!("expected the HTTP error, got {other:?}"),
    }
}
