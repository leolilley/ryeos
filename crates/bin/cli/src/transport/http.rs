//! CLI view of the signed HTTP transport: the shared client transport, with
//! the request helpers returning [`CliDispatchError`] so command dispatch
//! composes transport and configuration failures in one error.

use serde_json::Value;

use crate::error::CliDispatchError;
use crate::transport::signing::SignHeaders;

pub use ryeos_client_transport::http::{
    SseEvent, read_daemon_bind, resolve_daemon_url, signed_client,
};

/// Print a node's trust notice once per command session, when a
/// response carries one: the node trusts a publicly known key, so anyone can
/// sign code it loads. It is read from the response itself or from its
/// `result`, the shape of a service answer.
fn show_trust_notice(response: &Value) {
    static SHOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let notice = [Some(response), response.get("result")]
        .into_iter()
        .flatten()
        .find_map(|value| value.get("trust_notice").and_then(Value::as_str));
    if let Some(notice) = notice
        && !SHOWN.swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        // A notice that cannot be written must not fail the call it rode on.
        let _ = crate::tty::Console::detect(false).warning(&crate::tty::Diagnostic::warning(
            format!("notice: {notice}"),
            "treat what this node runs as untrusted until its operator moves it off the \
             development key",
        ));
    }
}

/// POST JSON to the daemon and return the response body as `Value`.
pub async fn post_json(
    url: &str,
    headers: &SignHeaders,
    body: &[u8],
) -> Result<Value, CliDispatchError> {
    let response = ryeos_client_transport::http::post_json(url, headers, body).await?;
    show_trust_notice(&response);
    Ok(response)
}

/// POST JSON to a keyless route whose authority is in the body.
pub async fn post_json_keyless(url: &str, body: &[u8]) -> Result<Value, CliDispatchError> {
    Ok(ryeos_client_transport::http::post_json_keyless(url, body).await?)
}

/// Signed GET to the daemon, returning the response body as `Value`.
pub async fn get_json(url: &str, headers: &SignHeaders) -> Result<Value, CliDispatchError> {
    let response = ryeos_client_transport::http::get_json(url, headers).await?;
    show_trust_notice(&response);
    Ok(response)
}

/// POST JSON to the daemon and stream the SSE response; `on_event` returns
/// `true` to stop reading.
pub async fn post_json_streaming(
    url: &str,
    headers: &SignHeaders,
    body: &[u8],
    on_event: impl FnMut(&SseEvent) -> bool,
) -> Result<(), CliDispatchError> {
    Ok(ryeos_client_transport::http::post_json_streaming(url, headers, body, on_event).await?)
}

/// Signed GET that streams an SSE route; `on_event` returns `true` to stop
/// reading.
pub async fn get_streaming(
    url: &str,
    headers: &SignHeaders,
    on_event: impl FnMut(&SseEvent) -> bool,
) -> Result<(), CliDispatchError> {
    Ok(ryeos_client_transport::http::get_streaming(url, headers, on_event).await?)
}
