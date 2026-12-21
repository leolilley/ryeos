//! A signed service request sent over the node's operator socket instead of
//! HTTP. The request is signed exactly as for HTTP and the node admits it
//! through the same check; arriving on the socket is a fact a grant can
//! require. Chosen with `RYEOS_TRANSPORT=socket`; HTTP is the default.

use base64::Engine as _;
use serde_json::{Value, json};

use crate::error::{CliDispatchError, CliError, CliTransportError};
use crate::transport::signing::SignHeaders;

/// How long a signed service request may take on the node before the client
/// gives up: it verifies, writes and syncs before it answers.
const SERVICE_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The variable that selects the transport: `http` (the default) or
/// `socket`.
pub const TRANSPORT_ENV: &str = "RYEOS_TRANSPORT";

/// Whether this client sends service requests over the operator socket.
pub fn selected() -> Result<bool, CliError> {
    match std::env::var(TRANSPORT_ENV) {
        Err(std::env::VarError::NotPresent) => Ok(false),
        Ok(value) if value == "http" => Ok(false),
        Ok(value) if value == "socket" => Ok(true),
        Ok(value) => Err(transport_refused(format!("{TRANSPORT_ENV} is {value:?}"))),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(transport_refused(format!("{TRANSPORT_ENV} is not text")))
        }
    }
}

fn transport_refused(detail: String) -> CliError {
    CliError::Local {
        detail,
        fix: format!("set {TRANSPORT_ENV} to `http` or `socket`, or unset it"),
    }
}

/// POST `body`, signed as `headers` for `route_path`, over the operator
/// socket of the node at `app_root`; answers as the HTTP transport does.
pub async fn post_json(
    app_root: &std::path::Path,
    route_path: &str,
    headers: &SignHeaders,
    body: &[u8],
) -> Result<Value, CliDispatchError> {
    let env =
        ryeos_node::LocalLifecycleEnv::load(Some(app_root.to_path_buf())).map_err(|error| {
            CliTransportError::Unreachable {
                bind: "the node's operator socket".to_owned(),
                detail: format!("load the node's socket path: {error:#}"),
            }
        })?;
    let params = json!({
        "method": "POST",
        "path": route_path,
        "headers": {
            "content-type": "application/json",
            "x-ryeos-key-id": headers.key_id,
            "x-ryeos-timestamp": headers.timestamp,
            "x-ryeos-nonce": headers.nonce,
            "x-ryeos-signature": headers.signature,
        },
        "body": base64::engine::general_purpose::STANDARD.encode(body),
    });
    let answer = env
        .call_operator_socket_within("service.request", params, SERVICE_REQUEST_TIMEOUT)
        .await
        .map_err(|error| CliTransportError::Unreachable {
            bind: "the node's operator socket".to_owned(),
            detail: format!("{error:#}"),
        })?;
    let status = answer
        .get("status")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliTransportError::BodyDecode {
            detail: "the socket answer has no status".to_owned(),
        })?;
    let bytes = answer
        .get("body")
        .and_then(Value::as_str)
        .and_then(|text| base64::engine::general_purpose::STANDARD.decode(text).ok())
        .ok_or_else(|| CliTransportError::BodyDecode {
            detail: "the socket answer's body is not base64".to_owned(),
        })?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if !(200..300).contains(&status) {
        return Err(CliTransportError::HttpError {
            status: status as u16,
            body: text,
        }
        .into());
    }
    serde_json::from_str(&text).map_err(|error| {
        CliTransportError::BodyDecode {
            detail: format!("{error}"),
        }
        .into()
    })
}
