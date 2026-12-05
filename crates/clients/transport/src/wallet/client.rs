//! A connection to a running agent.

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use lillux::crypto::Signature;
use lillux::wallet_host::{self, Zeroizing};
use serde_json::Value;

use super::protocol::{Request, read_response};
use super::{WALLET_AGENT_UNAVAILABLE, WALLET_PROTOCOL_MALFORMED, WalletRefusal};

/// Send one request to the agent listening at `socket` and read its answer.
/// With no agent there, the refusal is `wallet_agent_unavailable`.
pub fn call(socket: &Path, request: &Request) -> Result<Value, WalletRefusal> {
    let unavailable = |detail: String| WalletRefusal::new(WALLET_AGENT_UNAVAILABLE, detail);
    let Some(mut connection) =
        wallet_host::connect_agent_at(socket).map_err(|error| unavailable(format!("{error:#}")))?
    else {
        return Err(unavailable(format!(
            "no agent listens at {}",
            socket.display()
        )));
    };
    connection
        .write_frame(&request.to_frame())
        .map_err(|error| unavailable(format!("{error:#}")))?;
    let answer = connection
        .read_frame()
        .map_err(|error| unavailable(format!("{error:#}")))?;
    read_response(&answer)
}

/// Whether an agent listens at `socket`.
pub fn agent_listens(socket: &Path) -> Result<bool, WalletRefusal> {
    wallet_host::connect_agent_at(socket)
        .map(|connection| connection.is_some())
        .map_err(|error| WalletRefusal::new(WALLET_AGENT_UNAVAILABLE, format!("{error:#}")))
}

/// Ask the agent to sign. The signature is returned as the agent made it.
pub fn sign(
    socket: &Path,
    domain: &str,
    payload: &[u8],
    fingerprint: &str,
    step_up_password: Option<&[u8]>,
) -> Result<Signature, WalletRefusal> {
    let result = call(
        socket,
        &Request::Sign {
            domain: domain.to_owned(),
            payload: payload.to_vec(),
            fingerprint: fingerprint.to_owned(),
            step_up_password: step_up_password.map(|password| Zeroizing::new(password.to_vec())),
        },
    )?;
    let malformed = || WalletRefusal::new(WALLET_PROTOCOL_MALFORMED, "the signature is malformed");
    let encoded = result
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(malformed)?;
    let bytes = B64.decode(encoded).map_err(|_| malformed())?;
    Signature::from_slice(&bytes).map_err(|_| malformed())
}

/// Ask the agent to sign many item content hashes with one step-up.
pub fn sign_items(
    socket: &Path,
    digests: &[String],
    fingerprint: &str,
    step_up_password: Option<&[u8]>,
) -> Result<Vec<Signature>, WalletRefusal> {
    let result = call(
        socket,
        &Request::SignItems {
            digests: digests.to_vec(),
            fingerprint: fingerprint.to_owned(),
            step_up_password: step_up_password.map(|password| Zeroizing::new(password.to_vec())),
        },
    )?;
    let malformed = || WalletRefusal::new(WALLET_PROTOCOL_MALFORMED, "a signature is malformed");
    let encoded = result
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or_else(malformed)?;
    if encoded.len() != digests.len() {
        return Err(malformed());
    }
    encoded
        .iter()
        .map(|entry| {
            let bytes = B64
                .decode(entry.as_str().ok_or_else(malformed)?)
                .map_err(|_| malformed())?;
            Signature::from_slice(&bytes).map_err(|_| malformed())
        })
        .collect()
}

/// Hand the agent a key file and its password to hold unlocked.
pub fn unlock(socket: &Path, key_path: &Path, password: &[u8]) -> Result<Value, WalletRefusal> {
    call(
        socket,
        &Request::Unlock {
            key_path: key_path.display().to_string(),
            password: Zeroizing::new(password.to_vec()),
        },
    )
}

/// The fingerprints and roles the agent holds.
pub fn list(socket: &Path) -> Result<Vec<(String, String)>, WalletRefusal> {
    let result = call(socket, &Request::List)?;
    let keys = result
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| WalletRefusal::new(WALLET_PROTOCOL_MALFORMED, "the list is malformed"))?;
    Ok(keys
        .iter()
        .filter_map(|key| {
            Some((
                key.get("fingerprint")?.as_str()?.to_owned(),
                key.get("role")?.as_str()?.to_owned(),
            ))
        })
        .collect())
}
