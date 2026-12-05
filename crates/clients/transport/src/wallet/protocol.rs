//! The agent protocol: one JSON object per frame, request and response.
//!
//! The operations are closed. There is no operation that returns key bytes
//! and none that signs bytes the caller built: `sign` carries a domain id and
//! a payload, and the agent builds the signed bytes from them itself.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use lillux::wallet_host::{Zeroize, Zeroizing};
use serde_json::Value;

use super::{WALLET_OPERATION_UNKNOWN, WALLET_PROTOCOL_MALFORMED, WalletRefusal};

/// Every operation the protocol has, in wire spelling.
pub const OPERATIONS: [&str; 7] = [
    "sign",
    "sign_items",
    "unlock",
    "list",
    "lock",
    "logout",
    "status",
];

/// One request to the agent.
pub enum Request {
    /// Sign `payload` under `domain` with the unlocked key `fingerprint`. A
    /// step-up domain also carries the key's password.
    Sign {
        domain: String,
        payload: Vec<u8>,
        fingerprint: String,
        step_up_password: Option<Zeroizing<Vec<u8>>>,
    },
    /// Sign many item content hashes under the item domain with one step-up:
    /// the agent checks every digest is exactly 64 lowercase hex characters,
    /// asks for the password once, and journals each digest.
    SignItems {
        digests: Vec<String>,
        fingerprint: String,
        step_up_password: Option<Zeroizing<Vec<u8>>>,
    },
    /// Open the key file at `key_path` with `password` and hold the key.
    Unlock {
        key_path: String,
        password: Zeroizing<Vec<u8>>,
    },
    /// The fingerprints and roles held.
    List,
    /// Forget every held key; keep running.
    Lock,
    /// Forget every held key and exit.
    Logout,
    /// The agent's state.
    Status,
}

impl Request {
    /// The operation's wire name. The match is exhaustive, so a new variant
    /// cannot be added without naming it here and in [`OPERATIONS`].
    pub fn operation(&self) -> &'static str {
        match self {
            Request::Sign { .. } => "sign",
            Request::SignItems { .. } => "sign_items",
            Request::Unlock { .. } => "unlock",
            Request::List => "list",
            Request::Lock => "lock",
            Request::Logout => "logout",
            Request::Status => "status",
        }
    }

    /// The request as a frame.
    pub fn to_frame(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::new());
        match self {
            Request::Sign {
                domain,
                payload,
                fingerprint,
                step_up_password,
            } => {
                out.extend_from_slice(
                    format!(
                        "{{\"op\":\"sign\",\"domain\":{},\"payload\":\"{}\",\"fingerprint\":{}",
                        json_text(domain),
                        B64.encode(payload),
                        json_text(fingerprint)
                    )
                    .as_bytes(),
                );
                if let Some(password) = step_up_password {
                    let encoded = Zeroizing::new(B64.encode(password.as_slice()));
                    out.extend_from_slice(b",\"step_up_password\":\"");
                    out.extend_from_slice(encoded.as_bytes());
                    out.push(b'"');
                }
                out.push(b'}');
            }
            Request::SignItems {
                digests,
                fingerprint,
                step_up_password,
            } => {
                out.extend_from_slice(
                    format!(
                        "{{\"op\":\"sign_items\",\"digests\":{},\"fingerprint\":{}",
                        Value::from(digests.clone()),
                        json_text(fingerprint)
                    )
                    .as_bytes(),
                );
                if let Some(password) = step_up_password {
                    let encoded = Zeroizing::new(B64.encode(password.as_slice()));
                    out.extend_from_slice(b",\"step_up_password\":\"");
                    out.extend_from_slice(encoded.as_bytes());
                    out.push(b'"');
                }
                out.push(b'}');
            }
            Request::Unlock { key_path, password } => {
                let encoded = Zeroizing::new(B64.encode(password.as_slice()));
                out.extend_from_slice(
                    format!(
                        "{{\"op\":\"unlock\",\"key_path\":{},\"password\":\"",
                        json_text(key_path)
                    )
                    .as_bytes(),
                );
                out.extend_from_slice(encoded.as_bytes());
                out.extend_from_slice(b"\"}");
            }
            other => {
                out.extend_from_slice(format!("{{\"op\":\"{}\"}}", other.operation()).as_bytes());
            }
        }
        out
    }

    /// Read a request frame.
    pub fn from_frame(bytes: &[u8]) -> Result<Request, WalletRefusal> {
        let mut value: Value = serde_json::from_slice(bytes)
            .map_err(|_| malformed("the request is not a JSON object"))?;
        let operation = value
            .get("op")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| malformed("the request names no operation"))?;
        match operation.as_str() {
            "sign" => {
                let domain = text(&value, "domain")?;
                let fingerprint = text(&value, "fingerprint")?;
                let payload = B64
                    .decode(text(&value, "payload")?.as_bytes())
                    .map_err(|_| malformed("the payload is not base64"))?;
                let step_up_password = take_secret(&mut value, "step_up_password")?;
                Ok(Request::Sign {
                    domain,
                    payload,
                    fingerprint,
                    step_up_password,
                })
            }
            "sign_items" => {
                let fingerprint = text(&value, "fingerprint")?;
                let digests = value
                    .get("digests")
                    .and_then(Value::as_array)
                    .ok_or_else(|| malformed("the request has no `digests`"))?
                    .iter()
                    .map(|digest| {
                        digest
                            .as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| malformed("a digest is not text"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let step_up_password = take_secret(&mut value, "step_up_password")?;
                Ok(Request::SignItems {
                    digests,
                    fingerprint,
                    step_up_password,
                })
            }
            "unlock" => {
                let key_path = text(&value, "key_path")?;
                let password = take_secret(&mut value, "password")?
                    .ok_or_else(|| malformed("the request names no password"))?;
                Ok(Request::Unlock { key_path, password })
            }
            "list" => Ok(Request::List),
            "lock" => Ok(Request::Lock),
            "logout" => Ok(Request::Logout),
            "status" => Ok(Request::Status),
            other => Err(WalletRefusal::new(
                WALLET_OPERATION_UNKNOWN,
                format!("`{other}` is not an agent operation"),
            )),
        }
    }
}

/// A successful response frame carrying `result`.
pub fn ok_frame(result: Value) -> Vec<u8> {
    Value::Object(
        [
            ("ok".to_owned(), Value::Bool(true)),
            ("result".to_owned(), result),
        ]
        .into_iter()
        .collect(),
    )
    .to_string()
    .into_bytes()
}

/// A refusal response frame.
pub fn refusal_frame(refusal: &WalletRefusal) -> Vec<u8> {
    Value::Object(
        [
            ("ok".to_owned(), Value::Bool(false)),
            ("code".to_owned(), Value::String(refusal.code().to_owned())),
            (
                "detail".to_owned(),
                Value::String(refusal.detail().to_owned()),
            ),
        ]
        .into_iter()
        .collect(),
    )
    .to_string()
    .into_bytes()
}

/// Read a response frame: the result, or the refusal it carries.
pub fn read_response(bytes: &[u8]) -> Result<Value, WalletRefusal> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| malformed("the response is not JSON"))?;
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        return Ok(value.get("result").cloned().unwrap_or(Value::Null));
    }
    let code = value
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or(WALLET_PROTOCOL_MALFORMED);
    let detail = value.get("detail").and_then(Value::as_str).unwrap_or("");
    Err(WalletRefusal::new(code, detail))
}

fn malformed(detail: &str) -> WalletRefusal {
    WalletRefusal::new(WALLET_PROTOCOL_MALFORMED, detail)
}

fn json_text(text: &str) -> String {
    Value::String(text.to_owned()).to_string()
}

fn text(value: &Value, field: &str) -> Result<String, WalletRefusal> {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| malformed(&format!("the request has no `{field}`")))
}

/// Take a base64 secret field out of the request, overwriting the text that
/// held it.
fn take_secret(
    value: &mut Value,
    field: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, WalletRefusal> {
    let Some(slot) = value.get_mut(field) else {
        return Ok(None);
    };
    let Value::String(held) = slot else {
        return Err(malformed(&format!("`{field}` is not text")));
    };
    let mut held = std::mem::take(held);
    let decoded = B64.decode(held.as_bytes());
    held.zeroize();
    decoded
        .map(|bytes| Some(Zeroizing::new(bytes)))
        .map_err(|_| malformed(&format!("`{field}` is not base64")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_request() -> Vec<Request> {
        vec![
            Request::Sign {
                domain: "d".to_owned(),
                payload: vec![1, 2, 3],
                fingerprint: "ab".to_owned(),
                step_up_password: Some(Zeroizing::new(b"pw".to_vec())),
            },
            Request::SignItems {
                digests: vec!["a".repeat(64)],
                fingerprint: "ab".to_owned(),
                step_up_password: None,
            },
            Request::Unlock {
                key_path: "/k".to_owned(),
                password: Zeroizing::new(b"pw".to_vec()),
            },
            Request::List,
            Request::Lock,
            Request::Logout,
            Request::Status,
        ]
    }

    #[test]
    fn the_operations_are_exactly_the_seven_and_none_exports_or_signs_raw_bytes() {
        let names: Vec<&str> = every_request().iter().map(Request::operation).collect();
        assert_eq!(names, OPERATIONS);
        for name in OPERATIONS {
            assert!(!name.contains("export"), "{name}");
            assert!(!name.contains("raw"), "{name}");
            assert!(!name.contains("seed"), "{name}");
        }
        for refused in [
            "export",
            "sign_items_raw",
            "sign_raw",
            "raw_sign",
            "get_key",
            "export_key",
            "seed",
        ] {
            let frame = format!("{{\"op\":\"{refused}\"}}");
            let error = Request::from_frame(frame.as_bytes()).err().unwrap();
            assert_eq!(error.code(), WALLET_OPERATION_UNKNOWN, "{refused}");
        }
    }

    #[test]
    fn the_sign_request_carries_a_domain_and_a_payload_and_nothing_to_sign_raw() {
        let frame = every_request().remove(0).to_frame();
        let value: Value = serde_json::from_slice(&frame).unwrap();
        let mut fields: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            ["domain", "fingerprint", "op", "payload", "step_up_password"]
        );
    }

    #[test]
    fn every_request_survives_a_frame_round_trip() {
        for request in every_request() {
            let frame = request.to_frame();
            let back = Request::from_frame(&frame).unwrap();
            assert_eq!(back.operation(), request.operation());
        }
        let Request::Sign {
            payload,
            step_up_password,
            ..
        } = Request::from_frame(&every_request().remove(0).to_frame()).unwrap()
        else {
            panic!("expected a sign request");
        };
        assert_eq!(payload, [1, 2, 3]);
        assert_eq!(&**step_up_password.as_ref().unwrap(), b"pw");
    }

    #[test]
    fn a_refusal_response_keeps_its_code() {
        let refusal = WalletRefusal::new("wallet_locked", "locked");
        let error = read_response(&refusal_frame(&refusal)).unwrap_err();
        assert_eq!(error, refusal);
        assert_eq!(
            read_response(&ok_frame(serde_json::json!({"a": 1}))).unwrap(),
            serde_json::json!({"a": 1})
        );
    }
}
