//! The one refusal for a peer's `/public-key` answer that is missing a field,
//! or carries an empty or invalid one. The answer is the peer's, so the fault
//! is the peer's and the status is 502; a failed connect or read never gets
//! this code.

use anyhow::Error;
use serde_json::Value;

/// The stable code every bad `/public-key` field is refused with.
pub const REMOTE_PUBLIC_KEY_INVALID: &str = "remote_public_key_invalid";

/// Refuse the peer's answer, naming `field` and what is wrong with it.
pub(crate) fn invalid(field: &str, why: impl std::fmt::Display) -> Error {
    ryeos_app::handler_error::typed_refusal(
        REMOTE_PUBLIC_KEY_INVALID,
        502,
        format!("the remote's /public-key answer has a bad {field}: {why}"),
    )
    .into()
}

/// A string field of the answer, or the refusal when it is absent or not text.
pub(crate) fn text_field(body: &Value, field: &str) -> Result<String, Error> {
    body[field]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid(field, "missing or not text"))
}
