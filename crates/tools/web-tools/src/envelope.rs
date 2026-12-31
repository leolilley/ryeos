//! The failure envelope the web tools print: the message, and a stable `code`
//! when the failure is a typed refusal.

use std::fmt;

use serde::Serialize;

/// A refusal the caller can act on by its code, not by reading the message.
#[derive(Debug)]
pub struct Refusal {
    code: &'static str,
    message: String,
}

impl Refusal {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        self.code
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refusal {}

#[derive(Debug, Serialize)]
pub struct ErrorEnvelope {
    pub success: bool,
    pub error: String,
    /// Present only for a typed refusal, carried from the [`Refusal`] in the
    /// error chain and never parsed out of the text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'static str>,
}

impl ErrorEnvelope {
    pub fn from_error(err: &anyhow::Error) -> Self {
        Self {
            success: false,
            error: format!("{err:#}"),
            code: err.downcast_ref::<Refusal>().map(Refusal::code),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context;

    #[test]
    fn a_refusal_carries_its_code_through_added_context() {
        let err = anyhow::Error::from(Refusal::new("test_code", "nothing was sent"))
            .context("fetch http://example.test/");
        let envelope = ErrorEnvelope::from_error(&err);
        assert_eq!(envelope.code, Some("test_code"));
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&envelope).unwrap()).unwrap();
        assert_eq!(json["code"], "test_code");
        assert_eq!(json["success"], false);
        assert!(json["error"].as_str().unwrap().contains("nothing was sent"));
    }

    #[test]
    fn a_plain_failure_has_no_code_field() {
        let err = Err::<(), _>(anyhow::anyhow!("fetch_proxy_unchecked in the text only"))
            .context("outer")
            .unwrap_err();
        let envelope = ErrorEnvelope::from_error(&err);
        assert_eq!(envelope.code, None);
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&envelope).unwrap()).unwrap();
        assert!(json.get("code").is_none());
    }
}
