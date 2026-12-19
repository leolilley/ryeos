//! The bounds on offline requests a node holds: how many may wait in its
//! inbox and how long one may live. The owner chooses them once, at init, by
//! the profile; the node's signed init completion records them, and nothing
//! else supplies a number.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

/// The longest lifetime any limit may name, so a typo cannot make a request
/// outlive the node's signing keys.
const CEILING_LIFETIME_SECS: u64 = 30 * 24 * 60 * 60;
/// The most requests an inbox may be allowed to hold.
const CEILING_INBOX_REQUESTS: u32 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineLimits {
    /// Requests the inbox holds at once. Zero is refused: an inbox that holds
    /// none could never receive the request that changes it back.
    pub max_inbox_requests: u32,
    /// The longest a request may live, from its issue to its expiry.
    pub max_request_lifetime_secs: u64,
    /// The lifetime a signer gives a request that names none.
    pub default_request_lifetime_secs: u64,
}

impl OfflineLimits {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.max_inbox_requests > 0,
            "offline limits: max_inbox_requests must be at least 1"
        );
        ensure!(
            self.max_inbox_requests <= CEILING_INBOX_REQUESTS,
            "offline limits: max_inbox_requests exceeds {CEILING_INBOX_REQUESTS}"
        );
        ensure!(
            self.default_request_lifetime_secs > 0,
            "offline limits: default_request_lifetime_secs must be positive"
        );
        ensure!(
            self.default_request_lifetime_secs <= self.max_request_lifetime_secs,
            "offline limits: default_request_lifetime_secs exceeds max_request_lifetime_secs"
        );
        ensure!(
            self.max_request_lifetime_secs <= CEILING_LIFETIME_SECS,
            "offline limits: max_request_lifetime_secs exceeds {CEILING_LIFETIME_SECS}"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(inbox: u32, max: u64, default: u64) -> OfflineLimits {
        OfflineLimits {
            max_inbox_requests: inbox,
            max_request_lifetime_secs: max,
            default_request_lifetime_secs: default,
        }
    }

    #[test]
    fn zero_inbox_requests_is_refused_not_read_as_unlimited() {
        assert!(limits(0, 600, 60).validate().is_err());
        assert!(limits(1, 600, 60).validate().is_ok());
    }

    #[test]
    fn the_default_lifetime_lies_within_the_maximum() {
        assert!(limits(4, 60, 61).validate().is_err());
        assert!(limits(4, 60, 0).validate().is_err());
        assert!(limits(4, 60, 60).validate().is_ok());
    }

    #[test]
    fn unknown_fields_are_refused() {
        let text = r#"{"max_inbox_requests":4,"max_request_lifetime_secs":60,"default_request_lifetime_secs":60,"extra":1}"#;
        assert!(serde_json::from_str::<OfflineLimits>(text).is_err());
    }
}
