//! The person wallet's client side: the signing domains, the agent protocol,
//! the connection to a running agent, and the one resolver every person-key
//! signing site goes through.
//!
//! A person key is an operator key or a key selected with `RYEOS_CLIENT_KEY`.
//! Each is a key file. The resolver signs through a running agent when there
//! is one; with none it prompts for the password at the terminal, signs in
//! this process and lets the key go. Nothing here exports a key.

pub mod client;
pub mod domains;
pub mod prompt;
pub mod protocol;
pub mod resolver;

use std::fmt;

/// The wallet holds no unlocked copy of the key asked for.
pub const WALLET_LOCKED: &str = "wallet_locked";
/// A password did not open the key file.
pub const WALLET_PASSWORD_WRONG: &str = "wallet_password_wrong";
/// An authority-bearing act needs the password again.
pub const WALLET_STEP_UP_REQUIRED: &str = "wallet_step_up_required";
/// No agent listens for this user.
pub const WALLET_AGENT_UNAVAILABLE: &str = "wallet_agent_unavailable";
/// The domain is not one the wallet signs under.
pub const WALLET_DOMAIN_UNKNOWN: &str = "wallet_domain_unknown";
/// An item payload is not exactly 64 lowercase hex characters.
pub const AGENT_ITEM_PAYLOAD_MALFORMED: &str = "agent_item_payload_malformed";
/// The command is a long-running mode and no agent holds the key.
pub const WALLET_AGENT_REQUIRED: &str = "wallet_agent_required";
/// The payload does not have the shape its domain requires.
pub const WALLET_PAYLOAD_INVALID: &str = "wallet_payload_invalid";
/// The operation is not one the agent protocol has.
pub const WALLET_OPERATION_UNKNOWN: &str = "wallet_operation_unknown";
/// A request or response frame could not be read.
pub const WALLET_PROTOCOL_MALFORMED: &str = "wallet_protocol_malformed";
/// The caller is another user.
pub const WALLET_PEER_REFUSED: &str = "wallet_peer_refused";
/// The key file cannot be used by the wallet.
pub const WALLET_KEY_UNUSABLE: &str = "wallet_key_unusable";
/// No terminal was available to ask for a password.
pub const WALLET_NO_TERMINAL: &str = "wallet_no_terminal";

/// A typed wallet refusal: a stable code and a detail that never carries a
/// secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletRefusal {
    code: String,
    detail: String,
}

impl WalletRefusal {
    pub fn new(code: &str, detail: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            detail: detail.into(),
        }
    }

    /// The stable refusal code.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// The human detail.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for WalletRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for WalletRefusal {}
