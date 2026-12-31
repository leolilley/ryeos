//! Every signing domain a signed message is framed with.
//!
//! Each domain signs the digest of the text `"<DOMAIN>\n" + body`. An item
//! signer signs the digest of the item content itself, so an item whose
//! content is such a framed message would produce a valid signature for the
//! domain. The item signer refuses content that starts with any string here.
//!
//! The workspace guard in `tests/signing_domains_guard.rs` requires every
//! signing-domain constant in the source to appear in this list.

/// The domain of a daemon's proof that it holds its node identity key,
/// signed over a verifier's challenge.
pub const DAEMON_IDENTITY_PROOF_DOMAIN: &str = "ryeos-daemon-identity-proof-v1";

/// The domain of a node's signature over the head of its authority log.
pub const AUTHORITY_LOG_HEAD_DOMAIN: &str = "ryeos-authority-log-head-v1";

/// The domain of a holder's signature over a node-space file edited by hand
/// on a stopped node.
pub const NODE_SPACE_EDIT_DOMAIN: &str = "ryeos-node-space-edit-v1";

/// The closed list of registered signing domains, all distinct.
pub const SIGNING_DOMAINS: &[&str] = &[
    "ryeos-admission-claim-v4",
    "ryeos-authority-log-head-v1",
    "ryeos-daemon-identity-proof-v1",
    "ryeos-document-line-v1",
    "ryeos-endorsement-v2",
    "ryeos-evidence-line-v1",
    "ryeos-first-holder-top-up-v1",
    "ryeos-forwarded-request-v1",
    "ryeos-item-line-v1",
    "ryeos-node-space-edit-v1",
    "ryeos-principal-event-v1",
    "ryeos-principal-pin-v1",
    "ryeos-principal-record-inception-v1",
    "ryeos-publication-index-v1",
    "ryeos-publication-node-v1",
    "ryeos-publication-v1",
    "ryeos-remote-delegation-v1",
    "ryeos-request-v1",
];
