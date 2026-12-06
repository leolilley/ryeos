//! Every signing domain a signed message is framed with.
//!
//! Each domain signs the digest of the text `"<DOMAIN>\n" + body`. An item
//! signer signs the digest of the item content itself, so an item whose
//! content is such a framed message would produce a valid signature for the
//! domain. The item signer refuses content that starts with any string here.
//!
//! The workspace guard in `tests/signing_domains_guard.rs` requires every
//! signing-domain constant in the source to appear in this list.

/// The domain of a principal-record event: every event signature covers the
/// digest of `"<this domain>\n" + <event body JSON>`. The wallet and the
/// engine both take the id from here.
pub const PRINCIPAL_EVENT_DOMAIN: &str = "ryeos-principal-event-v1";
/// The domain of a daemon's proof that it holds its node identity key,
/// signed over a verifier's challenge.
pub const DAEMON_IDENTITY_PROOF_DOMAIN: &str = "ryeos-daemon-identity-proof-v1";

/// The closed list of registered signing domains, all distinct.
pub const SIGNING_DOMAINS: &[&str] = &[
    "ryeos-admission-claim-v3",
    "ryeos-daemon-identity-proof-v1",
    "ryeos-endorsement-v2",
    "ryeos-forwarded-request-v1",
    "ryeos-key-link-v1",
    "ryeos-offline-operation-authority-request-v1",
    "ryeos-offline-operation-request-v1",
    PRINCIPAL_EVENT_DOMAIN,
    "ryeos-principal-pin-v1",
    "ryeos-publication-index-v1",
    "ryeos-publication-node-v1",
    "ryeos-publication-v1",
    "ryeos-remote-delegation-v1",
    "ryeos-request-v1",
];
