use std::path::PathBuf;

/// Network, daemon-discovery and signing failures of the client transport.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("daemon.json not found at {path}")]
    DaemonJsonMissing { path: PathBuf },

    #[error("daemon.json malformed: {detail}")]
    DaemonJsonMalformed { detail: String },

    #[error("daemon TCP unreachable at {bind}: {detail}")]
    Unreachable { bind: String, detail: String },

    #[error("daemon returned HTTP {status}: {body}")]
    HttpError { status: u16, body: String },

    #[error("response body decode failed: {detail}")]
    BodyDecode { detail: String },

    #[error("signing key not found at {path}")]
    SigningKeyMissing { path: PathBuf },

    #[error("signing key unloadable at {path}: {detail}")]
    SigningKeyUnloadable { path: PathBuf, detail: String },

    /// `RYEOS_CLIENT_KEY` names a key this client will not use. There is no
    /// fallback to the operator key: a client that asked for its own key
    /// signs with it or does not run.
    #[error(
        "client_key_unreadable: the key {path} selected by RYEOS_CLIENT_KEY cannot be used: {detail}"
    )]
    ClientKeyUnreadable { path: PathBuf, detail: String },

    /// A response body over its fixed read limit, refused before it was
    /// parsed. The refusal is the error's source, so a caller finds its code
    /// and fields with [`crate::bounded::response_refusal`].
    #[error("{0}")]
    ResponseTooLarge(#[source] crate::bounded::ResponseTooLarge),

    #[error("audience discovery failed for {url}: {detail}")]
    AudienceDiscoveryFailed { url: String, detail: String },
}
