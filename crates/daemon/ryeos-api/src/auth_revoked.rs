//! The refusal of a request whose key holds no grant that loads.
//!
//! A key whose grant was revoked is told so, with the code `grant_revoked`,
//! only once the request's signature verifies against the key the
//! revocation's tombstone records. Every other caller (one that names the
//! fingerprint but cannot sign for it, a key never admitted, a key revoked
//! before tombstones recorded the key) gets the plain refusal it always got.

use ryeos_node_runtime::grant_revocation::GrantTombstone;
use ryeos_node_runtime::identity::{AuthorizedKeyError, NodeIdentity};

use super::RequestAuthError;

/// The load found no grant file for the key.
#[derive(Debug)]
pub(super) struct UnknownPrincipal;

impl std::fmt::Display for UnknownPrincipal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("unknown principal")
    }
}

impl std::error::Error for UnknownPrincipal {}

/// The refusal of a request for `fingerprint` whose grant failed to load
/// with `error`. `content_hash` is what the caller signed and `signature`
/// its signature.
pub(super) fn refusal_without_grant(
    auth_dir: &std::path::Path,
    node: &NodeIdentity,
    fingerprint: &str,
    error: anyhow::Error,
    content_hash: &str,
    signature: &str,
) -> RequestAuthError {
    let plain = || RequestAuthError::Refused(format!("{error:#}"));
    let revocations = ryeos_node_runtime::grant_revocation::revocations_dir(auth_dir);
    let found = if error.downcast_ref::<UnknownPrincipal>().is_some() {
        ryeos_node_runtime::grant_revocation::read_key_revocation(&revocations, fingerprint, node)
    } else if let Some(AuthorizedKeyError::Revoked { grant_digest, .. }) =
        error.downcast_ref::<AuthorizedKeyError>()
    {
        // A revoked grant's file was put back: its tombstone is the record.
        ryeos_node_runtime::grant_revocation::read_tombstone(&revocations, grant_digest, node)
    } else {
        return plain();
    };
    let tombstone = match found {
        Ok(Some(tombstone)) => tombstone,
        Ok(None) => return plain(),
        Err(fault) => {
            tracing::warn!(
                fingerprint = %fingerprint,
                error = %format!("{fault:#}"),
                "revocation ledger entry for a key without a grant does not verify; \
                 refusing the request plainly"
            );
            return plain();
        }
    };
    if holder_signed(&tombstone, content_hash, signature) {
        RequestAuthError::Grant(AuthorizedKeyError::RevokedToHolder {
            fingerprint: fingerprint.to_owned(),
            revoked_at: tombstone.revoked_at,
        })
    } else {
        plain()
    }
}

/// Whether `signature` over `content_hash` verifies against the key the
/// tombstone records. A schema 1 tombstone records none.
fn holder_signed(tombstone: &GrantTombstone, content_hash: &str, signature: &str) -> bool {
    let Some(key) = tombstone.public_key.as_deref() else {
        return false;
    };
    let Ok(key) = lillux::crypto::PublicKey::parse(key) else {
        return false;
    };
    if key.fingerprint().to_hex() != tombstone.fingerprint {
        return false;
    }
    crate::signature_check::verify_base64(&key, content_hash.as_bytes(), signature).is_ok()
}
