//! `node.bundle-set.update`: a signed request that applies one exact bundle
//! set at the node's next start.
//!
//! The arguments carry the set's coordinate (a pinned remote's name, a
//! namespace and a selection) and the digest of the bundle set the update must
//! leave. They never carry a URL or a key path: the remote is named in the
//! node's own pinned remotes, and who may sign is decided by the signing key's
//! own grant for this operation's exact scope, like every other offline
//! operation.
//!
//! Applying works from the node's own staging only. A request with no staged
//! material is refused `bundle_set_update_unstaged` and nothing is fetched.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::bundle_set_update::BundleSetUpdateSelection;

use super::contract::is_digest;
use super::table::HandlerContext;

/// The stable code of a request whose set was never staged.
pub const BUNDLE_SET_UPDATE_UNSTAGED: &str = "bundle_set_update_unstaged";

/// Most bytes of a remote, namespace, set or channel name.
const MAX_NAME: usize = 128;

/// The arguments of `node.bundle-set.update`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSetUpdateArguments {
    /// Name of a remote pinned in the node's signed remote configuration.
    pub catalog_remote: String,
    pub catalog_namespace: String,
    pub selection: BundleSetUpdateSelection,
    /// Let the exact coordinate sit below the node's catalog high-water. The
    /// allowed rollback is recorded with the update.
    #[serde(default)]
    pub allow_catalog_rollback: bool,
    /// The digest of the bundle set the update leaves. It is signed with the
    /// request and checked before any byte is copied.
    pub expected_bundle_set: String,
}

fn validate_name(what: &str, value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= MAX_NAME
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')),
        "`{what}` is not 1-{MAX_NAME} letters, digits, `_`, `-` or `.`; a remote is named, never a URL"
    );
    Ok(())
}

impl BundleSetUpdateArguments {
    pub fn validate(&self) -> Result<()> {
        validate_name("catalog_remote", &self.catalog_remote)?;
        validate_name("catalog_namespace", &self.catalog_namespace)?;
        ensure!(
            is_digest(&self.expected_bundle_set),
            "`expected_bundle_set` is not a lowercase SHA-256 digest"
        );
        match &self.selection {
            BundleSetUpdateSelection::Channel {
                set_name,
                channel,
                expected_catalog_publication_attestation_hash,
            } => {
                validate_name("selection.set_name", set_name)?;
                validate_name("selection.channel", channel)?;
                if let Some(hash) = expected_catalog_publication_attestation_hash {
                    ensure!(
                        is_digest(hash),
                        "`expected_catalog_publication_attestation_hash` is not a lowercase SHA-256 digest"
                    );
                }
            }
            BundleSetUpdateSelection::Exact {
                catalog_publication_attestation_hash,
                catalog_publication_hash,
                catalog_snapshot_hash,
                set_attestation_hash,
                set_hash,
            } => {
                for (what, hash) in [
                    (
                        "catalog_publication_attestation_hash",
                        catalog_publication_attestation_hash,
                    ),
                    ("catalog_publication_hash", catalog_publication_hash),
                    ("catalog_snapshot_hash", catalog_snapshot_hash),
                    ("set_attestation_hash", set_attestation_hash),
                    ("set_hash", set_hash),
                ] {
                    ensure!(
                        is_digest(hash),
                        "`{what}` is not a lowercase SHA-256 digest"
                    );
                }
            }
        }
        Ok(())
    }
}

/// Apply the staged set. Until a request can be staged, no request has staged
/// material, so every request is refused and nothing is fetched or installed.
pub(super) fn bundle_set_update(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: BundleSetUpdateArguments = ctx.arguments()?;
    arguments.validate()?;
    Ok(json!({
        "outcome": "refused",
        "code": BUNDLE_SET_UPDATE_UNSTAGED,
        "catalog_remote": arguments.catalog_remote,
        "expected_bundle_set": arguments.expected_bundle_set,
        "detail": "no staged material exists for this request",
        "note": "nothing was fetched, installed or registered",
    }))
}

#[cfg(test)]
#[path = "bundle_set_update_op_tests.rs"]
mod tests;
