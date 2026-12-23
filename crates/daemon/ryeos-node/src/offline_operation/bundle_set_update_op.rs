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
use crate::bundle_set_update_stage::{self, BundleSetUpdateStage, StageReadError};

use super::contract::is_digest;
use super::table::HandlerContext;

/// The stable code of a request whose set was never staged.
pub const BUNDLE_SET_UPDATE_UNSTAGED: &str = "bundle_set_update_unstaged";

/// A stage record that is not signed by this node, or names another request.
pub const BUNDLE_SET_UPDATE_STAGE_UNVERIFIED: &str = "bundle_set_update_stage_unverified";

/// A stage record made for other arguments than the request's.
pub const BUNDLE_SET_UPDATE_STAGE_MISMATCH: &str = "bundle_set_update_stage_mismatch";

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

fn refused(arguments: &BundleSetUpdateArguments, code: &str, detail: &str) -> Value {
    json!({
        "outcome": "refused",
        "code": code,
        "catalog_remote": arguments.catalog_remote,
        "expected_bundle_set": arguments.expected_bundle_set,
        "detail": detail,
        "note": "nothing was fetched, installed or registered",
    })
}

/// Apply the staged set. The stage comes from the node's own staging, found by
/// the request's digest; a request with none is refused without fetching, and
/// a stage that does not name this request's remote, namespace and expected
/// set is refused. Applying a found stage is not built yet, so a request with
/// a stage is refused too, and the stage is left in place.
pub(super) fn bundle_set_update(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: BundleSetUpdateArguments = ctx.arguments()?;
    arguments.validate()?;
    let node_key = ctx.node.signing_key().public_key();
    settle(ctx.app_root, ctx.request_digest, &node_key, &arguments)
}

/// Look the stage up and decide. A disk fault is a handler failure: the request
/// is not used up and the next start tries again. Every outcome so far refuses
/// the request, so its record is of no further use and is removed with it.
fn settle(
    app_root: &std::path::Path,
    request_digest: &str,
    node_key: &lillux::crypto::PublicKey,
    arguments: &BundleSetUpdateArguments,
) -> Result<Value> {
    let found = match bundle_set_update_stage::read(app_root, request_digest, node_key) {
        Ok(found) => Ok(found),
        Err(StageReadError::Unverified(_)) => Err(()),
        Err(StageReadError::Io(error)) => return Err(error),
    };
    let outcome = decide(arguments, found);
    bundle_set_update_stage::remove(app_root, request_digest)?;
    Ok(outcome)
}

/// Whether the stage's resolved coordinate is the one the request selected:
/// an exact selection names all five hashes; a channel selection that pinned
/// an expected catalog head must resolve to that head.
fn coordinate_matches(arguments: &BundleSetUpdateArguments, stage: &BundleSetUpdateStage) -> bool {
    match &arguments.selection {
        BundleSetUpdateSelection::Exact {
            catalog_publication_attestation_hash,
            catalog_publication_hash,
            catalog_snapshot_hash,
            set_attestation_hash,
            set_hash,
        } => {
            catalog_publication_attestation_hash == &stage.catalog_publication_attestation_hash
                && catalog_publication_hash == &stage.catalog_publication_hash
                && catalog_snapshot_hash == &stage.catalog_snapshot_hash
                && set_attestation_hash == &stage.set_attestation_hash
                && set_hash == &stage.set_hash
        }
        BundleSetUpdateSelection::Channel {
            expected_catalog_publication_attestation_hash,
            ..
        } => expected_catalog_publication_attestation_hash
            .as_ref()
            .is_none_or(|expected| expected == &stage.catalog_publication_attestation_hash),
    }
}

/// What a request gets, from the stage lookup alone. `Err` is a record that
/// did not verify.
fn decide(
    arguments: &BundleSetUpdateArguments,
    found: Result<Option<BundleSetUpdateStage>, ()>,
) -> Value {
    let Ok(found) = found else {
        return refused(
            arguments,
            BUNDLE_SET_UPDATE_STAGE_UNVERIFIED,
            "the stage record does not verify under this node's key",
        );
    };
    let Some(stage) = found else {
        return refused(
            arguments,
            BUNDLE_SET_UPDATE_UNSTAGED,
            "no staged material exists for this request",
        );
    };
    if stage.catalog_remote != arguments.catalog_remote
        || stage.catalog_namespace != arguments.catalog_namespace
        || stage.expected_bundle_set != arguments.expected_bundle_set
        || stage.allow_catalog_rollback != arguments.allow_catalog_rollback
        || !coordinate_matches(arguments, &stage)
    {
        return refused(
            arguments,
            BUNDLE_SET_UPDATE_STAGE_MISMATCH,
            "the stage was made for a different remote, namespace, set, expected set or rollback permission",
        );
    }
    refused(
        arguments,
        BUNDLE_SET_UPDATE_UNSTAGED,
        "applying a staged set is not available in this build",
    )
}

#[cfg(test)]
#[path = "bundle_set_update_op_tests.rs"]
mod tests;
