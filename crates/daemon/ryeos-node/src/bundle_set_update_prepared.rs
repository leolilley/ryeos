//! The prepared record of a `node.bundle-set.update` request.
//!
//! Before the receipt is written, the start builds everything the apply will
//! use, signs the successor completion, and keeps the whole transaction input
//! here, node-signed, beside the stage record. The receipt names the record's
//! digest. The effect reads the record back and applies exactly it, so a
//! start that dies between the receipt and the effect finishes the same
//! transaction at the next start, and a record that no longer matches the
//! receipt is refused, never rewritten.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use lillux::crypto::{Ed25519SigningKey, PublicKey};
use ryeos_app::bundle_set_transaction::StoppedBundleSetApplyRequest;
use serde::{Deserialize, Serialize};

pub const PREPARED_SCHEMA: &str = "ryeos.bundle-set-update-prepared/v1";

const RECORD_SUFFIX: &str = ".prepared";
const MAX_RECORD_BYTES: u64 = 8 * 1024 * 1024;

/// The node-signed body of a prepared record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSetUpdatePrepared {
    pub schema: String,
    /// Digest of the signed request this was prepared for; also the file name.
    pub request_digest: String,
    /// Fingerprint of the key that signed the request, as the verified
    /// envelope gave it. Never read from the stage.
    pub signer_fingerprint: String,
    /// The exact transaction input, including the signed successor
    /// completion's bytes.
    pub apply: StoppedBundleSetApplyRequest,
}

impl BundleSetUpdatePrepared {
    /// The digest the receipt names: the hash of the record's canonical body.
    pub fn digest(&self) -> Result<String> {
        Ok(lillux::sha256_hex(serde_json::to_string(self)?.as_bytes()))
    }

    /// The digest of the successor completion this record will write.
    pub fn successor_completion_digest(&self) -> &str {
        &self.apply.new_completion_hash
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == PREPARED_SCHEMA,
            "the prepared record has an unknown schema"
        );
        ensure!(
            lillux::valid_hash(&self.request_digest),
            "the prepared record's request digest is not a SHA-256 digest"
        );
        ensure!(
            lillux::sha256_hex(&self.apply.new_completion_bytes) == self.apply.new_completion_hash,
            "the prepared record's successor completion does not match its digest"
        );
        Ok(())
    }
}

fn path_of(app_root: &Path, request_digest: &str) -> Result<PathBuf> {
    ensure!(
        lillux::valid_hash(request_digest),
        "a request is named by a SHA-256 digest"
    );
    Ok(crate::bundle_set_update_stage::stage_root_for(app_root)
        .join(format!("{request_digest}{RECORD_SUFFIX}")))
}

/// Write the record, node-signed. A rerun of the prepare replaces it, which is
/// only possible before a receipt names it.
pub fn write(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    prepared: &BundleSetUpdatePrepared,
) -> Result<String> {
    prepared.validate()?;
    let path = path_of(app_root, &prepared.request_digest)?;
    if let Some(root) = path.parent() {
        if let Some(parent) = root.parent() {
            std::fs::create_dir_all(parent).context("create the state directory")?;
        }
        if std::fs::symlink_metadata(root).is_err() {
            lillux::create_directory_exact_mode(root, 0o700)
                .context("create the stage directory")?;
        }
    }
    let body = serde_json::to_string(prepared)?;
    let signed = lillux::signature::sign_content(&body, node_key, "#", None);
    lillux::atomic_write_private(&path, signed.as_bytes()).context("write the prepared record")?;
    prepared.digest()
}

/// Read the record for a request. `Ok(None)` when there is none; a record
/// that does not verify is an error naming why.
pub fn read(
    app_root: &Path,
    request_digest: &str,
    node_key: &PublicKey,
) -> Result<Option<BundleSetUpdatePrepared>> {
    let path = path_of(app_root, request_digest)?;
    let Some(bytes) =
        lillux::read_optional_regular_file_bounded_no_follow(&path, MAX_RECORD_BYTES)?
    else {
        return Ok(None);
    };
    let body = ryeos_engine::trust::verify_node_signed_text(&path, &bytes, node_key)
        .context("the prepared record is not signed by this node")?;
    let prepared: BundleSetUpdatePrepared =
        serde_json::from_str(&body).context("the prepared record does not parse")?;
    prepared.validate()?;
    if prepared.request_digest != request_digest {
        bail!("the prepared record names another request");
    }
    Ok(Some(prepared))
}

/// Remove the record once the update is applied or refused. Nothing there is
/// not an error.
pub fn remove(app_root: &Path, request_digest: &str) -> Result<()> {
    let path = path_of(app_root, request_digest)?;
    if path.exists() {
        lillux::atomic_fs::remove_file_durable(&path).context("remove the prepared record")?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "bundle_set_update_prepared_tests.rs"]
mod tests;
