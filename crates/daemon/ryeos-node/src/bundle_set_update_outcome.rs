//! The terminal outcome of a `node.bundle-set.update` that could not be
//! applied: its prepared sources were gone or wrong, so the old set stays
//! live and the update is over.
//!
//! The ledger receipt cannot hold it (it is written from the prepare's
//! result) and the prepared record is never rewritten once a receipt names
//! it, so the outcome is its own small node-signed record beside them. It
//! gives, extends, takes and ends no authority: it records what the node did.
//! Doctor shows one only while the completion it restored is still the head.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use lillux::crypto::{Ed25519SigningKey, PublicKey};
use serde::{Deserialize, Serialize};

pub const OUTCOME_SCHEMA: &str = "ryeos.bundle-set-update-outcome/v1";

const RECORD_SUFFIX: &str = ".abandoned";
const MAX_RECORD_BYTES: u64 = 256 * 1024;

/// The closed set of reasons. A new cause is a new entry, never free text.
pub const REASONS: &[&str] = &[
    "prepared_sources_missing",
    "prepared_sources_digest_mismatch",
];

/// The node-signed body of an outcome record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSetUpdateOutcome {
    pub schema: String,
    pub request_digest: String,
    pub outcome: String,
    pub reason: String,
    pub prepared_digest: String,
    pub successor_completion_digest: String,
    pub restored_completion_digest: Option<String>,
    pub live_bundle_set_digest: String,
    pub missing: Vec<String>,
    pub missing_truncated: bool,
}

impl BundleSetUpdateOutcome {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == OUTCOME_SCHEMA,
            "the outcome record has an unknown schema"
        );
        ensure!(
            self.outcome == "abandoned",
            "the outcome record's outcome is not `abandoned`"
        );
        ensure!(
            REASONS.contains(&self.reason.as_str()),
            "the outcome record's reason is not a known one"
        );
        for (label, value) in [
            ("request", Some(&self.request_digest)),
            ("prepared", Some(&self.prepared_digest)),
            (
                "successor completion",
                Some(&self.successor_completion_digest),
            ),
            (
                "restored completion",
                self.restored_completion_digest.as_ref(),
            ),
            ("live set", Some(&self.live_bundle_set_digest)),
        ] {
            if let Some(value) = value {
                ensure!(
                    lillux::valid_hash(value),
                    "the outcome record's {label} digest is not a SHA-256 digest"
                );
            }
        }
        Ok(())
    }

    /// The result the effect returns, the same on every run that finds it.
    pub fn result(&self) -> serde_json::Value {
        serde_json::json!({
            "outcome": self.outcome,
            "reason": self.reason,
            "prepared_digest": self.prepared_digest,
            "successor_completion_digest": self.successor_completion_digest,
            "restored_completion_digest": self.restored_completion_digest,
            "live_bundle_set_digest": self.live_bundle_set_digest,
            "missing": self.missing,
            "missing_truncated": self.missing_truncated,
        })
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

fn verify(path: &Path, node_key: &PublicKey) -> Result<BundleSetUpdateOutcome> {
    let bytes = lillux::read_optional_regular_file_bounded_no_follow(path, MAX_RECORD_BYTES)?
        .context("the outcome record is gone")?;
    let body = ryeos_engine::trust::verify_node_signed_text(path, &bytes, node_key)
        .context("signature")?;
    let record: BundleSetUpdateOutcome = serde_json::from_str(&body).context("parse")?;
    record.validate().context("schema")?;
    Ok(record)
}

/// Write the record, node-signed, mode 0600.
pub fn write(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    record: &BundleSetUpdateOutcome,
) -> Result<()> {
    record.validate()?;
    let path = path_of(app_root, &record.request_digest)?;
    if let Some(root) = path.parent()
        && std::fs::symlink_metadata(root).is_err()
    {
        if let Some(parent) = root.parent() {
            std::fs::create_dir_all(parent).context("create the state directory")?;
        }
        lillux::create_directory_exact_mode(root, 0o700).context("create the stage directory")?;
    }
    let body = serde_json::to_string(record)?;
    let signed = lillux::signature::sign_content(&body, node_key, "#", None);
    lillux::atomic_write_private(&path, signed.as_bytes()).context("write the outcome record")
}

/// The record for a request: `Ok(None)` when there is none, an error naming
/// why (signature, parse, schema) when it does not verify, or names another
/// request.
pub fn read(
    app_root: &Path,
    request_digest: &str,
    node_key: &PublicKey,
) -> Result<Option<BundleSetUpdateOutcome>> {
    let path = path_of(app_root, request_digest)?;
    if !path.exists() {
        return Ok(None);
    }
    let record = verify(&path, node_key)?;
    if record.request_digest != request_digest {
        bail!("the outcome record names another request");
    }
    Ok(Some(record))
}

/// What one outcome file on disk is: a verified record, or only the file's
/// name and the stage at which it failed (never a field of its contents).
pub enum Listed {
    Verified(Box<BundleSetUpdateOutcome>),
    Unverifiable { file: String, why: String },
}

/// Every outcome file, in file-name order.
pub fn list(app_root: &Path, node_key: &PublicKey) -> Result<Vec<Listed>> {
    let root = crate::bundle_set_update_stage::stage_root_for(app_root);
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("list the stage directory"),
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let path = entry.context("list the stage directory")?.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(RECORD_SUFFIX))
        {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths
        .into_iter()
        .map(|path| match verify(&path, node_key) {
            Ok(record) => Listed::Verified(Box::new(record)),
            Err(error) => Listed::Unverifiable {
                file: path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("")
                    .to_owned(),
                // The outermost context names the stage, never the contents.
                why: format!("{error}"),
            },
        })
        .collect())
}

/// The node's public key, for a reader that holds no identity of its own.
pub fn node_public_key(app_root: &Path) -> Result<Option<PublicKey>> {
    Ok(crate::offline_operation::apply::node_identity(app_root)
        .map_err(|error| anyhow::anyhow!("{error}"))?
        .map(|node| node.signing_key().public_key()))
}

/// The digest of the completion that is the head now, as an outcome record
/// names the completion it restored.
pub fn head_completion_digest(app_root: &Path) -> Option<String> {
    let path = ryeos_app::bundle_set_transaction::init_completion_path(app_root);
    lillux::read_optional_regular_file_bounded_no_follow(&path, 8 * 1024 * 1024)
        .ok()
        .flatten()
        .map(|bytes| lillux::sha256_hex(&bytes))
}

/// Most abandoned updates doctor names one by one before it only counts.
const MAX_FINDINGS: usize = 16;

/// What `ryeos node doctor` shows about outcome records: one warning per
/// verified record whose restored completion is still the head (up to 16,
/// then a count), and one per record that does not verify, naming the file
/// and the stage it failed at and nothing of its contents.
pub fn doctor_findings(
    app_root: &Path,
    head_completion_digest: Option<&str>,
    node_key: &PublicKey,
) -> Result<Vec<serde_json::Value>> {
    let mut findings = Vec::new();
    let mut live = 0usize;
    for listed in list(app_root, node_key)? {
        match listed {
            Listed::Verified(record) => {
                if record.restored_completion_digest.as_deref() != head_completion_digest
                    || head_completion_digest.is_none()
                {
                    continue;
                }
                live += 1;
                if live <= MAX_FINDINGS {
                    findings.push(serde_json::json!({
                        "kind": "bundle_set_update_abandoned",
                        "request_digest": record.request_digest,
                        "reason": record.reason,
                        "live_bundle_set_digest": record.live_bundle_set_digest,
                        "fix": "send the update again as a new request",
                    }));
                }
            }
            Listed::Unverifiable { file, why } => findings.push(serde_json::json!({
                "kind": "bundle_set_update_outcome_unverifiable",
                "file": file,
                "why": why,
                "fix": "a later bundle-set update removes it; nothing on the node depends on it",
            })),
        }
    }
    if live > MAX_FINDINGS {
        findings.push(serde_json::json!({
            "kind": "bundle_set_update_abandoned",
            "more": live - MAX_FINDINGS,
        }));
    }
    Ok(findings)
}

/// Remove the record for one request. Nothing there is not an error.
pub fn remove(app_root: &Path, request_digest: &str) -> Result<()> {
    let path = path_of(app_root, request_digest)?;
    if path.exists() {
        lillux::atomic_fs::remove_file_durable(&path).context("remove the outcome record")?;
    }
    Ok(())
}

/// Remove every outcome record, readable or not: a later applied update makes
/// them moot. Housekeeping only; doctor judges a record by the completion head.
pub fn remove_all(app_root: &Path) -> Result<()> {
    let root = crate::bundle_set_update_stage::stage_root_for(app_root);
    let Ok(entries) = std::fs::read_dir(&root) else {
        return Ok(());
    };
    for entry in entries {
        let path = entry.context("list the stage directory")?.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(RECORD_SUFFIX))
        {
            lillux::atomic_fs::remove_file_durable(&path).context("remove an outcome record")?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "bundle_set_update_outcome_tests.rs"]
mod tests;
