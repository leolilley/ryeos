//! Restoring a node's credentials from a verified backup onto a stopped node.
//!
//! A restore is a stopped-node command, not an offline operation: applying an
//! offline operation needs the node key and an operator-signed request
//! against the ledger head, and the node being restored may hold neither. Its
//! whole authority is the pinned node fingerprint (`--node fp:<pinned>`, never
//! read from the backup), the recovery key the backup is sealed to, and the
//! backup's manifest verifying under that pinned fingerprint.
//!
//! The target is a node with no node key, or one with the same node key; a
//! different node key refuses (`restore_identity_mismatch`). The files come
//! from `ryeos_app::credential_restore::plan_restore`: monotone unions, the
//! longest signer chain and offline-operation ledger, grants added and
//! revoked but never un-issued, ledgers and revocations written before any
//! grant.
//!
//! A restore writes its journal before its first file and removes it after
//! its last step; the daemon refuses to start, and no offline operation
//! applies, while the journal is there. Running the restore again with the
//! same backup and exports finishes it. Its steps:
//!
//! 1. the journal (the inputs' digests and the plan's choices; no secret);
//! 2. every planned file;
//! 3. the node-signed receipt (`<state>/node/restore/receipt.json`);
//! 4. one node-signed entry in the offline-operation ledger naming the backup
//!    and the receipt, so the ledger head moves past every head before the
//!    restore and nothing signed against an earlier head applies;
//! 5. the journal is removed.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use lillux::crypto::Signer;
use lillux::vault::VaultSecretKey;
use ryeos_app::credential_backup::{ParsedBackup, REVOCATION_EXPORT_KIND};
use ryeos_app::credential_restore::{RestorePlanSummary, RestoreSources, plan_restore};
use ryeos_engine::roots::RuntimeRoot;
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::offline_operation::apply::{RESTORE_OPERATION, append_restore_entry, last_receipt};
use crate::offline_operation::contract::{canonical_bytes, decode_signature, encode_signature};

pub const RECEIPT_SCHEMA: &str = "ryeos/node-credential-restore-receipt/v1";
const JOURNAL_SCHEMA: &str = "ryeos/node-credential-restore-journal/v1";
/// Below the state dir.
const RESTORE_DIR: &str = "node/restore";
const JOURNAL_FILE: &str = "journal.json";
const RECEIPT_FILE: &str = "receipt.json";
const MAX_RECORD_BYTES: u64 = 4 * 1024 * 1024;
/// Key homes and the vault store: the files a receipt lists as keys restored.
const PRIVATE_TREES: &[&str] = &[
    "node/identity",
    "node/vault",
    "node/operator",
    "node/authoring",
];
const VAULT_STORE: &str = "state/secrets/store.enc";

/// What a restore cannot know or undo; said in its output, its receipt and
/// the docs.
pub const STATED_LIMITS: &[&str] = &[
    "restoring this backup on a second host while the original node still runs gives two nodes \
     with one identity, and nothing detects it",
    "the vault reverts to the values in the backup: a secret set after the backup was taken is \
     gone and a secret removed since is back",
];

/// What a restore is given.
pub struct RestoreRequest<'a> {
    pub app_root: &'a Path,
    /// The backup's bytes, as read from its file.
    pub backup: &'a [u8],
    pub recovery: &'a VaultSecretKey,
    /// The node fingerprint the operator trusts, `fp:<hex>` or `<hex>`.
    pub pinned: &'a str,
    /// Revocation exports' bytes, each read from its file.
    pub exports: &'a [Vec<u8>],
    /// The operator accepts restoring with no export onto a node that holds
    /// no credentials of its own: a revocation made after the backup was
    /// taken is lost.
    pub without_revocations_export: bool,
    /// An empty directory the backup and exports are verified in.
    pub staging: &'a Path,
}

/// An unfinished restore's record. It holds digests and the plan's choices,
/// never a key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreJournal {
    schema: String,
    node_fingerprint: String,
    backup_sha256: String,
    export_sha256: Vec<String>,
    started_at: String,
    without_revocations_export: bool,
    summary: RestorePlanSummary,
    keys_restored: Vec<String>,
}

/// One grant a restore wrote from the backup, as the restored node reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoredGrant {
    pub path: String,
    pub fingerprint: String,
    pub principal_class: ryeos_engine::principal_contract::AuthorizedKeyPrincipalClass,
    pub granted_at: String,
    /// `never` or an RFC 3339 time.
    pub expires_at: String,
}

/// One revocation export a restore applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportApplied {
    pub sha256: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreReceiptBody {
    pub schema: String,
    pub node_fingerprint: String,
    /// When the restore's journal was written; names this restore.
    pub journal_started_at: String,
    pub restored_at: String,
    pub backup_sha256: String,
    pub backup_created_at: String,
    /// How old the backup was when it was restored.
    pub backup_age_secs: u64,
    pub exports: Vec<ExportApplied>,
    pub without_revocations_export: bool,
    pub plan: RestorePlanSummary,
    /// Every grant in `plan.restored_grants`, read back from the restored
    /// node.
    pub restored_grants: Vec<RestoredGrant>,
    /// Key files the restore wrote from the backup.
    pub keys_restored: Vec<String>,
    /// Keys the backed-up node did not hold; they stay absent.
    pub absent_keys: Vec<String>,
    pub stated_limits: Vec<String>,
}

/// The receipt a restore leaves, signed with the restored node key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRestoreReceipt {
    pub body: RestoreReceiptBody,
    pub signature: String,
}

impl SignedRestoreReceipt {
    fn sign(body: RestoreReceiptBody, node: &NodeIdentity) -> Result<Self> {
        let signature = node.signing_key().sign(&canonical_bytes(&body)?);
        Ok(Self {
            body,
            signature: encode_signature(&signature),
        })
    }

    pub fn verify(&self, key: &lillux::crypto::VerifyingKey) -> Result<()> {
        lillux::crypto::verify_ed25519(
            key,
            &canonical_bytes(&self.body)?,
            &decode_signature(&self.signature)?,
        )
        .context("restore_receipt_invalid: the restore receipt's signature does not verify")
    }
}

fn restore_dir(app_root: &Path) -> PathBuf {
    app_root.join(ryeos_engine::AI_DIR).join(RESTORE_DIR)
}

/// Where a node's last restore receipt lives.
pub fn receipt_path(app_root: &Path) -> PathBuf {
    restore_dir(app_root).join(RECEIPT_FILE)
}

fn journal_path(app_root: &Path) -> PathBuf {
    restore_dir(app_root).join(JOURNAL_FILE)
}

fn read_record<T: for<'de> Deserialize<'de>>(path: &Path, what: &str) -> Result<Option<T>> {
    let Some(bytes) = lillux::read_optional_regular_file_bounded_no_follow(path, MAX_RECORD_BYTES)
        .with_context(|| format!("read the {what} {}", path.display()))?
    else {
        return Ok(None);
    };
    Ok(Some(serde_json::from_slice(&bytes).with_context(|| {
        format!("the {what} {} does not parse", path.display())
    })?))
}

fn write_record<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path.parent().context("a restore record has no parent")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create the restore directory {}", parent.display()))?;
    crate::signed_chain::write_private(path, &serde_json::to_vec_pretty(value)?)
}

/// Refuse while a restore is unfinished: the daemon's start and every
/// offline operation call this before they read or write node state.
pub fn require_no_unfinished_restore(app_root: &Path) -> Result<()> {
    let path = journal_path(app_root);
    let journal: Option<RestoreJournal> = read_record(&path, "restore journal")
        .context("restore_unfinished: an unreadable restore journal is not absence")?;
    if let Some(journal) = journal {
        bail!(
            "restore_unfinished: a credential restore of backup sha256 {} started at {} has not \
             finished; run `ryeos node backup restore` again with the same backup and exports to \
             finish it ({})",
            journal.backup_sha256,
            journal.started_at,
            path.display()
        );
    }
    Ok(())
}

/// The last restore's receipt, verified with the node's key, if there is one.
pub fn read_receipt(
    app_root: &Path,
    node_key: &lillux::crypto::VerifyingKey,
) -> Result<Option<SignedRestoreReceipt>> {
    let receipt: Option<SignedRestoreReceipt> =
        read_record(&receipt_path(app_root), "restore receipt")?;
    if let Some(receipt) = &receipt {
        receipt.verify(node_key)?;
    }
    Ok(receipt)
}

fn normalize(pinned: &str) -> &str {
    pinned.strip_prefix("fp:").unwrap_or(pinned)
}

fn node_key_path(app_root: &Path) -> PathBuf {
    RuntimeRoot::new(app_root.to_path_buf()).node_signing_key_path()
}

/// The target's node identity, when it has a node key; refused when that key
/// is not the pinned node.
fn target_identity(app_root: &Path, fingerprint: &str) -> Result<Option<NodeIdentity>> {
    let path = node_key_path(app_root);
    if lillux::read_optional_regular_file_bounded_no_follow(&path, 64 * 1024)
        .with_context(|| format!("inspect the node key {}", path.display()))?
        .is_none()
    {
        return Ok(None);
    }
    let node = NodeIdentity::load(&path)?;
    ensure!(
        node.fingerprint() == fingerprint,
        "restore_identity_mismatch: this node is fp:{}, the backup is of fp:{fingerprint}; a \
         restore never replaces a node's identity (a new identity is `ryeos node reset \
         authorization` and re-admission)",
        node.fingerprint()
    );
    Ok(Some(node))
}

fn is_private(path: &str) -> bool {
    path == VAULT_STORE
        || PRIVATE_TREES.iter().any(|home| {
            path.strip_prefix(home)
                .is_some_and(|rest| rest.starts_with('/'))
        })
}

#[cfg(test)]
thread_local! {
    /// Tests stop a restore before it writes the planned file at this index.
    pub(crate) static STOP_AFTER_FILES: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

fn write_planned_files(
    app_root: &Path,
    files: &[(String, zeroize::Zeroizing<Vec<u8>>)],
) -> Result<()> {
    let state_dir = app_root.join(ryeos_engine::AI_DIR);
    for (index, (path, bytes)) in files.iter().enumerate() {
        #[cfg(test)]
        if STOP_AFTER_FILES.with(|stop| stop.get()) == Some(index) {
            bail!("test fail point: stopped after {index} restored files");
        }
        #[cfg(not(test))]
        let _ = index;
        let target = state_dir.join(path);
        let current = lillux::read_optional_regular_file_bounded_no_follow(
            &target,
            ryeos_app::credential_backup::MAX_FILE_BYTES,
        )
        .with_context(|| format!("read {}", target.display()))?;
        if current.as_deref() == Some(bytes.as_slice()) {
            continue;
        }
        let parent = target.parent().context("a restored file has no parent")?;
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        // Every restored file is owner-private: keys, the vault store and
        // the ledgers alike.
        lillux::atomic_write_private(&target, bytes)
            .map_err(anyhow::Error::from)
            .with_context(|| format!("restore {}", target.display()))?;
    }
    Ok(())
}

fn staging_child(staging: &Path, name: &str) -> Result<PathBuf> {
    let path = staging.join(name);
    std::fs::create_dir(&path)
        .with_context(|| format!("create the staging directory {}", path.display()))?;
    Ok(path)
}

/// Restore a credential backup onto the stopped node at `request.app_root`.
/// Returns what was restored, with the receipt and the stated limits.
pub fn restore(request: RestoreRequest<'_>) -> Result<Value> {
    let RestoreRequest {
        app_root,
        backup,
        recovery,
        pinned,
        exports,
        without_revocations_export,
        staging,
    } = request;
    let fingerprint = normalize(pinned);
    let lock = StateLock::acquire(&default_lock_path(app_root)).context(
        "restore_node_running: a restore needs a stopped node, and its state lock is held",
    )?;
    lock.ensure_protects_app_root(app_root)?;

    // 1. Verify every input against the pinned node before anything is read
    // from the target or written to it.
    let opened = crate::credential_backup::verify_and_open(
        backup,
        pinned,
        recovery,
        &staging_child(staging, "backup")?,
    )?;
    let mut verified_exports: Vec<ParsedBackup> = Vec::new();
    for (index, bytes) in exports.iter().enumerate() {
        let dir = staging_child(staging, &format!("export-{}", index + 1))?;
        let report = crate::credential_backup::verify(bytes, Some(pinned), None, &dir)
            .with_context(|| format!("revocation export {}", index + 1))?;
        ensure!(
            report.kind == REVOCATION_EXPORT_KIND,
            "restore_export_kind_mismatch: input {} given as a revocation export is a {}",
            index + 1,
            report.kind
        );
        verified_exports.push(ryeos_app::credential_backup::parse_backup(bytes)?);
    }
    let backup_sha256 = lillux::sha256_hex(backup);
    let export_sha256: Vec<String> = exports.iter().map(|b| lillux::sha256_hex(b)).collect();
    let target_node = target_identity(app_root, fingerprint)?;

    // 2. The journal: a new one, or the unfinished one these inputs resume.
    let journal_path = journal_path(app_root);
    let existing: Option<RestoreJournal> = read_record(&journal_path, "restore journal")?;
    let resumed = existing.is_some();
    let journal = match existing {
        Some(journal) => {
            ensure!(
                journal.backup_sha256 == backup_sha256 && journal.export_sha256 == export_sha256,
                "restore_journal_mismatch: an unfinished restore of backup sha256 {} (exports \
                 {:?}) is in progress; finish it with the same backup and exports first",
                journal.backup_sha256,
                journal.export_sha256
            );
            // The interrupted run may have stopped before any planned file.
            // Plan again over the target as it now stands and write what is
            // missing: the plan only adds, and identical files are skipped,
            // so this converges on the same set. The journal keeps the first
            // run's summary and the keys that run found missing.
            let target = ryeos_app::credential_backup::read_credential_set(app_root)?;
            let plan = plan(&opened, &verified_exports, &target)?;
            write_planned_files(app_root, &plan.files)?;
            journal
        }
        None => {
            if exports.is_empty() && target_node.is_none() && !without_revocations_export {
                bail!(
                    "restore_revocations_export_required: this node holds no credentials of its \
                     own and no revocation export was given, so a grant or signer revoked after \
                     the backup was taken would come back; pass `--revocations <export>` from \
                     `ryeos node authorization export-revocations`, or \
                     `--without-revocations-export` to accept that risk (it is recorded in the \
                     receipt)"
                );
            }
            let target = ryeos_app::credential_backup::read_credential_set(app_root)?;
            let plan = plan(&opened, &verified_exports, &target)?;
            let keys_restored = plan
                .files
                .iter()
                .filter(|(path, bytes)| {
                    is_private(path)
                        && target.get(path).map(Vec::as_slice) != Some(bytes.as_slice())
                })
                .map(|(path, _)| path.clone())
                .collect();
            let journal = RestoreJournal {
                schema: JOURNAL_SCHEMA.to_owned(),
                node_fingerprint: fingerprint.to_owned(),
                backup_sha256: backup_sha256.clone(),
                export_sha256: export_sha256.clone(),
                started_at: lillux::time::iso8601_now(),
                without_revocations_export,
                summary: plan.summary.clone(),
                keys_restored,
            };
            write_record(&journal_path, &journal)?;
            write_planned_files(app_root, &plan.files)?;
            journal
        }
    };

    // 3. The receipt, unless this restore already wrote it.
    let node =
        NodeIdentity::load(&node_key_path(app_root)).context("load the restored node key")?;
    ensure!(
        node.fingerprint() == fingerprint,
        "restore_identity_mismatch: the restored node key is fp:{}, not the pinned fp:{fingerprint}",
        node.fingerprint()
    );
    let prior_receipt: Option<SignedRestoreReceipt> =
        read_record(&receipt_path(app_root), "restore receipt")?;
    let receipt = match prior_receipt {
        Some(receipt) if receipt.body.journal_started_at == journal.started_at => {
            receipt.verify(node.verifying_key())?;
            receipt
        }
        _ => {
            if resumed {
                // The files may be partly written: plan again over what the
                // target holds now. Every step converges, so the result is
                // the first plan's.
                let target = ryeos_app::credential_backup::read_credential_set(app_root)?;
                let plan = plan(&opened, &verified_exports, &target)?;
                write_planned_files(app_root, &plan.files)?;
            }
            let restored_at = lillux::time::iso8601_now();
            let created = lillux::time::unix_secs_from_iso8601(&opened.report.created_at)
                .context("the backup's creation time does not parse")?;
            let now = lillux::time::unix_secs_from_iso8601(&restored_at)
                .context("the restore time does not parse")?;
            let receipt = SignedRestoreReceipt::sign(
                RestoreReceiptBody {
                    schema: RECEIPT_SCHEMA.to_owned(),
                    node_fingerprint: fingerprint.to_owned(),
                    journal_started_at: journal.started_at.clone(),
                    restored_at,
                    backup_sha256: backup_sha256.clone(),
                    backup_created_at: opened.report.created_at.clone(),
                    backup_age_secs: now.saturating_sub(created),
                    exports: verified_exports
                        .iter()
                        .zip(&export_sha256)
                        .map(|(export, sha256)| ExportApplied {
                            sha256: sha256.clone(),
                            created_at: export.manifest.created_at.clone(),
                        })
                        .collect(),
                    without_revocations_export: journal.without_revocations_export,
                    plan: journal.summary.clone(),
                    restored_grants: restored_grants(app_root, &node, &journal.summary)?,
                    keys_restored: journal.keys_restored.clone(),
                    absent_keys: opened.report.absent_keys.clone(),
                    stated_limits: STATED_LIMITS.iter().map(|s| (*s).to_owned()).collect(),
                },
                &node,
            )?;
            write_record(&receipt_path(app_root), &receipt)?;
            receipt
        }
    };
    let receipt_sha256 = lillux::sha256_hex(&canonical_bytes(&receipt)?);

    // 4. The ledger entry, unless this restore already appended it.
    let already = last_receipt(app_root, &node)?.filter(|last| {
        last.body.request.body.operation == RESTORE_OPERATION
            && last.body.request.body.arguments["journal_started_at"] == json!(journal.started_at)
    });
    let entry = match already {
        Some(entry) => entry,
        None => append_restore_entry(
            app_root,
            &node,
            json!({
                "backup_sha256": backup_sha256,
                "receipt_sha256": receipt_sha256,
                "journal_started_at": journal.started_at,
            }),
            json!({
                "restored_grants": receipt.body.plan.restored_grants.len(),
                "tombstoned_grants": receipt.body.plan.tombstoned_grants.len(),
                "keys_restored": receipt.body.keys_restored.len(),
            }),
        )?,
    };

    // 5. Done: the journal goes last.
    crate::signed_chain::remove(&journal_path)?;
    drop(lock);
    Ok(json!({
        "node_fingerprint": fingerprint,
        "backup_sha256": backup_sha256,
        "backup_created_at": receipt.body.backup_created_at,
        "backup_age_secs": receipt.body.backup_age_secs,
        "exports": receipt.body.exports,
        "without_revocations_export": receipt.body.without_revocations_export,
        "plan": receipt.body.plan,
        "keys_restored": receipt.body.keys_restored,
        "absent_keys": receipt.body.absent_keys,
        "receipt": receipt_path(app_root),
        "receipt_sha256": receipt_sha256,
        "ledger_sequence": entry.body.sequence,
        "resumed": resumed,
        "stated_limits": STATED_LIMITS,
    }))
}

/// The grants a restore wrote, read back through the node's own grant reader.
fn restored_grants(
    app_root: &Path,
    node: &NodeIdentity,
    summary: &RestorePlanSummary,
) -> Result<Vec<RestoredGrant>> {
    let directory = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/auth/authorized_keys");
    let mut grants = Vec::new();
    for inspection in ryeos_node_runtime::identity::inspect_authorized_keys(&directory, node)? {
        let path = format!("node/auth/authorized_keys/{}.toml", inspection.name);
        if !summary.restored_grants.contains(&path) {
            continue;
        }
        let ryeos_node_runtime::identity::GrantFileState::Current(grant) = inspection.state else {
            bail!("restore_grant_invalid: the restored grant {path} does not read back as current");
        };
        grants.push(RestoredGrant {
            path,
            fingerprint: grant.fingerprint.clone(),
            principal_class: grant.principal_class,
            granted_at: grant.created_at.clone(),
            expires_at: grant.expires_at.to_grant_text(),
        });
    }
    Ok(grants)
}

fn plan(
    opened: &ryeos_app::credential_backup::OpenedBackup,
    exports: &[ParsedBackup],
    target: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<ryeos_app::credential_restore::RestorePlan> {
    let identity: ryeos_node_runtime::identity::PublicIdentityDoc = serde_json::from_slice(
        opened
            .parsed
            .files
            .get("node/identity/public-identity.json")
            .context("credential_backup_no_identity: backup carries no public identity")?,
    )?;
    let (_, node_key) = identity.verified_key()?;
    plan_restore(&RestoreSources {
        backup: &opened.parsed,
        opened: &opened.opened,
        exports,
        target,
        node_key: &node_key,
    })
}
