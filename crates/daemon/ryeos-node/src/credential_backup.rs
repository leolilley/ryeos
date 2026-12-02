//! Verifying a credential backup or revocation export completely: the
//! backup's own checks (`ryeos_app::credential_backup::verify_backup`) and the
//! offline-operation ledger it carries, judged with only the node's public
//! key. The verify command and a restore both call [`verify`].

use std::path::Path;

use anyhow::{Context, Result};
use lillux::vault::VaultSecretKey;
use ryeos_app::credential_backup::VerifyReport;

/// Verify `bytes` as [`ryeos_app::credential_backup::verify_backup`] does, then
/// verify the offline-operation ledger laid out in `staging` under the node
/// key the backup names: every receipt's signature, sequence, link and node.
pub fn verify(
    bytes: &[u8],
    pinned: Option<&str>,
    recovery: Option<&VaultSecretKey>,
    staging: &Path,
) -> Result<VerifyReport> {
    let mut report = ryeos_app::credential_backup::verify_backup(bytes, pinned, recovery, staging)?;
    report.ledger_last_sequence = Some(verify_staged_ledger(staging)?);
    Ok(report)
}

/// Verify `bytes` as a restore needs it: pinned, with the recovery key, as a
/// credential backup (not an export), ledger included; the sealed files stay
/// open in memory for the restore.
pub fn verify_and_open(
    bytes: &[u8],
    pinned: &str,
    recovery: &VaultSecretKey,
    staging: &Path,
) -> Result<ryeos_app::credential_backup::OpenedBackup> {
    let mut opened =
        ryeos_app::credential_backup::verify_and_open_backup(bytes, pinned, recovery, staging)?;
    opened.report.ledger_last_sequence = Some(verify_staged_ledger(staging)?);
    Ok(opened)
}

/// The offline-operation ledger staged below `staging`, walked under the
/// staged public identity's key. Returns its last sequence.
fn verify_staged_ledger(staging: &Path) -> Result<u64> {
    let identity = ryeos_node_runtime::identity::NodeIdentity::load_public_identity(
        &ryeos_engine::trust::node_public_identity_path(staging),
    )
    .context("credential_backup_no_identity: read the staged public identity")?;
    let (fingerprint, key) = identity
        .verified_key()
        .context("credential_backup_no_identity: the staged public identity does not verify")?;
    crate::offline_operation::apply::verify_ledger_with_key(staging, &fingerprint, &key)
        .context("credential_backup_record_invalid: the offline-operation ledger does not verify under the node key")
}
