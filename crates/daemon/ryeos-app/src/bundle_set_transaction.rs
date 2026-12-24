//! Exact-set stopped-node activation journal and recovery decisions.
//!
//! The operator-signed whole-init completion is the commit authority. Journal
//! phase is progress evidence only and can never decide whether old or new is
//! active after a crash.

use anyhow::bail;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ryeos_node_runtime::registry::BundleRegistryMutationLock;

use crate::bundle_publication::consumer::{
    CatalogPosition, CatalogRollback, validate_catalog_namespace,
};

const JOURNAL_MAX_BYTES: u64 = 1024 * 1024;
const COMPLETION_MAX_BYTES: usize = 256 * 1024;

/// Canonical installed identity of one bundle. The whole-set digest commits
/// to filesystem bytes and signed registration bytes, not publisher names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledBundleIdentity {
    pub bundle_name: String,
    pub tree_digest: String,
    pub registration_digest: String,
}

/// Hash a complete, sorted prospective installed set. This is the sole
/// constructor for `ActiveBundleSelection::installed_set_digest`.
pub fn installed_set_digest(
    identities: impl IntoIterator<Item = InstalledBundleIdentity>,
) -> anyhow::Result<String> {
    let mut identities = identities.into_iter().collect::<Vec<_>>();
    if identities.is_empty() || identities.len() > 1024 {
        bail!("installed bundle set must be bounded and nonempty");
    }
    identities.sort_by(|left, right| left.bundle_name.cmp(&right.bundle_name));
    let mut previous: Option<&str> = None;
    for identity in &identities {
        if identity.bundle_name.is_empty()
            || identity.bundle_name.len() > 64
            || !identity.bundle_name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
            })
        {
            bail!("installed bundle set has an invalid bundle name");
        }
        if previous.is_some_and(|name| name == identity.bundle_name.as_str()) {
            bail!("installed bundle set repeats a bundle name");
        }
        require_hash("installed tree", &identity.tree_digest)?;
        require_hash("installed registration", &identity.registration_digest)?;
        previous = Some(&identity.bundle_name);
    }
    let value = serde_json::json!({
        "schema": "ryeos.installed_bundle_set.v1",
        "bundles": identities,
    });
    Ok(lillux::cas::sha256_hex(
        lillux::canonical_json(&value)?.as_bytes(),
    ))
}

pub fn journal_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("transactions/bundle-set.json")
}

pub fn init_completion_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("config/onboarding/init-completion.json")
}

pub fn active_selection_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/active-bundle-selection.json")
}

fn staged_selection_path(app_root: &Path, transaction_id: &str) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("transactions/bundle-set")
        .join(transaction_id)
        .join("new/active-bundle-selection.json")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveBundleSelection {
    pub schema: u32,
    pub selection_hash: String,
    pub installed_set_digest: String,
    /// Highest catalog publication this node has activated a selection from,
    /// per catalog namespace. It changes only with the selection, in the same
    /// transaction, and never moves down.
    pub catalog_high_water: BTreeMap<String, CatalogPosition>,
}

impl ActiveBundleSelection {
    pub const SCHEMA: u32 = 2;

    /// The digest of this record's content, which the node's sealed
    /// completion pins: the selection it names, the installed set and the
    /// catalog high-water, whatever the file's formatting.
    pub fn digest(&self) -> anyhow::Result<String> {
        let canonical = lillux::canonical_json(&serde_json::to_value(self)?)?;
        Ok(lillux::sha256_hex(canonical.as_bytes()))
    }

    fn validate(&self) -> anyhow::Result<()> {
        if self.schema != Self::SCHEMA {
            bail!("unsupported active bundle-selection schema");
        }
        require_hash("active selection", &self.selection_hash)?;
        require_hash("active installed set", &self.installed_set_digest)?;
        validate_high_water("active catalog high-water", &self.catalog_high_water)
    }
}

/// An active bundle-selection record of any schema but the current one. There
/// is no reader for older records: schema 1 predates the catalog high-water.
#[derive(Debug, thiserror::Error)]
#[error(
    "active_bundle_selection_schema_refused: {path} has schema {found}, but this node reads only \
     schema {expected}, which carries the catalog high-water; with the node stopped, remove that \
     file, and the next bundle-set update re-adopts the installed set and records the high-water"
)]
pub struct ActiveBundleSelectionSchemaRefused {
    pub path: String,
    pub found: String,
    pub expected: u32,
}

/// Why a bundle-set step refused to make a staged generation visible. Nothing
/// is published when either is returned.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BundleSetPublicationRefusal {
    #[error(
        "bundle_set_copy_mismatch: the copy of {original} at {copy} does not reproduce tree \
         digest {expected}, so it was not published; the transaction's own generation is \
         unchanged, and startup recovery retries from it"
    )]
    CopyMismatch {
        original: String,
        copy: String,
        expected: String,
    },
    #[error(
        "bundle_set_staged_entry_conflict: {path} already holds something other than the \
         generation {expected} the journal records there; it is transaction-owned state this \
         node did not write, so it is not overwritten, and the transaction needs operator repair"
    )]
    StagedEntryConflict { path: String, expected: String },
}

impl BundleSetPublicationRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::CopyMismatch { .. } => "bundle_set_copy_mismatch",
            Self::StagedEntryConflict { .. } => "bundle_set_staged_entry_conflict",
        }
    }
}

fn validate_high_water(
    label: &str,
    high_water: &BTreeMap<String, CatalogPosition>,
) -> anyhow::Result<()> {
    if high_water.len() > 64 {
        bail!("{label} exceeds its namespace bound");
    }
    for (namespace, position) in high_water {
        validate_catalog_namespace(namespace)?;
        position.validate()?;
    }
    Ok(())
}

/// Durable compare-and-swap owner for the local active selection. Staging is
/// separate from publication so the signed whole-init completion remains the
/// transaction commit fence.
#[derive(Debug, Clone)]
pub struct ActiveBundleSelectionStore {
    app_root: PathBuf,
}

impl ActiveBundleSelectionStore {
    pub fn new(app_root: &Path) -> Self {
        Self {
            app_root: app_root.to_owned(),
        }
    }

    pub fn load(&self) -> anyhow::Result<Option<ActiveBundleSelection>> {
        load_active_selection_file(&active_selection_path(&self.app_root))
    }

    pub fn stage(&self, journal: &BundleSetJournal) -> anyhow::Result<()> {
        journal.validate()?;
        let current = self.load()?;
        if current.as_ref().map(|value| value.selection_hash.as_str())
            != journal.expected_active_selection.as_deref()
        {
            bail!("active bundle selection changed since admission");
        }
        if let Some(current) = &current
            && current.installed_set_digest != journal.old_installed_set_digest
        {
            bail!("active installed-set digest disagrees with transaction predecessor");
        }
        let current_high_water = current
            .as_ref()
            .map(|value| value.catalog_high_water.clone())
            .unwrap_or_default();
        if current_high_water != journal.old_catalog_high_water {
            bail!("active catalog high-water disagrees with transaction predecessor");
        }
        let next = ActiveBundleSelection {
            schema: ActiveBundleSelection::SCHEMA,
            selection_hash: journal.selection_hash.clone(),
            installed_set_digest: journal.new_installed_set_digest.clone(),
            catalog_high_water: journal.new_catalog_high_water.clone(),
        };
        next.validate()?;
        let path = staged_selection_path(&self.app_root, &journal.transaction_id);
        create_parent(&path)?;
        if std::fs::symlink_metadata(&path).is_ok() {
            bail!("staged active bundle selection already exists");
        }
        lillux::atomic_write_private(&path, &serde_json::to_vec_pretty(&next)?)?;
        Ok(())
    }

    pub fn commit_new(&self, journal: &BundleSetJournal) -> anyhow::Result<()> {
        journal.validate()?;
        let expected = ActiveBundleSelection {
            schema: ActiveBundleSelection::SCHEMA,
            selection_hash: journal.selection_hash.clone(),
            installed_set_digest: journal.new_installed_set_digest.clone(),
            catalog_high_water: journal.new_catalog_high_water.clone(),
        };
        if self.load()?.as_ref() == Some(&expected) {
            return Ok(());
        }
        let staged = staged_selection_path(&self.app_root, &journal.transaction_id);
        if load_active_selection_file(&staged)?.as_ref() != Some(&expected) {
            bail!("staged active bundle selection is absent or disagrees with transaction");
        }
        let current = self.load()?;
        if current.as_ref().map(|value| value.selection_hash.as_str())
            != journal.expected_active_selection.as_deref()
        {
            bail!("active bundle selection CAS failed at commit");
        }
        // The staged record lives in the transaction root, another directory,
        // so it cannot be renamed into place durably. The verified record is
        // published by private atomic replacement in the active record's own
        // directory; the staged copy is removed with the transaction root.
        let target = active_selection_path(&self.app_root);
        create_parent(&target)?;
        lillux::atomic_write_private(&target, &serde_json::to_vec_pretty(&expected)?)?;
        Ok(())
    }

    pub fn restore_old(&self, journal: &BundleSetJournal) -> anyhow::Result<()> {
        journal.validate()?;
        let current = self.load()?;
        let current_hash = current.as_ref().map(|value| value.selection_hash.as_str());
        if current_hash != journal.expected_active_selection.as_deref()
            && current_hash != Some(journal.selection_hash.as_str())
        {
            bail!("active bundle selection is unrelated to either transaction generation");
        }
        if current_hash == journal.expected_active_selection.as_deref()
            && current.as_ref().is_some_and(|value| {
                value.installed_set_digest != journal.old_installed_set_digest
                    || value.catalog_high_water != journal.old_catalog_high_water
            })
        {
            bail!(
                "active predecessor installed-set digest or high-water disagrees with transaction"
            );
        }
        if current_hash == Some(journal.selection_hash.as_str())
            && current.as_ref().is_some_and(|value| {
                value.installed_set_digest != journal.new_installed_set_digest
                    || value.catalog_high_water != journal.new_catalog_high_water
            })
        {
            bail!("active successor installed-set digest or high-water disagrees with transaction");
        }
        match &journal.expected_active_selection {
            Some(selection_hash) => {
                let old = ActiveBundleSelection {
                    schema: ActiveBundleSelection::SCHEMA,
                    selection_hash: selection_hash.clone(),
                    installed_set_digest: journal.old_installed_set_digest.clone(),
                    catalog_high_water: journal.old_catalog_high_water.clone(),
                };
                lillux::atomic_write_private(
                    &active_selection_path(&self.app_root),
                    &serde_json::to_vec_pretty(&old)?,
                )?;
            }
            None => remove_file_if_present(&active_selection_path(&self.app_root))?,
        }
        remove_file_if_present(&staged_selection_path(
            &self.app_root,
            &journal.transaction_id,
        ))
    }
}

fn load_active_selection_file(path: &Path) -> anyhow::Result<Option<ActiveBundleSelection>> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            bail!("unsafe active bundle-selection file")
        }
        Ok(metadata) if metadata.len() > 16 * 1024 => {
            bail!("active bundle-selection file exceeds size bound")
        }
        Ok(_) => {}
    }
    let raw: serde_json::Value = serde_json::from_slice(
        &lillux::read_regular_file_bounded_no_follow(path, 16 * 1024)?,
    )?;
    let schema = raw.get("schema");
    if schema.and_then(serde_json::Value::as_u64) != Some(u64::from(ActiveBundleSelection::SCHEMA))
    {
        return Err(ActiveBundleSelectionSchemaRefused {
            path: path.display().to_string(),
            found: schema.map_or_else(|| "none".to_owned(), ToString::to_string),
            expected: ActiveBundleSelection::SCHEMA,
        }
        .into());
    }
    let value: ActiveBundleSelection = serde_json::from_value(raw)?;
    value.validate()?;
    Ok(Some(value))
}

pub fn store_journal(app_root: &Path, journal: &BundleSetJournal) -> anyhow::Result<()> {
    journal.validate()?;
    let bytes = serde_json::to_vec_pretty(journal)?;
    if bytes.len() as u64 > JOURNAL_MAX_BYTES {
        bail!("bundle-set transaction journal exceeds size bound");
    }
    let path = journal_path(app_root);
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("bundle-set journal has no parent"))?;
    std::fs::create_dir_all(parent)?;
    lillux::atomic_write_private(&path, &bytes)?;
    Ok(())
}

/// Where a caller stages the candidate trees and registrations it passes to
/// [`apply_stopped_bundle_set`] for transaction `transaction_id`. The
/// transaction copies them into its own root and leaves them in place, so a
/// restore can apply again from the same record; they stay until
/// [`consume_journal`] removes this directory.
pub fn prepared_sources_root(app_root: &Path, transaction_id: &str) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("transactions/bundle-set-prepared")
        .join(transaction_id)
}

pub fn consume_journal(app_root: &Path) -> anyhow::Result<()> {
    consume_journal_with(app_root, true)
}

/// Close the journal. `remove_prepared_sources` false leaves the caller's
/// prepared sources where they are, for an update that applies again from the
/// same record after its own restore.
fn consume_journal_with(app_root: &Path, remove_prepared_sources: bool) -> anyhow::Result<()> {
    let journal = load_journal(app_root)?;
    if remove_prepared_sources && let Some(journal) = &journal {
        // Recovery never reads the caller's prepared sources: materialisation
        // copies them into the transaction root, and restoring old ignores
        // them. So they go before the journal, the only record naming them; a
        // crash in between leaves the journal, and the next consume repeats
        // this.
        let prepared = recovery_path(
            app_root,
            &format!(
                "{}/transactions/bundle-set-prepared/{}",
                ryeos_engine::AI_DIR,
                journal.transaction_id
            ),
        )?;
        remove_transaction_directory(&prepared, "bundle-set prepared sources root")?;
    }
    let path = journal_path(app_root);
    lillux::remove_file_durable(&path)?;
    if let Some(journal) = journal {
        let transaction_root = recovery_path(
            app_root,
            &format!(
                "{}/transactions/bundle-set/{}",
                ryeos_engine::AI_DIR,
                journal.transaction_id
            ),
        )?;
        remove_transaction_directory(&transaction_root, "bundle-set transaction root")?;
    }
    Ok(())
}

fn remove_transaction_directory(path: &Path, label: &str) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            lillux::remove_dir_all_durable(path)
        }
        Ok(_) => bail!("{label} is not a safe directory"),
        Err(error) => Err(error.into()),
    }
}

pub fn load_journal(app_root: &Path) -> anyhow::Result<Option<BundleSetJournal>> {
    let path = journal_path(app_root);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            bail!("unsafe bundle-set transaction journal")
        }
        Ok(metadata) if metadata.len() > JOURNAL_MAX_BYTES => {
            bail!("bundle-set transaction journal exceeds size bound")
        }
        Ok(_) => {}
    }
    let bytes = lillux::read_regular_file_bounded_no_follow(&path, JOURNAL_MAX_BYTES)?;
    let journal: BundleSetJournal = serde_json::from_slice(&bytes)?;
    journal.validate()?;
    Ok(Some(journal))
}

pub fn observe_completion(
    app_root: &Path,
    journal: &BundleSetJournal,
) -> anyhow::Result<CompletionObservation> {
    let path = init_completion_path(app_root);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CompletionObservation::Absent);
        }
        Err(_) => return Ok(CompletionObservation::CorruptOrUnrelated),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Ok(CompletionObservation::CorruptOrUnrelated);
        }
        Ok(_) => {}
    }
    let bytes = match lillux::read_regular_file_bounded_no_follow(&path, JOURNAL_MAX_BYTES) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(CompletionObservation::CorruptOrUnrelated),
    };
    let digest = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(if digest == journal.old_completion_bytes_hash {
        CompletionObservation::ExactOld
    } else if digest == journal.new_completion_bytes_hash {
        CompletionObservation::ExactNew
    } else {
        CompletionObservation::CorruptOrUnrelated
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleSetPhase {
    Prepared,
    Materialized,
    Admitted,
    TreesActivated,
    RegistrationsCommitted,
    ActiveSelectionStaged,
    CompletionPublicationStarted,
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSetJournal {
    pub schema: u32,
    pub transaction_id: String,
    pub selection_hash: String,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub expected_active_selection: Option<String>,
    pub old_completion_hash: String,
    pub old_completion_bytes_hash: String,
    pub old_completion_bytes_base64: String,
    pub new_completion_hash: String,
    pub new_completion_bytes_hash: String,
    pub new_completion_bytes_base64: String,
    pub old_installed_set_digest: String,
    pub new_installed_set_digest: String,
    /// The active selection's catalog high-water before and after this
    /// transaction. The new one is written with the new selection.
    pub old_catalog_high_water: BTreeMap<String, CatalogPosition>,
    pub new_catalog_high_water: BTreeMap<String, CatalogPosition>,
    /// Set only when the operator explicitly allowed an exact coordinate
    /// below the high-water.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub catalog_rollback: Option<CatalogRollback>,
    pub actions: Vec<BundleSetAction>,
    pub phase: BundleSetPhase,
    /// Set only after startup has been permitted to execute the new selection.
    /// V1 never interprets filesystem restoration as safe rollback afterward.
    pub new_selection_may_have_executed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleSetActionKind {
    Add,
    Replace,
    Remove,
    Keep,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSetAction {
    pub bundle_name: String,
    pub kind: BundleSetActionKind,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub old_tree_digest: Option<String>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub new_tree_digest: Option<String>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    /// SHA-256 of the exact signed registration file bytes.
    pub old_registration_digest: Option<String>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    /// SHA-256 of the exact signed registration file bytes.
    pub new_registration_digest: Option<String>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub old_tree_backup_path: Option<String>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub new_tree_staging_path: Option<String>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub old_registration_backup_path: Option<String>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub new_registration_staging_path: Option<String>,
}

/// Caller-owned input to the stopped-node apply boundary. `new_*_source`
/// paths are consumed into transaction-owned staging. They must already carry
/// the exact admitted tree and signed registration described by the digests.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedBundleSetAction {
    pub bundle_name: String,
    pub kind: BundleSetActionKind,
    pub old_tree_digest: Option<String>,
    pub new_tree_digest: Option<String>,
    pub old_registration_digest: Option<String>,
    pub new_registration_digest: Option<String>,
    pub new_tree_source: Option<PathBuf>,
    pub new_registration_source: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoppedBundleSetApplyRequest {
    pub transaction_id: String,
    pub selection_hash: String,
    pub expected_active_selection: Option<String>,
    pub old_completion_hash: String,
    pub old_completion_bytes: Vec<u8>,
    pub new_completion_hash: String,
    pub new_completion_bytes: Vec<u8>,
    pub old_installed_set_digest: String,
    pub new_installed_set_digest: String,
    pub old_catalog_high_water: BTreeMap<String, CatalogPosition>,
    pub new_catalog_high_water: BTreeMap<String, CatalogPosition>,
    pub catalog_rollback: Option<CatalogRollback>,
    pub actions: Vec<PreparedBundleSetAction>,
}

/// Authority hooks kept outside the filesystem transaction owner. Admission
/// must validate the complete prospective graph. Selection staging must enforce
/// the exact expected-active-selection fence. Completion verification must use
/// pinned operator public trust.
pub trait StoppedBundleSetApplyAuthority {
    fn admit_complete_set(&self, journal: &BundleSetJournal) -> anyhow::Result<()>;
    /// Make `bytes`, the new completion this apply was prepared with, the
    /// node's head. A successor completion, one that names a predecessor, is
    /// published through the node's completion chain; only a root completion
    /// may be written plainly.
    fn publish_completion(&self, app_root: &Path, bytes: &[u8]) -> anyhow::Result<()>;
    fn stage_active_selection(&self, journal: &BundleSetJournal) -> anyhow::Result<()>;
    fn verify_new_completion(
        &self,
        app_root: &Path,
        journal: &BundleSetJournal,
    ) -> anyhow::Result<()>;
    fn commit_active_selection(&self, journal: &BundleSetJournal) -> anyhow::Result<()>;
}

/// Apply one already authorized exact set while the caller holds exclusive
/// stopped-node authority. This function additionally requires the global
/// bundle-registry mutation lock and owns all journal/rename ordering.
pub fn apply_stopped_bundle_set(
    app_root: &Path,
    registry_lock: &BundleRegistryMutationLock,
    request: StoppedBundleSetApplyRequest,
    authority: &dyn StoppedBundleSetApplyAuthority,
) -> anyhow::Result<()> {
    registry_lock.ensure_protects_app_root(app_root)?;
    if load_journal(app_root)?.is_some() {
        bail!("an unfinished bundle-set transaction already exists");
    }
    let (mut journal, candidate_sources) = prepare_journal_layout(app_root, request)?;
    store_journal(app_root, &journal)?;

    materialize_new_candidates(app_root, &journal, candidate_sources)?;
    journal.advance(BundleSetPhase::Materialized)?;
    store_journal(app_root, &journal)?;

    authority.admit_complete_set(&journal)?;
    journal.advance(BundleSetPhase::Admitted)?;
    store_journal(app_root, &journal)?;

    activate_trees(app_root, &journal)?;
    journal.advance(BundleSetPhase::TreesActivated)?;
    store_journal(app_root, &journal)?;

    commit_registrations(app_root, &journal)?;
    journal.advance(BundleSetPhase::RegistrationsCommitted)?;
    store_journal(app_root, &journal)?;

    authority.stage_active_selection(&journal)?;
    journal.advance(BundleSetPhase::ActiveSelectionStaged)?;
    store_journal(app_root, &journal)?;

    journal.advance(BundleSetPhase::CompletionPublicationStarted)?;
    store_journal(app_root, &journal)?;
    authority.publish_completion(
        app_root,
        &base64::engine::general_purpose::STANDARD.decode(&journal.new_completion_bytes_base64)?,
    )?;
    authority.verify_new_completion(app_root, &journal)?;
    authority.commit_active_selection(&journal)?;
    journal.advance(BundleSetPhase::Complete)?;
    store_journal(app_root, &journal)?;
    consume_journal(app_root)
}

impl BundleSetJournal {
    pub const SCHEMA: u32 = 3;

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != Self::SCHEMA {
            bail!("unsupported bundle-set transaction journal schema");
        }
        for (label, value) in [
            ("transaction id", &self.transaction_id),
            ("selection", &self.selection_hash),
            ("old completion", &self.old_completion_hash),
            ("old completion bytes", &self.old_completion_bytes_hash),
            ("new completion", &self.new_completion_hash),
            ("new completion bytes", &self.new_completion_bytes_hash),
            ("old installed set", &self.old_installed_set_digest),
            ("new installed set", &self.new_installed_set_digest),
        ] {
            require_hash(label, value)?;
        }
        if let Some(expected) = &self.expected_active_selection {
            require_hash("expected active selection", expected)?;
        }
        self.validate_catalog_high_water()?;
        if self.actions.is_empty() || self.actions.len() > 1024 {
            bail!("bundle-set transaction requires a bounded nonempty action manifest");
        }
        let mut previous = None;
        for action in &self.actions {
            action.validate()?;
            let prefix = format!(
                "{}/transactions/bundle-set/{}/",
                ryeos_engine::AI_DIR,
                self.transaction_id
            );
            for path in [
                action.old_tree_backup_path.as_deref(),
                action.new_tree_staging_path.as_deref(),
                action.old_registration_backup_path.as_deref(),
                action.new_registration_staging_path.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                if !path.starts_with(&prefix) {
                    bail!("bundle-set recovery coordinate escapes transaction namespace");
                }
            }
            for (actual, expected) in [
                (
                    action.old_tree_backup_path.as_deref(),
                    format!("{prefix}old/trees/{}", action.bundle_name),
                ),
                (
                    action.new_tree_staging_path.as_deref(),
                    format!("{prefix}new/trees/{}", action.bundle_name),
                ),
                (
                    action.old_registration_backup_path.as_deref(),
                    format!("{prefix}old/registrations/{}.yaml", action.bundle_name),
                ),
                (
                    action.new_registration_staging_path.as_deref(),
                    format!("{prefix}new/registrations/{}.yaml", action.bundle_name),
                ),
            ] {
                if actual.is_some_and(|actual| actual != expected) {
                    bail!("bundle-set recovery coordinate disagrees with bundle action");
                }
            }
            if previous
                .as_deref()
                .is_some_and(|name| name >= action.bundle_name.as_str())
            {
                bail!("bundle-set actions must be strictly sorted and unique");
            }
            previous = Some(action.bundle_name.clone());
        }
        if self.old_completion_hash == self.new_completion_hash
            || self.old_installed_set_digest == self.new_installed_set_digest
        {
            bail!("bundle-set transaction must describe an actual transition");
        }
        validate_completion_bytes(
            "old completion",
            &self.old_completion_bytes_base64,
            &self.old_completion_bytes_hash,
        )?;
        validate_completion_bytes(
            "new completion",
            &self.new_completion_bytes_base64,
            &self.new_completion_bytes_hash,
        )?;
        if self.new_selection_may_have_executed && self.phase < BundleSetPhase::Complete {
            bail!("new selection execution is permitted only after committed completion");
        }
        Ok(())
    }

    /// The high-water moves only up. Every namespace the predecessor held is
    /// kept at the same or a later sequence, an equal sequence keeps the same
    /// publication, and an allowed rollback leaves its namespace's high-water
    /// where it was.
    fn validate_catalog_high_water(&self) -> anyhow::Result<()> {
        validate_high_water("old catalog high-water", &self.old_catalog_high_water)?;
        validate_high_water("new catalog high-water", &self.new_catalog_high_water)?;
        if self.new_catalog_high_water.is_empty() {
            bail!("bundle-set transaction must record the catalog high-water it activates");
        }
        if self.expected_active_selection.is_none() && !self.old_catalog_high_water.is_empty() {
            bail!("a catalog high-water cannot precede the first active selection");
        }
        for (namespace, old) in &self.old_catalog_high_water {
            let Some(new) = self.new_catalog_high_water.get(namespace) else {
                bail!("bundle-set transaction drops the catalog high-water for `{namespace}`");
            };
            if new.sequence < old.sequence
                || (new.sequence == old.sequence
                    && new.publication_attestation_hash != old.publication_attestation_hash)
            {
                bail!("bundle-set transaction lowers the catalog high-water for `{namespace}`");
            }
        }
        if let Some(rollback) = &self.catalog_rollback {
            rollback.validate()?;
            if self.old_catalog_high_water.get(&rollback.catalog_namespace)
                != Some(&rollback.high_water)
                || self.new_catalog_high_water.get(&rollback.catalog_namespace)
                    != Some(&rollback.high_water)
            {
                bail!("catalog rollback must keep its namespace's recorded high-water");
            }
        }
        Ok(())
    }

    pub fn advance(&mut self, next: BundleSetPhase) -> anyhow::Result<()> {
        self.validate()?;
        let expected = match self.phase {
            BundleSetPhase::Prepared => BundleSetPhase::Materialized,
            BundleSetPhase::Materialized => BundleSetPhase::Admitted,
            BundleSetPhase::Admitted => BundleSetPhase::TreesActivated,
            BundleSetPhase::TreesActivated => BundleSetPhase::RegistrationsCommitted,
            BundleSetPhase::RegistrationsCommitted => BundleSetPhase::ActiveSelectionStaged,
            BundleSetPhase::ActiveSelectionStaged => BundleSetPhase::CompletionPublicationStarted,
            BundleSetPhase::CompletionPublicationStarted => BundleSetPhase::Complete,
            BundleSetPhase::Complete => bail!("completed bundle-set transaction cannot advance"),
        };
        if next != expected {
            bail!("bundle-set transaction phase must advance exactly once");
        }
        self.phase = next;
        Ok(())
    }

    pub fn mark_new_selection_executed(&mut self) -> anyhow::Result<()> {
        self.validate()?;
        if self.phase != BundleSetPhase::Complete {
            bail!("new selection cannot execute before completion commit");
        }
        self.new_selection_may_have_executed = true;
        Ok(())
    }
}

impl BundleSetAction {
    fn validate(&self) -> anyhow::Result<()> {
        if self.bundle_name.is_empty()
            || self.bundle_name.len() > 64
            || !self.bundle_name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
            })
        {
            bail!("bundle-set action has an invalid bundle name");
        }
        for (label, value) in [
            ("old tree", self.old_tree_digest.as_deref()),
            ("new tree", self.new_tree_digest.as_deref()),
            ("old registration", self.old_registration_digest.as_deref()),
            ("new registration", self.new_registration_digest.as_deref()),
        ] {
            if let Some(value) = value {
                require_hash(label, value)?;
            }
        }
        let shape = (
            self.old_tree_digest.is_some() && self.old_registration_digest.is_some(),
            self.new_tree_digest.is_some() && self.new_registration_digest.is_some(),
        );
        let expected = match self.kind {
            BundleSetActionKind::Add => (false, true),
            BundleSetActionKind::Replace => (true, true),
            BundleSetActionKind::Remove => (true, false),
            BundleSetActionKind::Keep => (true, true),
        };
        if shape != expected {
            bail!("bundle-set action digest shape disagrees with operation");
        }
        if self.kind == BundleSetActionKind::Keep
            && (self.old_tree_digest != self.new_tree_digest
                || self.old_registration_digest != self.new_registration_digest)
        {
            bail!("kept bundle must preserve exact tree and registration identities");
        }
        let old_paths =
            self.old_tree_backup_path.is_some() && self.old_registration_backup_path.is_some();
        let new_paths =
            self.new_tree_staging_path.is_some() && self.new_registration_staging_path.is_some();
        let expected_paths = match self.kind {
            BundleSetActionKind::Add => (false, true),
            BundleSetActionKind::Replace => (true, true),
            BundleSetActionKind::Remove => (true, false),
            BundleSetActionKind::Keep => (false, false),
        };
        if (old_paths, new_paths) != expected_paths {
            bail!("bundle-set recovery coordinate shape disagrees with operation");
        }
        for (label, path) in [
            ("old tree backup", self.old_tree_backup_path.as_deref()),
            ("new tree staging", self.new_tree_staging_path.as_deref()),
            (
                "old registration backup",
                self.old_registration_backup_path.as_deref(),
            ),
            (
                "new registration staging",
                self.new_registration_staging_path.as_deref(),
            ),
        ] {
            if let Some(path) = path {
                validate_recovery_relative_path(label, path)?;
            }
        }
        Ok(())
    }
}

fn prepare_journal_layout(
    app_root: &Path,
    request: StoppedBundleSetApplyRequest,
) -> anyhow::Result<(BundleSetJournal, Vec<(String, PathBuf, PathBuf)>)> {
    require_hash("transaction id", &request.transaction_id)?;
    if request.old_completion_bytes.len() > COMPLETION_MAX_BYTES
        || request.new_completion_bytes.len() > COMPLETION_MAX_BYTES
    {
        bail!("bundle-set completion bytes exceed size bound");
    }
    let current_completion = lillux::read_regular_file_bounded_no_follow(
        &init_completion_path(app_root),
        COMPLETION_MAX_BYTES as u64,
    )?;
    if current_completion != request.old_completion_bytes {
        bail!("old completion bytes disagree with the current commit fence");
    }
    let old_bytes_hash = format!("{:x}", Sha256::digest(&request.old_completion_bytes));
    let new_bytes_hash = format!("{:x}", Sha256::digest(&request.new_completion_bytes));
    if request.old_completion_hash != old_bytes_hash
        || request.new_completion_hash != new_bytes_hash
    {
        bail!("bundle-set completion identity must hash the exact signed document bytes");
    }
    let root = format!(
        "{}/transactions/bundle-set/{}",
        ryeos_engine::AI_DIR,
        request.transaction_id
    );
    let mut actions = Vec::with_capacity(request.actions.len());
    let mut candidate_sources = Vec::new();
    for prepared in request.actions {
        let has_new_sources =
            prepared.new_tree_source.is_some() && prepared.new_registration_source.is_some();
        if has_new_sources
            != matches!(
                prepared.kind,
                BundleSetActionKind::Add | BundleSetActionKind::Replace
            )
        {
            bail!("prepared candidate source shape disagrees with operation");
        }
        if let Some(source) = &prepared.new_tree_source {
            require_tree_digest(source, prepared.new_tree_digest.as_deref().unwrap())?;
        }
        if let Some(source) = &prepared.new_registration_source {
            require_file_digest(source, prepared.new_registration_digest.as_deref().unwrap())?;
        }
        let old = matches!(
            prepared.kind,
            BundleSetActionKind::Replace | BundleSetActionKind::Remove
        );
        let new = matches!(
            prepared.kind,
            BundleSetActionKind::Add | BundleSetActionKind::Replace
        );
        let bundle_name = prepared.bundle_name;
        if let (Some(tree), Some(registration)) =
            (prepared.new_tree_source, prepared.new_registration_source)
        {
            candidate_sources.push((bundle_name.clone(), tree, registration));
        }
        actions.push(BundleSetAction {
            bundle_name: bundle_name.clone(),
            kind: prepared.kind,
            old_tree_digest: prepared.old_tree_digest,
            new_tree_digest: prepared.new_tree_digest,
            old_registration_digest: prepared.old_registration_digest,
            new_registration_digest: prepared.new_registration_digest,
            old_tree_backup_path: old.then(|| format!("{root}/old/trees/{bundle_name}")),
            new_tree_staging_path: new.then(|| format!("{root}/new/trees/{bundle_name}")),
            old_registration_backup_path: old
                .then(|| format!("{root}/old/registrations/{bundle_name}.yaml")),
            new_registration_staging_path: new
                .then(|| format!("{root}/new/registrations/{bundle_name}.yaml")),
        });
    }
    actions.sort_by(|left, right| left.bundle_name.cmp(&right.bundle_name));
    let journal = BundleSetJournal {
        schema: BundleSetJournal::SCHEMA,
        transaction_id: request.transaction_id,
        selection_hash: request.selection_hash,
        expected_active_selection: request.expected_active_selection,
        old_completion_hash: request.old_completion_hash,
        old_completion_bytes_hash: old_bytes_hash,
        old_completion_bytes_base64: base64::engine::general_purpose::STANDARD
            .encode(request.old_completion_bytes),
        new_completion_hash: request.new_completion_hash,
        new_completion_bytes_hash: new_bytes_hash,
        new_completion_bytes_base64: base64::engine::general_purpose::STANDARD
            .encode(request.new_completion_bytes),
        old_installed_set_digest: request.old_installed_set_digest,
        new_installed_set_digest: request.new_installed_set_digest,
        old_catalog_high_water: request.old_catalog_high_water,
        new_catalog_high_water: request.new_catalog_high_water,
        catalog_rollback: request.catalog_rollback,
        actions,
        phase: BundleSetPhase::Prepared,
        new_selection_may_have_executed: false,
    };
    journal.validate()?;
    // Existing live identities must match the admitted predecessor before any
    // candidate is moved or journal is published.
    for action in &journal.actions {
        let live_tree = recovery_path(
            app_root,
            &format!("{}/bundles/{}", ryeos_engine::AI_DIR, action.bundle_name),
        )?;
        let live_registration = recovery_path(
            app_root,
            &format!(
                "{}/node/bundles/{}.yaml",
                ryeos_engine::AI_DIR,
                action.bundle_name
            ),
        )?;
        if action.old_tree_digest.is_some() {
            require_tree_digest(&live_tree, action.old_tree_digest.as_deref().unwrap())?;
            require_file_digest(
                &live_registration,
                action.old_registration_digest.as_deref().unwrap(),
            )?;
        } else if live_tree.exists() || live_registration.exists() {
            bail!("add action collides with installed bundle state");
        }
    }
    Ok((journal, candidate_sources))
}

fn materialize_new_candidates(
    app_root: &Path,
    journal: &BundleSetJournal,
    sources: Vec<(String, PathBuf, PathBuf)>,
) -> anyhow::Result<()> {
    for (name, tree_source, registration_source) in sources {
        let action = journal
            .actions
            .iter()
            .find(|action| action.bundle_name == name)
            .ok_or_else(|| anyhow::anyhow!("prepared candidate has no journal action"))?;
        let tree_target =
            recovery_path(app_root, action.new_tree_staging_path.as_deref().unwrap())?;
        let registration_target = recovery_path(
            app_root,
            action.new_registration_staging_path.as_deref().unwrap(),
        )?;
        // The caller's sources live outside the transaction root, so they are
        // copied in through a sibling. They stay where they are until
        // `consume_journal` closes the transaction, so a restore can apply
        // again from the same prepared record.
        stage_exact_tree(
            &tree_source,
            &tree_target,
            action.new_tree_digest.as_deref().unwrap(),
            &journal.transaction_id,
        )?;
        stage_exact_file(
            &registration_source,
            &registration_target,
            action.new_registration_digest.as_deref().unwrap(),
        )?;
    }
    Ok(())
}

/// Back up and replace the live trees. The old tree is copied into the
/// transaction root before the live path changes; the new one is published
/// through a sibling in `.ryeos/bundles`, so the live path names a complete old
/// tree, a complete new tree, or (for a removal) nothing.
fn activate_trees(app_root: &Path, journal: &BundleSetJournal) -> anyhow::Result<()> {
    for action in &journal.actions {
        if matches!(action.kind, BundleSetActionKind::Keep) {
            continue;
        }
        let live = recovery_path(
            app_root,
            &format!("{}/bundles/{}", ryeos_engine::AI_DIR, action.bundle_name),
        )?;
        if let Some(backup) = action.old_tree_backup_path.as_deref() {
            stage_exact_tree(
                &live,
                &recovery_path(app_root, backup)?,
                action.old_tree_digest.as_deref().unwrap(),
                &journal.transaction_id,
            )?;
        }
        match action.new_tree_staging_path.as_deref() {
            Some(staging) => install_exact_tree(
                &recovery_path(app_root, staging)?,
                &live,
                action.new_tree_digest.as_deref().unwrap(),
                &journal.transaction_id,
            )?,
            None => remove_tree_if_present(&live)?,
        }
    }
    Ok(())
}

fn commit_registrations(app_root: &Path, journal: &BundleSetJournal) -> anyhow::Result<()> {
    for action in &journal.actions {
        if matches!(action.kind, BundleSetActionKind::Keep) {
            continue;
        }
        let live = recovery_path(
            app_root,
            &format!(
                "{}/node/bundles/{}.yaml",
                ryeos_engine::AI_DIR,
                action.bundle_name
            ),
        )?;
        if let Some(backup) = action.old_registration_backup_path.as_deref() {
            stage_exact_file(
                &live,
                &recovery_path(app_root, backup)?,
                action.old_registration_digest.as_deref().unwrap(),
            )?;
        }
        match action.new_registration_staging_path.as_deref() {
            Some(staging) => install_exact_file(
                &recovery_path(app_root, staging)?,
                &live,
                action.new_registration_digest.as_deref().unwrap(),
            )?,
            None => remove_file_if_present(&live)?,
        }
    }
    Ok(())
}

fn create_parent(path: &Path) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("transaction path has no parent"))?;
    std::fs::create_dir_all(parent)?;
    Ok(())
}

fn validate_completion_bytes(
    label: &str,
    encoded: &str,
    expected_hash: &str,
) -> anyhow::Result<()> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| anyhow::anyhow!("{label} bytes are not canonical base64"))?;
    if bytes.len() > COMPLETION_MAX_BYTES {
        bail!("{label} exceeds size bound");
    }
    if base64::engine::general_purpose::STANDARD.encode(&bytes) != encoded {
        bail!("{label} bytes are not canonical base64");
    }
    let actual = format!("{:x}", Sha256::digest(&bytes));
    if actual != expected_hash {
        bail!("{label} bytes disagree with journal digest");
    }
    Ok(())
}

fn validate_recovery_relative_path(label: &str, value: &str) -> anyhow::Result<()> {
    let path = Path::new(value);
    if value.is_empty()
        || value.len() > 512
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        bail!("{label} must be a bounded canonical relative path");
    }
    Ok(())
}

/// Result of verifying the completion record at startup. Verification includes
/// its operator signature and exact canonical body/hash identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionObservation {
    ExactOld,
    ExactNew,
    Absent,
    CorruptOrUnrelated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryDecision {
    RestoreExactOld,
    CompleteExactNew,
    RefuseOperatorRepair,
}

/// Decide recovery from the signed completion fence, never from journal phase.
pub fn decide_recovery(
    journal: &BundleSetJournal,
    completion: CompletionObservation,
) -> anyhow::Result<RecoveryDecision> {
    journal.validate()?;
    if journal.new_selection_may_have_executed {
        return match completion {
            CompletionObservation::ExactNew => Ok(RecoveryDecision::CompleteExactNew),
            _ => Ok(RecoveryDecision::RefuseOperatorRepair),
        };
    }
    Ok(match completion {
        CompletionObservation::ExactNew => RecoveryDecision::CompleteExactNew,
        CompletionObservation::ExactOld => RecoveryDecision::RestoreExactOld,
        CompletionObservation::Absent
            if journal.phase < BundleSetPhase::CompletionPublicationStarted =>
        {
            RecoveryDecision::RestoreExactOld
        }
        CompletionObservation::Absent | CompletionObservation::CorruptOrUnrelated => {
            RecoveryDecision::RefuseOperatorRepair
        }
    })
}

/// V1 has no post-execution rollback authorization.
pub fn authorize_restore_old(journal: &BundleSetJournal) -> anyhow::Result<()> {
    journal.validate()?;
    if journal.new_selection_may_have_executed {
        bail!("post-execution bundle-set rollback is unsupported in v1");
    }
    Ok(())
}

/// Exact filesystem owner used by startup recovery. Implementations consume
/// only the journal action manifest; they must verify every materialized tree
/// and registration digest before making it visible.
/// Publishes the completion a bundle-set transaction rolls forward to. The
/// node's chain owner is the one implementation that may publish a successor.
pub trait CompletionPublisher: Sync {
    fn publish_completion(&self, app_root: &Path, bytes: &[u8]) -> anyhow::Result<()>;
}

/// The plain write of a root completion. It refuses a successor, so a
/// successor head cannot be written without its chain.
pub struct RootCompletionWriter;

impl CompletionPublisher for RootCompletionWriter {
    fn publish_completion(&self, app_root: &Path, bytes: &[u8]) -> anyhow::Result<()> {
        let document: serde_json::Value = serde_json::from_slice(bytes)?;
        let predecessor = document
            .get("body")
            .and_then(|body| body.get("previous_completion_digest"));
        if predecessor.is_some_and(|value| !value.is_null()) {
            bail!(
                "completion_successor_needs_chain: a completion that names a predecessor is \
                 published through the completion chain, never written plainly"
            );
        }
        lillux::atomic_write_private(&init_completion_path(app_root), bytes)?;
        Ok(())
    }
}

pub trait BundleSetRecoveryExecutor {
    fn restore_exact_old(&self, journal: &BundleSetJournal) -> anyhow::Result<()>;
    fn complete_exact_new(&self, journal: &BundleSetJournal) -> anyhow::Result<()>;
}

/// Startup executor over the coordinates the journal records.
///
/// Restore-old is exact at every phase [`decide_recovery`] allows it: each
/// replaced or removed entry was backed up into the transaction root, at the
/// journal's coordinates, before its live path changed, and the old completion
/// is rewritten from the bytes the journal holds. Both directions remove this
/// transaction's publication siblings and verify every digest before
/// publishing.
/// Exact-new completion is already fenced by the byte hash of the signed whole-
/// init completion; ordinary bootstrap verification immediately revalidates its
/// registrations and policy generation after this journal is consumed.
#[derive(Clone)]
pub struct BootstrapBundleSetRecoveryExecutor<'a> {
    app_root: PathBuf,
    publisher: &'a dyn CompletionPublisher,
}

impl<'a> BootstrapBundleSetRecoveryExecutor<'a> {
    pub fn new(app_root: &Path, publisher: &'a dyn CompletionPublisher) -> Self {
        Self {
            app_root: app_root.to_owned(),
            publisher,
        }
    }
}

impl BundleSetRecoveryExecutor for BootstrapBundleSetRecoveryExecutor<'_> {
    fn restore_exact_old(&self, journal: &BundleSetJournal) -> anyhow::Result<()> {
        for action in journal.actions.iter().rev() {
            restore_old_action(&self.app_root, action, &journal.transaction_id)?;
        }
        ActiveBundleSelectionStore::new(&self.app_root).restore_old(journal)?;
        // The old head is already in its chain, or is a root: it is put back
        // as it was, and a successor link beyond it is set aside at boot.
        write_completion(&self.app_root, &journal.old_completion_bytes_base64)?;
        Ok(())
    }

    fn complete_exact_new(&self, journal: &BundleSetJournal) -> anyhow::Result<()> {
        for action in &journal.actions {
            complete_new_action(&self.app_root, action, &journal.transaction_id)?;
        }
        self.publisher.publish_completion(
            &self.app_root,
            &base64::engine::general_purpose::STANDARD
                .decode(&journal.new_completion_bytes_base64)?,
        )?;
        ActiveBundleSelectionStore::new(&self.app_root).commit_new(journal)?;
        Ok(())
    }
}

fn restore_old_action(
    app_root: &Path,
    action: &BundleSetAction,
    transaction_id: &str,
) -> anyhow::Result<()> {
    let live_tree = recovery_path(
        app_root,
        &format!("{}/bundles/{}", ryeos_engine::AI_DIR, action.bundle_name),
    )?;
    let live_registration = recovery_path(
        app_root,
        &format!(
            "{}/node/bundles/{}.yaml",
            ryeos_engine::AI_DIR,
            action.bundle_name
        ),
    )?;
    // A crash can leave this transaction's publication sibling beside the
    // live tree whichever way recovery goes; it is never live state.
    remove_tree_if_present(&publication_sibling(&live_tree, transaction_id)?)?;
    match action.kind {
        BundleSetActionKind::Add => {
            remove_tree_if_present(&live_tree)?;
            remove_file_if_present(&live_registration)?;
        }
        BundleSetActionKind::Replace | BundleSetActionKind::Remove => {
            let tree_backup =
                recovery_path(app_root, action.old_tree_backup_path.as_deref().unwrap())?;
            let registration_backup = recovery_path(
                app_root,
                action.old_registration_backup_path.as_deref().unwrap(),
            )?;
            install_exact_tree(
                &tree_backup,
                &live_tree,
                action.old_tree_digest.as_deref().unwrap(),
                transaction_id,
            )?;
            install_exact_file(
                &registration_backup,
                &live_registration,
                action.old_registration_digest.as_deref().unwrap(),
            )?;
        }
        BundleSetActionKind::Keep => {
            require_tree_digest(&live_tree, action.old_tree_digest.as_deref().unwrap())?;
            require_file_digest(
                &live_registration,
                action.old_registration_digest.as_deref().unwrap(),
            )?;
        }
    }
    Ok(())
}

fn complete_new_action(
    app_root: &Path,
    action: &BundleSetAction,
    transaction_id: &str,
) -> anyhow::Result<()> {
    let live_tree = recovery_path(
        app_root,
        &format!("{}/bundles/{}", ryeos_engine::AI_DIR, action.bundle_name),
    )?;
    let live_registration = recovery_path(
        app_root,
        &format!(
            "{}/node/bundles/{}.yaml",
            ryeos_engine::AI_DIR,
            action.bundle_name
        ),
    )?;
    remove_tree_if_present(&publication_sibling(&live_tree, transaction_id)?)?;
    match action.kind {
        BundleSetActionKind::Add | BundleSetActionKind::Replace => {
            let tree_staging =
                recovery_path(app_root, action.new_tree_staging_path.as_deref().unwrap())?;
            let registration_staging = recovery_path(
                app_root,
                action.new_registration_staging_path.as_deref().unwrap(),
            )?;
            install_exact_tree(
                &tree_staging,
                &live_tree,
                action.new_tree_digest.as_deref().unwrap(),
                transaction_id,
            )?;
            install_exact_file(
                &registration_staging,
                &live_registration,
                action.new_registration_digest.as_deref().unwrap(),
            )?;
        }
        BundleSetActionKind::Remove => {
            remove_tree_if_present(&live_tree)?;
            remove_file_if_present(&live_registration)?;
        }
        BundleSetActionKind::Keep => {
            require_tree_digest(&live_tree, action.new_tree_digest.as_deref().unwrap())?;
            require_file_digest(
                &live_registration,
                action.new_registration_digest.as_deref().unwrap(),
            )?;
        }
    }
    Ok(())
}

fn recovery_path(app_root: &Path, relative: &str) -> anyhow::Result<PathBuf> {
    validate_recovery_relative_path("recovery coordinate", relative)?;
    let mut current = app_root.to_owned();
    for component in Path::new(relative).components() {
        let std::path::Component::Normal(component) = component else {
            unreachable!()
        };
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!("bundle-set recovery coordinate contains a symlink")
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(current)
}

// Publication across directories.
//
// A transaction's staged generations and backups live in its own root,
// `.ryeos/transactions/bundle-set/<id>/`, but they are published to
// `.ryeos/bundles/<name>`, `.ryeos/node/bundles/<name>.yaml` and
// `.ryeos/node/active-bundle-selection.json`. lillux renames durably only between
// siblings, because flushing one directory does not make a rename between two
// directories durable. So nothing here renames across directories: each entry
// is copied to a sibling in its destination's directory, flushed and verified
// there, and published by a same-directory rename or exchange. Files go
// through `atomic_write_private`, which does exactly that.
//
// A tree's sibling is `.<name>.bundle-set-<transaction id>`, derived from the
// journal, so recovery finds and removes one left by a crash without any
// further coordinate. The transaction root keeps its generations until the
// journal is consumed, so every step can be repeated.

/// The hidden sibling through which this transaction publishes `entry`.
fn publication_sibling(entry: &Path, transaction_id: &str) -> anyhow::Result<PathBuf> {
    let parent = entry
        .parent()
        .ok_or_else(|| anyhow::anyhow!("bundle-set publication target has no parent"))?;
    let name = entry
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("bundle-set publication target has no UTF-8 name"))?;
    Ok(parent.join(format!(".{name}.bundle-set-{transaction_id}")))
}

/// Whether `path` is a real directory holding exactly `expected`. Absence is
/// `false`; a symlink or special entry is refused.
fn tree_matches(path: &Path, expected: &str) -> anyhow::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
        Ok(metadata) if metadata.is_dir() => {
            Ok(crate::bundle_transaction::tree_digest(path)? == expected)
        }
        Ok(_) => bail!("bundle-set recovery tree target is not a safe directory"),
    }
}

/// Whether `path` is a regular file holding exactly `expected`. Absence is
/// `false`; a symlink or special entry is refused.
fn file_matches(path: &Path, expected: &str) -> anyhow::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
        Ok(metadata) if metadata.is_file() => Ok(file_digest(path)? == expected),
        Ok(_) => bail!("bundle-set recovery registration target is not a safe file"),
    }
}

/// Copy the exact tree `source` to the fresh path `copy`, flush it, and prove
/// the copy reproduces `expected`.
fn copy_verified_tree(source: &Path, copy: &Path, expected: &str) -> anyhow::Result<()> {
    require_tree_digest(source, expected)?;
    remove_tree_if_present(copy)?;
    copy_tree_exact(source, copy)?;
    lillux::sync_tree_durable(copy)?;
    if crate::bundle_transaction::tree_digest(copy)? != expected {
        return Err(BundleSetPublicationRefusal::CopyMismatch {
            original: source.display().to_string(),
            copy: copy.display().to_string(),
            expected: expected.to_owned(),
        }
        .into());
    }
    Ok(())
}

/// Reproduce every entry `tree_digest` covers: names, permission bits, file
/// bytes and symlink targets. Directory permissions are applied after their
/// children are written.
fn copy_tree_exact(source: &Path, copy: &Path) -> anyhow::Result<()> {
    let metadata = std::fs::symlink_metadata(source)?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        copy_symlink(source, copy)?;
    } else if file_type.is_dir() {
        std::fs::create_dir(copy)?;
        for entry in std::fs::read_dir(source)? {
            let entry = entry?;
            copy_tree_exact(&entry.path(), &copy.join(entry.file_name()))?;
        }
        std::fs::set_permissions(copy, metadata.permissions())?;
    } else if file_type.is_file() {
        std::fs::copy(source, copy)?;
        std::fs::set_permissions(copy, metadata.permissions())?;
    } else {
        bail!("unsupported bundle tree entry: {}", source.display());
    }
    Ok(())
}

#[cfg(unix)]
fn copy_symlink(source: &Path, copy: &Path) -> anyhow::Result<()> {
    std::os::unix::fs::symlink(std::fs::read_link(source)?, copy)?;
    Ok(())
}

#[cfg(not(unix))]
fn copy_symlink(source: &Path, _copy: &Path) -> anyhow::Result<()> {
    bail!(
        "bundle-set tree copy cannot reproduce symlink {} on this platform",
        source.display()
    )
}

/// Give the transaction its own copy of the tree `source` at the journal
/// coordinate `target`, which must be absent or already exact. `source` is
/// left alone.
fn stage_exact_tree(
    source: &Path,
    target: &Path,
    expected: &str,
    transaction_id: &str,
) -> anyhow::Result<()> {
    let sibling = publication_sibling(target, transaction_id)?;
    remove_tree_if_present(&sibling)?;
    if tree_matches(target, expected)? {
        return Ok(());
    }
    if std::fs::symlink_metadata(target).is_ok() {
        return Err(BundleSetPublicationRefusal::StagedEntryConflict {
            path: target.display().to_string(),
            expected: expected.to_owned(),
        }
        .into());
    }
    create_parent(target)?;
    copy_verified_tree(source, &sibling, expected)?;
    lillux::rename_path_noreplace_durable(&sibling, target)?;
    require_tree_digest(target, expected)
}

/// Make the live tree `target` exactly the transaction's generation `source`.
/// A present target is exchanged atomically with the verified sibling, so it
/// never names a partial tree; the exchanged-out tree is then removed.
fn install_exact_tree(
    source: &Path,
    target: &Path,
    expected: &str,
    transaction_id: &str,
) -> anyhow::Result<()> {
    let sibling = publication_sibling(target, transaction_id)?;
    remove_tree_if_present(&sibling)?;
    if tree_matches(target, expected)? {
        return Ok(());
    }
    create_parent(target)?;
    copy_verified_tree(source, &sibling, expected)?;
    if std::fs::symlink_metadata(target).is_ok() {
        lillux::atomic_exchange_paths(target, &sibling)?;
        remove_tree_if_present(&sibling)?;
    } else {
        lillux::rename_path_noreplace_durable(&sibling, target)?;
    }
    require_tree_digest(target, expected)
}

/// Read `source` once and prove it is exactly `expected`.
fn read_exact_file(source: &Path, expected: &str) -> anyhow::Result<Vec<u8>> {
    let bytes = lillux::read_regular_file_bounded_no_follow(source, JOURNAL_MAX_BYTES)?;
    if format!("{:x}", Sha256::digest(&bytes)) != expected {
        bail!("bundle-set recovery registration digest mismatch");
    }
    Ok(bytes)
}

/// Give the transaction its own copy of the file `source` at the journal
/// coordinate `target`, which must be absent or already exact.
fn stage_exact_file(source: &Path, target: &Path, expected: &str) -> anyhow::Result<()> {
    if file_matches(target, expected)? {
        return Ok(());
    }
    if std::fs::symlink_metadata(target).is_ok() {
        return Err(BundleSetPublicationRefusal::StagedEntryConflict {
            path: target.display().to_string(),
            expected: expected.to_owned(),
        }
        .into());
    }
    let bytes = read_exact_file(source, expected)?;
    create_parent(target)?;
    lillux::atomic_write_private(target, &bytes)?;
    require_file_digest(target, expected)
}

/// Make the live file `target` exactly the transaction's `source`, by private
/// atomic replacement in the target's own directory.
fn install_exact_file(source: &Path, target: &Path, expected: &str) -> anyhow::Result<()> {
    if file_matches(target, expected)? {
        return Ok(());
    }
    let bytes = read_exact_file(source, expected)?;
    create_parent(target)?;
    lillux::atomic_write_private(target, &bytes)?;
    require_file_digest(target, expected)
}

fn require_tree_digest(path: &Path, expected: &str) -> anyhow::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || crate::bundle_transaction::tree_digest(path)? != expected
    {
        bail!("bundle-set recovery tree digest mismatch");
    }
    Ok(())
}

fn require_file_digest(path: &Path, expected: &str) -> anyhow::Result<()> {
    if !path.is_file() || file_digest(path)? != expected {
        bail!("bundle-set recovery registration digest mismatch");
    }
    Ok(())
}

fn file_digest(path: &Path) -> anyhow::Result<String> {
    let bytes = lillux::read_regular_file_bounded_no_follow(path, JOURNAL_MAX_BYTES)?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn remove_tree_if_present(path: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            lillux::remove_dir_all_durable(path)
        }
        Ok(_) => bail!("bundle-set recovery tree target is not a safe directory"),
        Err(error) => Err(error.into()),
    }
}

fn remove_file_if_present(path: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            lillux::remove_file_durable(path)?;
            Ok(())
        }
        Ok(_) => bail!("bundle-set recovery registration target is not a safe file"),
        Err(error) => Err(error.into()),
    }
}

fn write_completion(app_root: &Path, encoded: &str) -> anyhow::Result<()> {
    let bytes = base64::engine::general_purpose::STANDARD.decode(encoded)?;
    lillux::atomic_write_private(&init_completion_path(app_root), &bytes)?;
    Ok(())
}

pub fn recover_for_bootstrap(
    app_root: &Path,
    registry_lock: &BundleRegistryMutationLock,
    executor: &dyn BundleSetRecoveryExecutor,
) -> anyhow::Result<Option<RecoveryDecision>> {
    recover_with(app_root, registry_lock, executor, true)
}

fn recover_with(
    app_root: &Path,
    registry_lock: &BundleRegistryMutationLock,
    executor: &dyn BundleSetRecoveryExecutor,
    remove_prepared_sources: bool,
) -> anyhow::Result<Option<RecoveryDecision>> {
    registry_lock.ensure_protects_app_root(app_root)?;
    let Some(journal) = load_journal(app_root)? else {
        return Ok(None);
    };
    let completion = observe_completion(app_root, &journal)?;
    let decision = decide_recovery(&journal, completion)?;
    match decision {
        RecoveryDecision::RestoreExactOld => {
            authorize_restore_old(&journal)?;
            executor.restore_exact_old(&journal)?;
            consume_journal_with(app_root, remove_prepared_sources)?;
        }
        RecoveryDecision::CompleteExactNew => executor.complete_exact_new(&journal)?,
        RecoveryDecision::RefuseOperatorRepair => {
            bail!("bundle-set startup recovery requires explicit operator repair")
        }
    }
    Ok(Some(decision))
}

/// What recovering one named transaction did.
#[derive(Debug, PartialEq, Eq)]
pub enum OwnRecovery {
    /// No journal, or one that belongs to another transaction: left alone.
    NothingOfThisTransaction,
    /// The journal was past the completion write; the new set was completed.
    /// The start consumes the journal itself once the new completion verifies.
    CompletedNew,
    /// The journal was before the completion write; the old set is back and
    /// they are kept for the update's own re-apply, and `consume_journal` takes them.
    RestoredOld,
}

/// Settle the open journal when, and only when, it is the transaction whose
/// new completion has digest `new_completion_hash`. A signed offline update
/// is applied before the start's own recovery runs, so it settles its own
/// interrupted journal first; another transaction's journal, and one that
/// needs operator repair, are left for the start to judge.
pub fn recover_own_transaction(
    app_root: &Path,
    new_completion_hash: &str,
    publisher: &dyn CompletionPublisher,
) -> anyhow::Result<OwnRecovery> {
    let Some(journal) = load_journal(app_root)? else {
        return Ok(OwnRecovery::NothingOfThisTransaction);
    };
    if journal.new_completion_hash != new_completion_hash {
        return Ok(OwnRecovery::NothingOfThisTransaction);
    }
    let lock = BundleRegistryMutationLock::acquire(app_root)?;
    Ok(
        // The update applies again from its own record after a restore, so the
        // prepared sources stay until its clean-up removes them.
        match recover_with(
            app_root,
            &lock,
            &BootstrapBundleSetRecoveryExecutor::new(app_root, publisher),
            false,
        )? {
            Some(RecoveryDecision::CompleteExactNew) => OwnRecovery::CompletedNew,
            Some(RecoveryDecision::RestoreExactOld) => OwnRecovery::RestoredOld,
            Some(RecoveryDecision::RefuseOperatorRepair) | None => {
                OwnRecovery::NothingOfThisTransaction
            }
        },
    )
}

fn require_hash(label: &str, value: &str) -> anyhow::Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{label} must be a lowercase 64-hex digest");
    }
    Ok(())
}

fn deserialize_required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[cfg(test)]
mod tests {
    /// Fixture completions here are opaque bytes, so they are written as they are.
    struct PlainPublisher;

    impl CompletionPublisher for PlainPublisher {
        fn publish_completion(&self, app_root: &Path, bytes: &[u8]) -> anyhow::Result<()> {
            lillux::atomic_write_private(&init_completion_path(app_root), bytes)?;
            Ok(())
        }
    }

    #[test]
    fn the_plain_writer_refuses_a_successor_and_writes_a_root() {
        let dir = tempfile::tempdir().unwrap();
        let successor = br#"{"body":{"previous_completion_digest":"abc"}}"#;
        let error = RootCompletionWriter
            .publish_completion(dir.path(), successor)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("completion_successor_needs_chain")
        );
        assert!(!init_completion_path(dir.path()).exists());
        let root = br#"{"body":{"previous_completion_digest":null}}"#;
        std::fs::create_dir_all(init_completion_path(dir.path()).parent().unwrap()).unwrap();
        RootCompletionWriter
            .publish_completion(dir.path(), root)
            .unwrap();
        assert_eq!(
            std::fs::read(init_completion_path(dir.path())).unwrap(),
            root
        );
    }

    use super::*;

    fn hash(byte: char) -> String {
        std::iter::repeat_n(byte, 64).collect()
    }

    fn completion(value: &[u8]) -> (String, String) {
        (
            format!("{:x}", Sha256::digest(value)),
            base64::engine::general_purpose::STANDARD.encode(value),
        )
    }

    fn position(sequence: u64, byte: char) -> CatalogPosition {
        CatalogPosition {
            sequence,
            publication_attestation_hash: hash(byte),
        }
    }

    fn high_water(sequence: u64, byte: char) -> BTreeMap<String, CatalogPosition> {
        BTreeMap::from([("official".to_owned(), position(sequence, byte))])
    }

    fn write_active(app_root: &Path, value: &serde_json::Value) {
        let path = active_selection_path(app_root);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
    }

    fn predecessor(journal: &BundleSetJournal) -> ActiveBundleSelection {
        ActiveBundleSelection {
            schema: ActiveBundleSelection::SCHEMA,
            selection_hash: journal.expected_active_selection.clone().unwrap(),
            installed_set_digest: journal.old_installed_set_digest.clone(),
            catalog_high_water: journal.old_catalog_high_water.clone(),
        }
    }

    fn journal(phase: BundleSetPhase) -> BundleSetJournal {
        let (old_completion_bytes_hash, old_completion_bytes_base64) = completion(b"old");
        let (new_completion_bytes_hash, new_completion_bytes_base64) = completion(b"new");
        let transaction_id = hash('a');
        let recovery_root = format!(
            "{}/transactions/bundle-set/{transaction_id}",
            ryeos_engine::AI_DIR
        );
        BundleSetJournal {
            schema: BundleSetJournal::SCHEMA,
            transaction_id,
            selection_hash: hash('b'),
            expected_active_selection: Some(hash('c')),
            old_completion_hash: hash('d'),
            old_completion_bytes_hash,
            old_completion_bytes_base64,
            new_completion_hash: hash('f'),
            new_completion_bytes_hash,
            new_completion_bytes_base64,
            old_installed_set_digest: hash('2'),
            new_installed_set_digest: hash('3'),
            old_catalog_high_water: high_water(5, '8'),
            new_catalog_high_water: high_water(6, '9'),
            catalog_rollback: None,
            actions: vec![BundleSetAction {
                bundle_name: "knowledge".to_owned(),
                kind: BundleSetActionKind::Replace,
                old_tree_digest: Some(hash('4')),
                new_tree_digest: Some(hash('5')),
                old_registration_digest: Some(hash('6')),
                new_registration_digest: Some(hash('7')),
                old_tree_backup_path: Some(format!("{recovery_root}/old/trees/knowledge")),
                new_tree_staging_path: Some(format!("{recovery_root}/new/trees/knowledge")),
                old_registration_backup_path: Some(format!(
                    "{recovery_root}/old/registrations/knowledge.yaml"
                )),
                new_registration_staging_path: Some(format!(
                    "{recovery_root}/new/registrations/knowledge.yaml"
                )),
            }],
            phase,
            new_selection_may_have_executed: false,
        }
    }

    #[test]
    fn exact_new_completion_always_recovers_forward() {
        for phase in [
            BundleSetPhase::Prepared,
            BundleSetPhase::TreesActivated,
            BundleSetPhase::CompletionPublicationStarted,
            BundleSetPhase::Complete,
        ] {
            assert_eq!(
                decide_recovery(&journal(phase), CompletionObservation::ExactNew).unwrap(),
                RecoveryDecision::CompleteExactNew
            );
        }
    }

    #[test]
    fn absent_completion_restores_old_only_before_publication_started() {
        assert_eq!(
            decide_recovery(
                &journal(BundleSetPhase::ActiveSelectionStaged),
                CompletionObservation::Absent
            )
            .unwrap(),
            RecoveryDecision::RestoreExactOld
        );
        assert_eq!(
            decide_recovery(
                &journal(BundleSetPhase::CompletionPublicationStarted),
                CompletionObservation::Absent
            )
            .unwrap(),
            RecoveryDecision::RefuseOperatorRepair
        );
    }

    #[test]
    fn unrelated_completion_fails_closed() {
        assert_eq!(
            decide_recovery(
                &journal(BundleSetPhase::Prepared),
                CompletionObservation::CorruptOrUnrelated
            )
            .unwrap(),
            RecoveryDecision::RefuseOperatorRepair
        );
    }

    #[test]
    fn post_execution_restore_is_refused() {
        let mut value = journal(BundleSetPhase::Complete);
        value.mark_new_selection_executed().unwrap();
        assert!(authorize_restore_old(&value).is_err());
        assert_eq!(
            decide_recovery(&value, CompletionObservation::ExactOld).unwrap(),
            RecoveryDecision::RefuseOperatorRepair
        );
    }

    #[test]
    fn phases_cannot_skip() {
        let mut value = journal(BundleSetPhase::Prepared);
        assert!(value.advance(BundleSetPhase::Admitted).is_err());
        value.advance(BundleSetPhase::Materialized).unwrap();
    }

    #[test]
    fn schema_1_active_selection_is_refused_with_its_cure() {
        let root = tempfile::tempdir().unwrap();
        write_active(
            root.path(),
            &serde_json::json!({
                "schema": 1,
                "selection_hash": hash('c'),
                "installed_set_digest": hash('2'),
            }),
        );
        let error = ActiveBundleSelectionStore::new(root.path())
            .load()
            .unwrap_err();
        let refusal = error
            .downcast_ref::<ActiveBundleSelectionSchemaRefused>()
            .expect("typed schema refusal");
        assert_eq!(refusal.found, "1");
        assert_eq!(refusal.expected, ActiveBundleSelection::SCHEMA);
        let message = error.to_string();
        assert!(message.starts_with("active_bundle_selection_schema_refused:"));
        assert!(message.contains("remove that file"));
    }

    #[test]
    fn apply_writes_high_water() {
        let root = tempfile::tempdir().unwrap();
        let journal = journal(BundleSetPhase::Prepared);
        journal.validate().unwrap();
        write_active(
            root.path(),
            &serde_json::to_value(predecessor(&journal)).unwrap(),
        );
        let store = ActiveBundleSelectionStore::new(root.path());
        store.stage(&journal).unwrap();
        assert_eq!(
            store.load().unwrap().unwrap().catalog_high_water,
            high_water(5, '8'),
            "staging must not publish the new high-water"
        );
        store.commit_new(&journal).unwrap();
        let active = store.load().unwrap().unwrap();
        assert_eq!(active.selection_hash, journal.selection_hash);
        assert_eq!(active.catalog_high_water, high_water(6, '9'));

        store.restore_old(&journal).unwrap();
        assert_eq!(store.load().unwrap().unwrap(), predecessor(&journal));
    }

    #[test]
    fn stage_refuses_a_predecessor_with_another_high_water() {
        let root = tempfile::tempdir().unwrap();
        let journal = journal(BundleSetPhase::Prepared);
        let mut current = predecessor(&journal);
        current.catalog_high_water = high_water(7, '7');
        write_active(root.path(), &serde_json::to_value(current).unwrap());
        let error = ActiveBundleSelectionStore::new(root.path())
            .stage(&journal)
            .unwrap_err();
        assert!(error.to_string().contains("high-water"));
    }

    #[test]
    fn journal_never_lowers_a_high_water() {
        let mut lower = journal(BundleSetPhase::Prepared);
        lower.new_catalog_high_water = high_water(4, '9');
        assert!(lower.validate().is_err());

        let mut equivocal = journal(BundleSetPhase::Prepared);
        equivocal.new_catalog_high_water = high_water(5, '9');
        assert!(equivocal.validate().is_err());

        let mut dropped = journal(BundleSetPhase::Prepared);
        dropped.new_catalog_high_water = BTreeMap::from([("other".to_owned(), position(1, '9'))]);
        assert!(dropped.validate().is_err());

        let mut unrecorded = journal(BundleSetPhase::Prepared);
        unrecorded.new_catalog_high_water.clear();
        assert!(unrecorded.validate().is_err());
    }

    #[test]
    fn journal_records_an_allowed_rollback_at_the_kept_high_water() {
        let mut value = journal(BundleSetPhase::Prepared);
        value.new_catalog_high_water = value.old_catalog_high_water.clone();
        value.catalog_rollback = Some(CatalogRollback {
            catalog_namespace: "official".into(),
            high_water: position(5, '8'),
            selected: position(3, '4'),
        });
        value.validate().unwrap();
        let round_trip: BundleSetJournal =
            serde_json::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(round_trip, value);

        let mut moved = value.clone();
        moved.new_catalog_high_water = high_water(6, '9');
        assert!(moved.validate().is_err());
    }

    #[test]
    fn restore_old_before_commit_keeps_the_predecessor_and_drops_the_staged_record() {
        let root = tempfile::tempdir().unwrap();
        let journal = journal(BundleSetPhase::ActiveSelectionStaged);
        write_active(
            root.path(),
            &serde_json::to_value(predecessor(&journal)).unwrap(),
        );
        let store = ActiveBundleSelectionStore::new(root.path());
        store.stage(&journal).unwrap();
        let staged = staged_selection_path(root.path(), &journal.transaction_id);
        assert!(staged.is_file());

        store.restore_old(&journal).unwrap();
        assert_eq!(store.load().unwrap().unwrap(), predecessor(&journal));
        assert!(!staged.exists());
        // Restoring is repeatable: recovery may run it again after a crash.
        store.restore_old(&journal).unwrap();
        assert_eq!(store.load().unwrap().unwrap(), predecessor(&journal));
    }

    #[test]
    fn restore_old_without_a_predecessor_removes_the_new_selection() {
        let root = tempfile::tempdir().unwrap();
        let mut journal = journal(BundleSetPhase::ActiveSelectionStaged);
        journal.expected_active_selection = None;
        journal.old_catalog_high_water.clear();
        journal.validate().unwrap();
        let store = ActiveBundleSelectionStore::new(root.path());
        store.stage(&journal).unwrap();
        store.commit_new(&journal).unwrap();
        assert_eq!(
            store.load().unwrap().unwrap().selection_hash,
            journal.selection_hash
        );

        store.restore_old(&journal).unwrap();
        assert_eq!(store.load().unwrap(), None);
        assert!(!active_selection_path(root.path()).exists());
    }

    #[test]
    fn restore_old_refuses_a_selection_from_neither_generation() {
        let root = tempfile::tempdir().unwrap();
        let journal = journal(BundleSetPhase::ActiveSelectionStaged);
        let mut unrelated = predecessor(&journal);
        unrelated.selection_hash = hash('e');
        write_active(root.path(), &serde_json::to_value(&unrelated).unwrap());
        let store = ActiveBundleSelectionStore::new(root.path());
        assert!(
            store
                .restore_old(&journal)
                .unwrap_err()
                .to_string()
                .contains("unrelated to either transaction generation")
        );
        assert_eq!(store.load().unwrap().unwrap(), unrelated);
    }

    #[test]
    fn commit_new_refuses_without_the_staged_record() {
        let root = tempfile::tempdir().unwrap();
        let journal = journal(BundleSetPhase::CompletionPublicationStarted);
        write_active(
            root.path(),
            &serde_json::to_value(predecessor(&journal)).unwrap(),
        );
        let store = ActiveBundleSelectionStore::new(root.path());
        assert!(store.commit_new(&journal).is_err());
        assert_eq!(store.load().unwrap().unwrap(), predecessor(&journal));
    }

    // Filesystem fixtures in the real layout: live trees in `.ryeos/bundles`,
    // registrations in `.ryeos/node/bundles`, the transaction's generations in
    // `.ryeos/transactions/bundle-set/<id>`, and the caller's prepared sources in
    // `.ryeos/transactions/bundle-set-prepared/<id>` as the remote update writes
    // them. Every one of those is in a different directory from its target.

    fn live_tree(app_root: &Path, name: &str) -> PathBuf {
        app_root.join(".ryeos/bundles").join(name)
    }

    fn live_registration(app_root: &Path, name: &str) -> PathBuf {
        app_root
            .join(".ryeos/node/bundles")
            .join(format!("{name}.yaml"))
    }

    fn transaction_entry(app_root: &Path, transaction_id: &str, relative: &str) -> PathBuf {
        app_root
            .join(".ryeos/transactions/bundle-set")
            .join(transaction_id)
            .join(relative)
    }

    /// Write a small bundle tree with nested files, an executable and a
    /// symlink, all of which the tree digest covers. Returns its digest.
    fn write_tree(root: &Path, marker: &str) -> String {
        std::fs::create_dir_all(root.join(".ryeos/knowledge")).unwrap();
        std::fs::write(root.join(".ryeos/knowledge/item.md"), marker).unwrap();
        std::fs::write(root.join("bundle.yaml"), format!("marker: {marker}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tool = root.join("tool.sh");
            std::fs::write(&tool, format!("#!/bin/sh\necho {marker}\n")).unwrap();
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::os::unix::fs::symlink(".ryeos/knowledge/item.md", root.join("link")).unwrap();
        }
        crate::bundle_transaction::tree_digest(root).unwrap()
    }

    fn write_file(path: &Path, bytes: &[u8]) -> String {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
        format!("{:x}", Sha256::digest(bytes))
    }

    /// Hidden entries a publication could leave in a directory.
    fn leftovers(directory: &Path) -> Vec<String> {
        match std::fs::read_dir(directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => panic!("read {}: {error}", directory.display()),
            Ok(entries) => entries
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name.contains(".bundle-set-") || name.contains(".tmp."))
                .collect(),
        }
    }

    #[test]
    fn install_exact_tree_replaces_a_live_tree_from_the_transaction_root() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path();
        let tx = hash('a');
        let live = live_tree(app, "knowledge");
        let old = write_tree(&live, "old");
        let staging = transaction_entry(app, &tx, "new/trees/knowledge");
        let new = write_tree(&staging, "new");
        assert_ne!(old, new);
        assert_ne!(live.parent(), staging.parent());
        // A crash between exchange and cleanup leaves a sibling behind.
        let stale = publication_sibling(&live, &tx).unwrap();
        write_tree(&stale, "stale");

        install_exact_tree(&staging, &live, &new, &tx).unwrap();
        assert_eq!(crate::bundle_transaction::tree_digest(&live).unwrap(), new);
        assert_eq!(
            crate::bundle_transaction::tree_digest(&staging).unwrap(),
            new,
            "the transaction keeps its generation until the journal is consumed"
        );
        assert!(leftovers(&app.join(".ryeos/bundles")).is_empty());

        // Repeating the step is a no-op, as recovery requires.
        install_exact_tree(&staging, &live, &new, &tx).unwrap();
        assert_eq!(crate::bundle_transaction::tree_digest(&live).unwrap(), new);
    }

    #[test]
    fn install_exact_tree_adds_an_absent_live_tree() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path();
        let tx = hash('a');
        let staging = transaction_entry(app, &tx, "new/trees/fresh");
        let new = write_tree(&staging, "fresh");
        let live = live_tree(app, "fresh");

        install_exact_tree(&staging, &live, &new, &tx).unwrap();
        assert_eq!(crate::bundle_transaction::tree_digest(&live).unwrap(), new);
        assert!(leftovers(&app.join(".ryeos/bundles")).is_empty());
    }

    #[test]
    fn install_exact_tree_refuses_a_generation_that_disagrees_with_the_journal() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path();
        let tx = hash('a');
        let live = live_tree(app, "knowledge");
        let old = write_tree(&live, "old");
        let staging = transaction_entry(app, &tx, "new/trees/knowledge");
        write_tree(&staging, "tampered");

        assert!(
            install_exact_tree(&staging, &live, &hash('5'), &tx)
                .unwrap_err()
                .to_string()
                .contains("tree digest mismatch")
        );
        assert_eq!(crate::bundle_transaction::tree_digest(&live).unwrap(), old);
        assert!(leftovers(&app.join(".ryeos/bundles")).is_empty());
    }

    #[test]
    fn install_exact_file_replaces_a_live_registration_from_the_transaction_root() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path();
        let tx = hash('a');
        let live = live_registration(app, "knowledge");
        write_file(&live, b"registration: old\n");
        let staging = transaction_entry(app, &tx, "new/registrations/knowledge.yaml");
        let new = write_file(&staging, b"registration: new\n");
        assert_ne!(live.parent(), staging.parent());

        install_exact_file(&staging, &live, &new).unwrap();
        assert_eq!(std::fs::read(&live).unwrap(), b"registration: new\n");
        assert!(staging.is_file());
        assert!(leftovers(&app.join(".ryeos/node/bundles")).is_empty());
        install_exact_file(&staging, &live, &new).unwrap();

        let added = live_registration(app, "fresh");
        install_exact_file(&staging, &added, &new).unwrap();
        assert_eq!(std::fs::read(&added).unwrap(), b"registration: new\n");
    }

    #[test]
    fn install_exact_file_refuses_a_registration_that_disagrees_with_the_journal() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path();
        let tx = hash('a');
        let live = live_registration(app, "knowledge");
        write_file(&live, b"registration: old\n");
        let staging = transaction_entry(app, &tx, "new/registrations/knowledge.yaml");
        write_file(&staging, b"registration: tampered\n");

        assert!(install_exact_file(&staging, &live, &hash('7')).is_err());
        assert_eq!(std::fs::read(&live).unwrap(), b"registration: old\n");
    }

    #[test]
    fn staging_refuses_a_transaction_entry_it_did_not_write() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path();
        let tx = hash('a');
        let source = app.join(".ryeos/transactions/bundle-set-prepared/x/knowledge.tree");
        let expected = write_tree(&source, "new");
        let target = transaction_entry(app, &tx, "new/trees/knowledge");
        write_tree(&target, "foreign");

        let error = stage_exact_tree(&source, &target, &expected, &tx).unwrap_err();
        let refusal = error
            .downcast_ref::<BundleSetPublicationRefusal>()
            .expect("typed publication refusal");
        assert_eq!(refusal.code(), "bundle_set_staged_entry_conflict");
        assert!(
            error
                .to_string()
                .starts_with("bundle_set_staged_entry_conflict:")
        );
        assert_ne!(
            crate::bundle_transaction::tree_digest(&target).unwrap(),
            expected
        );

        let registration_source = app.join(".ryeos/transactions/bundle-set-prepared/x/k.yaml");
        let registration = write_file(&registration_source, b"registration: new\n");
        let registration_target = transaction_entry(app, &tx, "new/registrations/k.yaml");
        write_file(&registration_target, b"registration: foreign\n");
        let error = stage_exact_file(&registration_source, &registration_target, &registration)
            .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<BundleSetPublicationRefusal>()
                .expect("typed publication refusal")
                .code(),
            "bundle_set_staged_entry_conflict"
        );
    }

    /// One stopped-node update in the real layout: replace `knowledge`, add
    /// `fresh`, remove `retired`.
    struct StoppedSet {
        root: tempfile::TempDir,
        request: StoppedBundleSetApplyRequest,
        old: BTreeMap<&'static str, (String, String)>,
        new: BTreeMap<&'static str, (String, String)>,
        sources: Vec<PathBuf>,
    }

    const OLD_COMPLETION: &[u8] = b"old signed completion";
    const NEW_COMPLETION: &[u8] = b"new signed completion";

    fn stopped_set() -> StoppedSet {
        let root = tempfile::tempdir().unwrap();
        let app = root.path();
        let tx = hash('a');
        let mut old = BTreeMap::new();
        let mut new = BTreeMap::new();
        for name in ["knowledge", "retired"] {
            let tree = write_tree(&live_tree(app, name), &format!("{name} old"));
            let registration = write_file(
                &live_registration(app, name),
                format!("bundle: {name}\ngeneration: old\n").as_bytes(),
            );
            old.insert(name, (tree, registration));
        }
        let prepared = prepared_sources_root(app, &tx);
        let mut sources = Vec::new();
        for name in ["fresh", "knowledge"] {
            let tree_source = prepared.join(format!("{name}.tree"));
            let registration_source = prepared.join(format!("{name}.yaml"));
            let tree = write_tree(&tree_source, &format!("{name} new"));
            let registration = write_file(
                &registration_source,
                format!("bundle: {name}\ngeneration: new\n").as_bytes(),
            );
            new.insert(name, (tree, registration));
            sources.push(tree_source);
            sources.push(registration_source);
        }
        write_file(&init_completion_path(app), OLD_COMPLETION);
        let selection = ActiveBundleSelection {
            schema: ActiveBundleSelection::SCHEMA,
            selection_hash: hash('c'),
            installed_set_digest: hash('2'),
            catalog_high_water: high_water(5, '8'),
        };
        write_active(app, &serde_json::to_value(selection).unwrap());

        let prepared_action = |name: &str,
                               kind: BundleSetActionKind,
                               old_entry: Option<&(String, String)>| {
            let new_entry = new.get(name);
            PreparedBundleSetAction {
                bundle_name: name.to_owned(),
                kind,
                old_tree_digest: old_entry.map(|(tree, _)| tree.clone()),
                new_tree_digest: new_entry.map(|(tree, _)| tree.clone()),
                old_registration_digest: old_entry.map(|(_, reg)| reg.clone()),
                new_registration_digest: new_entry.map(|(_, reg)| reg.clone()),
                new_tree_source: new_entry.map(|_| prepared.join(format!("{name}.tree"))),
                new_registration_source: new_entry.map(|_| prepared.join(format!("{name}.yaml"))),
            }
        };
        let actions = vec![
            prepared_action(
                "knowledge",
                BundleSetActionKind::Replace,
                old.get("knowledge"),
            ),
            prepared_action("fresh", BundleSetActionKind::Add, None),
            prepared_action("retired", BundleSetActionKind::Remove, old.get("retired")),
        ];
        let request = StoppedBundleSetApplyRequest {
            transaction_id: tx,
            selection_hash: hash('b'),
            expected_active_selection: Some(hash('c')),
            old_completion_hash: format!("{:x}", Sha256::digest(OLD_COMPLETION)),
            old_completion_bytes: OLD_COMPLETION.to_vec(),
            new_completion_hash: format!("{:x}", Sha256::digest(NEW_COMPLETION)),
            new_completion_bytes: NEW_COMPLETION.to_vec(),
            old_installed_set_digest: hash('2'),
            new_installed_set_digest: hash('3'),
            old_catalog_high_water: high_water(5, '8'),
            new_catalog_high_water: high_water(6, '9'),
            catalog_rollback: None,
            actions,
        };
        StoppedSet {
            root,
            request,
            old,
            new,
            sources,
        }
    }

    /// Stopped-node authority for tests: real selection staging and commit,
    /// with an injected failure standing in for a crash at one hook.
    struct TestAuthority {
        store: ActiveBundleSelectionStore,
        fail_at: Option<&'static str>,
    }

    impl TestAuthority {
        fn step(&self, name: &str) -> anyhow::Result<()> {
            if self.fail_at == Some(name) {
                bail!("injected crash at {name}");
            }
            Ok(())
        }
    }

    impl StoppedBundleSetApplyAuthority for TestAuthority {
        fn admit_complete_set(&self, _journal: &BundleSetJournal) -> anyhow::Result<()> {
            self.step("admit")
        }

        fn stage_active_selection(&self, journal: &BundleSetJournal) -> anyhow::Result<()> {
            self.step("stage")?;
            self.store.stage(journal)
        }

        fn publish_completion(&self, app_root: &Path, bytes: &[u8]) -> anyhow::Result<()> {
            PlainPublisher.publish_completion(app_root, bytes)
        }

        fn verify_new_completion(
            &self,
            _app_root: &Path,
            _journal: &BundleSetJournal,
        ) -> anyhow::Result<()> {
            self.step("verify")
        }

        fn commit_active_selection(&self, journal: &BundleSetJournal) -> anyhow::Result<()> {
            self.step("commit")?;
            self.store.commit_new(journal)
        }
    }

    fn apply(set: &StoppedSet, lock: &BundleRegistryMutationLock, fail_at: Option<&'static str>) {
        let app = set.root.path();
        let result = apply_stopped_bundle_set(
            app,
            lock,
            set.request.clone(),
            &TestAuthority {
                store: ActiveBundleSelectionStore::new(app),
                fail_at,
            },
        );
        match fail_at {
            None => result.unwrap(),
            Some(name) => assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains(&format!("injected crash at {name}"))
            ),
        }
    }

    fn assert_installed(set: &StoppedSet, generation: &BTreeMap<&'static str, (String, String)>) {
        let app = set.root.path();
        for name in ["fresh", "knowledge", "retired"] {
            match generation.get(name) {
                Some((tree, registration)) => {
                    assert_eq!(
                        &crate::bundle_transaction::tree_digest(&live_tree(app, name)).unwrap(),
                        tree,
                        "{name} tree"
                    );
                    assert_eq!(
                        &file_digest(&live_registration(app, name)).unwrap(),
                        registration,
                        "{name} registration"
                    );
                }
                None => {
                    assert!(!live_tree(app, name).exists(), "{name} tree is absent");
                    assert!(
                        !live_registration(app, name).exists(),
                        "{name} registration is absent"
                    );
                }
            }
        }
        for directory in [".ryeos/bundles", ".ryeos/node/bundles", ".ryeos/node"] {
            assert!(
                leftovers(&app.join(directory)).is_empty(),
                "{directory} holds publication leftovers"
            );
        }
    }

    fn assert_old_generation(set: &StoppedSet) {
        let app = set.root.path();
        assert_installed(set, &set.old);
        let active = ActiveBundleSelectionStore::new(app)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(active.selection_hash, hash('c'));
        assert_eq!(active.catalog_high_water, high_water(5, '8'));
        assert_eq!(
            std::fs::read(init_completion_path(app)).unwrap(),
            OLD_COMPLETION
        );
    }

    fn assert_new_generation(set: &StoppedSet) {
        let app = set.root.path();
        assert_installed(set, &set.new);
        let active = ActiveBundleSelectionStore::new(app)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(active.selection_hash, hash('b'));
        assert_eq!(active.installed_set_digest, hash('3'));
        assert_eq!(active.catalog_high_water, high_water(6, '9'));
        assert_eq!(
            std::fs::read(init_completion_path(app)).unwrap(),
            NEW_COMPLETION
        );
    }

    fn assert_transaction_consumed(set: &StoppedSet) {
        let app = set.root.path();
        assert_eq!(load_journal(app).unwrap(), None);
        assert!(!transaction_entry(app, &set.request.transaction_id, "").exists());
        assert!(
            !prepared_sources_root(app, &set.request.transaction_id).exists(),
            "the emptied prepared sources directory is removed with the transaction"
        );
    }

    #[test]
    fn stopped_apply_publishes_every_entry_across_directories() {
        let set = stopped_set();
        let lock = BundleRegistryMutationLock::acquire(set.root.path()).unwrap();
        assert_old_generation(&set);

        apply(&set, &lock, None);
        assert_new_generation(&set);
        assert_transaction_consumed(&set);
        for source in &set.sources {
            assert!(!source.exists(), "prepared source {source:?} is consumed");
        }
    }

    #[test]
    fn startup_recovery_converges_from_every_crash_point() {
        // (failing hook, extra phases a crash after it could have finished
        // by hand, expected decision)
        let cases: [(&str, usize, RecoveryDecision); 6] = [
            ("admit", 0, RecoveryDecision::RestoreExactOld),
            ("admit", 1, RecoveryDecision::RestoreExactOld),
            ("admit", 2, RecoveryDecision::RestoreExactOld),
            ("stage", 0, RecoveryDecision::RestoreExactOld),
            ("verify", 0, RecoveryDecision::CompleteExactNew),
            ("commit", 0, RecoveryDecision::CompleteExactNew),
        ];
        for (fail_at, extra_phases, decision) in cases {
            let set = stopped_set();
            let app = set.root.path();
            let tx = set.request.transaction_id.clone();
            let lock = BundleRegistryMutationLock::acquire(app).unwrap();
            apply(&set, &lock, Some(fail_at));
            let journal = load_journal(app)
                .unwrap()
                .expect("journal survives a crash");
            if extra_phases >= 1 {
                activate_trees(app, &journal).unwrap();
            }
            if extra_phases >= 2 {
                commit_registrations(app, &journal).unwrap();
            }
            // A crash inside a publication leaves its sibling behind.
            for name in ["fresh", "knowledge"] {
                write_tree(
                    &publication_sibling(&live_tree(app, name), &tx).unwrap(),
                    "interrupted",
                );
            }

            let recovered = recover_for_bootstrap(
                app,
                &lock,
                &BootstrapBundleSetRecoveryExecutor::new(app, &PlainPublisher),
            )
            .unwrap();
            assert_eq!(
                recovered,
                Some(decision),
                "crash at {fail_at}+{extra_phases}"
            );
            match decision {
                RecoveryDecision::RestoreExactOld => {
                    assert_old_generation(&set);
                    assert_transaction_consumed(&set);
                }
                RecoveryDecision::CompleteExactNew => {
                    assert_new_generation(&set);
                    // Startup consumes the journal only after verifying the
                    // new completion.
                    assert!(load_journal(app).unwrap().is_some());
                    consume_journal(app).unwrap();
                    assert_transaction_consumed(&set);
                }
                RecoveryDecision::RefuseOperatorRepair => unreachable!(),
            }
        }
    }

    #[test]
    fn an_update_settles_its_own_interrupted_journal_on_either_side_of_the_completion_write() {
        // Killed after the completion was written: the new set is completed
        // and the journal is left for the start to consume once the new
        // completion verifies.
        let set = stopped_set();
        let app = set.root.path();
        {
            let lock = BundleRegistryMutationLock::acquire(app).unwrap();
            apply(&set, &lock, Some("verify"));
        }
        assert_eq!(
            recover_own_transaction(app, &set.request.new_completion_hash, &PlainPublisher)
                .unwrap(),
            OwnRecovery::CompletedNew
        );
        assert_new_generation(&set);
        assert!(load_journal(app).unwrap().is_some());
        consume_journal(app).unwrap();
        assert_transaction_consumed(&set);

        // Killed before the completion write and before the sources were
        // copied in: the old set is back, the journal is closed, and the
        // prepared sources are still there for the update to apply again.
        let set = stopped_set();
        let app = set.root.path();
        let (journal, _sources) = prepare_journal_layout(app, set.request.clone()).unwrap();
        store_journal(app, &journal).unwrap();
        assert_eq!(
            recover_own_transaction(app, &set.request.new_completion_hash, &PlainPublisher)
                .unwrap(),
            OwnRecovery::RestoredOld
        );
        assert_old_generation(&set);
        assert!(load_journal(app).unwrap().is_none());
        assert!(set.sources.iter().all(|source| source.exists()));
        // The same sources then apply the update in the same start.
        {
            let lock = BundleRegistryMutationLock::acquire(app).unwrap();
            apply(&set, &lock, None);
        }
        assert_new_generation(&set);
        assert_transaction_consumed(&set);

        // Killed after the sources were copied in: they are kept, so the same
        // record applies again from them.
        let set = stopped_set();
        let app = set.root.path();
        {
            let lock = BundleRegistryMutationLock::acquire(app).unwrap();
            apply(&set, &lock, Some("stage"));
        }
        assert_eq!(
            recover_own_transaction(app, &set.request.new_completion_hash, &PlainPublisher)
                .unwrap(),
            OwnRecovery::RestoredOld
        );
        assert_old_generation(&set);
        assert!(load_journal(app).unwrap().is_none());
        assert!(set.sources.iter().all(|source| source.exists()));
        {
            let lock = BundleRegistryMutationLock::acquire(app).unwrap();
            apply(&set, &lock, None);
        }
        assert_new_generation(&set);
        assert_transaction_consumed(&set);

        // Another transaction's journal is never touched, and with none
        // open there is nothing to do.
        let set = stopped_set();
        let app = set.root.path();
        assert_eq!(
            recover_own_transaction(app, &set.request.new_completion_hash, &PlainPublisher)
                .unwrap(),
            OwnRecovery::NothingOfThisTransaction
        );
        {
            let lock = BundleRegistryMutationLock::acquire(app).unwrap();
            apply(&set, &lock, Some("stage"));
        }
        assert_eq!(
            recover_own_transaction(app, &"0".repeat(64), &PlainPublisher).unwrap(),
            OwnRecovery::NothingOfThisTransaction
        );
        assert!(load_journal(app).unwrap().is_some());
    }

    #[test]
    fn recovery_before_materialisation_removes_the_unconsumed_prepared_sources() {
        // A crash right after the journal is first stored: nothing is copied
        // into the transaction root and every prepared source is still there.
        let set = stopped_set();
        let app = set.root.path();
        let lock = BundleRegistryMutationLock::acquire(app).unwrap();
        let (journal, _sources) = prepare_journal_layout(app, set.request.clone()).unwrap();
        store_journal(app, &journal).unwrap();
        assert!(set.sources.iter().all(|source| source.exists()));

        let recovered = recover_for_bootstrap(
            app,
            &lock,
            &BootstrapBundleSetRecoveryExecutor::new(app, &PlainPublisher),
        )
        .unwrap();
        assert_eq!(recovered, Some(RecoveryDecision::RestoreExactOld));
        assert_old_generation(&set);
        assert_transaction_consumed(&set);
    }

    #[test]
    fn an_interrupted_consume_is_repeated_from_the_surviving_journal() {
        // A crash after the prepared sources directory is removed but before
        // the journal is: the next consume finds the journal and finishes.
        let set = stopped_set();
        let app = set.root.path();
        let lock = BundleRegistryMutationLock::acquire(app).unwrap();
        apply(&set, &lock, Some("commit"));
        let journal = load_journal(app)
            .unwrap()
            .expect("journal survives a crash");
        assert!(prepared_sources_root(app, &journal.transaction_id).is_dir());
        std::fs::remove_dir_all(prepared_sources_root(app, &journal.transaction_id)).unwrap();

        let recovered = recover_for_bootstrap(
            app,
            &lock,
            &BootstrapBundleSetRecoveryExecutor::new(app, &PlainPublisher),
        )
        .unwrap();
        assert_eq!(recovered, Some(RecoveryDecision::CompleteExactNew));
        consume_journal(app).unwrap();
        assert_new_generation(&set);
        assert_transaction_consumed(&set);
    }

    #[test]
    fn recovery_paths_reject_parent_traversal() {
        let mut value = journal(BundleSetPhase::Prepared);
        value.actions[0].old_tree_backup_path = Some("../outside".into());
        assert!(
            value
                .validate()
                .unwrap_err()
                .to_string()
                .contains("relative path")
        );
    }
}
