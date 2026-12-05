//! A node's credentials as one signed backup: create, parse and verify.
//!
//! A backup is a tar holding a node-signed `MANIFEST.json` and the files
//! themselves under `files/<path below the app root's state dir>`. It carries
//! the credential set and nothing else: the grant directory and its siblings
//! (revocation tombstones, delegations and their revocations, the grant-use
//! ledger), the offline-operation ledger, the trust tree (signer records and events, key links, principal
//! records, pins and unpin tombstones), the sealed vault store, and the four
//! key homes.
//!
//! Private key material never appears in plaintext. Every file in a key home
//! except the two public documents is sealed to an operator-held recovery
//! key, a recipient the node never holds; the vault store is carried as it
//! is, already sealed to the vault key, which is itself sealed. A key the
//! node does not hold (an operator key kept off the node) is recorded as
//! absent, never invented.
//!
//! Only files written by rename are carried: names starting with `.` are the
//! temporaries of an atomic write and are skipped, so a backup never holds a
//! torn file. Links and special files are refused.
//!
//! Verifying needs only the backup and, to name the node, a pinned
//! fingerprint. It proves the manifest's signature under the node key the
//! backup's public identity names, every file against its manifest entry,
//! and every node-signed record in the set (grant-directory records, signer
//! records cross-checked against the event chain, principal pins) under that
//! key. With the recovery key it also opens every sealed file in memory and
//! proves the sealed node key is the pinned node and the sealed vault key
//! opens the vault store; no opened key is written anywhere.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::Read as _;
use std::path::{Component, Path};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use lillux::crypto::{DecodePrivateKey as _, Signature, Signer as _, VerifyingKey};
use lillux::vault::{SealedEnvelope, VaultPublicKey, VaultSecretKey};
use ryeos_node_runtime::identity::{NodeIdentity, PublicIdentityDoc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Format of the backup manifest.
pub const BACKUP_SCHEMA: u32 = 1;
/// The kind a backup's manifest names.
pub const BACKUP_KIND: &str = "ryeos/node-credential-backup/v1";
/// The kind a revocation export's manifest names.
pub const REVOCATION_EXPORT_KIND: &str = "ryeos/node-revocation-export/v1";
const MANIFEST_ENTRY: &str = "MANIFEST.json";
const FILES_PREFIX: &str = "files";
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
/// Largest single file a backup carries.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Largest backup a reader accepts.
pub const MAX_BACKUP_BYTES: u64 = 256 * 1024 * 1024;
const TREE_BUDGET: lillux::DirectoryTraversalBudget =
    lillux::DirectoryTraversalBudget::new(200_000, 16);

/// The directories, below the state dir, whose files are node-signed
/// grant-directory records.
const GRANT_TREES: &[&str] = &[
    "node/auth/authorized_keys",
    "node/auth/revoked",
    "node/auth/delegations",
    "node/auth/delegation_revocations",
    "node/auth/grant-uses",
];
/// What a revocation export carries, in the order it is read: signer records
/// before the event chain (a record is written after its event, so every
/// record read names an event the later chain read holds), then every
/// directory that only ever grows: grant tombstones, delegation revocations,
/// spent grant uses, principal unpin tombstones and key-link revocations.
const REVOCATION_TREES: &[&str] = &[
    "node/trust/signers",
    "node/trust/events",
    "node/auth/revoked",
    "node/auth/delegation_revocations",
    "node/auth/grant-uses",
    "node/trust/principals/revoked",
    "node/trust/links/revoked",
];
/// The offline-operation ledger: its receipts are node-signed and chained, and
/// requests are signed against its head, so a restore that started it empty
/// would let a request applied before the backup apply again. Carried whole
/// and judged by the node's ledger reader when restored.
const OFFLINE_LEDGER_TREE: &str = "state/offline-operations/ledger";
/// The trust tree, carried whole.
const TRUST_TREE: &str = ryeos_engine::trust::NODE_TRUST_DIR;
/// Key homes: every file below them is sealed except [`PUBLIC_KEY_FILES`].
const KEY_HOMES: &[&str] = &[
    "node/identity",
    "node/vault",
    "node/operator",
    "node/authoring",
];
/// The public documents in the key homes, carried in plaintext so a backup
/// verifies without the recovery key.
const PUBLIC_IDENTITY: &str = "node/identity/public-identity.json";
const PUBLIC_KEY_FILES: &[&str] = &[PUBLIC_IDENTITY, "node/vault/public_key.pem"];
/// The vault store, already sealed to the vault key.
const VAULT_STORE: &str = "state/secrets/store.enc";
/// The private keys a node may hold, by name.
pub const PRIVATE_KEYS: &[(&str, &str)] = &[
    ("node", "node/identity/private_key.pem"),
    ("vault", "node/vault/private_key.pem"),
    ("operator", "node/operator/signing/private_key.pem"),
    ("authoring", "node/authoring/signing/private_key.pem"),
];

/// How a file is carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileForm {
    Plain,
    /// The bytes are a JSON [`SealedEnvelope`] to the recovery recipient.
    Sealed,
}

/// One file of the backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupFile {
    /// Path below the app root's state dir, `/`-separated.
    pub path: String,
    /// Sha256 of the bytes carried (for a sealed file, of the envelope).
    pub sha256: String,
    pub size: u64,
    pub form: FileForm,
}

/// The node-signed description of a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupManifest {
    pub schema: u32,
    pub kind: String,
    /// `fp:<fingerprint>` of the node that made and signed the backup.
    pub source_node: String,
    pub created_at: String,
    /// The recovery key's public half every sealed file is sealed to.
    pub recovery_recipient: String,
    pub files: Vec<BackupFile>,
    /// Names from [`PRIVATE_KEYS`] the node did not hold.
    pub absent_keys: Vec<String>,
    /// Base64 ed25519 signature over the canonical JSON of every other field.
    pub signature: String,
}

impl BackupManifest {
    fn unsigned(&self) -> Value {
        json!({
            "schema": self.schema,
            "kind": self.kind,
            "source_node": self.source_node,
            "created_at": self.created_at,
            "recovery_recipient": self.recovery_recipient,
            "files": self.files,
            "absent_keys": self.absent_keys,
        })
    }

    fn payload(&self) -> Result<Vec<u8>> {
        Ok(lillux::canonical_json(&self.unsigned())?.into_bytes())
    }

    fn verify(&self, key: &VerifyingKey) -> Result<()> {
        ensure!(
            self.schema == BACKUP_SCHEMA
                && (self.kind == BACKUP_KIND || self.kind == REVOCATION_EXPORT_KIND),
            "credential_backup_schema: `{}` schema {} is neither `{BACKUP_KIND}` nor `{REVOCATION_EXPORT_KIND}` schema {BACKUP_SCHEMA}",
            self.kind,
            self.schema
        );
        let expected = format!("fp:{}", lillux::sha256_hex(key.as_bytes()));
        ensure!(
            self.source_node == expected,
            "credential_backup_signature: backup names `{}`, but its public identity is `{expected}`",
            self.source_node
        );
        let key = crate::keys::from_trusted(key)?;
        let signature = crate::keys::signature(
            &base64::engine::general_purpose::STANDARD
                .decode(&self.signature)
                .context("credential_backup_signature: signature is not base64")?,
            "credential_backup_signature: signature is malformed",
        )?;
        crate::keys::verify(
            &key,
            &self.payload()?,
            &signature,
            "credential_backup_signature: manifest signature does not verify",
        )
    }

    fn file(&self, path: &str) -> Option<&BackupFile> {
        self.files.iter().find(|file| file.path == path)
    }
}

/// What a created backup holds.
#[derive(Debug, Clone, Serialize)]
pub struct BackupSummary {
    pub source_node: String,
    pub created_at: String,
    pub plain_files: usize,
    pub sealed_files: usize,
    pub absent_keys: Vec<String>,
    pub backup_sha256: String,
}

fn validated_relative_path(path: &str) -> Result<()> {
    ensure!(!path.is_empty() && !path.contains('\0'), "empty file path");
    ensure!(
        Path::new(path)
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
            && !path.contains('\\')
            && path
                .split('/')
                .all(|segment| !segment.is_empty() && segment != "." && segment != ".."),
        "file path `{path}` is not a plain relative path"
    );
    Ok(())
}

fn is_sealed_path(path: &str) -> bool {
    !PUBLIC_KEY_FILES.contains(&path)
        && KEY_HOMES.iter().any(|home| {
            path.strip_prefix(home)
                .is_some_and(|rest| rest.starts_with('/'))
        })
}

/// Read every rename-written regular file below `directory` into `out`, keyed
/// by `prefix/<relative path>`. Dot-named entries are skipped; anything that
/// is not a regular file or directory refuses.
fn read_tree(
    directory: &lillux::PinnedDirectory,
    prefix: &str,
    depth: usize,
    remaining: &mut usize,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    ensure!(
        depth <= TREE_BUDGET.max_depth,
        "{prefix} nests too deeply for a credential backup"
    );
    // A live export reads while revocations are written: a rename temporary
    // that is renamed into place between listing and inspection is gone, not
    // an error (temporaries are skipped below either way).
    let mut entries = directory.entries_no_follow_present()?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    for entry in entries {
        let name = entry
            .name
            .to_str()
            .with_context(|| format!("an entry of {prefix} is not UTF-8"))?;
        if name.starts_with('.') {
            continue;
        }
        *remaining = remaining
            .checked_sub(1)
            .context("the credential set holds more entries than a backup carries")?;
        let relative = format!("{prefix}/{name}");
        match entry.entry_type {
            lillux::PinnedEntryType::Regular => {
                let file = directory
                    .open_regular(&entry.name, false)?
                    .with_context(|| format!("{relative} vanished while it was read"))?;
                let bytes = lillux::read_open_regular_file_bounded(file, MAX_FILE_BYTES)
                    .with_context(|| format!("read {relative}"))?;
                out.insert(relative, bytes);
            }
            lillux::PinnedEntryType::Directory => {
                let child = directory
                    .open_child_directory(&entry.name)?
                    .with_context(|| format!("{relative} vanished while it was read"))?;
                read_tree(&child, &relative, depth + 1, remaining, out)?;
            }
            other => bail!(
                "{relative} is a {other:?}; a credential backup carries only regular files and directories"
            ),
        }
    }
    Ok(())
}

/// Read the credential set of the node at `app_root`, keyed by path below
/// its state dir.
/// The node's credential set as a backup reads it, by path below the state
/// dir: the grant trees, the trust tree, the offline-operation ledger, the key
/// homes and the vault store. A restore reads its target with it.
pub fn read_credential_set(app_root: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let state_dir = app_root.join(ryeos_engine::AI_DIR);
    let mut files = BTreeMap::new();
    let mut remaining = TREE_BUDGET.max_entries;
    for tree in GRANT_TREES
        .iter()
        .chain([&TRUST_TREE, &OFFLINE_LEDGER_TREE])
        .chain(KEY_HOMES)
    {
        if let Some(directory) = lillux::PinnedDirectory::open(&state_dir.join(tree))? {
            read_tree(&directory, tree, 0, &mut remaining, &mut files)?;
        }
    }
    let store_path = state_dir.join(VAULT_STORE);
    let store_parent = store_path.parent().context("vault store has no parent")?;
    if let Some(directory) = lillux::PinnedDirectory::open(store_parent)?
        && let Some(file) = directory.open_regular(OsStr::new("store.enc"), false)?
    {
        let bytes = lillux::read_open_regular_file_bounded(file, MAX_FILE_BYTES)
            .with_context(|| format!("read {VAULT_STORE}"))?;
        files.insert(VAULT_STORE.to_owned(), bytes);
    }
    Ok(files)
}

/// True when `bytes` look like private key material: a PEM private key or an
/// encoded vault secret key. A plain file that does refuses the backup.
fn holds_private_key_text(bytes: &[u8]) -> bool {
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
    contains(b"PRIVATE KEY") || contains(b"x25519-secret:")
}

/// Build the signed backup of the node at `app_root`. The caller holds the
/// node's state lock, so no writer runs while the set is read.
pub fn create_backup(
    app_root: &Path,
    node: &NodeIdentity,
    recipient: &VaultPublicKey,
) -> Result<(Vec<u8>, BackupSummary)> {
    let set = read_credential_set(app_root)?;
    ensure!(
        set.contains_key(PUBLIC_IDENTITY),
        "credential_backup_no_identity: the node has no public identity at {PUBLIC_IDENTITY}"
    );
    let absent_keys = PRIVATE_KEYS
        .iter()
        .filter(|(_, path)| !set.contains_key(*path))
        .map(|(name, _)| (*name).to_owned())
        .collect::<Vec<_>>();
    ensure!(
        !absent_keys.iter().any(|name| name == "node"),
        "credential_backup_no_identity: the node signing key is absent"
    );
    let mut carried = BTreeMap::new();
    let mut entries = Vec::with_capacity(set.len());
    for (path, bytes) in set {
        let bytes = zeroize::Zeroizing::new(bytes);
        let (form, carried_bytes) = if is_sealed_path(&path) {
            let envelope = lillux::vault::seal(recipient, &bytes)
                .with_context(|| format!("seal {path} to the recovery key"))?;
            (FileForm::Sealed, serde_json::to_vec(&envelope)?)
        } else {
            ensure!(
                !holds_private_key_text(&bytes),
                "credential_backup_plain_private_key: {path} holds private key text outside a key home"
            );
            (FileForm::Plain, bytes.to_vec())
        };
        entries.push(BackupFile {
            path: path.clone(),
            sha256: lillux::sha256_hex(&carried_bytes),
            size: carried_bytes.len() as u64,
            form,
        });
        carried.insert(path, carried_bytes);
    }
    let manifest = BackupManifest {
        schema: BACKUP_SCHEMA,
        kind: BACKUP_KIND.to_owned(),
        source_node: node.principal_id(),
        created_at: lillux::time::iso8601_now(),
        recovery_recipient: lillux::vault::encode_public_key(recipient),
        files: entries,
        absent_keys,
        signature: String::new(),
    };
    sign_and_pack(node, manifest, &carried)
}

/// Sign `manifest` with the node key and pack it with the files it lists.
fn sign_and_pack(
    node: &NodeIdentity,
    mut manifest: BackupManifest,
    carried: &BTreeMap<String, Vec<u8>>,
) -> Result<(Vec<u8>, BackupSummary)> {
    let signature: Signature = node.signing_key().sign(&manifest.payload()?);
    manifest.signature = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());

    let mut builder = tar::Builder::new(Vec::new());
    append_entry(
        &mut builder,
        MANIFEST_ENTRY,
        &serde_json::to_vec_pretty(&manifest)?,
    )?;
    for (path, bytes) in carried {
        append_entry(&mut builder, &format!("{FILES_PREFIX}/{path}"), bytes)?;
    }
    let backup = builder.into_inner()?;
    let summary = BackupSummary {
        source_node: manifest.source_node.clone(),
        created_at: manifest.created_at.clone(),
        plain_files: manifest
            .files
            .iter()
            .filter(|file| file.form == FileForm::Plain)
            .count(),
        sealed_files: manifest
            .files
            .iter()
            .filter(|file| file.form == FileForm::Sealed)
            .count(),
        absent_keys: manifest.absent_keys.clone(),
        backup_sha256: lillux::sha256_hex(&backup),
    };
    Ok((backup, summary))
}

/// Build the signed revocation export of the node at `app_root`. It reads
/// only rename-written files and needs no lock, so it runs on a live node.
/// Before it is returned it is verified as a whole under the node key, laid
/// out in the empty directory `staging`; a set that does not verify (the
/// signer records and chain read across a concurrent write that broke the
/// read order) refuses rather than export a torn chain.
pub fn create_revocation_export(
    app_root: &Path,
    node: &NodeIdentity,
    staging: &Path,
) -> Result<(Vec<u8>, BackupSummary)> {
    let state_dir = app_root.join(ryeos_engine::AI_DIR);
    let mut carried = BTreeMap::new();
    let mut remaining = TREE_BUDGET.max_entries;
    for tree in REVOCATION_TREES {
        if let Some(directory) = lillux::PinnedDirectory::open(&state_dir.join(tree))? {
            read_tree(&directory, tree, 0, &mut remaining, &mut carried)?;
        }
    }
    let identity = lillux::read_regular_file_bounded_no_follow(
        &state_dir.join(PUBLIC_IDENTITY),
        MAX_FILE_BYTES,
    )
    .context("credential_backup_no_identity: read the node's public identity")?;
    carried.insert(PUBLIC_IDENTITY.to_owned(), identity);
    for (path, bytes) in &carried {
        ensure!(
            !holds_private_key_text(bytes),
            "credential_backup_plain_private_key: {path} holds private key text"
        );
    }
    let files = carried
        .iter()
        .map(|(path, bytes)| BackupFile {
            path: path.clone(),
            sha256: lillux::sha256_hex(bytes),
            size: bytes.len() as u64,
            form: FileForm::Plain,
        })
        .collect();
    let manifest = BackupManifest {
        schema: BACKUP_SCHEMA,
        kind: REVOCATION_EXPORT_KIND.to_owned(),
        source_node: node.principal_id(),
        created_at: lillux::time::iso8601_now(),
        recovery_recipient: String::new(),
        files,
        absent_keys: Vec::new(),
        signature: String::new(),
    };
    let (export, summary) = sign_and_pack(node, manifest, &carried)?;
    verify_backup(&export, Some(node.fingerprint()), None, staging)
        .context("credential_export_unverified: the export read across a concurrent change and did not verify; run it again")?;
    Ok((export, summary))
}

fn append_entry(builder: &mut tar::Builder<Vec<u8>>, path: &str, bytes: &[u8]) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o600);
    header.set_mtime(0);
    header.set_entry_type(tar::EntryType::Regular);
    builder
        .append_data(&mut header, path, bytes)
        .with_context(|| format!("append {path} to the backup"))
}

/// A backup's manifest and the bytes of every file it lists.
#[derive(Debug)]
pub struct ParsedBackup {
    pub manifest: BackupManifest,
    pub files: BTreeMap<String, Vec<u8>>,
}

impl ParsedBackup {
    /// Prove the manifest is signed by `key`, the key of its `source_node`.
    pub fn verify_signed_by(&self, key: &VerifyingKey) -> Result<()> {
        self.manifest.verify(key)
    }
}

/// Parse a backup and prove it matches its manifest exactly: every listed
/// file present with the listed size and sha256, each in the form its path
/// requires, and nothing else. The signature is judged by [`verify_backup`].
pub fn parse_backup(bytes: &[u8]) -> Result<ParsedBackup> {
    ensure!(
        bytes.len() as u64 <= MAX_BACKUP_BYTES,
        "credential_backup_malformed: backup exceeds {MAX_BACKUP_BYTES} bytes"
    );
    let mut archive = tar::Archive::new(bytes);
    let mut manifest: Option<BackupManifest> = None;
    let mut found: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for entry in archive.entries().context("read the backup")? {
        let mut entry = entry.context("read a backup entry")?;
        ensure!(
            entry.header().entry_type() == tar::EntryType::Regular,
            "credential_backup_malformed: backup holds an entry that is not a regular file"
        );
        let path = entry
            .path()
            .context("backup entry path")?
            .to_str()
            .context("backup entry path is not UTF-8")?
            .to_owned();
        let size = entry.header().size()?;
        ensure!(
            size <= MAX_FILE_BYTES.max(MAX_MANIFEST_BYTES),
            "credential_backup_malformed: backup entry `{path}` is too large"
        );
        let mut body = Vec::with_capacity(size as usize);
        entry.read_to_end(&mut body)?;
        if path == MANIFEST_ENTRY {
            ensure!(
                manifest.is_none(),
                "credential_backup_malformed: two manifests"
            );
            manifest = Some(
                serde_json::from_slice(&body)
                    .context("credential_backup_malformed: parse the manifest")?,
            );
            continue;
        }
        let relative = path
            .strip_prefix(&format!("{FILES_PREFIX}/"))
            .with_context(|| {
                format!("credential_backup_malformed: entry `{path}` is outside `{FILES_PREFIX}/`")
            })?;
        validated_relative_path(relative)?;
        ensure!(
            found.insert(relative.to_owned(), body).is_none(),
            "credential_backup_malformed: entry `{path}` appears twice"
        );
    }
    let manifest = manifest.context("credential_backup_malformed: backup has no manifest")?;
    let mut listed = BTreeSet::new();
    for file in &manifest.files {
        validated_relative_path(&file.path)?;
        let body = found.get(&file.path).with_context(|| {
            format!(
                "credential_backup_tampered: backup lacks listed file {}",
                file.path
            )
        })?;
        ensure!(
            body.len() as u64 == file.size && lillux::sha256_hex(body) == file.sha256,
            "credential_backup_tampered: {} does not match its manifest entry",
            file.path
        );
        let required = if is_sealed_path(&file.path) {
            FileForm::Sealed
        } else {
            FileForm::Plain
        };
        ensure!(
            file.form == required,
            "credential_backup_tampered: {} is carried {:?}, but its path requires {:?}",
            file.path,
            file.form,
            required
        );
        ensure!(
            listed.insert(file.path.clone()),
            "credential_backup_malformed: manifest lists {} twice",
            file.path
        );
    }
    ensure!(
        found.len() == listed.len(),
        "credential_backup_tampered: backup holds files its manifest does not list"
    );
    Ok(ParsedBackup {
        manifest,
        files: found,
    })
}

/// What verifying a backup proved.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    /// [`BACKUP_KIND`] or [`REVOCATION_EXPORT_KIND`].
    pub kind: String,
    pub source_node: String,
    pub created_at: String,
    /// False when no fingerprint was pinned: the backup is consistent with
    /// itself, and nothing proved it belongs to the node the caller means.
    pub node_pinned: bool,
    /// True when the recovery key opened every sealed file.
    pub sealed_files_opened: bool,
    pub grant_records: usize,
    pub signer_records: usize,
    pub principal_pins: usize,
    /// The offline-operation ledger's last sequence. This crate cannot read
    /// that ledger, so it is `None` here; the node's verifier
    /// (`ryeos_node::credential_backup::verify`) judges the ledger and fills it.
    pub ledger_last_sequence: Option<u64>,
    pub sealed_files: usize,
    pub absent_keys: Vec<String>,
}

fn normalize_fingerprint(pinned: &str) -> &str {
    pinned.strip_prefix("fp:").unwrap_or(pinned)
}

/// Verify a backup. `pinned` is the node fingerprint the caller trusts
/// (`fp:<hex>` or `<hex>`); without it the report says only internal
/// consistency was proved. `recovery` opens the sealed files in memory.
/// `staging` is an empty directory the plain records are laid out in so the
/// node's own loaders judge them; nothing sealed is written there.
pub fn verify_backup(
    bytes: &[u8],
    pinned: Option<&str>,
    recovery: Option<&VaultSecretKey>,
    staging: &Path,
) -> Result<VerifyReport> {
    verify_parsed(parse_backup(bytes)?, pinned, recovery, staging).map(|opened| opened.report)
}

/// A backup verified against a pinned node with its recovery key, and its
/// sealed files opened in memory. Only a restore asks for this.
pub struct OpenedBackup {
    pub report: VerifyReport,
    pub parsed: ParsedBackup,
    /// Every sealed file's plaintext, by path. Never written by verify.
    pub opened: BTreeMap<String, zeroize::Zeroizing<Vec<u8>>>,
}

/// Verify `bytes` as [`verify_backup`] does, pinned and with the recovery
/// key, and keep the opened sealed files for the caller.
pub fn verify_and_open_backup(
    bytes: &[u8],
    pinned: &str,
    recovery: &VaultSecretKey,
    staging: &Path,
) -> Result<OpenedBackup> {
    let parsed = parse_backup(bytes)?;
    ensure!(
        parsed.manifest.kind == BACKUP_KIND,
        "credential_backup_kind_mismatch: a restore takes a credential backup, not a {}",
        parsed.manifest.kind
    );
    verify_parsed(parsed, Some(pinned), Some(recovery), staging)
}

fn verify_parsed(
    parsed: ParsedBackup,
    pinned: Option<&str>,
    recovery: Option<&VaultSecretKey>,
    staging: &Path,
) -> Result<OpenedBackup> {
    let manifest = &parsed.manifest;
    let identity: PublicIdentityDoc = serde_json::from_slice(
        parsed
            .files
            .get(PUBLIC_IDENTITY)
            .context("credential_backup_no_identity: backup carries no public identity")?,
    )
    .context("credential_backup_no_identity: the public identity does not parse")?;
    let (fingerprint, node_key) = identity
        .verified_key()
        .context("credential_backup_no_identity: the public identity does not verify")?;
    manifest.verify(&node_key)?;
    if let Some(pinned) = pinned {
        ensure!(
            normalize_fingerprint(pinned) == fingerprint,
            "credential_backup_pin_mismatch: the backup is of node fp:{fingerprint}, not the pinned {pinned}"
        );
    }

    let staged_root = lay_out_plain_records(&parsed, staging)?;
    let grant_records = verify_grant_records(&parsed, &fingerprint, &node_key)?;
    let signer_records = verify_signer_registry(&staged_root, &node_key)?;
    let principal_pins = ryeos_engine::trust::load_principal_pins(&staged_root, &node_key)
        .map_err(|refusal| {
            anyhow::anyhow!("credential_backup_record_invalid: principal pins: {refusal}")
        })?
        .len();

    let sealed_files = manifest
        .files
        .iter()
        .filter(|file| file.form == FileForm::Sealed)
        .count();
    let mut opened = BTreeMap::new();
    let sealed_files_opened = match recovery {
        None => false,
        Some(_) if manifest.kind == REVOCATION_EXPORT_KIND => bail!(
            "credential_backup_recipient_mismatch: a revocation export carries no sealed files to open"
        ),
        Some(recovery) => {
            opened = open_sealed_files(&parsed, recovery, &fingerprint, &staged_root)?;
            true
        }
    };
    let report = VerifyReport {
        kind: manifest.kind.clone(),
        source_node: manifest.source_node.clone(),
        created_at: manifest.created_at.clone(),
        node_pinned: pinned.is_some(),
        sealed_files_opened,
        grant_records,
        signer_records,
        principal_pins,
        ledger_last_sequence: None,
        sealed_files,
        absent_keys: manifest.absent_keys.clone(),
    };
    Ok(OpenedBackup {
        report,
        parsed,
        opened,
    })
}

/// Write the backup's plain files below `staging/<state dir>/` and return
/// `staging` as an app root.
fn lay_out_plain_records(parsed: &ParsedBackup, staging: &Path) -> Result<std::path::PathBuf> {
    let root = lillux::PinnedDirectory::open(staging)?
        .with_context(|| format!("staging directory {} does not exist", staging.display()))?;
    ensure!(
        root.entries_no_follow()?.is_empty(),
        "staging directory {} is not empty",
        staging.display()
    );
    for file in &parsed.manifest.files {
        if file.form != FileForm::Plain {
            continue;
        }
        let path = staging.join(ryeos_engine::AI_DIR).join(&file.path);
        let parent = path.parent().context("staged record has no parent")?;
        std::fs::create_dir_all(parent)
            .with_context(|| format!("stage the directory of {}", file.path))?;
        std::fs::write(&path, &parsed.files[&file.path])
            .with_context(|| format!("stage {}", file.path))?;
    }
    Ok(staging.to_path_buf())
}

/// Every grant-directory file is a node-signed record.
fn verify_grant_records(
    parsed: &ParsedBackup,
    fingerprint: &str,
    node_key: &VerifyingKey,
) -> Result<usize> {
    let mut count = 0;
    for file in &parsed.manifest.files {
        if !GRANT_TREES.iter().any(|tree| {
            file.path
                .strip_prefix(tree)
                .is_some_and(|rest| rest.starts_with('/'))
        }) {
            continue;
        }
        let raw = std::str::from_utf8(&parsed.files[&file.path]).with_context(|| {
            format!(
                "credential_backup_record_invalid: {} is not UTF-8",
                file.path
            )
        })?;
        ryeos_node_runtime::identity::verify_node_signed_toml_with_key(raw, fingerprint, node_key)
            .with_context(|| {
                format!(
                    "credential_backup_record_invalid: {} is not a record this node signed",
                    file.path
                )
            })?;
        count += 1;
    }
    Ok(count)
}

/// Signer records verify under the node key and each names an event of the
/// verified chain.
fn verify_signer_registry(staged_root: &Path, node_key: &VerifyingKey) -> Result<usize> {
    let signers_dir = ryeos_engine::trust::signers_dir(staged_root);
    if !signers_dir.exists() {
        return Ok(0);
    }
    let records =
        ryeos_engine::trust::load_signer_records(&signers_dir, node_key).map_err(|error| {
            anyhow::anyhow!("credential_backup_record_invalid: signer records: {error}")
        })?;
    let chain = ryeos_engine::trust::load_event_chain(
        &ryeos_engine::trust::events_dir(staged_root),
        node_key,
    )
    .map_err(|error| anyhow::anyhow!("credential_backup_record_invalid: signer events: {error}"))?;
    ryeos_engine::trust::cross_check_records_against_events(&records, &chain).map_err(|error| {
        anyhow::anyhow!("credential_backup_record_invalid: signer registry: {error}")
    })?;
    Ok(records.len())
}

/// Open every sealed file in memory with the recovery key: the key must be
/// the manifest's recipient, the sealed node key must be the backup's node,
/// and the sealed vault key must open the vault store.
fn open_sealed_files(
    parsed: &ParsedBackup,
    recovery: &VaultSecretKey,
    fingerprint: &str,
    staged_root: &Path,
) -> Result<BTreeMap<String, zeroize::Zeroizing<Vec<u8>>>> {
    let offered = lillux::vault::encode_public_key(&recovery.public_key());
    ensure!(
        offered == parsed.manifest.recovery_recipient,
        "credential_backup_recipient_mismatch: the recovery key offered is not the one this backup is sealed to"
    );
    let mut opened: BTreeMap<String, zeroize::Zeroizing<Vec<u8>>> = BTreeMap::new();
    for file in &parsed.manifest.files {
        if file.form != FileForm::Sealed {
            continue;
        }
        let envelope: SealedEnvelope = serde_json::from_slice(&parsed.files[&file.path])
            .with_context(|| {
                format!(
                    "credential_backup_tampered: {} is not an envelope",
                    file.path
                )
            })?;
        let plaintext = lillux::vault::open(recovery, &envelope)
            .with_context(|| format!("credential_backup_tampered: {} does not open", file.path))?;
        opened.insert(file.path.clone(), zeroize::Zeroizing::new(plaintext));
    }
    let node_pem = opened
        .get(PRIVATE_KEYS[0].1)
        .context("credential_backup_no_identity: backup carries no node signing key")?;
    let node_pem = std::str::from_utf8(node_pem)
        .context("credential_backup_key_mismatch: the node signing key is not UTF-8")?;
    let node_key = lillux::crypto::SigningKey::from_pkcs8_pem(node_pem)
        .context("credential_backup_key_mismatch: the node signing key does not decode")?;
    ensure!(
        lillux::crypto::fingerprint(&node_key.verifying_key()) == fingerprint,
        "credential_backup_key_mismatch: the sealed node signing key is not node fp:{fingerprint}"
    );
    if let Some(vault_text) = opened.get(PRIVATE_KEYS[1].1) {
        let vault_text = std::str::from_utf8(vault_text)
            .context("credential_backup_key_mismatch: the vault key is not UTF-8")?;
        let vault_key = lillux::vault::decode_secret_key(vault_text.trim())
            .context("credential_backup_key_mismatch: the vault key does not decode")?;
        let store = staged_root.join(ryeos_engine::AI_DIR).join(VAULT_STORE);
        let opened_values = crate::vault::read_sealed_secrets(&store, &vault_key).context(
            "credential_backup_key_mismatch: the sealed vault key does not open the vault store",
        )?;
        // Opening proves the key; the values themselves are dropped unused and
        // wiped first.
        for (_, mut value) in opened_values {
            zeroize::Zeroize::zeroize(&mut value);
        }
    } else {
        ensure!(
            parsed.manifest.file(VAULT_STORE).is_none(),
            "credential_backup_key_mismatch: the backup carries a vault store but no vault key"
        );
    }
    Ok(opened)
}

#[cfg(test)]
#[path = "credential_backup_tests.rs"]
mod tests;
