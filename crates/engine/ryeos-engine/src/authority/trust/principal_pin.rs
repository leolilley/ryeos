//! The node's pinned principal records.
//!
//! A principal record ([`super::PrincipalRecord`]) is self-certifying: its
//! own keys sign every event. The node pins the newest record it has accepted
//! for a principal, so the owner resolver can read which keys speak for that
//! principal and in what state. The pin is the node's own statement of which
//! head it accepted; the record file is verified again on every load.
//!
//! Each record file is named by the head it holds, so writing the record of a
//! new head never overwrites the record the pin in force names. A re-pin
//! writes the new record file first and the node-signed pin last: a stop
//! between the two leaves the old pin and its record untouched, and the rerun
//! completes.
//!
//! Rules:
//! * a re-pin must extend the pinned record or repeat it; an older record is
//!   `principal_pin_behind` and a different history is `principal_record_fork`,
//!   and nothing is written for either;
//! * unpinning writes a node-signed tombstone named by the pin id, in force
//!   even if the pin file is put back;
//! * loading fails closed: a pin or tombstone that is unsigned, signed by
//!   another key, edited or misnamed, a pin whose record file is missing, a
//!   record file that no longer verifies, a record whose head differs from its
//!   pin, and a record file with a malformed name are all refused;
//! * a well-named record file that no pin in force names (left by an
//!   interrupted re-pin, or by a head since replaced) is ignored by load and
//!   removed, best effort, by the next successful pin of its principal;
//! * a self-extension ([`extend_principal_pin`]) is the node's own pin of an
//!   extension of a record it already pins. It needs the submitting key to be
//!   active in the pinned record, the extension to extend the pinned head,
//!   and the extended record to stay within the key quota the caller names.
//!   It never pins a principal the node does not pin and never moves a pin
//!   to another chain. Each one is first written to the principal's
//!   extension journal, which lists the events added since the head an
//!   operator last pinned, with the key that submitted each. An operator
//!   pin ([`write_principal_pin`]) is the person-confirmed head, so it
//!   clears the journal.
//!
//! Layout below `<app_root>/.ryeos/node/trust/principals/`:
//!
//! ```text
//! <pid hex>.<head digest>.record.json
//!                           the full record at that head, exactly as pinned
//!                           (not node-signed)
//! <pid hex>.pin.json        node-signed pin of the head the node accepted
//! revoked/<pin id>.json     node-signed tombstone of one pin
//! extensions/<pid hex>.json node-signed journal of the self-extensions
//!                           pinned since an operator last pinned the principal
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use lillux::crypto::{SigningKey, VerifyingKey};
use ryeos_state::principal_id::{PRINCIPAL_ID_V1_PREFIX, PrincipalId};
use serde::{Deserialize, Serialize};

use super::ownership::PrincipalPinView;
use super::principal_record::{
    PrincipalEventKind, PrincipalHeadRelation, PrincipalKeyState, PrincipalRecord,
    PrincipalRecordRefusal, VerifiedPrincipalRecord, compare_principal_heads,
};
use super::{
    MAX_TRUST_DIRECTORY_BYTES, MAX_TRUST_DOCUMENT_BYTES, MAX_TRUST_DOCUMENTS,
    MAX_TRUST_TRAVERSAL_ENTRIES, NODE_TRUST_DIR, verify_node_signed_text,
};

/// Schema tag of the signed pin body.
pub const PRINCIPAL_PIN_SCHEMA: &str = "ryeos/principal-pin/v1";
/// Domain separator of the pin id.
/// Domain prefix of the bytes the key signs for a principal pin; no other act uses it.
pub const PRINCIPAL_PIN_DOMAIN: &str = "ryeos-principal-pin-v1";
const STORE_SCHEMA_VERSION: u32 = 1;
/// Directory of pinned records below `<app_root>/.ryeos/node/trust`.
pub const PRINCIPAL_PINS_DIR: &str = "principals";
/// Directory of tombstones inside it.
pub const PRINCIPAL_PIN_REVOKED_DIR: &str = "revoked";
/// Directory of extension journals inside it.
pub const PRINCIPAL_EXTENSIONS_DIR: &str = "extensions";
/// Longest unpin reason, in bytes.
pub const MAX_PIN_REVOCATION_REASON_BYTES: usize = 1024;

const RECORD_SUFFIX: &str = ".record.json";
const PIN_SUFFIX: &str = ".pin.json";

/// `<app_root>/.ryeos/node/trust/principals`.
pub fn principal_pins_dir(app_root: &Path) -> PathBuf {
    app_root
        .join(crate::AI_DIR)
        .join(NODE_TRUST_DIR)
        .join(PRINCIPAL_PINS_DIR)
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Why a pin was not written, an unpin not written, or the store not loaded.
/// Every refusal has a stable code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PrincipalPinRefusal {
    #[error("principal_pin_malformed: {0}")]
    Malformed(String),
    #[error("{0}")]
    Record(PrincipalRecordRefusal),
    #[error(
        "principal_pin_behind: the pinned record is at event {pinned_seq} and the new one at \
         {new_seq}, which is older"
    )]
    Behind { pinned_seq: u64, new_seq: u64 },
    #[error("principal_record_fork: the new record and the pinned one disagree from event {seq}")]
    RecordFork { seq: u64 },
    #[error("principal_pin_unknown: no record is pinned for {principal}")]
    Unknown { principal: String },
    #[error("principal_pin_revoked: the pin {pin_id} was withdrawn and cannot be pinned again")]
    Revoked { pin_id: String },
    #[error(
        "principal_pin_invalid: {path} {reason}. Pinned records are node-signed pins beside \
         self-certifying record files; remove the file with the node stopped and pin the \
         principal again"
    )]
    Invalid { path: String, reason: String },
    #[error("principal_pin_store: {0}")]
    Store(String),
    #[error(
        "principal_extend_not_speaking: key {key} is not a key of the pinned record, so it does \
         not speak for the principal"
    )]
    ExtendNotSpeaking { key: String },
    #[error(
        "principal_extend_key_not_active: key {key} is {state} in the pinned record and cannot \
         submit an extension"
    )]
    ExtendKeyNotActive { key: String, state: &'static str },
    #[error("principal_extend_nothing_new: the submitted record adds no event to the pinned one")]
    ExtendNothingNew,
    #[error(
        "principal_extend_over_quota: the extended record has {active} active keys, over the \
         class quota of {quota}"
    )]
    ExtendOverQuota { active: u64, quota: u64 },
}

impl PrincipalPinRefusal {
    /// The stable machine code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "principal_pin_malformed",
            Self::Record(inner) => inner.code(),
            Self::Behind { .. } => "principal_pin_behind",
            Self::RecordFork { .. } => "principal_record_fork",
            Self::Unknown { .. } => "principal_pin_unknown",
            Self::Revoked { .. } => "principal_pin_revoked",
            Self::Invalid { .. } => "principal_pin_invalid",
            Self::Store(_) => "principal_pin_store",
            Self::ExtendNotSpeaking { .. } => "principal_extend_not_speaking",
            Self::ExtendKeyNotActive { .. } => "principal_extend_key_not_active",
            Self::ExtendNothingNew => "principal_extend_nothing_new",
            Self::ExtendOverQuota { .. } => "principal_extend_over_quota",
        }
    }
}

/// The signed body of one pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalPinBody {
    pub schema: String,
    /// `pid:v1:<hex>`.
    pub principal: String,
    /// Sequence number of the record's last event; 0 when it has none.
    pub head_seq: u64,
    /// Digest of the record's last event; the inception digest when none.
    pub head_digest: String,
    /// Digest of the request that carried the record, for the receipt.
    pub request_digest: String,
}

impl PrincipalPinBody {
    fn signing_string(&self) -> Result<String, PrincipalPinRefusal> {
        let body = serde_json::to_string(self)
            .map_err(|error| PrincipalPinRefusal::Malformed(format!("serialize pin: {error}")))?;
        Ok(format!("{PRINCIPAL_PIN_DOMAIN}\n{body}"))
    }

    /// The pin id: the digest of the body. It names the unpin tombstone.
    pub fn id(&self) -> Result<String, PrincipalPinRefusal> {
        Ok(lillux::sha256_hex(self.signing_string()?.as_bytes()))
    }

    fn principal_id(&self) -> Result<PrincipalId, PrincipalPinRefusal> {
        self.principal.parse().map_err(|error| {
            PrincipalPinRefusal::Malformed(format!("principal is not a `pid:v1:` id: {error:#}"))
        })
    }
}

/// The evidence that one pin was withdrawn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalPinTombstone {
    pub schema_version: u32,
    pub pin_id: String,
    /// `pid:v1:<hex>` of the principal the pin was for.
    pub principal: String,
    pub reason: String,
    /// Digest of the request that withdrew the pin.
    pub request_digest: String,
}

/// One event a self-extension added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalExtensionEvent {
    pub seq: u64,
    pub kind: PrincipalEventKind,
    /// `fp:<hex>`.
    pub subject: String,
}

/// One self-extension: the head it moved the pin to, the key that submitted
/// it and the events it added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalExtensionEntry {
    pub head_seq: u64,
    pub head_digest: String,
    /// `fp:<hex>` of the key that submitted the extension.
    pub submitted_by: String,
    /// Digest of the request that carried the extension.
    pub request_digest: String,
    pub events: Vec<PrincipalExtensionEvent>,
}

/// The signed journal of one principal's self-extensions since an operator
/// last pinned it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalExtensionJournal {
    pub schema_version: u32,
    /// `pid:v1:<hex>`.
    pub principal: String,
    pub entries: Vec<PrincipalExtensionEntry>,
}

/// One pin in force, with its record verified against it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalPinEntry {
    pub principal: PrincipalId,
    pub pin_id: String,
    pub record: VerifiedPrincipalRecord,
}

// ── Reading the store ───────────────────────────────────────────────

/// Split `<pid hex>.<head digest>.record.json` into its two digests.
fn record_file_name(name: &str) -> Option<(&str, &str)> {
    let (hex, head) = name.strip_suffix(RECORD_SUFFIX)?.split_once('.')?;
    (is_digest(hex) && is_digest(head)).then_some((hex, head))
}

fn hex_of_principal(principal: &str) -> Option<&str> {
    principal
        .strip_prefix(PRINCIPAL_ID_V1_PREFIX)
        .filter(|hex| is_digest(hex))
}

struct RawStore {
    pins: Vec<(PathBuf, PrincipalPinBody, String)>,
    /// Keyed by (principal hex, head digest named by the file).
    records: BTreeMap<(String, String), (PathBuf, PrincipalRecord)>,
    tombstoned: BTreeSet<String>,
    /// Extension journals, keyed by principal hex.
    journals: BTreeMap<String, PrincipalExtensionJournal>,
}

fn read_raw(app_root: &Path, node_key: &VerifyingKey) -> Result<RawStore, PrincipalPinRefusal> {
    let root = principal_pins_dir(app_root);
    // A pin or tombstone write a crash interrupted is finished or rolled back
    // first, so its recovery record is not read as a stray document.
    super::recover_interrupted_replacements(&root)
        .map_err(|error| PrincipalPinRefusal::Store(error.to_string()))?;
    let invalid = |path: &Path, reason: String| PrincipalPinRefusal::Invalid {
        path: path.display().to_string(),
        reason,
    };
    let mut files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let mut total = 0_u64;
    lillux::visit_regular_files_no_follow_bounded(
        &root,
        lillux::DirectoryTraversalBudget::new(MAX_TRUST_TRAVERSAL_ENTRIES, 1),
        |_, _| Ok(false),
        |relative, file| {
            if files.len() >= MAX_TRUST_DOCUMENTS {
                anyhow::bail!("the principal-pin store exceeds {MAX_TRUST_DOCUMENTS} documents");
            }
            let bytes = lillux::read_open_regular_file_bounded(file, MAX_TRUST_DOCUMENT_BYTES)?;
            total = total.saturating_add(bytes.len() as u64);
            if total > MAX_TRUST_DIRECTORY_BYTES {
                anyhow::bail!(
                    "the principal-pin store exceeds {MAX_TRUST_DIRECTORY_BYTES} aggregate bytes"
                );
            }
            files.push((root.join(relative), bytes));
            Ok(())
        },
    )
    .map_err(|error| PrincipalPinRefusal::Store(format!("{}: {error:#}", root.display())))?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut raw = RawStore {
        pins: Vec::new(),
        records: BTreeMap::new(),
        tombstoned: BTreeSet::new(),
        journals: BTreeMap::new(),
    };
    for (path, bytes) in files {
        let name = path
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or_default()
            .to_owned();
        let parent = path
            .parent()
            .and_then(Path::file_name)
            .and_then(OsStr::to_str)
            .unwrap_or_default()
            .to_owned();
        let signed_body = |path: &Path| {
            verify_node_signed_text(path, &bytes, node_key)
                .map_err(|error| invalid(path, error.to_string()))
        };
        if parent == PRINCIPAL_PIN_REVOKED_DIR {
            let Some(id) = name.strip_suffix(".json").filter(|id| is_digest(id)) else {
                return Err(invalid(&path, "is not a `<pin id>.json` document".into()));
            };
            let tombstone: PrincipalPinTombstone = serde_json::from_str(&signed_body(&path)?)
                .map_err(|e| invalid(&path, format!("is not a pin tombstone: {e}")))?;
            if tombstone.schema_version != STORE_SCHEMA_VERSION || tombstone.pin_id != id {
                return Err(invalid(
                    &path,
                    "names a different pin id or an unknown schema".into(),
                ));
            }
            raw.tombstoned.insert(tombstone.pin_id);
        } else if parent == PRINCIPAL_EXTENSIONS_DIR {
            let Some(hex) = name.strip_suffix(".json").filter(|hex| is_digest(hex)) else {
                return Err(invalid(
                    &path,
                    "is not a `<pid>.json` extension journal".into(),
                ));
            };
            let journal: PrincipalExtensionJournal = serde_json::from_str(&signed_body(&path)?)
                .map_err(|e| invalid(&path, format!("is not an extension journal: {e}")))?;
            if journal.schema_version != STORE_SCHEMA_VERSION
                || hex_of_principal(&journal.principal) != Some(hex)
            {
                return Err(invalid(
                    &path,
                    "names a different principal or an unknown schema".into(),
                ));
            }
            raw.journals.insert(hex.to_owned(), journal);
        } else if parent != PRINCIPAL_PINS_DIR {
            return Err(invalid(&path, "is filed in an unknown directory".into()));
        } else if let Some((hex, head)) = record_file_name(&name) {
            let record: PrincipalRecord = serde_json::from_slice(&bytes)
                .map_err(|e| invalid(&path, format!("is not a principal record: {e}")))?;
            if hex_of_principal(&record.principal) != Some(hex) {
                return Err(invalid(&path, "names a different principal".into()));
            }
            raw.records
                .insert((hex.to_owned(), head.to_owned()), (path, record));
        } else if let Some(hex) = name.strip_suffix(PIN_SUFFIX).filter(|h| is_digest(h)) {
            let body: PrincipalPinBody = serde_json::from_str(&signed_body(&path)?)
                .map_err(|e| invalid(&path, format!("is not a principal pin: {e}")))?;
            let named = body
                .principal_id()
                .map_err(|e| invalid(&path, e.to_string()))?;
            if body.schema != PRINCIPAL_PIN_SCHEMA
                || hex_of_principal(&body.principal) != Some(hex)
                || named.to_string() != body.principal
                || !is_digest(&body.head_digest)
                || !is_digest(&body.request_digest)
            {
                return Err(invalid(
                    &path,
                    "does not match the principal it is named by or is not canonical".into(),
                ));
            }
            let id = body.id().map_err(|e| invalid(&path, e.to_string()))?;
            raw.pins.push((path, body, id));
        } else {
            return Err(invalid(
                &path,
                "is not a `<pid>.<head>.record.json`, `<pid>.pin.json` or tombstone document"
                    .into(),
            ));
        }
    }
    Ok(raw)
}

fn assemble(raw: &RawStore) -> Result<Vec<PrincipalPinEntry>, PrincipalPinRefusal> {
    let mut entries = Vec::new();
    for (path, body, id) in &raw.pins {
        if raw.tombstoned.contains(id) {
            continue;
        }
        let invalid = |reason: String| PrincipalPinRefusal::Invalid {
            path: path.display().to_string(),
            reason,
        };
        let hex = hex_of_principal(&body.principal).unwrap_or_default();
        let Some((record_path, record)) =
            raw.records.get(&(hex.to_owned(), body.head_digest.clone()))
        else {
            return Err(invalid(format!(
                "has no record file for its head {}",
                body.head_digest
            )));
        };
        let verified = record
            .verify()
            .map_err(|error| PrincipalPinRefusal::Invalid {
                path: record_path.display().to_string(),
                reason: error.to_string(),
            })?;
        if verified.principal().to_string() != body.principal {
            return Err(invalid("pins a record of another principal".into()));
        }
        if verified.head_seq() != body.head_seq || verified.head_digest() != body.head_digest {
            return Err(invalid(format!(
                "pins head {} ({}) but the record file is at head {} ({})",
                body.head_seq,
                body.head_digest,
                verified.head_seq(),
                verified.head_digest()
            )));
        }
        entries.push(PrincipalPinEntry {
            principal: verified.principal().clone(),
            pin_id: id.clone(),
            record: verified,
        });
    }
    entries.sort_by_key(|entry| entry.principal.to_string());
    Ok(entries)
}

/// Read and verify every pin in force. A missing directory means no pins.
/// Any pin, tombstone or record file that cannot be trusted is a typed
/// refusal: a store that cannot be trusted must not let a record apply.
pub fn load_principal_pins(
    app_root: &Path,
    node_verifying_key: &VerifyingKey,
) -> Result<Vec<PrincipalPinEntry>, PrincipalPinRefusal> {
    assemble(&read_raw(app_root, node_verifying_key)?)
}

// ── Writing the store ───────────────────────────────────────────────

fn store_error(error: impl std::fmt::Display) -> PrincipalPinRefusal {
    PrincipalPinRefusal::Store(format!("{error:#}"))
}

fn write_bytes(
    directory: &lillux::PinnedDirectory,
    name: &str,
    bytes: &[u8],
) -> Result<(), PrincipalPinRefusal> {
    let _lock = directory.lock_exclusive().map_err(store_error)?;
    directory.ensure_path_binding().map_err(store_error)?;
    let incumbent = directory
        .open_pinned_regular(OsStr::new(name), false)
        .map_err(store_error)?;
    directory
        .replace_pinned_bytes_if_matches_atomic(
            OsStr::new(name),
            incumbent.as_ref(),
            |_| Ok(()),
            bytes,
            0o600,
        )
        .map_err(store_error)
}

fn write_node_signed(
    directory: &lillux::PinnedDirectory,
    name: &str,
    body: &str,
    node_key: &SigningKey,
) -> Result<(), PrincipalPinRefusal> {
    let signed = lillux::signature::sign_content(body, node_key, "#", None);
    write_bytes(directory, name, signed.as_bytes())
}

/// Pin `record`: verify it, compare it with the record already pinned for the
/// principal, then write the record file and the node-signed pin, in that
/// order, then remove the principal's record files the new pin does not name.
/// A pinned record may be extended or repeated, never replaced by an older one
/// or a different history. An operator pin is the head the person confirmed,
/// so it clears the principal's extension journal.
pub fn write_principal_pin(
    app_root: &Path,
    node_key: &SigningKey,
    record: &PrincipalRecord,
    request_digest: &str,
) -> Result<PrincipalPinEntry, PrincipalPinRefusal> {
    let _guard = lock_pins();
    let entry = write_principal_pin_locked(app_root, node_key, record, request_digest)?;
    swap_shared_from_disk(app_root, node_key)?;
    Ok(entry)
}

fn write_principal_pin_locked(
    app_root: &Path,
    node_key: &SigningKey,
    record: &PrincipalRecord,
    request_digest: &str,
) -> Result<PrincipalPinEntry, PrincipalPinRefusal> {
    let verified = record.verify().map_err(PrincipalPinRefusal::Record)?;
    let principal = verified.principal().to_string();
    let hex = hex_of_principal(&principal)
        .ok_or_else(|| PrincipalPinRefusal::Malformed("principal is not a `pid:v1:` id".into()))?
        .to_owned();

    let raw = read_raw(app_root, &node_key.verifying_key())?;
    let existing = assemble(&raw)?
        .into_iter()
        .find(|entry| entry.principal == *verified.principal());
    if let Some(pinned) = &existing {
        match compare_principal_heads(&pinned.record, &verified) {
            PrincipalHeadRelation::Extends | PrincipalHeadRelation::Same => {}
            PrincipalHeadRelation::Behind => {
                return Err(PrincipalPinRefusal::Behind {
                    pinned_seq: pinned.record.head_seq(),
                    new_seq: verified.head_seq(),
                });
            }
            PrincipalHeadRelation::Fork { seq } => {
                return Err(PrincipalPinRefusal::RecordFork { seq });
            }
        }
    }
    let entry = commit_pin(app_root, node_key, record, verified, &raw, request_digest)?;
    if raw.journals.contains_key(&hex) {
        let pins = lillux::PinnedDirectory::open_or_create(&principal_pins_dir(app_root))
            .map_err(store_error)?;
        let journals = pins
            .open_or_create_child(OsStr::new(PRINCIPAL_EXTENSIONS_DIR), 0o700)
            .map_err(store_error)?;
        let name = format!("{hex}.json");
        if let Some(stale) = journals
            .open_pinned_regular(OsStr::new(&name), false)
            .map_err(store_error)?
        {
            journals
                .remove_pinned_regular_if_same(&stale)
                .map_err(store_error)?;
        }
    }
    Ok(entry)
}

/// The signed body of the pin of `verified`.
fn pin_body(verified: &VerifiedPrincipalRecord, request_digest: &str) -> PrincipalPinBody {
    PrincipalPinBody {
        schema: PRINCIPAL_PIN_SCHEMA.to_owned(),
        principal: verified.principal().to_string(),
        head_seq: verified.head_seq(),
        head_digest: verified.head_digest().to_owned(),
        request_digest: request_digest.to_owned(),
    }
}

/// Write the record file and the node-signed pin of an already compared
/// record, then remove the principal's record files the new pin does not
/// name.
fn commit_pin(
    app_root: &Path,
    node_key: &SigningKey,
    record: &PrincipalRecord,
    verified: VerifiedPrincipalRecord,
    raw: &RawStore,
    request_digest: &str,
) -> Result<PrincipalPinEntry, PrincipalPinRefusal> {
    if !is_digest(request_digest) {
        return Err(PrincipalPinRefusal::Malformed(
            "request_digest is not a lowercase SHA-256 digest".into(),
        ));
    }
    let principal = verified.principal().to_string();
    let hex = hex_of_principal(&principal)
        .ok_or_else(|| PrincipalPinRefusal::Malformed("principal is not a `pid:v1:` id".into()))?
        .to_owned();
    let body = pin_body(&verified, request_digest);
    let pin_id = body.id()?;
    if raw.tombstoned.contains(&pin_id) {
        return Err(PrincipalPinRefusal::Revoked { pin_id });
    }
    let record_text = serde_json::to_string(record).map_err(store_error)?;
    let pin_text = serde_json::to_string(&body).map_err(store_error)?;
    let directory = lillux::PinnedDirectory::open_or_create(&principal_pins_dir(app_root))
        .map_err(store_error)?;
    let head = verified.head_digest().to_owned();
    // The record of the new head goes under its own name first, so the pin in
    // force keeps the record it names until the new pin replaces it.
    write_bytes(
        &directory,
        &format!("{hex}.{head}{RECORD_SUFFIX}"),
        record_text.as_bytes(),
    )?;
    write_node_signed(
        &directory,
        &format!("{hex}{PIN_SUFFIX}"),
        &pin_text,
        node_key,
    )?;
    // Load ignores record files no pin names, so a failed removal is harmless.
    for (record_hex, record_head) in raw.records.keys() {
        if *record_hex == hex && *record_head != head {
            let name = format!("{record_hex}.{record_head}{RECORD_SUFFIX}");
            if let Ok(Some(stale)) = directory.open_pinned_regular(OsStr::new(&name), false) {
                let _ = directory.remove_pinned_regular_if_same(&stale);
            }
        }
    }
    Ok(PrincipalPinEntry {
        principal: verified.principal().clone(),
        pin_id,
        record: verified,
    })
}

/// Refuse unless `key` (`fp:<hex>` or bare hex) is an active key of `record`,
/// so that it speaks for the record's principal: a key the record never names
/// is `principal_extend_not_speaking`, a retired or revoked one
/// `principal_extend_key_not_active`.
pub fn require_active_record_key(
    record: &VerifiedPrincipalRecord,
    key: &str,
) -> Result<(), PrincipalPinRefusal> {
    let key = match key.strip_prefix("fp:") {
        Some(_) => key.to_owned(),
        None => format!("fp:{key}"),
    };
    match record.key_state(&key) {
        Some(PrincipalKeyState::Active) => Ok(()),
        None => Err(PrincipalPinRefusal::ExtendNotSpeaking { key }),
        Some(PrincipalKeyState::Retired) => Err(PrincipalPinRefusal::ExtendKeyNotActive {
            key,
            state: "retired",
        }),
        Some(PrincipalKeyState::Revoked) => Err(PrincipalPinRefusal::ExtendKeyNotActive {
            key,
            state: "revoked",
        }),
    }
}

/// Judge a self-extension without writing anything. `pinned` is the record
/// the node pins, `extended` the verified record submitted, `submitter` the
/// key that submitted it (`fp:<hex>` or bare hex) and `enrolled_keys` the
/// class quota on active keys (`None` for no quota).
///
/// The submitter must be an active key of the pinned record, so it speaks for
/// the principal before the extension; the extension must extend the pinned
/// head and add at least one event; and an extension that adds a key must
/// leave no more active keys than the quota. A record over the quota can
/// still shed keys.
pub fn check_principal_extension(
    pinned: &VerifiedPrincipalRecord,
    extended: &VerifiedPrincipalRecord,
    submitter: &str,
    enrolled_keys: Option<u64>,
) -> Result<(), PrincipalPinRefusal> {
    require_active_record_key(pinned, submitter)?;
    match compare_principal_heads(pinned, extended) {
        PrincipalHeadRelation::Extends => {}
        PrincipalHeadRelation::Same => return Err(PrincipalPinRefusal::ExtendNothingNew),
        PrincipalHeadRelation::Behind => {
            return Err(PrincipalPinRefusal::Behind {
                pinned_seq: pinned.head_seq(),
                new_seq: extended.head_seq(),
            });
        }
        PrincipalHeadRelation::Fork { seq } => {
            return Err(PrincipalPinRefusal::RecordFork { seq });
        }
    }
    if let Some(quota) = enrolled_keys {
        let adds_key = extended
            .events()
            .any(|(seq, kind, _)| seq > pinned.head_seq() && kind == PrincipalEventKind::AddKey);
        let active = extended
            .keys()
            .filter(|(_, state)| *state == PrincipalKeyState::Active)
            .count() as u64;
        if adds_key && active > quota {
            return Err(PrincipalPinRefusal::ExtendOverQuota { active, quota });
        }
    }
    Ok(())
}

/// What a self-extension changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalExtension {
    /// The record the node pinned before the extension.
    pub previous: VerifiedPrincipalRecord,
    /// The pin now in force.
    pub pinned: PrincipalPinEntry,
    /// The events the extension added, revokes first, and the keys after it.
    pub report: PinReport,
}

/// The one pin lock. Every writer of the node's principal pins (an operator
/// pin or unpin, a self-extension, and any later live writer) takes it for the
/// whole of its write and its swap of the live holder, and a registry load
/// takes it to read the pins. So two writers cannot both be judged against one
/// pinned head, and a load cannot read pins from before a write and then put
/// them back after it. It is not reentrant: nothing holding it may load the
/// registry or take it again.
static PIN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_pins() -> std::sync::MutexGuard<'static, ()> {
    PIN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// After an operator pin or unpin (under the pin lock): put the pins now on
/// disk into the node's shared holder.
fn swap_shared_from_disk(
    app_root: &Path,
    node_key: &SigningKey,
) -> Result<(), PrincipalPinRefusal> {
    let pins = load_principal_pins(app_root, &node_key.verifying_key())?;
    PrincipalPinView::shared_for(app_root).swap(pins);
    Ok(())
}

/// Read the pins under the pin lock for a registry load, and fill `view` with
/// them only when it has never been filled (the first load in the process,
/// which is the start-time load). A later load reads and verifies the pins,
/// so a damaged store still refuses, but never replaces the holder: only a pin
/// writer does, so a load racing a writer cannot restore a key it revoked.
/// Offline operations applied at start write pins through
/// [`write_principal_pin`], which swaps the holder, so they reach it before the
/// first request.
pub fn attach_principal_pins(
    app_root: &Path,
    node_key: &VerifyingKey,
    view: &PrincipalPinView,
) -> Result<(), PrincipalPinRefusal> {
    let _guard = lock_pins();
    let pins = load_principal_pins(app_root, node_key)?;
    view.fill_if_unset(pins);
    Ok(())
}

/// Pin a member's own extension of the record the node already pins: verify
/// it from the inception, judge it with [`check_principal_extension`], record
/// it in the principal's extension journal with `submitter`, then write the
/// node-signed pin. A principal the node does not pin is
/// `principal_pin_unknown`; nothing is written for any refusal.
pub fn extend_principal_pin(
    app_root: &Path,
    node_key: &SigningKey,
    record: &PrincipalRecord,
    submitter: &str,
    enrolled_keys: Option<u64>,
    request_digest: &str,
) -> Result<PrincipalExtension, PrincipalPinRefusal> {
    extend_principal_pin_swapping(
        app_root,
        node_key,
        record,
        submitter,
        enrolled_keys,
        request_digest,
        None,
        |_, _| Ok(()),
    )
}

/// [`extend_principal_pin`] on a live node: under the pin lock it
///
/// 1. verifies the extension, judges it and builds the new set of pins (any
///    failure refuses and writes nothing);
/// 2. runs `before_write` with the pinned and the extended record, which ends
///    the grants of every key the extension stops (a failure refuses and
///    writes nothing);
/// 3. writes the journal entry and the node-signed pin;
/// 4. swaps the new set into `view`, so every store sharing the holder judges
///    the next decision by the new pins;
/// 5. releases the lock.
///
/// A stop between steps 3 and 4 leaves the pin written and the holder old; the
/// next start loads the pin store ([`super::TrustStore::load_node_registry`]
/// reads every pin into the shared holder), so the new pin is in force then.
#[allow(clippy::too_many_arguments)]
pub fn extend_principal_pin_swapping(
    app_root: &Path,
    node_key: &SigningKey,
    record: &PrincipalRecord,
    submitter: &str,
    enrolled_keys: Option<u64>,
    request_digest: &str,
    view: Option<&PrincipalPinView>,
    before_write: impl FnOnce(&VerifiedPrincipalRecord, &VerifiedPrincipalRecord) -> Result<(), String>,
) -> Result<PrincipalExtension, PrincipalPinRefusal> {
    let _guard = lock_pins();
    let verified = record.verify().map_err(PrincipalPinRefusal::Record)?;
    if !is_digest(request_digest) {
        return Err(PrincipalPinRefusal::Malformed(
            "request_digest is not a lowercase SHA-256 digest".into(),
        ));
    }
    let principal = verified.principal().to_string();
    let hex = hex_of_principal(&principal)
        .ok_or_else(|| PrincipalPinRefusal::Malformed("principal is not a `pid:v1:` id".into()))?
        .to_owned();
    let raw = read_raw(app_root, &node_key.verifying_key())?;
    let pins = assemble(&raw)?;
    let pinned = pins
        .iter()
        .find(|entry| entry.principal == *verified.principal())
        .cloned()
        .ok_or_else(|| PrincipalPinRefusal::Unknown {
            principal: principal.clone(),
        })?;
    check_principal_extension(&pinned.record, &verified, submitter, enrolled_keys)?;
    // The new set of pins, built before anything is written.
    let next_id = pin_body(&verified, request_digest).id()?;
    if raw.tombstoned.contains(&next_id) {
        return Err(PrincipalPinRefusal::Revoked { pin_id: next_id });
    }
    let mut next_pins = pins;
    for entry in &mut next_pins {
        if entry.principal == *verified.principal() {
            *entry = PrincipalPinEntry {
                principal: verified.principal().clone(),
                pin_id: next_id.clone(),
                record: verified.clone(),
            };
        }
    }
    before_write(&pinned.record, &verified).map_err(PrincipalPinRefusal::Store)?;
    let report = pin_report(Some(&pinned.record), &verified);
    let submitted_by = match submitter.strip_prefix("fp:") {
        Some(_) => submitter.to_owned(),
        None => format!("fp:{submitter}"),
    };

    // The journal entry is written before the pin: a stop between the two
    // leaves an entry for a head that is not pinned, which the report
    // ignores, and the rerun writes the same entry again.
    let mut journal =
        raw.journals
            .get(&hex)
            .cloned()
            .unwrap_or_else(|| PrincipalExtensionJournal {
                schema_version: STORE_SCHEMA_VERSION,
                principal: principal.clone(),
                entries: Vec::new(),
            });
    journal
        .entries
        .retain(|entry| entry_belongs_to(entry, &pinned.record));
    let mut events: Vec<PrincipalExtensionEvent> = verified
        .events()
        .filter(|(seq, _, _)| *seq > pinned.record.head_seq())
        .map(|(seq, kind, subject)| PrincipalExtensionEvent {
            seq,
            kind,
            subject: subject.to_owned(),
        })
        .collect();
    events.sort_by_key(|event| event.seq);
    journal.entries.push(PrincipalExtensionEntry {
        head_seq: verified.head_seq(),
        head_digest: verified.head_digest().to_owned(),
        submitted_by,
        request_digest: request_digest.to_owned(),
        events,
    });
    let journal_text = serde_json::to_string(&journal).map_err(store_error)?;
    let pins = lillux::PinnedDirectory::open_or_create(&principal_pins_dir(app_root))
        .map_err(store_error)?;
    let journals = pins
        .open_or_create_child(OsStr::new(PRINCIPAL_EXTENSIONS_DIR), 0o700)
        .map_err(store_error)?;
    write_node_signed(&journals, &format!("{hex}.json"), &journal_text, node_key)?;

    let entry = commit_pin(app_root, node_key, record, verified, &raw, request_digest)?;
    match view {
        Some(view) => view.swap(next_pins),
        None => PrincipalPinView::shared_for(app_root).swap(next_pins),
    }
    Ok(PrincipalExtension {
        previous: pinned.record,
        pinned: entry,
        report,
    })
}

/// Whether a journal entry records a head on `pinned`'s own chain.
fn entry_belongs_to(entry: &PrincipalExtensionEntry, pinned: &VerifiedPrincipalRecord) -> bool {
    entry
        .head_seq
        .checked_sub(1)
        .and_then(|index| pinned.event_digests().get(index as usize))
        .is_some_and(|digest| *digest == entry.head_digest)
}

/// One event the person has not confirmed, with the key that submitted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnconfirmedExtensionEvent {
    pub seq: u64,
    pub kind: PrincipalEventKind,
    /// `fp:<hex>` of the key the event is about.
    pub subject: String,
    /// `fp:<hex>` of the key that submitted the extension carrying the event.
    pub submitted_by: String,
    /// Digest of the request that carried it.
    pub request_digest: String,
}

/// The events the node pinned by self-extension since an operator last
/// pinned `pinned`'s principal, `revoke_key` events first, then by sequence
/// number. Entries for a head the pinned record does not hold are left out.
pub fn unconfirmed_extension_events(
    app_root: &Path,
    node_key: &VerifyingKey,
    pinned: &VerifiedPrincipalRecord,
) -> Result<Vec<UnconfirmedExtensionEvent>, PrincipalPinRefusal> {
    let raw = read_raw(app_root, node_key)?;
    let Some(hex) = hex_of_principal(&pinned.principal().to_string()).map(str::to_owned) else {
        return Ok(Vec::new());
    };
    let Some(journal) = raw.journals.get(&hex) else {
        return Ok(Vec::new());
    };
    let mut events: Vec<UnconfirmedExtensionEvent> = journal
        .entries
        .iter()
        .filter(|entry| entry_belongs_to(entry, pinned))
        .flat_map(|entry| {
            entry.events.iter().map(|event| UnconfirmedExtensionEvent {
                seq: event.seq,
                kind: event.kind,
                subject: event.subject.clone(),
                submitted_by: entry.submitted_by.clone(),
                request_digest: entry.request_digest.clone(),
            })
        })
        .collect();
    events.sort_by_key(|event| (event.kind != PrincipalEventKind::RevokeKey, event.seq));
    Ok(events)
}

/// Withdraw the pin now in force for `principal` (`pid:v1:<hex>`) by writing
/// the tombstone of its pin id, and return that id. A put-back pin file with
/// the same id stays dead.
pub fn revoke_principal_pin(
    app_root: &Path,
    node_key: &SigningKey,
    principal: &str,
    reason: &str,
    request_digest: &str,
) -> Result<String, PrincipalPinRefusal> {
    let _guard = lock_pins();
    let pin_id =
        revoke_principal_pin_locked(app_root, node_key, principal, reason, request_digest)?;
    swap_shared_from_disk(app_root, node_key)?;
    Ok(pin_id)
}

fn revoke_principal_pin_locked(
    app_root: &Path,
    node_key: &SigningKey,
    principal: &str,
    reason: &str,
    request_digest: &str,
) -> Result<String, PrincipalPinRefusal> {
    if hex_of_principal(principal).is_none() {
        return Err(PrincipalPinRefusal::Malformed(
            "principal is not a `pid:v1:` id".into(),
        ));
    }
    if !is_digest(request_digest) {
        return Err(PrincipalPinRefusal::Malformed(
            "request_digest is not a lowercase SHA-256 digest".into(),
        ));
    }
    if reason.len() > MAX_PIN_REVOCATION_REASON_BYTES || reason.contains('\0') {
        return Err(PrincipalPinRefusal::Malformed(format!(
            "an unpin reason is at most {MAX_PIN_REVOCATION_REASON_BYTES} bytes"
        )));
    }
    let entries = load_principal_pins(app_root, &node_key.verifying_key())?;
    let pin_id = entries
        .iter()
        .find(|entry| entry.principal.to_string() == principal)
        .map(|entry| entry.pin_id.clone())
        .ok_or_else(|| PrincipalPinRefusal::Unknown {
            principal: principal.to_owned(),
        })?;
    let tombstone = PrincipalPinTombstone {
        schema_version: STORE_SCHEMA_VERSION,
        pin_id: pin_id.clone(),
        principal: principal.to_owned(),
        reason: reason.to_owned(),
        request_digest: request_digest.to_owned(),
    };
    let text = serde_json::to_string(&tombstone).map_err(store_error)?;
    let pins = lillux::PinnedDirectory::open_or_create(&principal_pins_dir(app_root))
        .map_err(store_error)?;
    let directory = pins
        .open_or_create_child(OsStr::new(PRINCIPAL_PIN_REVOKED_DIR), 0o700)
        .map_err(store_error)?;
    write_node_signed(&directory, &format!("{pin_id}.json"), &text, node_key)?;
    Ok(pin_id)
}

// ── What a pin changes ──────────────────────────────────────────────

/// One event a (re-)pin adds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinReportEvent {
    pub seq: u64,
    pub kind: PrincipalEventKind,
    /// `fp:<hex>`.
    pub subject: String,
}

/// What pinning a record changes, for the operator to read before it is
/// written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinReport {
    /// The events the new record adds, `revoke_key` events first, each group
    /// in sequence order.
    pub added_events: Vec<PinReportEvent>,
    /// Every key of the new record and its state, in the record's order.
    pub keys: Vec<(String, PrincipalKeyState)>,
}

/// List the events a pin of `new` adds over the pinned `old` (all of them
/// when nothing is pinned yet), revokes first, then the keys and their states.
pub fn pin_report(
    old: Option<&VerifiedPrincipalRecord>,
    new: &VerifiedPrincipalRecord,
) -> PinReport {
    let already = old.map_or(0, VerifiedPrincipalRecord::head_seq);
    let mut added_events: Vec<PinReportEvent> = new
        .events()
        .filter(|(seq, _, _)| *seq > already)
        .map(|(seq, kind, subject)| PinReportEvent {
            seq,
            kind,
            subject: subject.to_owned(),
        })
        .collect();
    added_events.sort_by_key(|event| (event.kind != PrincipalEventKind::RevokeKey, event.seq));
    PinReport {
        added_events,
        keys: new
            .keys()
            .map(|(fp, state)| (fp.to_owned(), state))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::trust::principal_record::principal_record_for_tests;

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    fn digest(n: u8) -> String {
        lillux::sha256_hex(&[n])
    }

    const ADD: PrincipalEventKind = PrincipalEventKind::AddKey;
    const REVOKE: PrincipalEventKind = PrincipalEventKind::RevokeKey;

    fn root_with(events: &[(PrincipalEventKind, &SigningKey, &SigningKey)]) -> PrincipalRecord {
        principal_record_for_tests(&key(1), events)
    }

    fn hex_of(record: &PrincipalRecord) -> String {
        hex_of_principal(&record.principal).unwrap().to_owned()
    }

    fn node() -> SigningKey {
        key(9)
    }

    fn load(app_root: &Path) -> Result<Vec<PrincipalPinEntry>, PrincipalPinRefusal> {
        load_principal_pins(app_root, &node().verifying_key())
    }

    fn file(app_root: &Path, name: &str) -> PathBuf {
        principal_pins_dir(app_root).join(name)
    }

    fn record_name(record: &PrincipalRecord) -> String {
        format!(
            "{}.{}{RECORD_SUFFIX}",
            hex_of(record),
            record.verify().unwrap().head_digest()
        )
    }

    #[test]
    fn a_pinned_record_loads_and_a_missing_directory_means_no_pins() {
        let app_root = tempfile::TempDir::new().unwrap();
        assert!(load(app_root.path()).unwrap().is_empty());
        let (root, a) = (key(1), key(2));
        let record = root_with(&[(ADD, &root, &a)]);
        let written = write_principal_pin(app_root.path(), &node(), &record, &digest(1)).unwrap();
        let loaded = load(app_root.path()).unwrap();
        assert_eq!(loaded, std::slice::from_ref(&written));
        assert_eq!(loaded[0].record.head_seq(), 1);
        assert_eq!(loaded[0].principal.to_string(), record.principal);
    }

    #[test]
    fn a_re_pin_that_extends_or_repeats_is_accepted() {
        let app_root = tempfile::TempDir::new().unwrap();
        let (root, a, b) = (key(1), key(2), key(3));
        let first = root_with(&[(ADD, &root, &a)]);
        write_principal_pin(app_root.path(), &node(), &first, &digest(1)).unwrap();
        let longer = root_with(&[(ADD, &root, &a), (ADD, &a, &b)]);
        let extended = write_principal_pin(app_root.path(), &node(), &longer, &digest(2)).unwrap();
        assert_eq!(extended.record.head_seq(), 2);
        let same = write_principal_pin(app_root.path(), &node(), &longer, &digest(3)).unwrap();
        assert_eq!(same.record, extended.record);
        let loaded = load(app_root.path()).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].pin_id, same.pin_id);
    }

    #[test]
    fn an_older_record_is_behind_and_a_different_history_is_a_fork_and_neither_writes() {
        let app_root = tempfile::TempDir::new().unwrap();
        let (root, a, b) = (key(1), key(2), key(3));
        let short = root_with(&[(ADD, &root, &a)]);
        let longer = root_with(&[(ADD, &root, &a), (ADD, &a, &b)]);
        let pinned = write_principal_pin(app_root.path(), &node(), &longer, &digest(1)).unwrap();
        let before = std::fs::read(file(
            app_root.path(),
            &format!("{}{PIN_SUFFIX}", hex_of(&longer)),
        ))
        .unwrap();

        let behind = write_principal_pin(app_root.path(), &node(), &short, &digest(2)).unwrap_err();
        assert_eq!(behind.code(), "principal_pin_behind");
        let forked = root_with(&[(ADD, &root, &b)]);
        let fork = write_principal_pin(app_root.path(), &node(), &forked, &digest(3)).unwrap_err();
        assert_eq!(fork.code(), "principal_record_fork");

        let after = std::fs::read(file(
            app_root.path(),
            &format!("{}{PIN_SUFFIX}", hex_of(&longer)),
        ))
        .unwrap();
        assert_eq!(before, after);
        assert_eq!(load(app_root.path()).unwrap()[0], pinned);
    }

    #[test]
    fn a_record_that_does_not_verify_is_not_pinned() {
        let app_root = tempfile::TempDir::new().unwrap();
        let a = key(2);
        // The signer is not a key of the record.
        let record = root_with(&[(ADD, &a, &key(3))]);
        let refusal =
            write_principal_pin(app_root.path(), &node(), &record, &digest(1)).unwrap_err();
        assert_eq!(refusal.code(), "principal_record_signer_not_active");
        assert!(load(app_root.path()).unwrap().is_empty());
    }

    #[test]
    fn an_edited_record_file_fails_load() {
        let app_root = tempfile::TempDir::new().unwrap();
        let (root, a, b) = (key(1), key(2), key(3));
        let record = root_with(&[(ADD, &root, &a)]);
        write_principal_pin(app_root.path(), &node(), &record, &digest(1)).unwrap();
        // The file now holds a longer, valid record: its head no longer
        // matches the pin.
        let longer = root_with(&[(ADD, &root, &a), (ADD, &a, &b)]);
        std::fs::write(
            file(app_root.path(), &record_name(&record)),
            serde_json::to_string(&longer).unwrap(),
        )
        .unwrap();
        assert_eq!(
            load(app_root.path()).unwrap_err().code(),
            "principal_pin_invalid"
        );
        // A record edited so it no longer verifies.
        let mut edited = record.clone();
        edited.events[0].body.subject = format!("fp:{}", "ab".repeat(32));
        std::fs::write(
            file(app_root.path(), &record_name(&record)),
            serde_json::to_string(&edited).unwrap(),
        )
        .unwrap();
        assert_eq!(
            load(app_root.path()).unwrap_err().code(),
            "principal_pin_invalid"
        );
    }

    #[test]
    fn an_edited_or_foreign_signed_pin_fails_load() {
        let app_root = tempfile::TempDir::new().unwrap();
        let (root, a) = (key(1), key(2));
        let record = root_with(&[(ADD, &root, &a)]);
        write_principal_pin(app_root.path(), &node(), &record, &digest(1)).unwrap();
        let pin_path = file(app_root.path(), &format!("{}{PIN_SUFFIX}", hex_of(&record)));
        let good = std::fs::read_to_string(&pin_path).unwrap();
        // Edited body under the original signature line.
        std::fs::write(&pin_path, good.replace("\"head_seq\":1", "\"head_seq\":2")).unwrap();
        assert_eq!(
            load(app_root.path()).unwrap_err().code(),
            "principal_pin_invalid"
        );
        // Signed by another key.
        std::fs::remove_file(&pin_path).unwrap();
        write_principal_pin(app_root.path(), &key(8), &record, &digest(1)).unwrap();
        assert_eq!(
            load(app_root.path()).unwrap_err().code(),
            "principal_pin_invalid"
        );
    }

    #[test]
    fn a_pin_whose_head_differs_from_its_record_fails_load() {
        let app_root = tempfile::TempDir::new().unwrap();
        let (root, a, b) = (key(1), key(2), key(3));
        let short = root_with(&[(ADD, &root, &a)]);
        let longer = root_with(&[(ADD, &root, &a), (ADD, &a, &b)]);
        write_principal_pin(app_root.path(), &node(), &longer, &digest(1)).unwrap();
        // The pin file of the short record, node-signed, put over it: the
        // record file at its head is missing.
        let other = tempfile::TempDir::new().unwrap();
        write_principal_pin(other.path(), &node(), &short, &digest(1)).unwrap();
        let name = format!("{}{PIN_SUFFIX}", hex_of(&short));
        std::fs::copy(file(other.path(), &name), file(app_root.path(), &name)).unwrap();
        assert_eq!(
            load(app_root.path()).unwrap_err().code(),
            "principal_pin_invalid"
        );
        // The file at the short head's name holds another head: refused too.
        std::fs::write(
            file(app_root.path(), &record_name(&short)),
            serde_json::to_string(&longer).unwrap(),
        )
        .unwrap();
        assert_eq!(
            load(app_root.path()).unwrap_err().code(),
            "principal_pin_invalid"
        );
    }

    #[test]
    fn a_record_no_pin_names_is_ignored_by_load() {
        let app_root = tempfile::TempDir::new().unwrap();
        let (root, a, b) = (key(1), key(2), key(3));
        let short = root_with(&[(ADD, &root, &a)]);
        let longer = root_with(&[(ADD, &root, &a), (ADD, &a, &b)]);
        let pinned = write_principal_pin(app_root.path(), &node(), &short, &digest(1)).unwrap();
        std::fs::write(
            file(app_root.path(), &record_name(&longer)),
            serde_json::to_string(&longer).unwrap(),
        )
        .unwrap();
        assert_eq!(load(app_root.path()).unwrap(), [pinned]);
        // A malformed record file name is still refused.
        std::fs::write(
            file(app_root.path(), &format!("{}.record.json", hex_of(&short))),
            "{}",
        )
        .unwrap();
        assert_eq!(
            load(app_root.path()).unwrap_err().code(),
            "principal_pin_invalid"
        );
    }

    #[test]
    fn an_interrupted_repin_leaves_the_old_pin_loading_and_the_rerun_completes() {
        let app_root = tempfile::TempDir::new().unwrap();
        let (root, a, b) = (key(1), key(2), key(3));
        let short = root_with(&[(ADD, &root, &a)]);
        let longer = root_with(&[(ADD, &root, &a), (ADD, &a, &b)]);
        write_principal_pin(app_root.path(), &node(), &short, &digest(1)).unwrap();
        // The crash: only the new head's record file was written.
        std::fs::write(
            file(app_root.path(), &record_name(&longer)),
            serde_json::to_string(&longer).unwrap(),
        )
        .unwrap();
        let loaded = load(app_root.path()).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].record.head_seq(), 1);

        let done = write_principal_pin(app_root.path(), &node(), &longer, &digest(2)).unwrap();
        assert_eq!(done.record.head_seq(), 2);
        let loaded = load(app_root.path()).unwrap();
        assert_eq!(loaded, [done]);
        // The replaced head's record file is gone.
        assert!(!file(app_root.path(), &record_name(&short)).exists());
        assert!(file(app_root.path(), &record_name(&longer)).exists());
    }

    #[test]
    fn a_replacement_a_crash_interrupted_is_recovered_at_load_and_a_stray_file_is_still_refused() {
        for committed in [false, true] {
            let app_root = tempfile::TempDir::new().unwrap();
            let (root, a, b) = (key(1), key(2), key(3));
            let short = root_with(&[(ADD, &root, &a)]);
            let longer = root_with(&[(ADD, &root, &a), (ADD, &a, &b)]);
            write_principal_pin(app_root.path(), &node(), &short, &digest(1)).unwrap();
            let pin_id = revoke_principal_pin(
                app_root.path(),
                &node(),
                &short.principal,
                "rotated",
                &digest(2),
            )
            .unwrap();
            write_principal_pin(app_root.path(), &node(), &longer, &digest(3)).unwrap();
            let dir = principal_pins_dir(app_root.path());
            let pin_name = format!("{}{PIN_SUFFIX}", hex_of(&longer));
            let tombstone_name = format!("{pin_id}.json");
            for (directory, name) in [
                (dir.clone(), pin_name),
                (dir.join(PRINCIPAL_PIN_REVOKED_DIR), tombstone_name),
            ] {
                let bytes = std::fs::read(directory.join(&name)).unwrap();
                lillux::PinnedDirectory::open(&directory)
                    .unwrap()
                    .unwrap()
                    .plant_interrupted_conditional_replacement(OsStr::new(&name), &bytes, committed)
                    .unwrap();
            }

            let loaded = load(app_root.path());
            assert!(loaded.is_ok(), "committed {committed}: {:?}", loaded.err());
            assert_eq!(loaded.unwrap()[0].record.head_seq(), 2);
            for directory in [dir.clone(), dir.join(PRINCIPAL_PIN_REVOKED_DIR)] {
                let left: Vec<String> = std::fs::read_dir(&directory)
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                    .filter(|entry| entry.starts_with('.'))
                    .collect();
                assert!(left.is_empty(), "committed {committed}: {left:?}");
            }

            std::fs::write(dir.join("stray.json"), b"not a pin").unwrap();
            assert_eq!(
                load(app_root.path()).unwrap_err().code(),
                "principal_pin_invalid"
            );
        }
    }

    #[test]
    fn an_unpin_tombstone_survives_a_put_back_pin_file() {
        let app_root = tempfile::TempDir::new().unwrap();
        let (root, a) = (key(1), key(2));
        let record = root_with(&[(ADD, &root, &a)]);
        let entry = write_principal_pin(app_root.path(), &node(), &record, &digest(1)).unwrap();
        let name = format!("{}{PIN_SUFFIX}", hex_of(&record));
        let saved = std::fs::read(file(app_root.path(), &name)).unwrap();

        let id = revoke_principal_pin(
            app_root.path(),
            &node(),
            &record.principal,
            "lost the key",
            &digest(2),
        )
        .unwrap();
        assert_eq!(id, entry.pin_id);
        assert!(load(app_root.path()).unwrap().is_empty());
        // Put the pin file back: the tombstone still wins.
        std::fs::write(file(app_root.path(), &name), saved).unwrap();
        assert!(load(app_root.path()).unwrap().is_empty());
        // The same pin cannot be written again; with nothing pinned a
        // revoke has nothing to withdraw.
        let again = write_principal_pin(app_root.path(), &node(), &record, &digest(1)).unwrap_err();
        assert_eq!(again.code(), "principal_pin_revoked");
        let none = revoke_principal_pin(
            app_root.path(),
            &node(),
            &record.principal,
            "again",
            &digest(3),
        )
        .unwrap_err();
        assert_eq!(none.code(), "principal_pin_unknown");
    }

    #[test]
    fn the_report_lists_revokes_first_then_the_keys() {
        let (root, a, b) = (key(1), key(2), key(3));
        let old = root_with(&[(ADD, &root, &a)]).verify().unwrap();
        let new = root_with(&[
            (ADD, &root, &a),
            (ADD, &root, &b),
            (REVOKE, &root, &a),
            (PrincipalEventKind::RetireKey, &root, &b),
        ])
        .verify()
        .unwrap();
        let report = pin_report(Some(&old), &new);
        let seqs: Vec<(u64, PrincipalEventKind)> = report
            .added_events
            .iter()
            .map(|event| (event.seq, event.kind))
            .collect();
        assert_eq!(
            seqs,
            [(3, REVOKE), (2, ADD), (4, PrincipalEventKind::RetireKey)]
        );
        assert_eq!(report.keys.len(), 3);
        assert_eq!(report.keys[1].1, PrincipalKeyState::Revoked);
        assert_eq!(report.keys[2].1, PrincipalKeyState::Retired);
        // Nothing pinned: every event is listed.
        assert_eq!(pin_report(None, &new).added_events.len(), 4);
    }

    // ── Self-extension ───────────────────────────────────────────────

    fn fp(key: &SigningKey) -> String {
        format!(
            "fp:{}",
            lillux::signature::compute_fingerprint(&key.verifying_key())
        )
    }

    /// Every file under the pin store with its bytes, to prove a refusal
    /// wrote nothing.
    fn snapshot(app_root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        fn visit(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    visit(&path, out);
                } else {
                    out.push((path.clone(), std::fs::read(&path).unwrap()));
                }
            }
        }
        let mut out = Vec::new();
        visit(&principal_pins_dir(app_root), &mut out);
        out.sort();
        out
    }

    /// A node with `pinned` pinned by the operator; returns its root.
    fn pinned_node(
        events: &[(PrincipalEventKind, &SigningKey, &SigningKey)],
    ) -> (tempfile::TempDir, PrincipalRecord) {
        let app_root = tempfile::TempDir::new().unwrap();
        let record = root_with(events);
        write_principal_pin(app_root.path(), &node(), &record, &digest(1)).unwrap();
        (app_root, record)
    }

    fn extend(
        app_root: &Path,
        record: &PrincipalRecord,
        submitter: &SigningKey,
        quota: Option<u64>,
    ) -> Result<PrincipalExtension, PrincipalPinRefusal> {
        extend_principal_pin(app_root, &node(), record, &fp(submitter), quota, &digest(2))
    }

    fn pinned_head(app_root: &Path) -> String {
        load(app_root).unwrap()[0].record.head_digest().to_owned()
    }

    #[test]
    fn principal_record_extend_by_an_active_key_is_pinned_and_journaled() {
        let (root, k2, k3) = (key(1), key(2), key(3));
        let (app_root, _) = pinned_node(&[(ADD, &root, &k2)]);
        let extended = root_with(&[(ADD, &root, &k2), (ADD, &k2, &k3)]);
        let outcome = extend(app_root.path(), &extended, &k2, Some(3)).unwrap();
        assert_eq!(outcome.previous.head_seq(), 1);
        assert_eq!(outcome.pinned.record.head_seq(), 2);
        assert_eq!(
            pinned_head(app_root.path()),
            extended.verify().unwrap().head_digest()
        );
        let events = unconfirmed_extension_events(
            app_root.path(),
            &node().verifying_key(),
            &outcome.pinned.record,
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, ADD);
        assert_eq!(events[0].subject, fp(&k3));
        assert_eq!(events[0].submitted_by, fp(&k2));
    }

    #[test]
    fn principal_record_extend_verifies_the_extension_from_the_inception() {
        let (root, k2, k3) = (key(1), key(2), key(3));
        let (app_root, _) = pinned_node(&[(ADD, &root, &k2)]);
        let mut extended = root_with(&[(ADD, &root, &k2), (ADD, &k2, &k3)]);
        extended.events[1].signature = extended.events[0].signature.clone();
        let before = snapshot(app_root.path());
        let refusal = extend(app_root.path(), &extended, &k2, Some(3)).unwrap_err();
        assert_eq!(refusal.code(), "principal_record_bad_signature");
        assert_eq!(
            snapshot(app_root.path()),
            before,
            "a refusal writes nothing"
        );
    }

    #[test]
    fn principal_record_extend_refuses_a_fork_and_pins_nothing() {
        let (root, k2, k3, k4) = (key(1), key(2), key(3), key(4));
        let (app_root, _) = pinned_node(&[(ADD, &root, &k2)]);
        // A different first event: the chain diverges from the pinned one.
        let forked = root_with(&[(ADD, &root, &k3), (ADD, &k3, &k4)]);
        let before = snapshot(app_root.path());
        let refusal = extend(app_root.path(), &forked, &k2, Some(5)).unwrap_err();
        assert_eq!(refusal.code(), "principal_record_fork");
        assert_eq!(snapshot(app_root.path()), before);
    }

    #[test]
    fn principal_record_extend_refuses_an_older_record_and_a_repeat() {
        let (root, k2, k3) = (key(1), key(2), key(3));
        let (app_root, _) = pinned_node(&[(ADD, &root, &k2), (ADD, &k2, &k3)]);
        let older = root_with(&[(ADD, &root, &k2)]);
        assert_eq!(
            extend(app_root.path(), &older, &k2, None)
                .unwrap_err()
                .code(),
            "principal_pin_behind"
        );
        let same = root_with(&[(ADD, &root, &k2), (ADD, &k2, &k3)]);
        assert_eq!(
            extend(app_root.path(), &same, &k2, None)
                .unwrap_err()
                .code(),
            "principal_extend_nothing_new"
        );
    }

    #[test]
    fn principal_record_extend_refuses_a_submitter_not_active_before_the_extension() {
        let (root, k2, k3, stranger) = (key(1), key(2), key(3), key(50));
        let (app_root, _) = pinned_node(&[(ADD, &root, &k2)]);
        let extended = root_with(&[(ADD, &root, &k2), (ADD, &k2, &k3)]);
        let before = snapshot(app_root.path());
        // A key the record never names, and a key the extension itself adds,
        // do not speak for the principal.
        for submitter in [&stranger, &k3] {
            let refusal = extend(app_root.path(), &extended, submitter, None).unwrap_err();
            assert_eq!(refusal.code(), "principal_extend_not_speaking");
        }
        assert_eq!(snapshot(app_root.path()), before);
    }

    #[test]
    fn principal_record_extend_refuses_a_retired_or_revoked_submitter() {
        let (root, k2, k3) = (key(1), key(2), key(3));
        let (revoked_root, _) = pinned_node(&[(ADD, &root, &k2), (REVOKE, &root, &k2)]);
        let extended = root_with(&[(ADD, &root, &k2), (REVOKE, &root, &k2), (ADD, &root, &k3)]);
        let refusal = extend(revoked_root.path(), &extended, &k2, None).unwrap_err();
        assert_eq!(refusal.code(), "principal_extend_key_not_active");
        let (retired_root, _) = pinned_node(&[
            (ADD, &root, &k2),
            (PrincipalEventKind::RetireKey, &root, &k2),
        ]);
        let extended = root_with(&[
            (ADD, &root, &k2),
            (PrincipalEventKind::RetireKey, &root, &k2),
            (ADD, &root, &k3),
        ]);
        let refusal = extend(retired_root.path(), &extended, &k2, None).unwrap_err();
        assert_eq!(refusal.code(), "principal_extend_key_not_active");
    }

    #[test]
    fn principal_record_extend_stays_within_the_key_quota() {
        let (root, k2, k3) = (key(1), key(2), key(3));
        let (app_root, _) = pinned_node(&[(ADD, &root, &k2)]);
        let extended = root_with(&[(ADD, &root, &k2), (ADD, &k2, &k3)]);
        let before = snapshot(app_root.path());
        let refusal = extend(app_root.path(), &extended, &k2, Some(2)).unwrap_err();
        assert_eq!(refusal.code(), "principal_extend_over_quota");
        assert_eq!(snapshot(app_root.path()), before);
        // Exactly at the quota is within it.
        extend(app_root.path(), &extended, &k2, Some(3)).unwrap();
    }

    #[test]
    fn principal_record_extend_over_quota_can_still_shed_a_key() {
        let (root, k2, k3) = (key(1), key(2), key(3));
        let (app_root, _) = pinned_node(&[(ADD, &root, &k2), (ADD, &k2, &k3)]);
        let shed = root_with(&[(ADD, &root, &k2), (ADD, &k2, &k3), (REVOKE, &root, &k3)]);
        extend(app_root.path(), &shed, &k2, Some(1)).unwrap();
    }

    #[test]
    fn principal_record_extend_never_pins_a_principal_the_node_does_not_pin() {
        let (root, k2) = (key(1), key(2));
        let app_root = tempfile::TempDir::new().unwrap();
        let record = root_with(&[(ADD, &root, &k2)]);
        let refusal = extend(app_root.path(), &record, &k2, None).unwrap_err();
        assert_eq!(refusal.code(), "principal_pin_unknown");
        assert!(snapshot(app_root.path()).is_empty());
        assert!(load(app_root.path()).unwrap().is_empty());
    }

    #[test]
    fn principal_record_extend_lists_revokes_first_with_the_submitting_key() {
        let (root, k2, k3, k4) = (key(1), key(2), key(3), key(4));
        let (app_root, _) = pinned_node(&[(ADD, &root, &k2), (ADD, &k2, &k3)]);
        let first = root_with(&[(ADD, &root, &k2), (ADD, &k2, &k3), (ADD, &k3, &k4)]);
        extend(app_root.path(), &first, &k3, Some(5)).unwrap();
        let second = root_with(&[
            (ADD, &root, &k2),
            (ADD, &k2, &k3),
            (ADD, &k3, &k4),
            (REVOKE, &k4, &k3),
        ]);
        let outcome = extend(app_root.path(), &second, &k4, Some(5)).unwrap();
        let events = unconfirmed_extension_events(
            app_root.path(),
            &node().verifying_key(),
            &outcome.pinned.record,
        )
        .unwrap();
        let shown: Vec<(u64, PrincipalEventKind, String, String)> = events
            .iter()
            .map(|e| (e.seq, e.kind, e.subject.clone(), e.submitted_by.clone()))
            .collect();
        assert_eq!(
            shown,
            [(4, REVOKE, fp(&k3), fp(&k4)), (3, ADD, fp(&k4), fp(&k3)),],
            "the added revoke is first and names the key that submitted it"
        );
    }

    #[test]
    fn principal_record_extend_is_cleared_by_the_operator_pin() {
        let (root, k2, k3) = (key(1), key(2), key(3));
        let (app_root, _) = pinned_node(&[(ADD, &root, &k2)]);
        let extended = root_with(&[(ADD, &root, &k2), (ADD, &k2, &k3)]);
        let outcome = extend(app_root.path(), &extended, &k2, None).unwrap();
        let journal = principal_pins_dir(app_root.path())
            .join(PRINCIPAL_EXTENSIONS_DIR)
            .join(format!("{}.json", hex_of(&extended)));
        assert!(journal.exists());
        // The operator pins the head the person confirmed.
        write_principal_pin(app_root.path(), &node(), &extended, &digest(3)).unwrap();
        assert!(!journal.exists());
        let events = unconfirmed_extension_events(
            app_root.path(),
            &node().verifying_key(),
            &outcome.pinned.record,
        )
        .unwrap();
        assert!(events.is_empty());
    }

    #[test]
    fn principal_record_extend_journal_that_is_not_node_signed_is_refused() {
        let (root, k2, k3) = (key(1), key(2), key(3));
        let (app_root, _) = pinned_node(&[(ADD, &root, &k2)]);
        let extended = root_with(&[(ADD, &root, &k2), (ADD, &k2, &k3)]);
        extend(app_root.path(), &extended, &k2, None).unwrap();
        let journal = principal_pins_dir(app_root.path())
            .join(PRINCIPAL_EXTENSIONS_DIR)
            .join(format!("{}.json", hex_of(&extended)));
        std::fs::write(&journal, b"{}").unwrap();
        assert_eq!(
            load(app_root.path()).unwrap_err().code(),
            "principal_pin_invalid"
        );
    }

    #[test]
    fn principal_record_extend_a_registry_load_never_puts_back_a_revoked_key() {
        use crate::authority::trust::SuccessionGraph;
        let (root, k2, k3) = (key(1), key(2), key(3));
        let (app_root, _) = pinned_node(&[(ADD, &root, &k2), (ADD, &root, &k3)]);
        let view = PrincipalPinView::shared_for(app_root.path());
        attach_principal_pins(app_root.path(), &node().verifying_key(), &view).unwrap();
        let revoked = root_with(&[(ADD, &root, &k2), (ADD, &root, &k3), (REVOKE, &k2, &k3)]);

        // Loads run while the extension is pinned and swapped.
        let loader = {
            let (view, path) = (view.clone(), app_root.path().to_owned());
            std::thread::spawn(move || {
                for _ in 0..200 {
                    attach_principal_pins(&path, &node().verifying_key(), &view).unwrap();
                }
            })
        };
        extend(app_root.path(), &revoked, &k2, None).unwrap();
        loader.join().unwrap();
        // And a load that comes after the extension.
        attach_principal_pins(app_root.path(), &node().verifying_key(), &view).unwrap();

        assert_eq!(view.current_pins()[0].record.head_seq(), 3);
        let graph = SuccessionGraph::build(&[], &[]).with_pin_view(view);
        let k3_bare = lillux::signature::compute_fingerprint(&k3.verifying_key());
        assert_eq!(
            graph.ownership_of(&k3_bare).unwrap_err().code(),
            "owner_key_not_active"
        );
    }
}
