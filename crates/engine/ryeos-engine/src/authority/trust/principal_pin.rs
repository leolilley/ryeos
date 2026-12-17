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
//!   removed, best effort, by the next successful pin of its principal.
//!
//! Layout below `<app_root>/.ryeos/node/trust/principals/`:
//!
//! ```text
//! <pid hex>.<head digest>.record.json
//!                           the full record at that head, exactly as pinned
//!                           (not node-signed)
//! <pid hex>.pin.json        node-signed pin of the head the node accepted
//! revoked/<pin id>.json     node-signed tombstone of one pin
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use lillux::Sha256Digest;
use lillux::crypto::{Ed25519SigningKey, PublicKey};
use ryeos_state::principal_id::{PRINCIPAL_ID_V1_PREFIX, PrincipalId};
use serde::{Deserialize, Serialize};

use super::principal_record::{
    PrincipalEventKind, PrincipalHeadRelation, PrincipalKeyState, PrincipalRecord,
    PrincipalRecordRefusal, VerifiedPrincipalRecord, compare_principal_heads,
};
use super::{
    MAX_TRUST_DIRECTORY_BYTES, MAX_TRUST_DOCUMENT_BYTES, MAX_TRUST_DOCUMENTS,
    MAX_TRUST_TRAVERSAL_ENTRIES, NODE_TRUST_DIR, verify_node_signed_text,
};

/// Schema tag of the signed pin body.
pub const PRINCIPAL_PIN_SCHEMA: &str = "ryeos/principal-pin/v2";
/// Domain separator of the pin id.
const SIGNING_DOMAIN: &str = "ryeos-principal-pin-v1";
const STORE_SCHEMA_VERSION: u32 = 2;
/// The pin store version this build reads, for readers outside the store.
pub const PRINCIPAL_PIN_STORE_SCHEMA_VERSION: u32 = STORE_SCHEMA_VERSION;
/// The store version whose pins named the head as bare hex.
const RETIRED_STORE: u32 = 1;
/// Directory of pinned records below `<app_root>/.ryeos/node/trust`.
pub const PRINCIPAL_PINS_DIR: &str = "principals";
/// Directory of tombstones inside it.
pub const PRINCIPAL_PIN_REVOKED_DIR: &str = "revoked";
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

/// The hex of a principal id (`pid:v1:<hex>`): exactly 64 lowercase hex,
/// judged as a fingerprint. Heads, request digests and pin ids keep
/// [`is_digest`].
fn is_principal_hex(value: &str) -> bool {
    lillux::crypto::Fingerprint::parse(value).is_ok()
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
    #[error(
        "principal_pin_schema_retired: {path} was written before pins named the head as \
         `sha256:<hex>`. Remove the pins directory with the node stopped and pin again on this \
         release with `ryeos trust principal pin`"
    )]
    SchemaRetired { path: String },
    #[error("principal_pin_store: {0}")]
    Store(String),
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
            Self::SchemaRetired { .. } => "principal_pin_schema_retired",
            Self::Store(_) => "principal_pin_store",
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
    /// Tagged `sha256:<hex>` digest of the record's last event; the tagged
    /// inception digest when none.
    pub head_digest: String,
    /// Digest of the request that carried the record, for the receipt.
    pub request_digest: String,
}

impl PrincipalPinBody {
    fn signing_string(&self) -> Result<String, PrincipalPinRefusal> {
        let body = serde_json::to_string(self)
            .map_err(|error| PrincipalPinRefusal::Malformed(format!("serialize pin: {error}")))?;
        Ok(format!("{SIGNING_DOMAIN}\n{body}"))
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
    (is_principal_hex(hex) && is_digest(head)).then_some((hex, head))
}

/// The bare hex of a tagged head digest, as record file names carry it.
fn head_file_text(head: &str) -> &str {
    head.strip_prefix("sha256:").unwrap_or(head)
}

fn hex_of_principal(principal: &str) -> Option<&str> {
    principal
        .strip_prefix(PRINCIPAL_ID_V1_PREFIX)
        .filter(|hex| is_principal_hex(hex))
}

struct RawStore {
    pins: Vec<(PathBuf, PrincipalPinBody, String)>,
    /// Keyed by (principal hex, head digest named by the file).
    records: BTreeMap<(String, String), (PathBuf, PrincipalRecord)>,
    tombstoned: BTreeSet<String>,
}

fn read_raw(app_root: &Path, node_key: &PublicKey) -> Result<RawStore, PrincipalPinRefusal> {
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
            if tombstone.schema_version == RETIRED_STORE {
                return Err(PrincipalPinRefusal::SchemaRetired {
                    path: path.display().to_string(),
                });
            }
            if tombstone.schema_version != STORE_SCHEMA_VERSION || tombstone.pin_id != id {
                return Err(invalid(
                    &path,
                    "names a different pin id or an unknown schema".into(),
                ));
            }
            raw.tombstoned.insert(tombstone.pin_id);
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
        } else if let Some(hex) = name
            .strip_suffix(PIN_SUFFIX)
            .filter(|h| is_principal_hex(h))
        {
            let body: PrincipalPinBody = serde_json::from_str(&signed_body(&path)?)
                .map_err(|e| invalid(&path, format!("is not a principal pin: {e}")))?;
            if body.schema == "ryeos/principal-pin/v1" {
                return Err(PrincipalPinRefusal::SchemaRetired {
                    path: path.display().to_string(),
                });
            }
            let named = body
                .principal_id()
                .map_err(|e| invalid(&path, e.to_string()))?;
            if body.schema != PRINCIPAL_PIN_SCHEMA
                || hex_of_principal(&body.principal) != Some(hex)
                || named.to_string() != body.principal
                || Sha256Digest::parse(&body.head_digest).is_err()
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

/// Every pin in force, each record judged under the row its owner takes.
fn assemble(
    raw: &RawStore,
    facts: &super::PrincipalOwnerFacts,
) -> Result<Vec<PrincipalPinEntry>, PrincipalPinRefusal> {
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
        let Some((record_path, record)) = raw
            .records
            .get(&(hex.to_owned(), head_file_text(&body.head_digest).to_owned()))
        else {
            return Err(invalid(format!(
                "has no record file for its head {}",
                body.head_digest
            )));
        };
        let verified =
            record
                .verify_owned(facts)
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
    node_verifying_key: &PublicKey,
) -> Result<Vec<PrincipalPinEntry>, PrincipalPinRefusal> {
    let facts = super::PrincipalOwnerFacts::load(app_root, node_verifying_key)
        .map_err(|error| PrincipalPinRefusal::Store(error.to_string()))?;
    assemble(&read_raw(app_root, node_verifying_key)?, &facts)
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
    node_key: &Ed25519SigningKey,
) -> Result<(), PrincipalPinRefusal> {
    let signed = lillux::signature::sign_content(body, node_key, "#", None);
    write_bytes(directory, name, signed.as_bytes())
}

/// Pin, on the node at `app_root`, a record rooted at `root` whose root adds
/// each of `added`, through the node's pin writer, so a store loaded from
/// `app_root` afterwards resolves each added key to `root`'s principal. For
/// tests that join a second key to an owner the way a node does. A principal
/// already pinned with a different history is refused as a fork.
#[cfg(any(test, feature = "test-support"))]
pub fn pin_principal_record_for_tests(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    root: &Ed25519SigningKey,
    added: &[&Ed25519SigningKey],
) -> Result<PrincipalPinEntry, PrincipalPinRefusal> {
    let events: Vec<(
        super::PrincipalEventKind,
        &Ed25519SigningKey,
        &Ed25519SigningKey,
    )> = added
        .iter()
        .map(|key| (super::PrincipalEventKind::AddKey, root, *key))
        .collect();
    let record = super::principal_record_for_tests(root, &events);
    write_principal_pin(
        app_root,
        node_key,
        &record,
        &lillux::sha256_hex(b"ryeos/principal-pin-test/v1"),
    )
}

/// Pin `record`: verify it, compare it with the record already pinned for the
/// principal, then write the record file and the node-signed pin, in that
/// order, then remove the principal's record files the new pin does not name.
/// A pinned record may be extended or repeated, never replaced by an older one
/// or a different history.
pub fn write_principal_pin(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    record: &PrincipalRecord,
    request_digest: &str,
) -> Result<PrincipalPinEntry, PrincipalPinRefusal> {
    let facts = super::PrincipalOwnerFacts::load(app_root, &node_key.verifying_key())
        .map_err(|error| PrincipalPinRefusal::Store(error.to_string()))?;
    let verified = record
        .verify_owned(&facts)
        .map_err(PrincipalPinRefusal::Record)?;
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
    let existing = assemble(&raw, &facts)?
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

    let body = PrincipalPinBody {
        schema: PRINCIPAL_PIN_SCHEMA.to_owned(),
        principal,
        head_seq: verified.head_seq(),
        head_digest: verified.head_digest().to_owned(),
        request_digest: request_digest.to_owned(),
    };
    let pin_id = body.id()?;
    if raw.tombstoned.contains(&pin_id) {
        return Err(PrincipalPinRefusal::Revoked { pin_id });
    }
    let record_text = serde_json::to_string(record).map_err(store_error)?;
    let pin_text = serde_json::to_string(&body).map_err(store_error)?;
    let directory = lillux::PinnedDirectory::open_or_create(&principal_pins_dir(app_root))
        .map_err(store_error)?;
    let head = head_file_text(verified.head_digest()).to_owned();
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

/// Withdraw the pin now in force for `principal` (`pid:v1:<hex>`) by writing
/// the tombstone of its pin id, and return that id. A put-back pin file with
/// the same id stays dead.
pub fn revoke_principal_pin(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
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

    #[test]
    fn uppercase_principal_hex_is_refused_while_digests_keep_their_check() {
        let upper = "AB".repeat(32);
        let lower = upper.to_ascii_lowercase();
        // Fingerprint half: the principal hex and the names built on it.
        assert!(!is_principal_hex(&upper));
        assert!(is_principal_hex(&lower));
        assert_eq!(hex_of_principal(&format!("pid:v1:{upper}")), None);
        assert_eq!(
            hex_of_principal(&format!("pid:v1:{lower}")),
            Some(lower.as_str())
        );
        assert_eq!(
            record_file_name(&format!("{upper}.{lower}.record.json")),
            None
        );
        // Digest half: the same uppercase input was refused by `is_digest`
        // before this split and still is; lowercase is still accepted.
        assert!(!is_digest(&upper));
        assert!(is_digest(&lower));
        assert_eq!(
            record_file_name(&format!("{lower}.{upper}.record.json")),
            None
        );
    }
    use crate::authority::trust::principal_record::principal_record_for_tests;

    fn key(byte: u8) -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[byte; 32])
    }

    fn digest(n: u8) -> String {
        lillux::sha256_hex(&[n])
    }

    const ADD: PrincipalEventKind = PrincipalEventKind::AddKey;
    const REVOKE: PrincipalEventKind = PrincipalEventKind::RevokeKey;

    fn root_with(
        events: &[(PrincipalEventKind, &Ed25519SigningKey, &Ed25519SigningKey)],
    ) -> PrincipalRecord {
        principal_record_for_tests(&key(1), events)
    }

    fn hex_of(record: &PrincipalRecord) -> String {
        hex_of_principal(&record.principal).unwrap().to_owned()
    }

    fn node() -> Ed25519SigningKey {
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
            head_file_text(record.verify().unwrap().head_digest())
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
    fn a_pin_names_its_head_tagged_and_the_record_file_by_the_bare_hex() {
        let app_root = tempfile::TempDir::new().unwrap();
        let record = root_with(&[(ADD, &key(1), &key(2))]);
        let written = write_principal_pin(app_root.path(), &node(), &record, &digest(1)).unwrap();
        let head = written.record.head_digest().to_owned();
        assert!(head.starts_with("sha256:"));
        let pin = std::fs::read_to_string(file(
            app_root.path(),
            &format!("{}{PIN_SUFFIX}", hex_of(&record)),
        ))
        .unwrap();
        assert!(pin.contains(&format!("\"head_digest\":\"{head}\"")));
        assert!(pin.contains(PRINCIPAL_PIN_SCHEMA));
        assert!(file(app_root.path(), &record_name(&record)).exists());
        assert!(!record_name(&record).contains(':'));
    }

    #[test]
    fn a_retired_store_pin_or_tombstone_is_refused_with_the_cure() {
        let (root, a) = (key(1), key(2));
        let record = root_with(&[(ADD, &root, &a)]);

        // A pin of the retired schema, whose head was bare hex.
        let app_root = tempfile::TempDir::new().unwrap();
        write_principal_pin(app_root.path(), &node(), &record, &digest(1)).unwrap();
        let pin_path = file(app_root.path(), &format!("{}{PIN_SUFFIX}", hex_of(&record)));
        let head = record.verify().unwrap().head_digest().to_owned();
        let retired_body = format!(
            "{{\"schema\":\"ryeos/principal-pin/v1\",\"principal\":\"{}\",\"head_seq\":1,\
             \"head_digest\":\"{}\",\"request_digest\":\"{}\"}}",
            record.principal,
            head_file_text(&head),
            digest(1)
        );
        let signed = lillux::signature::sign_content(&retired_body, &node(), "#", None);
        std::fs::write(&pin_path, signed).unwrap();
        let refused = load(app_root.path()).unwrap_err();
        assert_eq!(refused.code(), "principal_pin_schema_retired");
        let message = refused.to_string();
        assert!(message.contains("Remove the pins directory"), "{message}");
        assert!(message.contains("ryeos trust principal pin"), "{message}");

        // A tombstone of the retired store version.
        let app_root = tempfile::TempDir::new().unwrap();
        write_principal_pin(app_root.path(), &node(), &record, &digest(1)).unwrap();
        let pin_id = revoke_principal_pin(
            app_root.path(),
            &node(),
            &record.principal,
            "old",
            &digest(2),
        )
        .unwrap();
        let tombstone_path = principal_pins_dir(app_root.path())
            .join(PRINCIPAL_PIN_REVOKED_DIR)
            .join(format!("{pin_id}.json"));
        let retired = PrincipalPinTombstone {
            schema_version: RETIRED_STORE,
            pin_id,
            principal: record.principal.clone(),
            reason: "old".into(),
            request_digest: digest(2),
        };
        let signed = lillux::signature::sign_content(
            &serde_json::to_string(&retired).unwrap(),
            &node(),
            "#",
            None,
        );
        std::fs::write(&tombstone_path, signed).unwrap();
        assert_eq!(
            load(app_root.path()).unwrap_err().code(),
            "principal_pin_schema_retired"
        );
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
}
