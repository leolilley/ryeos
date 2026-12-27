//! `ryeos node reset accounting-ledger`: the one cure for an accounting ledger
//! whose stored format is older than this build.
//!
//! The ledger is `accounting.sqlite3` with its `-wal` and `-shm` files, the
//! `accounting.initialized` marker and the `accounting.financial-anchor`
//! restore guard. The reset is a format cut and nothing else: it runs only on
//! an OLDER stored schema, one step from any earlier version, never chained;
//! a ledger at the current version or a newer one is refused with its own
//! typed code. It removes the ledger and its anchor together, never the
//! anchor alone, and it keeps the credential binding key.
//!
//! Authority is the operator's signing key. The operator's CLI reads the
//! stored schema number and the ledger file's sha256 and signs them into the
//! request; under the locks the handler reads both again and refuses typed on
//! any difference (`ledger_changed_since_consent`). Before it removes
//! anything it appends a record to `accounting.resets` in runtime state,
//! outside the ledger unit: the node signs it under the operator-signed
//! request it embeds. The file is only ever extended; an entry is never
//! dropped. If that write fails nothing is removed.
//!
//! The old ledger is not decoded (clean cut): the record says
//! `held: not read (schema N)`. A pre-reset copy of the old file put back
//! after the reset is an older version and is refused when the ledger opens,
//! which is the restore guard.
//!
//! The stored version is read from the file header, not by opening the
//! database: that creates, reads and modifies nothing, and needs no native
//! session. The header holds the last checkpointed page, so a ledger with a
//! non-empty write-ahead log is refused (`ledger_wal_not_checkpointed`).

use std::ffi::OsStr;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use ryeos_app::accounting_anchor::{ACCOUNTING_ANCHOR_FILENAME, read_last_valid_record};
use ryeos_app::accounting_db::{
    ACCOUNTING_APP_ID, ACCOUNTING_DB_FILENAME, ACCOUNTING_INITIALIZED_FILENAME,
    ACCOUNTING_SCHEMA_VERSION,
};
use ryeos_app::accounting_version::{ACCOUNTING_LEDGER_WAL_CURE, read_ledger_header, wal_is_empty};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::apply_authority::{Authority, DocumentSigner};
use crate::offline_operation::contract::SignedRequest;

/// The append-only record of every reset, in runtime state.
pub const ACCOUNTING_RESETS_LOG: &str = "accounting.resets";
const RESETS_LOG_BOUND: u64 = 16 * 1024 * 1024;
const RECORD_SCHEMA: &str = "ryeos/accounting-reset/v1";
/// How long the anchor's process lock is waited for before a live holder is
/// reported.
pub const LOCK_WAIT: Duration = Duration::from_secs(2);
const ANCHOR_UNREADABLE: &str = "anchor unreadable";
const CREDENTIAL_KEY_KEPT: &str = "kept";

/// A typed refusal of the reset. Fields are structured; a reader never
/// parses the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountingResetRefusal {
    pub code: &'static str,
    pub fields: Value,
    message: String,
}

impl AccountingResetRefusal {
    fn new(code: &'static str, fields: Value, message: impl Into<String>) -> Self {
        Self {
            code,
            fields,
            message: message.into(),
        }
    }

    /// `--confirm` is absent: the operator has not acknowledged the loss.
    pub fn confirm_required() -> Self {
        Self::new(
            "accounting_reset_confirm_required",
            json!({}),
            "resetting the accounting ledger requires --confirm. It removes the ledger and its \
             financial anchor together, and the ledger is not read: its unsettled reservations \
             and spend are lost. Copy accounting.sqlite3 elsewhere first if you want to keep it",
        )
    }

    /// The request carries no operator-signed consent.
    pub fn operator_required() -> Self {
        Self::new(
            "accounting_reset_operator_required",
            json!({}),
            "an accounting ledger reset records the operator's consent and needs the \
             operator's signed request",
        )
    }

    /// A consent argument is missing or malformed.
    pub fn consent_invalid(field: &'static str) -> Self {
        Self::new(
            "accounting_reset_consent_invalid",
            json!({ "field": field }),
            format!("the consent argument `{field}` is missing or malformed"),
        )
    }

    /// The refusal in `error`'s cause chain, if any.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for AccountingResetRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for AccountingResetRefusal {}

fn refuse(refusal: AccountingResetRefusal) -> anyhow::Error {
    anyhow::Error::new(refusal)
}

/// What the operator consented to: the stored schema number and the ledger
/// file's sha256, read before signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consent {
    pub stored_schema: i32,
    pub ledger_sha256: String,
}

/// The request arguments of the reset. The operator's CLI reads the stored
/// schema number and the ledger file's sha256 before signing and puts both
/// here; the handler reads both again under the locks and refuses on any
/// difference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetArguments {
    /// The operator's acknowledgement that unsettled reservations and spend
    /// in the old ledger are lost.
    pub confirm: bool,
    pub stored_schema: i32,
    pub ledger_sha256: String,
}

impl ResetArguments {
    /// Typed refusals for a missing `--confirm` and for a consent field that
    /// is missing or malformed.
    pub fn validate(&self) -> Result<()> {
        if !self.confirm {
            return Err(AccountingResetRefusal::confirm_required().into());
        }
        if self.stored_schema < 1 {
            return Err(AccountingResetRefusal::consent_invalid("stored_schema").into());
        }
        if !crate::offline_operation::contract::is_digest(&self.ledger_sha256) {
            return Err(AccountingResetRefusal::consent_invalid("ledger_sha256").into());
        }
        Ok(())
    }

    fn consent(&self) -> Consent {
        Consent {
            stored_schema: self.stored_schema,
            ledger_sha256: self.ledger_sha256.clone(),
        }
    }
}

/// The reset as the operation handler runs it: this build's schema is the
/// expected one and the process lock is waited for [`LOCK_WAIT`].
pub fn apply(
    runtime_dir: &Path,
    arguments: &ResetArguments,
    signer: DocumentSigner<'_>,
    node_fingerprint: &str,
    request_digest: &str,
    now: &str,
) -> Result<AccountingResetReceipt> {
    reset_accounting_ledger(
        runtime_dir,
        ACCOUNTING_SCHEMA_VERSION,
        &arguments.consent(),
        signer,
        node_fingerprint,
        request_digest,
        now,
        LOCK_WAIT,
    )
}

/// The anchor's last valid record as the reset recorded it, or the string
/// `anchor unreadable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AnchorEvidence {
    Unreadable(String),
    Record {
        site: String,
        ledger_epoch: u64,
        financial_high_water: u64,
        financial_chain_digest: String,
    },
}

/// What the operator signed and the node recorded, before anything was
/// removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetBody {
    pub schema: String,
    pub operator_fingerprint: String,
    pub node_fingerprint: String,
    pub request_digest: String,
    pub old_schema: i32,
    pub expected_schema: i32,
    pub ledger_sha256: String,
    pub anchor: AnchorEvidence,
    pub held: String,
    pub credential_binding_key: String,
    pub files_removed: Vec<String>,
    pub reset_at: String,
    /// Which key signed the record and what vouches for the operator.
    pub authority: Authority,
}

/// One line of `accounting.resets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetRecord {
    pub body: ResetBody,
    /// The operator-signed request the node applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<SignedRequest>,
    pub signature: String,
}

/// What the verb prints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountingResetReceipt {
    pub old_schema: i32,
    pub expected_schema: i32,
    pub ledger_sha256: String,
    pub files_removed: Vec<String>,
    pub anchor: AnchorEvidence,
    pub held: String,
    pub credential_binding_key: String,
    pub record_path: String,
    pub request_digest: String,
    pub operator_fingerprint: String,
    pub reset_at: String,
}

fn ledger_files() -> [String; 5] {
    [
        ACCOUNTING_DB_FILENAME.to_owned(),
        format!("{ACCOUNTING_DB_FILENAME}-wal"),
        format!("{ACCOUNTING_DB_FILENAME}-shm"),
        ACCOUNTING_INITIALIZED_FILENAME.to_owned(),
        ACCOUNTING_ANCHOR_FILENAME.to_owned(),
    ]
}

fn check_version(application_id: i32, stored: i32, expected: i32) -> Result<()> {
    if application_id != ACCOUNTING_APP_ID || stored < 1 {
        return Err(refuse(AccountingResetRefusal::new(
            "ledger_not_accounting",
            json!({ "application_id": application_id, "stored": stored }),
            "the file is not an accounting ledger; nothing is removed",
        )));
    }
    if stored == expected {
        return Err(refuse(AccountingResetRefusal::new(
            "ledger_reset_refused_current_version",
            json!({ "stored": stored, "expected": expected }),
            "the ledger is at this build's version; the reset is a format-cut cure and never \
             wipes a ledger this build runs",
        )));
    }
    if stored > expected {
        return Err(refuse(AccountingResetRefusal::new(
            "ledger_reset_refused_newer_version",
            json!({ "stored": stored, "expected": expected }),
            "the ledger is newer than this build; there is no downgrade tool, run a build that \
             supports it",
        )));
    }
    Ok(())
}

fn ledger_sha256(runtime: &lillux::PinnedDirectory) -> Result<String> {
    let mut file = runtime
        .open_regular(OsStr::new(ACCOUNTING_DB_FILENAME), false)?
        .context("the accounting ledger file is absent")?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .context("hash the accounting ledger")?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// The ledger's stored schema and sha256, after the refusals that do not
/// need the locks: absent, not a ledger, current, newer, write-ahead log
/// pending.
fn inspect(runtime: &lillux::PinnedDirectory, expected: i32) -> Result<Consent> {
    let header = read_ledger_header(runtime)?.ok_or_else(|| {
        refuse(AccountingResetRefusal::new(
            "ledger_absent",
            json!({}),
            "there is no accounting ledger to reset",
        ))
    })?;
    // A pending write-ahead log means the header may be stale, so it is not
    // interpreted at all until the log is in the file.
    if !wal_is_empty(runtime)? {
        return Err(refuse(AccountingResetRefusal::new(
            "ledger_wal_not_checkpointed",
            json!({ "cure": ACCOUNTING_LEDGER_WAL_CURE }),
            format!(
                "the ledger has an unchecked write-ahead log, so its header may be stale and \
                 the version is not read. Cure: {ACCOUNTING_LEDGER_WAL_CURE}"
            ),
        )));
    }
    check_version(header.application_id, header.user_version, expected)?;
    Ok(Consent {
        stored_schema: header.user_version,
        ledger_sha256: ledger_sha256(runtime)?,
    })
}

/// What the operator's CLI reads before it signs: the stored schema and the
/// sha256 of the ledger under `runtime_dir`, refused as the reset would
/// refuse it.
pub fn inspect_for_consent(runtime_dir: &Path, expected: i32) -> Result<Consent> {
    let runtime = lillux::PinnedDirectory::open(runtime_dir)?
        .with_context(|| format!("runtime state is absent: {}", runtime_dir.display()))?;
    inspect(&runtime, expected)
}

/// [`inspect_for_consent`] at the schema version this build runs.
pub fn inspect_current_for_consent(runtime_dir: &Path) -> Result<Consent> {
    inspect_for_consent(runtime_dir, ACCOUNTING_SCHEMA_VERSION)
}

fn anchor_evidence(runtime: &lillux::PinnedDirectory) -> AnchorEvidence {
    match read_last_valid_record(runtime) {
        Ok(Some(record)) => AnchorEvidence::Record {
            site: record.budget_authority_site_id,
            ledger_epoch: record.ledger_epoch,
            financial_high_water: record.financial_high_water,
            financial_chain_digest: record.financial_chain_digest,
        },
        _ => AnchorEvidence::Unreadable(ANCHOR_UNREADABLE.to_owned()),
    }
}

fn read_log(runtime: &lillux::PinnedDirectory) -> Result<Vec<ResetRecord>> {
    let Some(log) = runtime.open_pinned_regular(OsStr::new(ACCOUNTING_RESETS_LOG), false)? else {
        return Ok(Vec::new());
    };
    let observation = log.observation()?;
    let raw = log.read_stable_bounded(&observation, RESETS_LOG_BOUND)?;
    raw.split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            serde_json::from_slice(line).map_err(|error| {
                anyhow::anyhow!("an accounting reset record is unreadable: {error}")
            })
        })
        .collect()
}

/// Every recorded reset under `runtime_dir`, oldest first. An unreadable
/// line is an error.
pub fn read_resets(runtime_dir: &Path) -> Result<Vec<ResetRecord>> {
    let Some(runtime) = lillux::PinnedDirectory::open(runtime_dir)? else {
        return Ok(Vec::new());
    };
    read_log(&runtime)
}

/// Append one record. The log is read whole, extended, and written back by
/// conditional replacement and fsync; no earlier line is ever dropped, and a
/// log that would pass its bound refuses the write.
fn append_record(runtime: &lillux::PinnedDirectory, record: &ResetRecord) -> Result<()> {
    let name = OsStr::new(ACCOUNTING_RESETS_LOG);
    let existing = runtime.open_pinned_regular(name, false)?;
    let mut body = match &existing {
        Some(log) => {
            log.require_effective_user_owned()
                .context("the accounting reset record must be owned by this account")?;
            let observation = log.observation()?;
            log.read_stable_bounded(&observation, RESETS_LOG_BOUND)?
        }
        None => Vec::new(),
    };
    let mut line = serde_json::to_vec(record)?;
    line.push(b'\n');
    ensure!(
        (body.len() + line.len()) as u64 <= RESETS_LOG_BOUND,
        "the accounting reset record would exceed its bound"
    );
    body.extend_from_slice(&line);
    runtime.atomic_write_pinned_if_same(
        name,
        existing.as_ref(),
        &body,
        0o600,
        crate::NODE_TEMP_PURPOSE,
    )?;
    runtime.sync()?;
    Ok(())
}

fn remove_files(runtime: &lillux::PinnedDirectory) -> Result<Vec<String>> {
    let mut removed = Vec::new();
    for name in ledger_files() {
        if let Some(file) = runtime.open_pinned_regular(OsStr::new(&name), false)? {
            runtime
                .remove_pinned_regular_if_same(&file)
                .with_context(|| format!("remove {name}"))?;
            removed.push(name);
        }
    }
    runtime.sync()?;
    Ok(removed)
}

fn receipt_of(body: &ResetBody, record_path: String) -> AccountingResetReceipt {
    AccountingResetReceipt {
        old_schema: body.old_schema,
        expected_schema: body.expected_schema,
        ledger_sha256: body.ledger_sha256.clone(),
        files_removed: body.files_removed.clone(),
        anchor: body.anchor.clone(),
        held: body.held.clone(),
        credential_binding_key: body.credential_binding_key.clone(),
        record_path,
        request_digest: body.request_digest.clone(),
        operator_fingerprint: body.operator_fingerprint.clone(),
        reset_at: body.reset_at.clone(),
    }
}

/// Reset the accounting ledger under `runtime_dir`. The caller holds the node
/// StateLock. `expected` is the schema version this build runs; `consent` is
/// what the operator's request signed. Steps: the runtime namespace lock; the
/// anchor's process lock (a live holder is refused `ledger_in_use`); the
/// refusals of [`inspect`]; the consent comparison; the anchor's last record;
/// the signed record written and fsynced; then the removal of the ledger, its
/// `-wal` and `-shm`, the marker and the anchor.
///
/// A rerun of a request whose record is already in the log finishes the
/// removal and reports the recorded facts.
#[allow(clippy::too_many_arguments)]
pub fn reset_accounting_ledger(
    runtime_dir: &Path,
    expected: i32,
    consent: &Consent,
    signer: DocumentSigner<'_>,
    node_fingerprint: &str,
    request_digest: &str,
    now: &str,
    lock_wait: Duration,
) -> Result<AccountingResetReceipt> {
    let operator_fingerprint = signer
        .operator_fingerprint()
        .ok_or_else(|| refuse(AccountingResetRefusal::operator_required()))?;
    let runtime = lillux::PinnedDirectory::open(runtime_dir)?
        .with_context(|| format!("runtime state is absent: {}", runtime_dir.display()))?;
    let _namespace = runtime
        .lock_exclusive()
        .context("lock runtime state namespace for the accounting ledger reset")?;
    let record_path = runtime_dir
        .join(ACCOUNTING_RESETS_LOG)
        .display()
        .to_string();

    // The ledger's process lock, taken first and held for the whole call,
    // whether or not a ledger file exists: the daemon holds the anchor's lock
    // for its life, so a live node is refused here.
    let _anchor_lock = lillux::ExclusiveFileLock::acquire_in_with_timeout(
        &runtime,
        OsStr::new(ACCOUNTING_ANCHOR_FILENAME),
        lock_wait,
    )
    .map_err(|error| {
        refuse(AccountingResetRefusal::new(
            "ledger_in_use",
            json!({}),
            format!("the ledger's process lock is held (is the node running?): {error:#}"),
        ))
    })?;

    // A request whose record was written before an interruption: finish the
    // removal, but only of the ledger the record names. An absent ledger is a
    // partial removal; a file with the recorded sha256 is the same ledger; any
    // other file is a ledger this request never consented to and is kept.
    if let Some(done) = read_log(&runtime)?
        .into_iter()
        .find(|record| record.body.request_digest == request_digest)
    {
        let recorded = done.body.ledger_sha256.clone();
        let present = runtime
            .open_regular(OsStr::new(ACCOUNTING_DB_FILENAME), false)?
            .is_some();
        if present {
            let found = ledger_sha256(&runtime)?;
            if found != recorded {
                return Err(refuse(AccountingResetRefusal::new(
                    "ledger_reset_recovery_mismatch",
                    json!({ "recorded": recorded, "found": found }),
                    "a ledger other than the one this request recorded is on disk; nothing is removed",
                )));
            }
        }
        let removed = remove_files(&runtime)?;
        let mut body = done.body;
        body.files_removed.extend(removed);
        body.files_removed.sort();
        body.files_removed.dedup();
        return Ok(receipt_of(&body, record_path));
    }

    let found = inspect(&runtime, expected)?;
    if found.stored_schema != consent.stored_schema {
        return Err(refuse(AccountingResetRefusal::new(
            "ledger_changed_since_consent",
            json!({
                "field": "stored_schema",
                "consented": consent.stored_schema,
                "found": found.stored_schema,
            }),
            "the ledger's schema is not the one the operator signed for",
        )));
    }
    if found.ledger_sha256 != consent.ledger_sha256 {
        return Err(refuse(AccountingResetRefusal::new(
            "ledger_changed_since_consent",
            json!({
                "field": "ledger_sha256",
                "consented": consent.ledger_sha256,
                "found": found.ledger_sha256,
            }),
            "the ledger file is not the one the operator signed for",
        )));
    }

    let files_removed: Vec<String> = {
        let mut present = Vec::new();
        for name in ledger_files() {
            if runtime.open_regular(OsStr::new(&name), false)?.is_some() {
                present.push(name);
            }
        }
        present
    };
    let body = ResetBody {
        schema: RECORD_SCHEMA.to_owned(),
        operator_fingerprint,
        node_fingerprint: node_fingerprint.to_owned(),
        request_digest: request_digest.to_owned(),
        old_schema: found.stored_schema,
        expected_schema: expected,
        ledger_sha256: found.ledger_sha256,
        anchor: anchor_evidence(&runtime),
        held: format!("held: not read (schema {})", found.stored_schema),
        credential_binding_key: CREDENTIAL_KEY_KEPT.to_owned(),
        files_removed,
        reset_at: now.to_owned(),
        authority: signer.authority()?,
    };
    let canonical = lillux::canonical_json(&serde_json::to_value(&body)?)?;
    let record = ResetRecord {
        signature: signer.sign(canonical.as_bytes()),
        request: signer.request(),
        body,
    };
    // The record is durable before anything is removed; a failed write
    // removes nothing.
    append_record(&runtime, &record)
        .context("write the accounting reset record; nothing was removed")?;
    remove_files(&runtime)?;
    Ok(receipt_of(&record.body, record_path))
}

/// How serious a doctor finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorSeverity {
    Ok,
    Warn,
    Fail,
}

/// What `ryeos node doctor` reports of the accounting ledger: whether its
/// stored format runs on this build (naming the cure when it does not) and
/// the latest recorded reset.
#[derive(Debug, Clone, PartialEq)]
pub struct DoctorFinding {
    pub severity: DoctorSeverity,
    pub detail: Value,
}

/// The doctor's accounting-ledger finding under `runtime_dir` for a build at
/// schema `expected`. Reads the file header and the reset record only.
pub fn doctor_finding(runtime_dir: &Path, expected: i32) -> DoctorFinding {
    let mut severity = DoctorSeverity::Ok;
    let mut detail = serde_json::Map::new();
    let ledger = match lillux::PinnedDirectory::open(runtime_dir) {
        Ok(Some(runtime)) => match read_ledger_header(&runtime) {
            Ok(None) => json!({ "state": "absent" }),
            // A running node keeps the log open, and a crashed one leaves it
            // behind: either way the header may be stale and is not read, so
            // this is a note, never a failure. The node's own open and the
            // reset verb refuse a stale-header ledger typed.
            Ok(Some(_)) if !wal_is_empty(&runtime).unwrap_or(true) => {
                if severity == DoctorSeverity::Ok {
                    severity = DoctorSeverity::Warn;
                }
                json!({
                    "state": "write-ahead log open",
                    "note": "a running node keeps it open; the stored version is not read while it is non-empty",
                    "if_the_node_is_stopped": ACCOUNTING_LEDGER_WAL_CURE,
                })
            }
            Ok(Some(header)) if header.application_id != ACCOUNTING_APP_ID => {
                severity = DoctorSeverity::Fail;
                json!({ "state": "not an accounting ledger" })
            }
            Ok(Some(header)) if header.user_version < expected => {
                severity = DoctorSeverity::Fail;
                json!({
                    "state": "older",
                    "code": ryeos_app::accounting_version::LedgerVersionUnsupported::CODE,
                    "stored": header.user_version,
                    "expected": expected,
                    "fix": format!(
                        "with the node stopped, run `{}` (the old ledger is not read; copy it first to keep it)",
                        ryeos_app::accounting_version::ACCOUNTING_LEDGER_RESET_CURE
                    ),
                })
            }
            Ok(Some(header)) if header.user_version > expected => {
                severity = DoctorSeverity::Fail;
                json!({
                    "state": "newer",
                    "code": ryeos_app::accounting_version::LedgerVersionUnsupported::CODE,
                    "stored": header.user_version,
                    "expected": expected,
                    "fix": ryeos_app::accounting_version::ACCOUNTING_LEDGER_NEWER_CURE,
                })
            }
            Ok(Some(header)) => json!({ "state": "current", "stored": header.user_version }),
            Err(error) => {
                severity = DoctorSeverity::Fail;
                json!({ "state": "unreadable", "error": format!("{error:#}") })
            }
        },
        Ok(None) => json!({ "state": "runtime state absent" }),
        Err(error) => {
            severity = DoctorSeverity::Fail;
            json!({ "state": "unreadable", "error": format!("{error:#}") })
        }
    };
    detail.insert("ledger".to_owned(), ledger);
    let latest = match read_resets(runtime_dir) {
        Ok(records) => match records.last() {
            Some(record) => json!({
                "reset_at": record.body.reset_at,
                "old_schema": record.body.old_schema,
                "operator_fingerprint": record.body.operator_fingerprint,
                "request_digest": record.body.request_digest,
                "held": record.body.held,
                "anchor": record.body.anchor,
                "resets_recorded": records.len(),
                // Read as recorded: nothing at start trusts this record, and
                // the doctor does not check who signed it.
                "verified": false,
            }),
            None => Value::Null,
        },
        Err(error) => {
            if severity == DoctorSeverity::Ok {
                severity = DoctorSeverity::Warn;
            }
            json!({ "error": format!("{error:#}") })
        }
    };
    detail.insert("latest_reset".to_owned(), latest);
    DoctorFinding {
        severity,
        detail: Value::Object(detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply_authority::{Acceptance, verify};
    use lillux::crypto::Ed25519SigningKey;

    const OP: &str = "node.reset.accounting-ledger";

    fn key(seed: u8) -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[seed; 32])
    }

    fn fp(key: &Ed25519SigningKey) -> String {
        ryeos_engine::trust::compute_fingerprint(&key.public_key())
    }

    fn header(version: i32, application_id: i32) -> Vec<u8> {
        let mut bytes = vec![0_u8; 4096];
        bytes[..16].copy_from_slice(b"SQLite format 3\0");
        bytes[60..64].copy_from_slice(&version.to_be_bytes());
        bytes[68..72].copy_from_slice(&application_id.to_be_bytes());
        bytes
    }

    struct Fixture {
        dir: tempfile::TempDir,
        node: Ed25519SigningKey,
        operator: Ed25519SigningKey,
        request: SignedRequest,
    }

    impl Fixture {
        fn new(version: i32) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let (node, operator) = (key(1), key(2));
            let request = crate::apply_authority::test_request(&node, &operator, OP);
            let fixture = Self {
                dir,
                node,
                operator,
                request,
            };
            fixture.plant(version);
            fixture
        }

        fn path(&self, name: &str) -> std::path::PathBuf {
            self.dir.path().join(name)
        }

        fn plant(&self, version: i32) {
            std::fs::write(
                self.path(ACCOUNTING_DB_FILENAME),
                header(version, ACCOUNTING_APP_ID),
            )
            .unwrap();
            std::fs::write(self.path("accounting.sqlite3-shm"), b"shm").unwrap();
            std::fs::write(self.path(ACCOUNTING_INITIALIZED_FILENAME), b"marker").unwrap();
            std::fs::write(self.path("accounting.credential-binding-key"), b"k").unwrap();
        }

        fn plant_anchor(&self) {
            let anchor = ryeos_app::accounting_anchor::AccountingAnchor::open_or_init(
                self.dir.path(),
                "S-test0000000001",
                1,
            )
            .unwrap();
            drop(anchor);
        }

        fn consent(&self) -> Consent {
            inspect_for_consent(self.dir.path(), 8).unwrap_or_else(|_| {
                let runtime = lillux::PinnedDirectory::open(self.dir.path())
                    .unwrap()
                    .unwrap();
                let header = read_ledger_header(&runtime).unwrap().unwrap();
                Consent {
                    stored_schema: header.user_version,
                    ledger_sha256: ledger_sha256(&runtime).unwrap(),
                }
            })
        }

        fn reset(&self, expected: i32, consent: &Consent) -> Result<AccountingResetReceipt> {
            reset_accounting_ledger(
                self.dir.path(),
                expected,
                consent,
                DocumentSigner::Request {
                    node: &self.node,
                    request: &self.request,
                },
                &fp(&self.node),
                &self.request.digest().unwrap(),
                "2026-12-05T00:00:00Z",
                Duration::from_millis(200),
            )
        }

        fn exists(&self, name: &str) -> bool {
            self.path(name).exists()
        }
    }

    fn code(error: &anyhow::Error) -> &'static str {
        AccountingResetRefusal::find(error)
            .expect("typed refusal")
            .code
    }

    #[test]
    fn a_ledger_planted_at_seven_and_at_three_is_reset_with_its_anchor() {
        for version in [7, 3] {
            let fixture = Fixture::new(version);
            fixture.plant_anchor();
            std::fs::write(fixture.path("accounting.sqlite3-wal"), b"").unwrap();
            let consent = fixture.consent();
            assert_eq!(consent.stored_schema, version);
            let receipt = fixture.reset(8, &consent).unwrap();
            assert_eq!(receipt.old_schema, version);
            assert_eq!(receipt.held, format!("held: not read (schema {version})"));
            assert_eq!(receipt.credential_binding_key, "kept");
            assert_eq!(receipt.ledger_sha256, consent.ledger_sha256);
            assert!(matches!(
                receipt.anchor,
                AnchorEvidence::Record {
                    financial_high_water: 0,
                    ..
                }
            ));
            for name in [
                "accounting.sqlite3",
                "accounting.sqlite3-wal",
                "accounting.sqlite3-shm",
                "accounting.initialized",
                "accounting.financial-anchor",
            ] {
                assert!(!fixture.exists(name), "{name} removed");
                assert!(
                    receipt.files_removed.iter().any(|f| f == name),
                    "{name} reported"
                );
            }
            assert!(fixture.exists("accounting.credential-binding-key"));
            assert!(fixture.exists(ACCOUNTING_RESETS_LOG));
            assert!(receipt.record_path.ends_with(ACCOUNTING_RESETS_LOG));
        }
    }

    #[test]
    fn schema_eight_resets_under_a_build_at_nine() {
        let fixture = Fixture::new(8);
        let consent = fixture.consent();
        let receipt = fixture.reset(9, &consent).unwrap();
        assert_eq!((receipt.old_schema, receipt.expected_schema), (8, 9));
        assert_eq!(
            receipt.anchor,
            AnchorEvidence::Unreadable("anchor unreadable".into())
        );
        assert!(!fixture.exists("accounting.sqlite3"));
    }

    #[test]
    fn a_current_version_ledger_is_refused_and_kept() {
        let fixture = Fixture::new(8);
        let consent = Consent {
            stored_schema: 8,
            ledger_sha256: "0".repeat(64),
        };
        let error = fixture.reset(8, &consent).unwrap_err();
        assert_eq!(code(&error), "ledger_reset_refused_current_version");
        assert!(fixture.exists("accounting.sqlite3"));
        assert!(!fixture.exists(ACCOUNTING_RESETS_LOG));
    }

    #[test]
    fn a_newer_version_ledger_is_refused_and_kept() {
        let fixture = Fixture::new(9);
        let consent = Consent {
            stored_schema: 9,
            ledger_sha256: "0".repeat(64),
        };
        let error = fixture.reset(8, &consent).unwrap_err();
        assert_eq!(code(&error), "ledger_reset_refused_newer_version");
        assert!(fixture.exists("accounting.sqlite3"));
    }

    #[test]
    fn an_absent_or_foreign_file_is_refused() {
        let fixture = Fixture::new(7);
        std::fs::write(fixture.path(ACCOUNTING_DB_FILENAME), header(7, 1234)).unwrap();
        let consent = Consent {
            stored_schema: 7,
            ledger_sha256: "0".repeat(64),
        };
        assert_eq!(
            code(&fixture.reset(8, &consent).unwrap_err()),
            "ledger_not_accounting"
        );
        std::fs::remove_file(fixture.path(ACCOUNTING_DB_FILENAME)).unwrap();
        assert_eq!(
            code(&fixture.reset(8, &consent).unwrap_err()),
            "ledger_absent"
        );
    }

    #[test]
    fn a_held_process_lock_refuses_the_reset() {
        let fixture = Fixture::new(7);
        fixture.plant_anchor();
        let consent = fixture.consent();
        let _held =
            lillux::ExclusiveFileLock::acquire(&fixture.path(ACCOUNTING_ANCHOR_FILENAME)).unwrap();
        let error = fixture.reset(8, &consent).unwrap_err();
        assert_eq!(code(&error), "ledger_in_use");
        assert!(fixture.exists("accounting.sqlite3"));
        assert!(fixture.exists("accounting.financial-anchor"));
        assert!(!fixture.exists(ACCOUNTING_RESETS_LOG));
    }

    #[test]
    fn a_signer_without_the_operator_is_refused() {
        let fixture = Fixture::new(7);
        let consent = fixture.consent();
        let error = reset_accounting_ledger(
            fixture.dir.path(),
            8,
            &consent,
            DocumentSigner::Node(&fixture.node),
            &fp(&fixture.node),
            &"a".repeat(64),
            "2026-12-05T00:00:00Z",
            Duration::from_millis(200),
        )
        .unwrap_err();
        assert_eq!(code(&error), "accounting_reset_operator_required");
        assert!(fixture.exists("accounting.sqlite3"));
        assert!(!fixture.exists(ACCOUNTING_RESETS_LOG));
    }

    #[test]
    fn a_failed_record_write_removes_nothing() {
        let fixture = Fixture::new(7);
        fixture.plant_anchor();
        let consent = fixture.consent();
        std::fs::create_dir(fixture.path(ACCOUNTING_RESETS_LOG)).unwrap();
        assert!(fixture.reset(8, &consent).is_err());
        for name in [
            "accounting.sqlite3",
            "accounting.sqlite3-shm",
            "accounting.initialized",
            "accounting.financial-anchor",
            "accounting.credential-binding-key",
        ] {
            assert!(fixture.exists(name), "{name} kept");
        }
    }

    #[test]
    fn the_record_is_signed_and_verifies_under_the_operator() {
        let fixture = Fixture::new(7);
        let consent = fixture.consent();
        fixture.reset(8, &consent).unwrap();
        let records = read_resets(fixture.dir.path()).unwrap();
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.body.operator_fingerprint, fp(&fixture.operator));
        assert_eq!(record.body.old_schema, 7);
        let canonical =
            lillux::canonical_json(&serde_json::to_value(&record.body).unwrap()).unwrap();
        let node_key = fixture.node.public_key();
        let operator_key = fixture.operator.public_key();
        let operator_fp = fp(&fixture.operator);
        let lookup = |fingerprint: &str| -> Result<lillux::crypto::PublicKey> {
            ensure!(fingerprint == operator_fp, "not this node's operator");
            Ok(operator_key.clone())
        };
        let established = verify(
            canonical.as_bytes(),
            &record.signature,
            &record.body.authority,
            record.request.as_ref(),
            &Acceptance {
                node_key: &node_key,
                operator_key: &lookup,
                operations: &[OP],
                allow_node_alone: false,
                claimed_operator: &record.body.operator_fingerprint,
            },
        )
        .unwrap();
        assert_eq!(
            established.operator_fingerprint,
            Some(fp(&fixture.operator))
        );
        let mut forged = record.body.clone();
        forged.old_schema = 1;
        let forged = lillux::canonical_json(&serde_json::to_value(&forged).unwrap()).unwrap();
        assert!(
            verify(
                forged.as_bytes(),
                &record.signature,
                &record.body.authority,
                record.request.as_ref(),
                &Acceptance {
                    node_key: &node_key,
                    operator_key: &lookup,
                    operations: &[OP],
                    allow_node_alone: false,
                    claimed_operator: &record.body.operator_fingerprint,
                },
            )
            .is_err()
        );
    }

    #[test]
    fn a_ledger_changed_after_consent_is_refused_naming_the_field() {
        let fixture = Fixture::new(7);
        let consent = fixture.consent();
        let mut changed = header(7, ACCOUNTING_APP_ID);
        changed[200] = 1;
        std::fs::write(fixture.path(ACCOUNTING_DB_FILENAME), changed).unwrap();
        let error = fixture.reset(8, &consent).unwrap_err();
        assert_eq!(code(&error), "ledger_changed_since_consent");
        assert_eq!(
            AccountingResetRefusal::find(&error).unwrap().fields["field"],
            "ledger_sha256"
        );
        std::fs::write(
            fixture.path(ACCOUNTING_DB_FILENAME),
            header(6, ACCOUNTING_APP_ID),
        )
        .unwrap();
        let error = fixture.reset(8, &consent).unwrap_err();
        assert_eq!(
            AccountingResetRefusal::find(&error).unwrap().fields["field"],
            "stored_schema"
        );
        assert!(fixture.exists("accounting.sqlite3"));
        assert!(!fixture.exists(ACCOUNTING_RESETS_LOG));
    }

    #[test]
    fn a_pending_write_ahead_log_is_refused() {
        let fixture = Fixture::new(7);
        let consent = fixture.consent();
        std::fs::write(fixture.path("accounting.sqlite3-wal"), b"pending").unwrap();
        let error = fixture.reset(8, &consent).unwrap_err();
        assert_eq!(code(&error), "ledger_wal_not_checkpointed");
        let cure = AccountingResetRefusal::find(&error).unwrap().fields["cure"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(cure.contains("wal_checkpoint(TRUNCATE)"));
        assert!(fixture.exists("accounting.sqlite3"));
    }

    /// The cure's effect: `PRAGMA wal_checkpoint(TRUNCATE)` folds the log into
    /// the ledger file and empties the log. Stock SQLite opens are refused
    /// outside a native ticket, so the checkpoint itself is not run here: the
    /// test empties the log the way the checkpoint leaves it, and shows that the
    /// refusal ends and the reset proceeds from there.
    #[test]
    fn a_ledger_with_a_pending_wal_resets_once_the_log_is_empty() {
        let fixture = Fixture::new(7);
        std::fs::write(fixture.path("accounting.sqlite3-wal"), b"pending frames").unwrap();
        let error = inspect_for_consent(fixture.dir.path(), 8).unwrap_err();
        assert_eq!(code(&error), "ledger_wal_not_checkpointed");
        assert!(
            AccountingResetRefusal::find(&error).unwrap().fields["cure"]
                .as_str()
                .unwrap()
                .contains("wal_checkpoint(TRUNCATE)")
        );
        std::fs::write(fixture.path("accounting.sqlite3-wal"), b"").unwrap();
        let consent = inspect_for_consent(fixture.dir.path(), 8).unwrap();
        assert_eq!(consent.stored_schema, 7);
        let receipt = fixture.reset(8, &consent).unwrap();
        assert_eq!(receipt.old_schema, 7);
        assert!(!fixture.exists("accounting.sqlite3"));
    }

    #[test]
    fn the_doctor_names_the_cure_and_the_latest_reset() {
        let fixture = Fixture::new(7);
        let before = doctor_finding(fixture.dir.path(), 8);
        assert_eq!(before.severity, DoctorSeverity::Fail);
        assert_eq!(before.detail["ledger"]["state"], "older");
        assert!(
            before.detail["ledger"]["fix"]
                .as_str()
                .unwrap()
                .contains("ryeos node reset accounting-ledger")
        );
        assert!(before.detail["latest_reset"].is_null());
        let consent = fixture.consent();
        fixture.reset(8, &consent).unwrap();
        let after = doctor_finding(fixture.dir.path(), 8);
        assert_eq!(after.severity, DoctorSeverity::Ok);
        assert_eq!(after.detail["ledger"]["state"], "absent");
        assert_eq!(after.detail["latest_reset"]["old_schema"], 7);
        assert_eq!(
            after.detail["latest_reset"]["verified"], false,
            "the doctor reports the record as read, not as trusted"
        );
        assert_eq!(
            after.detail["latest_reset"]["operator_fingerprint"],
            fp(&fixture.operator)
        );
    }

    #[test]
    fn a_rerun_refuses_and_keeps_a_different_ledger_planted_after_the_record() {
        let fixture = Fixture::new(7);
        let consent = fixture.consent();
        let receipt = fixture.reset(8, &consent).unwrap();
        let mut other = header(8, ACCOUNTING_APP_ID);
        other[300] = 9;
        std::fs::write(fixture.path(ACCOUNTING_DB_FILENAME), &other).unwrap();
        let error = fixture.reset(8, &consent).unwrap_err();
        assert_eq!(code(&error), "ledger_reset_recovery_mismatch");
        let fields = &AccountingResetRefusal::find(&error).unwrap().fields;
        assert_eq!(fields["recorded"], receipt.ledger_sha256);
        assert_ne!(fields["found"], fields["recorded"]);
        assert_eq!(
            std::fs::read(fixture.path(ACCOUNTING_DB_FILENAME)).unwrap(),
            other
        );
    }

    #[test]
    fn an_absent_ledger_is_refused_only_under_the_lock() {
        let fixture = Fixture::new(7);
        let consent = fixture.consent();
        std::fs::remove_file(fixture.path(ACCOUNTING_DB_FILENAME)).unwrap();
        let _held =
            lillux::ExclusiveFileLock::acquire(&fixture.path(ACCOUNTING_ANCHOR_FILENAME)).unwrap();
        assert_eq!(
            code(&fixture.reset(8, &consent).unwrap_err()),
            "ledger_in_use"
        );
    }

    #[test]
    fn a_rerun_after_the_record_finishes_the_removal() {
        let fixture = Fixture::new(7);
        let consent = fixture.consent();
        fixture.reset(8, &consent).unwrap();
        fixture.plant(7);
        let receipt = fixture.reset(8, &consent).unwrap();
        assert_eq!(receipt.old_schema, 7);
        assert!(!fixture.exists("accounting.sqlite3"));
        assert_eq!(read_resets(fixture.dir.path()).unwrap().len(), 1);
    }
}
