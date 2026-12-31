//! Stable operational state that is not derivable from signed CAS heads.
//!
//! Unlike [`crate::projection::ProjectionDb`], this database is never selected
//! through `generation.json` and is never replaced by projection rebuilds.

use std::ffi::OsStr;
use std::fs::File;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};

use crate::sqlite_schema;
mod offline_replay;
mod original;
mod original_mutation;
pub use offline_replay::{
    CarriedOwner, CarriedOwners, RetainTerminal, activate_replay_indexes_offline,
    prepare_operational_schema_reference, release_schema_reference_failure,
};
pub(crate) mod live_native;
pub use live_native::{
    LiveOperationalOpenFailure, LiveOperationalStartupRecoveryFailure,
    ReleasedLiveOperationalPhysicalCustody, ReleasedLiveOperationalStartup,
};
#[doc(hidden)]
pub use live_native::{
    quote_maximum_operational_metadata_retirement, quote_operational_startup_metadata_retirement,
    quote_operational_startup_packet_transfer, quote_released_live_operational_physical_custody,
};
pub use original::{
    ClosedOriginalOperational, OriginalOperationalFailure, OutsideOriginalOperationalCustody,
};
#[doc(hidden)]
pub use original::{
    quote_maximum_operational_live_metadata_retirement, quote_operational_live_context,
    quote_operational_live_metadata_retirement, quote_operational_main_packet,
    quote_operational_marker_owner, quote_operational_marker_receipt, quote_operational_membership,
    quote_operational_metadata, quote_operational_packet_sources,
    quote_operational_retired_shared_roots, quote_operational_root_transfer,
    quote_operational_schema_sources,
};
pub use original_mutation::OriginalOperationalMutationAuthority;

const OPERATIONAL_APP_ID: i32 = 0x5259_4f50; // "RYOP"
// Schema 7: `credential_profiles` carries the owner-defined activation
// (`activation_json`, required) and the keyed slot-value digests
// (`slot_value_digests_json`, nullable), so a runtime projection rebuilt from
// this record reproduces the profile exactly. A schema-6 store lacks both
// columns and is refused.
// Schema 8: `credential_profiles` carries `owner_identity`, the principal the
// creating key acted for, so every key of that principal owns the profile and
// no other principal does. A schema-7 store has no owner identity to recover
// and is refused; the operator starts a fresh operational store.
const OPERATIONAL_SCHEMA_VERSION: i32 = 9;
pub(crate) const MAX_LIVE_OPERATIONAL_SCHEMA_REFERENCES: usize = 1;
/// One main Operational source plus its current-schema reference source.
pub const MAX_LIVE_OPERATIONAL_PACKET_SOURCES: usize = MAX_LIVE_OPERATIONAL_SCHEMA_REFERENCES + 1;
// Dispatch-effect records retain complete launch and caller authority, so each
// launch-capsule schema change needs its own replay-index epoch. Epoch 23 pairs
// with launch-capsule schema 44 (the sealed financial authority names its unit). Rows of any earlier epoch cannot prove current
// authority; the explicit replay-index reset discards every replay row.
//
// The epoch literal lives only in this macro so the fresh-schema marker in
// `SCHEMA_SQL` and the Rust constant cannot drift apart.
macro_rules! replay_index_epoch_literal {
    () => {
        23
    };
}
const REPLAY_INDEX_EPOCH: i32 = replay_index_epoch_literal!();
#[cfg(test)]
const DISPATCH_EFFECT_REPLAY_CAPSULE_SCHEMA: u32 =
    crate::objects::ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION;
pub const OPERATIONAL_DB_FILENAME: &str = "operational.sqlite3";
pub const OPERATIONAL_INITIALIZED_FILENAME: &str = "operational.initialized";
pub const OPERATIONAL_INITIALIZED_CONTENT: &[u8] = b"ryeos-operational-v1\n";

pub(crate) const SCHEMA_SQL: &str = concat!(
    r#"
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
PRAGMA user_version=9;

CREATE TABLE cas_entries (
    hash TEXT NOT NULL,
    entry_kind TEXT NOT NULL CHECK (entry_kind IN ('object', 'blob')),
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    first_seen_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    source_principal TEXT,
    source_peer TEXT,
    job_id TEXT,
    state TEXT NOT NULL CHECK (state IN ('local', 'staged', 'accepted', 'mirrored', 'rejected')),
    PRIMARY KEY(entry_kind, hash)
);

CREATE INDEX idx_cas_entries_state ON cas_entries(state);
CREATE INDEX idx_cas_entries_source_principal ON cas_entries(source_principal);
CREATE INDEX idx_cas_entries_source_peer ON cas_entries(source_peer);
CREATE INDEX idx_cas_entries_job_id ON cas_entries(job_id);

CREATE TABLE sync_jobs (
    job_id TEXT PRIMARY KEY,
    operation_type TEXT NOT NULL,
    operation_json BLOB NOT NULL DEFAULT X'7B7D',
    peer TEXT,
    project_identity TEXT,
    state TEXT NOT NULL CHECK (state IN ('planned', 'running', 'completed', 'failed', 'retryable', 'cancelled')),
    phase TEXT NOT NULL,
    roots_json BLOB NOT NULL,
    heads_json BLOB NOT NULL,
    uploaded_hashes_json BLOB NOT NULL,
    fetched_hashes_json BLOB NOT NULL,
    attempt_count INTEGER NOT NULL CHECK (attempt_count >= 0),
    max_attempts INTEGER NOT NULL CHECK (max_attempts >= 0),
    last_error TEXT,
    result_json BLOB,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE INDEX idx_sync_jobs_state ON sync_jobs(state);
CREATE INDEX idx_sync_jobs_operation_type ON sync_jobs(operation_type);
CREATE INDEX idx_sync_jobs_peer ON sync_jobs(peer);
CREATE INDEX idx_sync_jobs_project ON sync_jobs(project_identity, created_at);

CREATE TABLE sync_job_attempts (
    attempt_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    attempt_number INTEGER NOT NULL CHECK (attempt_number > 0),
    worker_id TEXT,
    state TEXT NOT NULL CHECK (state IN ('running', 'completed', 'failed', 'cancelled')),
    phase TEXT NOT NULL,
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    finished_at TEXT,
    error TEXT,
    result_json BLOB,
    UNIQUE(job_id, attempt_number)
);

CREATE INDEX idx_sync_job_attempts_job_id ON sync_job_attempts(job_id);
CREATE INDEX idx_sync_job_attempts_state ON sync_job_attempts(state);
CREATE INDEX idx_sync_job_attempts_worker_id ON sync_job_attempts(worker_id);

CREATE TABLE admission_attestations (
    attestation_hash TEXT PRIMARY KEY,
    subject_hash TEXT NOT NULL,
    policy TEXT NOT NULL,
    claim TEXT NOT NULL,
    issuer TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT,
    head_ref_path TEXT,
    indexed_at TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('accepted', 'rejected'))
);

CREATE INDEX idx_admission_attestations_subject ON admission_attestations(subject_hash);
CREATE INDEX idx_admission_attestations_policy ON admission_attestations(policy);
CREATE INDEX idx_admission_attestations_issuer ON admission_attestations(issuer);
CREATE INDEX idx_admission_attestations_subject_policy_claim_issuer
    ON admission_attestations(subject_hash, policy, claim, issuer);

CREATE TABLE replay_records (
    namespace TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    answer_digest TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    produced_at TEXT NOT NULL,
    last_replayed_at TEXT NOT NULL,
    PRIMARY KEY (namespace, cache_key)
);

CREATE INDEX idx_replay_records_retention
    ON replay_records(namespace, last_replayed_at, produced_at, cache_key);
CREATE INDEX idx_replay_records_record_hash ON replay_records(record_hash);

CREATE TABLE replay_index_epoch (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    epoch INTEGER NOT NULL CHECK (epoch > 0)
);

INSERT INTO replay_index_epoch (singleton, epoch) VALUES (1, "#,
    replay_index_epoch_literal!(),
    r#");

CREATE TABLE credential_profiles (
    profile_id TEXT PRIMARY KEY,
    owner_principal TEXT NOT NULL,
    home_id TEXT NOT NULL UNIQUE,
    authority_revision INTEGER NOT NULL CHECK (authority_revision > 0),
    credential_generation INTEGER NOT NULL CHECK (credential_generation > 0),
    state TEXT NOT NULL CHECK (state IN (
        'unauthenticated', 'enrolling', 'confirming', 'active',
        'revoking', 'revoked', 'deleting', 'deleted'
    )),
    active_login_id TEXT,
    login_epoch INTEGER NOT NULL CHECK (login_epoch >= 0),
    login_expires_at_ms INTEGER,
    sanitized_account_json TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    activation_json TEXT NOT NULL,
    slot_value_digests_json TEXT,
    owner_identity TEXT NOT NULL
);

CREATE INDEX idx_credential_profiles_owner_state
    ON credential_profiles(owner_principal, state);
"#
);

/// The explicit replay-index reset discards every replay row before entering
/// the current epoch; durable CAS objects remain.
const REPLAY_INDEX_RESET_DDL: &str = r#"
DELETE FROM replay_records;
"#;

pub(crate) fn operational_schema_spec() -> sqlite_schema::SchemaSpec {
    sqlite_schema::SchemaSpec {
        application_id: OPERATIONAL_APP_ID,
        tables: &[
            sqlite_schema::TableSpec {
                name: "cas_entries",
                class: sqlite_schema::StoreClass::Derived,
                columns: &[
                    sqlite_schema::ColumnSpec {
                        name: "hash",
                        col_type: "TEXT",
                        pk: true,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "entry_kind",
                        col_type: "TEXT",
                        pk: true,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "bytes",
                        col_type: "INTEGER",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "first_seen_at",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "updated_at",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "source_principal",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "source_peer",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "job_id",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "state",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                ],
            },
            sqlite_schema::TableSpec {
                name: "sync_jobs",
                class: sqlite_schema::StoreClass::Work,
                columns: &[
                    sqlite_schema::ColumnSpec {
                        name: "job_id",
                        col_type: "TEXT",
                        pk: true,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "operation_type",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "operation_json",
                        col_type: "BLOB",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "peer",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "project_identity",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "state",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "phase",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "roots_json",
                        col_type: "BLOB",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "heads_json",
                        col_type: "BLOB",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "uploaded_hashes_json",
                        col_type: "BLOB",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "fetched_hashes_json",
                        col_type: "BLOB",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "attempt_count",
                        col_type: "INTEGER",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "max_attempts",
                        col_type: "INTEGER",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "last_error",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "result_json",
                        col_type: "BLOB",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "created_at",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "updated_at",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "finished_at",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                ],
            },
            sqlite_schema::TableSpec {
                name: "sync_job_attempts",
                class: sqlite_schema::StoreClass::Work,
                columns: &[
                    sqlite_schema::ColumnSpec {
                        name: "attempt_id",
                        col_type: "TEXT",
                        pk: true,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "job_id",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "attempt_number",
                        col_type: "INTEGER",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "worker_id",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "state",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "phase",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "started_at",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "updated_at",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "finished_at",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "error",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "result_json",
                        col_type: "BLOB",
                        pk: false,
                        not_null: false,
                    },
                ],
            },
            sqlite_schema::TableSpec {
                name: "admission_attestations",
                class: sqlite_schema::StoreClass::Identity,
                columns: &[
                    sqlite_schema::ColumnSpec {
                        name: "attestation_hash",
                        col_type: "TEXT",
                        pk: true,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "subject_hash",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "policy",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "claim",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "issuer",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "issued_at",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "expires_at",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "head_ref_path",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "indexed_at",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "state",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                ],
            },
            sqlite_schema::TableSpec {
                name: "replay_records",
                class: sqlite_schema::StoreClass::Derived,
                columns: &[
                    sqlite_schema::ColumnSpec {
                        name: "namespace",
                        col_type: "TEXT",
                        pk: true,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "cache_key",
                        col_type: "TEXT",
                        pk: true,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "answer_digest",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "record_hash",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "produced_at",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "last_replayed_at",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                ],
            },
            sqlite_schema::TableSpec {
                name: "replay_index_epoch",
                class: sqlite_schema::StoreClass::Derived,
                columns: &[
                    sqlite_schema::ColumnSpec {
                        name: "singleton",
                        col_type: "INTEGER",
                        pk: true,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "epoch",
                        col_type: "INTEGER",
                        pk: false,
                        not_null: true,
                    },
                ],
            },
            sqlite_schema::TableSpec {
                name: "credential_profiles",
                class: sqlite_schema::StoreClass::Identity,
                columns: &[
                    sqlite_schema::ColumnSpec {
                        name: "profile_id",
                        col_type: "TEXT",
                        pk: true,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "owner_principal",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "home_id",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "authority_revision",
                        col_type: "INTEGER",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "credential_generation",
                        col_type: "INTEGER",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "state",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "active_login_id",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "login_epoch",
                        col_type: "INTEGER",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "login_expires_at_ms",
                        col_type: "INTEGER",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "sanitized_account_json",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "created_at_ms",
                        col_type: "INTEGER",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "updated_at_ms",
                        col_type: "INTEGER",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "activation_json",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "slot_value_digests_json",
                        col_type: "TEXT",
                        pk: false,
                        not_null: false,
                    },
                    sqlite_schema::ColumnSpec {
                        name: "owner_identity",
                        col_type: "TEXT",
                        pk: false,
                        not_null: true,
                    },
                ],
            },
        ],
        indexes: &[
            sqlite_schema::IndexSpec {
                name: "idx_cas_entries_state",
                table: "cas_entries",
                columns: &["state"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_cas_entries_source_principal",
                table: "cas_entries",
                columns: &["source_principal"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_cas_entries_source_peer",
                table: "cas_entries",
                columns: &["source_peer"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_cas_entries_job_id",
                table: "cas_entries",
                columns: &["job_id"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_sync_jobs_state",
                table: "sync_jobs",
                columns: &["state"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_sync_jobs_operation_type",
                table: "sync_jobs",
                columns: &["operation_type"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_sync_jobs_peer",
                table: "sync_jobs",
                columns: &["peer"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_sync_jobs_project",
                table: "sync_jobs",
                columns: &["project_identity", "created_at"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_sync_job_attempts_job_id",
                table: "sync_job_attempts",
                columns: &["job_id"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_sync_job_attempts_state",
                table: "sync_job_attempts",
                columns: &["state"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_sync_job_attempts_worker_id",
                table: "sync_job_attempts",
                columns: &["worker_id"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_admission_attestations_subject",
                table: "admission_attestations",
                columns: &["subject_hash"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_admission_attestations_policy",
                table: "admission_attestations",
                columns: &["policy"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_admission_attestations_issuer",
                table: "admission_attestations",
                columns: &["issuer"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_admission_attestations_subject_policy_claim_issuer",
                table: "admission_attestations",
                columns: &["subject_hash", "policy", "claim", "issuer"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_replay_records_retention",
                table: "replay_records",
                columns: &["namespace", "last_replayed_at", "produced_at", "cache_key"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_replay_records_record_hash",
                table: "replay_records",
                columns: &["record_hash"],
                unique: false,
            },
            sqlite_schema::IndexSpec {
                name: "idx_credential_profiles_owner_state",
                table: "credential_profiles",
                columns: &["owner_principal", "state"],
                unique: false,
            },
        ],
    }
}

/// Stable SQLite state for operational records that cannot be rebuilt from
/// signed heads, always on a native connection: the live node's store, or an
/// original offline owner.
enum OperationalConnection {
    Live(live_native::LiveOperationalConnection),
    Original {
        owner: lillux_sqlite::OriginalNativeConnection,
        factory: std::sync::Arc<lillux_sqlite::OriginalNativeFactory>,
        /// Current-schema definition observed through the same factory's
        /// closed reference connection; the caller retains its terminal.
        reference: sqlite_schema::SchemaSqlDefinition,
    },
}

pub struct OperationalDb {
    conn: OperationalConnection,
    path: PathBuf,
    _runtime_directory: std::sync::Arc<lillux::PinnedDirectory>,
    _directory_lock: lillux::secure_fs::PinnedDirectoryLock,
    _initialization_marker: Option<File>,
}

/// Stable, provider-neutral credential-profile lifecycle authority.
///
/// Opaque credential bytes stay in the daemon-owned private artifact home.
/// This record carries only ryeos ownership, fencing, and sanitized account
/// evidence. `authority_revision` orders the stable record against the live
/// RuntimeDb projection after a crash between their commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalCredentialProfileRecord {
    pub profile_id: String,
    pub owner_principal: String,
    pub home_id: String,
    pub authority_revision: u64,
    pub credential_generation: u64,
    pub state: String,
    pub active_login_id: Option<String>,
    pub login_epoch: u64,
    pub login_expires_at_ms: Option<i64>,
    pub sanitized_account: Option<serde_json::Value>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    /// The owner's canonical activation source for the profile. State stores
    /// it opaquely and gives it no meaning.
    pub activation_json: String,
    /// The owner's canonical keyed slot-value digests, once recorded.
    pub slot_value_digests_json: Option<String>,
    /// The principal the creating key acted for. Every key of this principal
    /// owns the profile; it never changes after creation.
    pub owner_identity: crate::principal_id::PrincipalId,
}

impl OperationalCredentialProfileRecord {
    pub fn is_deleted(&self) -> bool {
        self.state == "deleted"
    }
}

fn validate_operational_credential_profile(
    profile: &OperationalCredentialProfileRecord,
) -> Result<()> {
    for (label, value) in [
        ("credential profile id", profile.profile_id.as_str()),
        ("credential profile owner", profile.owner_principal.as_str()),
        ("credential profile home id", profile.home_id.as_str()),
    ] {
        if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
            anyhow::bail!("{label} is invalid");
        }
    }
    if profile.authority_revision == 0 || profile.credential_generation == 0 {
        anyhow::bail!("credential profile revisions and generations must be positive");
    }
    if !matches!(
        profile.state.as_str(),
        "unauthenticated"
            | "enrolling"
            | "confirming"
            | "active"
            | "revoking"
            | "revoked"
            | "deleting"
            | "deleted"
    ) {
        anyhow::bail!("credential profile state is invalid: {}", profile.state);
    }
    if let Some(login_id) = profile.active_login_id.as_deref()
        && (login_id.is_empty() || login_id.len() > 256 || login_id.chars().any(char::is_control))
    {
        anyhow::bail!("credential active login id is invalid");
    }
    if let Some(account) = profile.sanitized_account.as_ref() {
        let encoded = lillux::canonical_json(account)?;
        if encoded.len() > 16 * 1024 {
            anyhow::bail!("sanitized credential account exceeds 16384 bytes");
        }
    }
    if profile.created_at_ms < 0 || profile.updated_at_ms < 0 {
        anyhow::bail!("credential profile timestamps must be non-negative");
    }
    for (label, value) in [
        ("activation", Some(profile.activation_json.as_str())),
        (
            "slot value digests",
            profile.slot_value_digests_json.as_deref(),
        ),
    ] {
        if let Some(value) = value
            && (value.is_empty() || value.len() > 16 * 1024)
        {
            anyhow::bail!("credential profile {label} record is empty or exceeds 16384 bytes");
        }
    }
    if profile.state == "deleted"
        && (profile.active_login_id.is_some()
            || profile.login_expires_at_ms.is_some()
            || profile.sanitized_account.is_some())
    {
        anyhow::bail!("deleted credential profile retains live lifecycle evidence");
    }
    Ok(())
}

fn operational_credential_profile_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<OperationalCredentialProfileRecord> {
    let account_json = row.get::<_, Option<String>>(9)?;
    let sanitized_account = account_json
        .map(|raw| serde_json::from_str(&raw))
        .transpose()
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                9,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
    let authority_revision = u64::try_from(row.get::<_, i64>(3)?)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(3, -1))?;
    let credential_generation = u64::try_from(row.get::<_, i64>(4)?)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(4, -1))?;
    let login_epoch = u64::try_from(row.get::<_, i64>(7)?)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(7, -1))?;
    Ok(OperationalCredentialProfileRecord {
        profile_id: row.get(0)?,
        owner_principal: row.get(1)?,
        home_id: row.get(2)?,
        authority_revision,
        credential_generation,
        state: row.get(5)?,
        active_login_id: row.get(6)?,
        login_epoch,
        login_expires_at_ms: row.get(8)?,
        sanitized_account,
        created_at_ms: row.get(10)?,
        updated_at_ms: row.get(11)?,
        activation_json: row.get(12)?,
        slot_value_digests_json: row.get(13)?,
        owner_identity: row
            .get::<_, String>(14)?
            .parse()
            .map_err(|error: anyhow::Error| {
                rusqlite::Error::FromSqlConversionFailure(
                    14,
                    rusqlite::types::Type::Text,
                    error.into(),
                )
            })?,
    })
}

/// Opaque owner-chosen replay namespace. State validates and stores this key
/// but assigns it no domain meaning; retention and strict object decoding stay
/// with the owner above state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayIndexNamespace(String);

impl ReplayIndexNamespace {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 128
            || !value.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'-')
            })
        {
            anyhow::bail!("replay namespace is not canonical: {value}");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayIndexRecord {
    pub cache_key: String,
    pub answer_digest: String,
    pub record_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayRecordVerification {
    Verified,
    Unavailable { reason: String },
    IntegrityFailure { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayLookupOutcome {
    Absent,
    Present(ReplayIndexRecord),
    Unavailable { reason: String },
    IntegrityFailure { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayPublishOutcome {
    Inserted {
        record_hash: String,
    },
    Folded {
        record_hash: String,
    },
    Unavailable {
        reason: String,
    },
    IntegrityConflict {
        existing_record_hash: String,
        candidate_record_hash: String,
    },
    IntegrityFailure {
        reason: String,
    },
}

#[derive(Debug)]
pub struct ReplayIndexActivationRequired {
    pub stored: i32,
    pub current: i32,
}

impl std::fmt::Display for ReplayIndexActivationRequired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "operational replay indexes use predecessor epoch {}, current epoch is {}; stop the daemon and run `ryeos node reset replay-indexes --confirm`",
            self.stored, self.current
        )
    }
}

impl std::error::Error for ReplayIndexActivationRequired {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayIndexResetScope {
    Unchanged,
    AllReplayRecords,
    /// No Operational store exists to reset: the operator set aside a store
    /// this binary has no migration for. The next start creates a fresh one.
    AbsentStore,
}

/// The same epoch-based retirement decision is used for preview and commit.
/// This describes index rows, not deletion of the immutable CAS objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct ReplayIndexResetReport {
    pub stored_epoch: i32,
    pub current_epoch: i32,
    pub scope: ReplayIndexResetScope,
}

impl ReplayIndexResetReport {
    /// The report for a wholly absent store: nothing is stored, and the
    /// fresh store the next start creates holds the current epoch.
    pub fn absent_store() -> Self {
        Self {
            stored_epoch: REPLAY_INDEX_EPOCH,
            current_epoch: REPLAY_INDEX_EPOCH,
            scope: ReplayIndexResetScope::AbsentStore,
        }
    }
}

/// Offline reset preparation, deliberately not a usable replay database.
/// Callers may inspect stable credentials before publishing their existing
/// discard intent. Only activation releases a current OperationalDb. Do not
/// expose the inner store or add stale-epoch exceptions to ordinary open.
pub struct PreparedReplayIndexReset {
    db: Option<OperationalDb>,
    report: ReplayIndexResetReport,
    read_only: bool,
    activation: ReplayResetActivationPhase,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplayResetActivationPhase {
    Prepared,
    MutationEntered,
    Validated,
    Transferred,
}

#[cfg(test)]
thread_local! {
    static FAIL_REPLAY_ACTIVATION_AFTER_COMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl PreparedReplayIndexReset {
    pub fn report(&self) -> ReplayIndexResetReport {
        self.report
    }

    pub fn credential_profiles(&self) -> Result<Vec<OperationalCredentialProfileRecord>> {
        self.db
            .as_ref()
            .context("replay reset database already transferred")?
            .credential_profiles()
    }

    /// Errors leave this same connection and namespace owner in preparation.
    /// A commit followed by a failed acknowledgement is retried through that
    /// owner; the original report is never replaced by a current-epoch zero.
    fn activate_after_authority(&mut self) -> Result<ReplayIndexResetReport> {
        if self.read_only {
            anyhow::bail!("read-only replay-index preview cannot activate a reset");
        }
        let db = self
            .db
            .as_ref()
            .context("replay reset database already transferred")?;
        ensure_operational_bindings(db)?;
        let current = db.with_sql(|connection| {
            inspect_replay_index_reset(connection, &db.path, db.current_schema_reference())
        })?;
        let own_committed_retry = self.activation != ReplayResetActivationPhase::Prepared
            && current.stored_epoch == self.report.current_epoch
            && current.current_epoch == self.report.current_epoch
            && current.scope == ReplayIndexResetScope::Unchanged;
        if current != self.report && !own_committed_retry {
            anyhow::bail!("replay-index retirement decision changed after preparation");
        }
        self.activation = ReplayResetActivationPhase::MutationEntered;
        db.with_sql(|connection| {
            enforce_replay_index_epoch(connection, &db.path, true, db.current_schema_reference())
        })?;
        #[cfg(test)]
        if FAIL_REPLAY_ACTIVATION_AFTER_COMMIT.with(|fail| fail.replace(false)) {
            anyhow::bail!("injected replay activation acknowledgement failure after commit");
        }
        db.with_sql(|connection| {
            assert_current(connection, &db.path, db.current_schema_reference())
        })?;
        ensure_operational_bindings(db)?;
        self.activation = ReplayResetActivationPhase::Validated;
        Ok(self.report)
    }

    /// Transfer is allowed exactly once after activation validation. Refusal
    /// leaves the original owner here, including after an activation error.
    fn take_activated_after_authority(
        &mut self,
    ) -> Result<(OperationalDb, ReplayIndexResetReport)> {
        if self.activation != ReplayResetActivationPhase::Validated {
            anyhow::bail!("replay reset database is not validated for transfer");
        }
        let db = self
            .db
            .as_ref()
            .context("replay reset database already transferred")?;
        ensure_operational_bindings(db)?;
        let db = self
            .db
            .take()
            .context("replay reset database already transferred")?;
        self.activation = ReplayResetActivationPhase::Transferred;
        Ok((db, self.report))
    }
}

impl OperationalDb {
    /// SQL borrows stay within this owner's callback. Original native
    /// admission and consuming close remain separate reset caller gates.
    fn with_sql<T>(
        &self,
        operation: impl for<'connection> FnOnce(&'connection Connection) -> Result<T>,
    ) -> Result<T> {
        match &self.conn {
            OperationalConnection::Original {
                owner,
                factory: _,
                reference: _,
            } => owner.with_sql(operation),
            OperationalConnection::Live(live) => live.owner.with_sql(operation),
        }
    }

    /// The prepared native schema reference every native owner carries.
    fn current_schema_reference(&self) -> &sqlite_schema::SchemaSqlDefinition {
        match &self.conn {
            OperationalConnection::Live(live) => live.references.current(),
            OperationalConnection::Original {
                owner: _,
                factory: _,
                reference,
            } => reference,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn immediate_transaction<T>(
        &self,
        label: &'static str,
        f: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.with_sql(|connection| {
            connection
                .execute_batch("BEGIN IMMEDIATE")
                .with_context(|| format!("failed to begin {label} transaction"))?;
            match f() {
                Ok(value) => match connection.execute_batch("COMMIT") {
                    Ok(()) => Ok(value),
                    Err(commit_error) => {
                        let commit_error = anyhow::Error::new(commit_error)
                            .context(format!("failed to commit {label} transaction"));
                        match connection.execute_batch("ROLLBACK") {
                            Ok(()) => Err(commit_error),
                            Err(rollback_error) => Err(commit_error.context(format!(
                                "failed to roll back {label} transaction after commit failure: \
                             {rollback_error}"
                            ))),
                        }
                    }
                },
                Err(error) => match connection.execute_batch("ROLLBACK") {
                    Ok(()) => Err(error),
                    Err(rollback_error) => Err(error.context(format!(
                        "failed to roll back {label} transaction after operation failure: \
                     {rollback_error}"
                    ))),
                },
            }
        })
    }
}

impl OperationalDb {
    pub fn credential_profile(
        &self,
        profile_id: &str,
    ) -> Result<Option<OperationalCredentialProfileRecord>> {
        self.with_sql(|connection| {
            if profile_id.is_empty() || profile_id.len() > 256 {
                anyhow::bail!("credential profile id is invalid");
            }
            let profile = connection
                .query_row(
                    "SELECT profile_id, owner_principal, home_id, authority_revision,
                        credential_generation, state, active_login_id, login_epoch,
                        login_expires_at_ms, sanitized_account_json, created_at_ms,
                        updated_at_ms, activation_json, slot_value_digests_json,
                        owner_identity
                   FROM credential_profiles WHERE profile_id=?1",
                    [profile_id],
                    operational_credential_profile_from_row,
                )
                .optional()
                .context("read stable credential profile")?;
            if let Some(profile) = profile.as_ref() {
                validate_operational_credential_profile(profile)?;
            }
            Ok(profile)
        })
    }

    pub fn credential_profiles(&self) -> Result<Vec<OperationalCredentialProfileRecord>> {
        self.with_sql(|connection| {
            let mut statement = connection.prepare(
                "SELECT profile_id, owner_principal, home_id, authority_revision,
                    credential_generation, state, active_login_id, login_epoch,
                    login_expires_at_ms, sanitized_account_json, created_at_ms,
                    updated_at_ms, activation_json, slot_value_digests_json,
                    owner_identity
               FROM credential_profiles ORDER BY profile_id",
            )?;
            let profiles = statement
                .query_map([], operational_credential_profile_from_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for profile in &profiles {
                validate_operational_credential_profile(profile)?;
            }
            Ok(profiles)
        })
    }

    /// Fold a RuntimeDb projection into stable authority after a committed
    /// lifecycle transition, or during startup recovery after a crash between
    /// the runtime and operational commits.
    pub fn merge_credential_profile(
        &self,
        candidate: &OperationalCredentialProfileRecord,
    ) -> Result<OperationalCredentialProfileRecord> {
        if matches!(&self.conn, OperationalConnection::Original { .. }) {
            anyhow::bail!(
                "original Operational credential mutation requires its durable-intent caller authority"
            );
        }
        self.merge_credential_profile_after_authority(candidate)
    }

    fn merge_credential_profile_after_authority(
        &self,
        candidate: &OperationalCredentialProfileRecord,
    ) -> Result<OperationalCredentialProfileRecord> {
        self.with_sql(|connection| {
            validate_operational_credential_profile(candidate)?;
            let account_json = candidate
                .sanitized_account
                .as_ref()
                .map(lillux::canonical_json)
                .transpose()?;
            let tx = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)
                .context("begin stable credential-profile merge")?;
            let existing = tx
                .query_row(
                    "SELECT profile_id, owner_principal, home_id, authority_revision,
                        credential_generation, state, active_login_id, login_epoch,
                        login_expires_at_ms, sanitized_account_json, created_at_ms,
                        updated_at_ms, activation_json, slot_value_digests_json,
                        owner_identity
                   FROM credential_profiles WHERE profile_id=?1",
                    [&candidate.profile_id],
                    operational_credential_profile_from_row,
                )
                .optional()?;
            if let Some(existing) = existing.as_ref() {
                if existing.owner_principal != candidate.owner_principal
                    || existing.owner_identity != candidate.owner_identity
                    || existing.home_id != candidate.home_id
                {
                    anyhow::bail!("credential profile stable identity changed");
                }
                if existing.authority_revision > candidate.authority_revision {
                    tx.commit()?;
                    return Ok(existing.clone());
                }
                if existing.authority_revision == candidate.authority_revision {
                    let mut normalized_existing = existing.clone();
                    let mut normalized_candidate = candidate.clone();
                    // Runtime lock acquisition updates this presentation timestamp
                    // without advancing stable lifecycle authority.
                    normalized_existing.updated_at_ms = 0;
                    normalized_candidate.updated_at_ms = 0;
                    if normalized_existing != normalized_candidate {
                        anyhow::bail!(
                            "credential profile revision {} has divergent stable content",
                            candidate.authority_revision
                        );
                    }
                    tx.commit()?;
                    return Ok(existing.clone());
                }
            }
            tx.execute(
                "INSERT INTO credential_profiles (
                profile_id, owner_principal, home_id, authority_revision,
                credential_generation, state, active_login_id, login_epoch,
                login_expires_at_ms, sanitized_account_json, created_at_ms, updated_at_ms,
                activation_json, slot_value_digests_json, owner_identity
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(profile_id) DO UPDATE SET
                authority_revision=excluded.authority_revision,
                credential_generation=excluded.credential_generation,
                state=excluded.state,
                active_login_id=excluded.active_login_id,
                login_epoch=excluded.login_epoch,
                login_expires_at_ms=excluded.login_expires_at_ms,
                sanitized_account_json=excluded.sanitized_account_json,
                updated_at_ms=excluded.updated_at_ms,
                activation_json=excluded.activation_json,
                slot_value_digests_json=excluded.slot_value_digests_json",
                rusqlite::params![
                    &candidate.profile_id,
                    &candidate.owner_principal,
                    &candidate.home_id,
                    i64::try_from(candidate.authority_revision)?,
                    i64::try_from(candidate.credential_generation)?,
                    &candidate.state,
                    &candidate.active_login_id,
                    i64::try_from(candidate.login_epoch)?,
                    candidate.login_expires_at_ms,
                    account_json,
                    candidate.created_at_ms,
                    candidate.updated_at_ms,
                    &candidate.activation_json,
                    &candidate.slot_value_digests_json,
                    candidate.owner_identity.as_text(),
                ],
            )?;
            tx.commit()
                .context("commit stable credential-profile merge")?;
            self.credential_profile(&candidate.profile_id)?
                .ok_or_else(|| anyhow::anyhow!("merged credential profile disappeared"))
        })
    }
}

pub(crate) fn configure_connection(conn: &Connection) -> Result<()> {
    conn.pragma_update(None, "foreign_keys", "ON")
        .context("enable operational foreign keys")?;
    conn.pragma_update(None, "synchronous", "FULL")
        .context("set operational synchronous=FULL")?;
    Ok(())
}

fn ensure_directory_path_still_pinned(directory: &lillux::PinnedDirectory) -> Result<()> {
    let current = lillux::PinnedDirectory::open(directory.path())?.ok_or_else(|| {
        anyhow::anyhow!(
            "pinned operational directory disappeared: {}",
            directory.path().display()
        )
    })?;
    if !directory.is_same_directory(&current)? {
        anyhow::bail!(
            "operational directory path changed while it was in use: {}",
            directory.path().display()
        );
    }
    Ok(())
}

fn files_are_same(left: &File, right: &File) -> Result<bool> {
    #[cfg(not(unix))]
    {
        let _ = (left, right);
        anyhow::bail!("operational file identity is unavailable on this platform");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let left = left.metadata()?;
        let right = right.metadata()?;
        Ok(left.dev() == right.dev() && left.ino() == right.ino())
    }
}

fn ensure_same_file(expected: &File, current: &File, label: &str, path: &Path) -> Result<()> {
    if !files_are_same(expected, current)? {
        anyhow::bail!("{label} changed while it was in use: {}", path.display());
    }
    Ok(())
}

fn inspect_initialized_marker(directory: &lillux::PinnedDirectory) -> Result<Option<File>> {
    // Metadata-only custody cannot close an aliased live SQLite data inode.
    let Some(marker) = directory.open_mount_entry(OsStr::new(OPERATIONAL_INITIALIZED_FILENAME))?
    else {
        return Ok(None);
    };
    anyhow::ensure!(
        marker.metadata()?.is_file(),
        "operational initialization marker is not regular"
    );
    let before = lillux::observe_open_file_identity(&marker)?;
    anyhow::ensure!(
        before.size() == OPERATIONAL_INITIALIZED_CONTENT.len() as u64,
        "operational initialization marker has invalid extent"
    );
    let bytes = lillux_sqlite::read_regular_without_sqlite_alias(
        directory,
        OsStr::new(OPERATIONAL_INITIALIZED_FILENAME),
        OPERATIONAL_INITIALIZED_CONTENT.len(),
    )?
    .context("operational initialization marker disappeared during guarded read")?;
    anyhow::ensure!(
        bytes.as_slice() == OPERATIONAL_INITIALIZED_CONTENT,
        "invalid operational initialization marker content"
    );
    let current = directory
        .open_mount_entry(OsStr::new(OPERATIONAL_INITIALIZED_FILENAME))?
        .context("operational initialization marker disappeared after guarded read")?;
    let after = lillux::observe_open_file_identity(&current)?;
    anyhow::ensure!(
        current.metadata()?.is_file()
            && before.device() == after.device()
            && before.inode() == after.inode()
            && before.size() == after.size(),
        "operational initialization marker changed during guarded read"
    );
    Ok(Some(marker))
}

pub(crate) fn write_initialized_marker(directory: &lillux::PinnedDirectory) -> Result<File> {
    directory
        .atomic_write_if_same(
            OsStr::new(OPERATIONAL_INITIALIZED_FILENAME),
            None,
            OPERATIONAL_INITIALIZED_CONTENT,
            0o600,
            crate::STATE_TEMP_PURPOSE,
        )
        .context("publish operational initialization marker")?;
    inspect_initialized_marker(directory)?.ok_or_else(|| {
        anyhow::anyhow!(
            "published operational initialization marker disappeared: {}",
            directory
                .path()
                .join(OPERATIONAL_INITIALIZED_FILENAME)
                .display()
        )
    })
}

fn ensure_operational_bindings(db: &OperationalDb) -> Result<()> {
    ensure_directory_path_still_pinned(&db._runtime_directory)?;
    let name = db.path.file_name().ok_or_else(|| {
        anyhow::anyhow!(
            "operational database path has no filename: {}",
            db.path.display()
        )
    })?;
    db._directory_lock.ensure_protects(&db._runtime_directory)?;
    match &db.conn {
        OperationalConnection::Live(live) => {
            lillux_sqlite::OriginalNativeDestinationAuthority::require_original(
                live.original.as_ref(),
                live.original.factory(),
            )?;
            let identity = live.owner.bound_main_identity()?;
            let current = db
                ._runtime_directory
                .entry_no_follow(name)?
                .context("live Operational main absent")?;
            anyhow::ensure!(
                current.entry_type == lillux::PinnedEntryType::Regular
                    && (current.containing_device, current.inode) == identity,
                "live Operational differs from actual Bound identity"
            );
            let marker = inspect_initialized_marker(&db._runtime_directory)?
                .context("live Operational initialized marker absent")?;
            ensure_same_file(
                db._initialization_marker
                    .as_ref()
                    .context("original live marker absent")?,
                &marker,
                "live Operational marker",
                &db.path,
            )?;
        }
        OperationalConnection::Original {
            owner,
            factory,
            reference: _,
        } => {
            anyhow::ensure!(
                db._initialization_marker.is_none(),
                "original Operational owner must not duplicate lower source/keeper custody"
            );
            factory.require_runtime_binding(&db._runtime_directory)?;
            // This actual native call validates the retained destination authority,
            // including its original charged marker read, before observing identity.
            let identity = owner.bound_main_identity()?;
            let current = db
                ._runtime_directory
                .entry_no_follow(name)?
                .context("original Operational main coordinate disappeared")?;
            anyhow::ensure!(
                current.entry_type == lillux::PinnedEntryType::Regular
                    && (current.containing_device, current.inode) == identity,
                "original Operational main differs from actual Bound keeper"
            );
        }
    }
    Ok(())
}

fn assert_integrity(conn: &Connection, path: &Path) -> Result<()> {
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .with_context(|| format!("verify operational database integrity {}", path.display()))?;
    if integrity != "ok" {
        anyhow::bail!(
            "operational database integrity check failed for {}: {integrity}",
            path.display()
        );
    }
    Ok(())
}

fn replay_index_epoch(conn: &Connection) -> Result<i32> {
    conn.query_row(
        "SELECT epoch FROM replay_index_epoch WHERE singleton = 1",
        [],
        |row| row.get(0),
    )
    .context("read operational replay-index epoch")
}

fn assert_operational_identity(conn: &Connection, path: &Path) -> Result<()> {
    let application_id: i32 = conn
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .context("read operational application id")?;
    if application_id != OPERATIONAL_APP_ID {
        anyhow::bail!(
            "operational database application_id mismatch in {}: stored={application_id}, expected={OPERATIONAL_APP_ID}",
            path.display()
        );
    }
    let version: i32 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .context("read operational schema version")?;
    if version != OPERATIONAL_SCHEMA_VERSION {
        anyhow::bail!(
            "operational schema version mismatch in {}: stored={version}, expected={OPERATIONAL_SCHEMA_VERSION}; \
             this binary has no migration. Preserve the file, then with the node stopped remove \
             {OPERATIONAL_DB_FILENAME}, its {OPERATIONAL_DB_FILENAME}-wal and {OPERATIONAL_DB_FILENAME}-shm \
             sidecars, and {OPERATIONAL_INITIALIZED_FILENAME} to start a fresh store",
            path.display()
        );
    }
    Ok(())
}

fn inspect_replay_index_reset(
    conn: &Connection,
    path: &Path,
    reference: &sqlite_schema::SchemaSqlDefinition,
) -> Result<ReplayIndexResetReport> {
    let stored = replay_index_epoch(conn)?;
    if stored == REPLAY_INDEX_EPOCH {
        assert_current(conn, path, reference)?;
        return Ok(ReplayIndexResetReport {
            stored_epoch: stored,
            current_epoch: REPLAY_INDEX_EPOCH,
            scope: ReplayIndexResetScope::Unchanged,
        });
    }
    if stored > REPLAY_INDEX_EPOCH {
        anyhow::bail!(
            "operational replay-index epoch in {} is newer than this binary: stored={stored}, current={REPLAY_INDEX_EPOCH}",
            path.display()
        );
    }
    // The pinned opener performs the full integrity check once before giving
    // out a preparation. Reinspection under that retained namespace lock
    // checks schema/epoch, not repeated full-database integrity scans. Epoch
    // contents may be stale, but the store must retain the exact current
    // physical schema before any row is discarded.
    assert_current(conn, path, reference).context("validate replay predecessor before reset")?;
    Ok(ReplayIndexResetReport {
        stored_epoch: stored,
        current_epoch: REPLAY_INDEX_EPOCH,
        scope: ReplayIndexResetScope::AllReplayRecords,
    })
}

fn enforce_replay_index_epoch(
    conn: &Connection,
    path: &Path,
    explicit_reset: bool,
    reference: &sqlite_schema::SchemaSqlDefinition,
) -> Result<()> {
    let stored = replay_index_epoch(conn)?;
    if stored == REPLAY_INDEX_EPOCH {
        return Ok(());
    }
    if stored > REPLAY_INDEX_EPOCH {
        anyhow::bail!(
            "operational replay-index epoch in {} is newer than this binary: stored={stored}, current={REPLAY_INDEX_EPOCH}",
            path.display()
        );
    }
    if !explicit_reset {
        return Err(ReplayIndexActivationRequired {
            stored,
            current: REPLAY_INDEX_EPOCH,
        }
        .into());
    }
    inspect_replay_index_reset(conn, path, reference)?;
    let tx = conn
        .unchecked_transaction()
        .context("begin explicit replay-index reset")?;
    tx.execute_batch(REPLAY_INDEX_RESET_DDL)
        .context("discard stale replay indexes")?;
    tx.execute(
        "UPDATE replay_index_epoch SET epoch = ?1 WHERE singleton = 1",
        rusqlite::params![REPLAY_INDEX_EPOCH],
    )
    .context("stamp current replay-index epoch")?;
    assert_current(&tx, path, reference).context("validate replay-index reset before commit")?;
    if replay_index_epoch(&tx)? != REPLAY_INDEX_EPOCH {
        anyhow::bail!("replay-index reset did not establish the current epoch");
    }
    tx.commit().context("commit explicit replay-index reset")?;
    tracing::warn!(
        database = %path.display(),
        "explicitly activated current replay indexes"
    );
    Ok(())
}

fn assert_current(
    conn: &Connection,
    path: &Path,
    reference: &sqlite_schema::SchemaSqlDefinition,
) -> Result<()> {
    sqlite_schema::assert_owned(conn, &operational_schema_spec(), path)?;
    reference.require_matches(conn, path)?;
    let version: i32 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .context("read operational schema version")?;
    if version != OPERATIONAL_SCHEMA_VERSION {
        anyhow::bail!(
            "operational schema version mismatch in {}: stored={version}, expected={OPERATIONAL_SCHEMA_VERSION}",
            path.display()
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasEntryKind {
    Object,
    Blob,
}

impl CasEntryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::Blob => "blob",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasEntryState {
    Local,
    Staged,
    Accepted,
    Mirrored,
    Rejected,
}

impl CasEntryState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Staged => "staged",
            Self::Accepted => "accepted",
            Self::Mirrored => "mirrored",
            Self::Rejected => "rejected",
        }
    }

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "local" => Ok(Self::Local),
            "staged" => Ok(Self::Staged),
            "accepted" => Ok(Self::Accepted),
            "mirrored" => Ok(Self::Mirrored),
            "rejected" => Ok(Self::Rejected),
            other => anyhow::bail!("unknown CAS entry state: {other}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasEntryAttribution {
    pub hash: String,
    pub entry_kind: CasEntryKind,
    pub bytes: u64,
    pub first_seen_at: String,
    pub updated_at: String,
    pub source_principal: Option<String>,
    pub source_peer: Option<String>,
    pub job_id: Option<String>,
    pub state: CasEntryState,
}

#[derive(Debug, Clone)]
pub struct NewCasEntryAttribution {
    pub hash: String,
    pub entry_kind: CasEntryKind,
    pub bytes: u64,
    pub source_principal: Option<String>,
    pub source_peer: Option<String>,
    pub job_id: Option<String>,
    pub state: CasEntryState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasEntriesByStateSummary {
    pub state: CasEntryState,
    pub count: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionAttestationState {
    Accepted,
    Rejected,
}

impl AdmissionAttestationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
        }
    }

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "accepted" => Ok(Self::Accepted),
            "rejected" => Ok(Self::Rejected),
            other => anyhow::bail!("unknown admission attestation state: {other}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionAttestationRecord {
    pub attestation_hash: String,
    pub subject_hash: String,
    pub policy: String,
    pub claim: String,
    pub issuer: String,
    pub issued_at: String,
    pub expires_at: Option<String>,
    pub head_ref_path: Option<String>,
    pub indexed_at: String,
    pub state: AdmissionAttestationState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAdmissionAttestationRecord {
    pub attestation_hash: String,
    pub subject_hash: String,
    pub policy: String,
    pub claim: String,
    pub issuer: String,
    pub issued_at: String,
    pub expires_at: Option<String>,
    pub head_ref_path: Option<String>,
    pub state: AdmissionAttestationState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncJobState {
    Planned,
    Running,
    Completed,
    Failed,
    Retryable,
    Cancelled,
}

impl SyncJobState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Retryable => "retryable",
            Self::Cancelled => "cancelled",
        }
    }

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "planned" => Ok(Self::Planned),
            "running" => Ok(Self::Running),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            "retryable" => Ok(Self::Retryable),
            "cancelled" => Ok(Self::Cancelled),
            other => anyhow::bail!("unknown sync job state: {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncJobAttemptState {
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl SyncJobAttemptState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "running" => Ok(Self::Running),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            other => anyhow::bail!("unknown sync job attempt state: {other}"),
        }
    }

    fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SyncJobRecord {
    pub job_id: String,
    pub operation_type: String,
    pub operation: serde_json::Value,
    pub peer: Option<String>,
    pub state: SyncJobState,
    pub phase: String,
    pub roots: Vec<String>,
    pub heads: Vec<String>,
    pub uploaded_hashes: Vec<String>,
    pub fetched_hashes: Vec<String>,
    pub attempt_count: u64,
    pub max_attempts: u64,
    pub last_error: Option<String>,
    pub result: Option<serde_json::Value>,
    pub created_at: String,
    pub updated_at: String,
    pub finished_at: Option<String>,
}

/// A zero sync-job attempt limit is the explicit durable encoding for an
/// unbounded exact-operation retry lane. It does not relax operation identity,
/// single-attempt exclusion, or terminal-state fencing; it only prevents an
/// admitted recovery protocol from becoming permanently uncontactable because
/// a peer stayed offline longer than an arbitrary retry count.
pub const SYNC_JOB_UNBOUNDED_ATTEMPTS: u64 = 0;
/// Unbounded jobs retain a bounded newest suffix for diagnostics. The durable
/// `attempt_count` remains cumulative, and a running reservation is never
/// pruned, so compaction cannot create parallel contact authority.
pub const SYNC_JOB_UNBOUNDED_RETAINED_TERMINAL_ATTEMPTS: u64 = 64;

pub const fn sync_job_attempts_are_unbounded(max_attempts: u64) -> bool {
    max_attempts == SYNC_JOB_UNBOUNDED_ATTEMPTS
}

pub const fn sync_job_attempts_exhausted(attempt_count: u64, max_attempts: u64) -> bool {
    !sync_job_attempts_are_unbounded(max_attempts) && attempt_count >= max_attempts
}

pub const fn sync_job_attempt_count_is_valid(attempt_count: u64, max_attempts: u64) -> bool {
    sync_job_attempts_are_unbounded(max_attempts) || attempt_count <= max_attempts
}

impl SyncJobRecord {
    pub const fn attempts_are_unbounded(&self) -> bool {
        sync_job_attempts_are_unbounded(self.max_attempts)
    }

    pub const fn attempts_exhausted(&self) -> bool {
        sync_job_attempts_exhausted(self.attempt_count, self.max_attempts)
    }

    pub const fn attempt_count_is_valid(&self) -> bool {
        sync_job_attempt_count_is_valid(self.attempt_count, self.max_attempts)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSyncJob {
    pub job_id: String,
    pub operation_type: String,
    pub operation: serde_json::Value,
    pub peer: Option<String>,
    /// The identity (`pid:v1:<owner>/<name>`) of the project a move between
    /// two copies is of; `None` for a job that is not one.
    pub project_identity: Option<String>,
    pub roots: Vec<String>,
    pub heads: Vec<String>,
    pub max_attempts: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SyncJobUpdate {
    pub state: SyncJobState,
    pub phase: String,
    pub roots: Option<Vec<String>>,
    pub heads: Option<Vec<String>>,
    pub uploaded_hashes: Vec<String>,
    pub fetched_hashes: Vec<String>,
    pub last_error: Option<String>,
    pub result: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SyncJobAttemptRecord {
    pub attempt_id: String,
    pub job_id: String,
    pub attempt_number: u64,
    pub worker_id: Option<String>,
    pub state: SyncJobAttemptState,
    pub phase: String,
    pub started_at: String,
    pub updated_at: String,
    pub finished_at: Option<String>,
    pub error: Option<String>,
    pub result: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSyncJobAttempt {
    pub attempt_id: String,
    pub job_id: String,
    pub worker_id: Option<String>,
    pub phase: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FinishSyncJobAttempt {
    pub state: SyncJobAttemptState,
    pub phase: String,
    pub error: Option<String>,
    pub result: Option<serde_json::Value>,
}

impl OperationalDb {
    pub fn record_cas_entry(&self, entry: &NewCasEntryAttribution) -> Result<()> {
        self.with_sql(|connection| {
            validate_canonical_hash("CAS entry hash", &entry.hash)?;
            let bytes = i64::try_from(entry.bytes).context("CAS entry byte count exceeds i64")?;
            let now = lillux::time::iso8601_now();
            connection
                .execute(
                    "INSERT INTO cas_entries (
                    hash, entry_kind, bytes, first_seen_at, updated_at,
                    source_principal, source_peer, job_id, state
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(entry_kind, hash) DO UPDATE SET
                    bytes = CASE
                        WHEN cas_entries.state IN ('local', 'accepted', 'mirrored')
                            AND excluded.state IN ('staged', 'rejected')
                            THEN cas_entries.bytes
                        WHEN cas_entries.state = 'rejected'
                            AND excluded.state = 'staged'
                            THEN cas_entries.bytes
                        ELSE excluded.bytes
                    END,
                    updated_at = excluded.updated_at,
                    source_principal = COALESCE(excluded.source_principal, cas_entries.source_principal),
                    source_peer = COALESCE(excluded.source_peer, cas_entries.source_peer),
                    job_id = COALESCE(excluded.job_id, cas_entries.job_id),
                    state = CASE
                        WHEN cas_entries.state IN ('local', 'accepted', 'mirrored')
                            AND excluded.state IN ('staged', 'rejected')
                            THEN cas_entries.state
                        WHEN cas_entries.state = 'rejected'
                            AND excluded.state = 'staged'
                            THEN cas_entries.state
                        ELSE excluded.state
                    END",
                    rusqlite::params![
                        &entry.hash,
                        entry.entry_kind.as_str(),
                        bytes,
                        &now,
                        &now,
                        &entry.source_principal,
                        &entry.source_peer,
                        &entry.job_id,
                        entry.state.as_str(),
                    ],
                )
                .context("failed to record CAS entry attribution")?;
            Ok(())
        })
    }

    pub fn set_cas_entry_state(
        &self,
        entry_kind: CasEntryKind,
        hash: &str,
        state: CasEntryState,
    ) -> Result<()> {
        self.with_sql(|connection| {
            validate_canonical_hash("CAS entry hash", hash)?;
            let current = self.get_cas_entry(entry_kind, hash)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "CAS entry attribution not found for {} hash {hash}",
                    entry_kind.as_str()
                )
            })?;
            if !cas_entry_transition_allowed(current.state, state) {
                anyhow::bail!(
                    "illegal CAS entry state transition for {} hash {}: {} -> {}",
                    entry_kind.as_str(),
                    hash,
                    current.state.as_str(),
                    state.as_str()
                );
            }
            let changed = connection
                .execute(
                    "UPDATE cas_entries SET state = ?, updated_at = ? WHERE entry_kind = ? AND hash = ?",
                    rusqlite::params![
                        state.as_str(),
                        lillux::time::iso8601_now(),
                        entry_kind.as_str(),
                        hash,
                    ],
                )
                .context("failed to update CAS entry attribution state")?;
            if changed == 0 {
                anyhow::bail!(
                    "CAS entry attribution not found for {} hash {hash}",
                    entry_kind.as_str()
                );
            }
            Ok(())
        })
    }

    pub fn get_cas_entry(
        &self,
        entry_kind: CasEntryKind,
        hash: &str,
    ) -> Result<Option<CasEntryAttribution>> {
        self.with_sql(|connection| {
            validate_canonical_hash("CAS entry hash", hash)?;
            connection
                .query_row(
                    "SELECT hash, entry_kind, bytes, first_seen_at, updated_at,
                    source_principal, source_peer, job_id, state
                 FROM cas_entries WHERE entry_kind = ? AND hash = ?",
                    rusqlite::params![entry_kind.as_str(), hash],
                    cas_entry_from_row,
                )
                .optional()
                .context("failed to get CAS entry attribution")
        })
    }

    pub fn list_cas_entries_by_state(
        &self,
        state: CasEntryState,
    ) -> Result<Vec<CasEntryAttribution>> {
        self.with_sql(|connection| {
            let mut stmt = connection
                .prepare_cached(
                    "SELECT hash, entry_kind, bytes, first_seen_at, updated_at,
                    source_principal, source_peer, job_id, state
                 FROM cas_entries WHERE state = ? ORDER BY first_seen_at, hash",
                )
                .context("failed to prepare CAS entry attribution query")?;
            let rows = stmt
                .query_map([state.as_str()], cas_entry_from_row)
                .context("failed to query CAS entry attribution by state")?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .context("failed to collect CAS entry attribution rows")
        })
    }

    pub fn cas_entries_by_state_summary(&self) -> Result<Vec<CasEntriesByStateSummary>> {
        self.with_sql(|connection| {
            let mut stmt = connection
                .prepare_cached("SELECT state, COUNT(*) AS count, COALESCE(SUM(bytes), 0) AS total_bytes FROM cas_entries GROUP BY state ORDER BY state")
                .context("failed to prepare CAS entry attribution summary")?;
            let rows = stmt
                .query_map([], |row| {
                    let state: String = row.get("state")?;
                    let count: i64 = row.get("count")?;
                    let total_bytes: i64 = row.get("total_bytes")?;
                    Ok(CasEntriesByStateSummary {
                        state: CasEntryState::from_str(&state)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        count: u64::try_from(count).map_err(|_| rusqlite::Error::InvalidQuery)?,
                        total_bytes: u64::try_from(total_bytes)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    })
                })
                .context("failed to query CAS entry attribution summary")?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .context("failed to collect CAS entry attribution summary")
        })
    }

    /// Read and verify one current replay row. Only a database-proven absence is an
    /// executable miss. Once a row exists, unavailable or divergent CAS
    /// evidence is surfaced distinctly and never collapses into `Absent`.
    pub fn lookup_replay_index(
        &self,
        namespace: &ReplayIndexNamespace,
        cache_key: &str,
    ) -> Result<ReplayLookupOutcome> {
        self.with_sql(|connection| {
            validate_canonical_hash("replay cache key", cache_key)?;
            let indexed = connection
                .query_row(
                    "SELECT cache_key, answer_digest, record_hash FROM replay_records
                 WHERE namespace = ?1 AND cache_key = ?2",
                    rusqlite::params![namespace.as_str(), cache_key],
                    |row| {
                        Ok(ReplayIndexRecord {
                            cache_key: row.get(0)?,
                            answer_digest: row.get(1)?,
                            record_hash: row.get(2)?,
                        })
                    },
                )
                .optional()
                .context("failed to look up replay record")?;
            let Some(indexed) = indexed else {
                return Ok(ReplayLookupOutcome::Absent);
            };
            if let Err(error) = validate_replay_index_record(&indexed) {
                return Ok(ReplayLookupOutcome::IntegrityFailure {
                    reason: error.to_string(),
                });
            }
            Ok(ReplayLookupOutcome::Present(indexed))
        })
    }

    /// Refresh retention for the exact immutable replay row that was verified
    /// by the caller. A false result means the index moved or was retired while
    /// verification ran and must not be treated as a cache miss.
    pub fn touch_replay_record_if_same(
        &self,
        namespace: &ReplayIndexNamespace,
        indexed: &ReplayIndexRecord,
    ) -> Result<bool> {
        self.with_sql(|connection| {
            let now = lillux::time::iso8601_now();
            let changed = connection
                .execute(
                    "UPDATE replay_records SET last_replayed_at = ?1
                 WHERE namespace = ?2 AND cache_key = ?3
                   AND answer_digest = ?4 AND record_hash = ?5",
                    rusqlite::params![
                        &now,
                        namespace.as_str(),
                        &indexed.cache_key,
                        &indexed.answer_digest,
                        &indexed.record_hash,
                    ],
                )
                .context("failed to touch verified replay record")?;
            Ok(changed == 1)
        })
    }

    pub fn lookup_replay_record(
        &self,
        namespace: &ReplayIndexNamespace,
        cache_key: &str,
        mut verify: impl FnMut(&ReplayIndexRecord) -> ReplayRecordVerification,
    ) -> Result<ReplayLookupOutcome> {
        let indexed = match self.lookup_replay_index(namespace, cache_key)? {
            ReplayLookupOutcome::Absent => return Ok(ReplayLookupOutcome::Absent),
            ReplayLookupOutcome::Present(indexed) => indexed,
            failure => return Ok(failure),
        };
        match verify(&indexed) {
            ReplayRecordVerification::Verified => {
                if !self.touch_replay_record_if_same(namespace, &indexed)? {
                    return Ok(ReplayLookupOutcome::Unavailable {
                        reason: "replay index moved while its record was being verified"
                            .to_string(),
                    });
                }
                Ok(ReplayLookupOutcome::Present(indexed))
            }
            ReplayRecordVerification::Unavailable { reason } => {
                Ok(ReplayLookupOutcome::Unavailable { reason })
            }
            ReplayRecordVerification::IntegrityFailure { reason } => {
                Ok(ReplayLookupOutcome::IntegrityFailure { reason })
            }
        }
    }

    /// Atomically publish or fold an immutable answer under one identity.
    /// The candidate and any existing indexed object are verified through the
    /// same caller-owned decoder while an immediate transaction serializes
    /// all absent readers and publishers.
    pub fn publish_replay_record(
        &self,
        namespace: &ReplayIndexNamespace,
        candidate: &ReplayIndexRecord,
        mut verify: impl FnMut(&ReplayIndexRecord) -> ReplayRecordVerification,
    ) -> Result<ReplayPublishOutcome> {
        self.with_sql(|connection| {
            validate_replay_index_record(candidate)?;
            match verify(candidate) {
                ReplayRecordVerification::Verified => {}
                ReplayRecordVerification::Unavailable { reason } => {
                    return Ok(ReplayPublishOutcome::Unavailable { reason });
                }
                ReplayRecordVerification::IntegrityFailure { reason } => {
                    return Ok(ReplayPublishOutcome::IntegrityFailure { reason });
                }
            }

            let tx = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)
                .context("begin immutable replay publication")?;
            let existing = tx
                .query_row(
                    "SELECT cache_key, answer_digest, record_hash FROM replay_records
                 WHERE namespace = ?1 AND cache_key = ?2",
                    rusqlite::params![namespace.as_str(), &candidate.cache_key],
                    |row| {
                        Ok(ReplayIndexRecord {
                            cache_key: row.get(0)?,
                            answer_digest: row.get(1)?,
                            record_hash: row.get(2)?,
                        })
                    },
                )
                .optional()
                .context("read immutable replay publication slot")?;

            let outcome = match existing {
                None => {
                    let now = lillux::time::iso8601_now();
                    tx.execute(
                        "INSERT INTO replay_records
                     (namespace, cache_key, answer_digest, record_hash, produced_at, last_replayed_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        rusqlite::params![
                            namespace.as_str(),
                            &candidate.cache_key,
                            &candidate.answer_digest,
                            &candidate.record_hash,
                            &now,
                            &now,
                        ],
                    )
                    .context("insert immutable replay publication")?;
                    ReplayPublishOutcome::Inserted {
                        record_hash: candidate.record_hash.clone(),
                    }
                }
                Some(existing) => {
                    if let Err(error) = validate_replay_index_record(&existing) {
                        ReplayPublishOutcome::IntegrityFailure {
                            reason: error.to_string(),
                        }
                    } else {
                        match verify(&existing) {
                            ReplayRecordVerification::Verified
                                if existing.answer_digest == candidate.answer_digest =>
                            {
                                ReplayPublishOutcome::Folded {
                                    record_hash: existing.record_hash,
                                }
                            }
                            ReplayRecordVerification::Verified => {
                                ReplayPublishOutcome::IntegrityConflict {
                                    existing_record_hash: existing.record_hash,
                                    candidate_record_hash: candidate.record_hash.clone(),
                                }
                            }
                            ReplayRecordVerification::Unavailable { reason } => {
                                ReplayPublishOutcome::Unavailable { reason }
                            }
                            ReplayRecordVerification::IntegrityFailure { reason } => {
                                ReplayPublishOutcome::IntegrityFailure { reason }
                            }
                        }
                    }
                }
            };
            tx.commit().context("commit immutable replay publication")?;
            Ok(outcome)
        })
    }

    /// Every indexed record hash. These are garbage-collection roots: a
    /// record stays reachable exactly as long as its row exists, and
    /// retention is row deletion followed by an ordinary sweep.
    pub fn list_replay_record_hashes(&self) -> Result<Vec<String>> {
        self.with_sql(|connection| {
            let mut stmt = connection
                .prepare_cached("SELECT record_hash FROM replay_records ORDER BY record_hash")
                .context("failed to prepare replay record root query")?;
            let rows = stmt
                .query_map([], |row| row.get(0))
                .context("failed to query replay record roots")?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .context("failed to collect replay record roots")
        })
    }

    /// Retention: drop records beyond `max_rows`, never-replayed rows first
    /// (oldest publication first), then the least-recently-replayed.
    ///
    /// A record that has never served a replay is publication churn — a
    /// run-scoped action param makes every key unique, publishing a one-shot
    /// row per dispatch — and its `last_replayed_at` is *newer* than a
    /// banked record's last genuine replay, so recency order alone would
    /// evict the proven records and keep the junk. Never-replayed rows have
    /// `last_replayed_at` equal to `produced_at` (publication stamps both;
    /// only a replay moves one), which is the lane discriminator. Deleting
    /// a row un-roots its object; the ordinary CAS sweep reclaims the
    /// bytes. Losing a record is never a correctness event — the next run
    /// executes live and is a different run.
    pub fn prune_replay_records(
        &self,
        namespace: &ReplayIndexNamespace,
        max_rows: usize,
    ) -> Result<usize> {
        self.with_sql(|connection| {
            let count: i64 = connection
                .query_row(
                    "SELECT COUNT(*) FROM replay_records WHERE namespace = ?1",
                    [namespace.as_str()],
                    |row| row.get(0),
                )
                .context("failed to count replay records")?;
            let excess = usize::try_from(count).unwrap_or(0).saturating_sub(max_rows);
            if excess == 0 {
                return Ok(0);
            }
            let deleted = connection
                .execute(
                    "DELETE FROM replay_records
                 WHERE namespace = ?1 AND cache_key IN (
                    SELECT cache_key FROM replay_records
                    WHERE namespace = ?1
                    ORDER BY (last_replayed_at != produced_at) ASC,
                             last_replayed_at ASC,
                             cache_key ASC
                    LIMIT ?2
                )",
                    rusqlite::params![namespace.as_str(), excess as i64],
                )
                .context("failed to prune replay records")?;
            Ok(deleted)
        })
    }

    pub fn delete_replay_records(
        &self,
        namespace: &ReplayIndexNamespace,
        cache_keys: &[String],
    ) -> Result<usize> {
        self.with_sql(|connection| {
            let mut deleted = 0usize;
            for cache_key in cache_keys {
                validate_canonical_hash("replay record cache key", cache_key)?;
                deleted += connection
                    .execute(
                        "DELETE FROM replay_records WHERE namespace = ?1 AND cache_key = ?2",
                        rusqlite::params![namespace.as_str(), cache_key],
                    )
                    .context("failed to delete replay record")?;
            }
            Ok(deleted)
        })
    }

    pub fn record_admission_attestation(
        &self,
        record: &NewAdmissionAttestationRecord,
    ) -> Result<()> {
        self.with_sql(|connection| {
            validate_canonical_hash("admission attestation hash", &record.attestation_hash)?;
            validate_canonical_hash("admission subject hash", &record.subject_hash)?;
            validate_non_empty_label("admission policy", &record.policy)?;
            validate_non_empty_label("admission claim", &record.claim)?;
            validate_non_empty_label("admission issuer", &record.issuer)?;
            validate_non_empty_label("admission issued_at", &record.issued_at)?;
            if let Some(head_ref_path) = record.head_ref_path.as_deref()
                && (head_ref_path.is_empty()
                    || head_ref_path.len() > 512
                    || head_ref_path.starts_with('/')
                    || head_ref_path.contains(".."))
            {
                anyhow::bail!("invalid admission head_ref_path: {head_ref_path}");
            }
            let now = lillux::time::iso8601_now();
            connection
                .execute(
                    "INSERT INTO admission_attestations (
                    attestation_hash, subject_hash, policy, claim, issuer, issued_at,
                    expires_at, head_ref_path, indexed_at, state
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(attestation_hash) DO UPDATE SET
                    subject_hash = excluded.subject_hash,
                    policy = excluded.policy,
                    claim = excluded.claim,
                    issuer = excluded.issuer,
                    issued_at = excluded.issued_at,
                    expires_at = excluded.expires_at,
                    head_ref_path = excluded.head_ref_path,
                    indexed_at = excluded.indexed_at,
                    state = excluded.state",
                    rusqlite::params![
                        &record.attestation_hash,
                        &record.subject_hash,
                        &record.policy,
                        &record.claim,
                        &record.issuer,
                        &record.issued_at,
                        &record.expires_at,
                        &record.head_ref_path,
                        &now,
                        record.state.as_str(),
                    ],
                )
                .context("failed to record admission attestation index")?;
            Ok(())
        })
    }

    pub fn list_admission_attestations_for_subject(
        &self,
        subject_hash: &str,
        policy: Option<&str>,
    ) -> Result<Vec<AdmissionAttestationRecord>> {
        self.with_sql(|connection| {
            validate_canonical_hash("admission subject hash", subject_hash)?;
            if let Some(policy) = policy {
                validate_non_empty_label("admission policy", policy)?;
                let mut stmt = connection
                    .prepare_cached(
                        "SELECT attestation_hash, subject_hash, policy, claim, issuer, issued_at,
                        expires_at, head_ref_path, indexed_at, state
                     FROM admission_attestations
                     WHERE subject_hash = ? AND policy = ?
                     ORDER BY indexed_at DESC, attestation_hash DESC",
                    )
                    .context("failed to prepare admission attestation subject/policy query")?;
                let rows = stmt
                    .query_map(
                        rusqlite::params![subject_hash, policy],
                        admission_attestation_from_row,
                    )
                    .context("failed to query admission attestations by subject/policy")?;
                return rows
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .context("failed to collect admission attestations by subject/policy");
            }

            let mut stmt = connection
                .prepare_cached(
                    "SELECT attestation_hash, subject_hash, policy, claim, issuer, issued_at,
                    expires_at, head_ref_path, indexed_at, state
                 FROM admission_attestations
                 WHERE subject_hash = ?
                 ORDER BY indexed_at DESC, attestation_hash DESC",
                )
                .context("failed to prepare admission attestation subject query")?;
            let rows = stmt
                .query_map([subject_hash], admission_attestation_from_row)
                .context("failed to query admission attestations by subject")?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .context("failed to collect admission attestations by subject")
        })
    }
}

impl OperationalDb {
    /// Settle attempts whose owning daemon process ended before recording a
    /// terminal attempt result. This is called once at daemon startup, before
    /// any recovery worker creates a new attempt. The durable job remains
    /// retryable; no remote phase or effect is inferred from process death.
    pub fn reconcile_interrupted_sync_job_attempts(&self) -> Result<usize> {
        self.with_sql(|connection| {
            self.immediate_transaction("reconcile interrupted sync job attempts", || {
                let now = lillux::time::iso8601_now();
                let interrupted_unbounded_jobs = {
                    let mut statement = connection
                        .prepare_cached(
                            "SELECT DISTINCT attempts.job_id
                           FROM sync_job_attempts attempts
                           JOIN sync_jobs jobs ON jobs.job_id = attempts.job_id
                          WHERE attempts.state = 'running'
                            AND jobs.max_attempts = ?1
                          ORDER BY attempts.job_id",
                        )
                        .context("failed to prepare interrupted unbounded sync-job query")?;
                    let rows = statement
                        .query_map([SYNC_JOB_UNBOUNDED_ATTEMPTS], |row| row.get::<_, String>(0))
                        .context("failed to query interrupted unbounded sync jobs")?;
                    rows.collect::<rusqlite::Result<Vec<_>>>()
                        .context("failed to collect interrupted unbounded sync jobs")?
                };
                let interrupted = connection
                    .execute(
                        "UPDATE sync_job_attempts SET
                        state = 'failed', updated_at = ?1, finished_at = ?1,
                        error = 'daemon restarted before this attempt settled'
                     WHERE state = 'running'",
                        [&now],
                    )
                    .context("failed to settle interrupted sync job attempts")?;
                connection
                    .execute(
                        "UPDATE sync_jobs SET
                        state = 'retryable', updated_at = ?1, finished_at = NULL,
                        last_error = 'daemon restarted before the active attempt settled'
                     WHERE state IN ('planned', 'running', 'retryable')
                       AND EXISTS (
                         SELECT 1 FROM sync_job_attempts
                          WHERE sync_job_attempts.job_id = sync_jobs.job_id
                            AND sync_job_attempts.finished_at = ?1
                            AND sync_job_attempts.error = 'daemon restarted before this attempt settled'
                       )",
                        [&now],
                    )
                    .context("failed to make interrupted sync jobs retryable")?;
                for job_id in interrupted_unbounded_jobs {
                    self.prune_unbounded_sync_job_attempts_inner(&job_id)?;
                }
                Ok(interrupted)
            })
        })
    }

    pub fn create_sync_job(&self, job: &NewSyncJob) -> Result<SyncJobRecord> {
        self.create_sync_job_with_initial_progress(job, SyncJobState::Planned, "planned", None)
    }

    /// Create a job whose first row already records a completed durable
    /// boundary. This avoids manufacturing a crash window by inserting a
    /// generic `planned` row and updating it in a second transaction.
    pub fn create_sync_job_with_initial_progress(
        &self,
        job: &NewSyncJob,
        state: SyncJobState,
        phase: &str,
        result: Option<&serde_json::Value>,
    ) -> Result<SyncJobRecord> {
        self.with_sql(|connection| {
            validate_sync_job_id(&job.job_id)?;
            validate_non_empty_label("operation_type", &job.operation_type)?;
            validate_non_empty_label("phase", phase)?;
            if let Some(identity) = job.project_identity.as_deref() {
                validate_project_identity(identity)?;
            }
            if !matches!(state, SyncJobState::Planned | SyncJobState::Running) {
                anyhow::bail!("a newly created sync job must be planned or running");
            }
            let operation = job
                .operation
                .as_object()
                .ok_or_else(|| anyhow::anyhow!("sync job operation must be a JSON object"))?;
            if operation
                .get("operation_type")
                .and_then(serde_json::Value::as_str)
                != Some(job.operation_type.as_str())
            {
                anyhow::bail!(
                    "sync job operation_type does not match its canonical operation payload"
                );
            }
            for hash in job.roots.iter().chain(job.heads.iter()) {
                validate_canonical_hash("sync job root/head hash", hash)?;
            }
            let max_attempts =
                i64::try_from(job.max_attempts).context("max_attempts exceeds i64")?;
            let now = lillux::time::iso8601_now();
            let roots_json =
                serde_json::to_vec(&job.roots).context("failed to serialize job roots")?;
            let heads_json =
                serde_json::to_vec(&job.heads).context("failed to serialize job heads")?;
            let operation_json =
                serde_json::to_vec(&job.operation).context("failed to serialize job operation")?;
            if operation_json.len() > 256 * 1024 {
                anyhow::bail!("sync job operation exceeds the 256 KiB maximum");
            }
            let result_json = result
                .map(serde_json::to_vec)
                .transpose()
                .context("failed to serialize initial sync job result")?;
            if result_json
                .as_ref()
                .is_some_and(|value| value.len() > 256 * 1024)
            {
                anyhow::bail!("sync job result exceeds the 256 KiB maximum");
            }
            let empty_hashes = serde_json::to_vec(&Vec::<String>::new())?;
            connection
                .execute(
                    "INSERT INTO sync_jobs (
                    job_id, operation_type, operation_json, peer, project_identity, state, phase,
                    roots_json, heads_json, uploaded_hashes_json, fetched_hashes_json,
                    attempt_count, max_attempts, last_error, result_json, created_at, updated_at,
                    finished_at
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, ?, ?, ?, NULL)",
                    rusqlite::params![
                        &job.job_id,
                        &job.operation_type,
                        operation_json,
                        &job.peer,
                        &job.project_identity,
                        state.as_str(),
                        phase,
                        roots_json,
                        heads_json,
                        empty_hashes,
                        empty_hashes,
                        max_attempts,
                        result_json,
                        &now,
                        &now,
                    ],
                )
                .context("failed to create sync job")?;
            self.get_sync_job(&job.job_id)?
                .ok_or_else(|| anyhow::anyhow!("created sync job {} not found", job.job_id))
        })
    }

    pub fn update_sync_job(&self, job_id: &str, update: &SyncJobUpdate) -> Result<()> {
        self.update_sync_job_inner(job_id, update, false)
    }

    /// Reconcile an exhausted failed attempt ledger only after its operation
    /// owner has independently proved an authoritative completion. Cancellation
    /// remains terminal, the exact retained operation is fenced here, and the
    /// ordinary update path cannot opt into this exception by choosing a phase.
    pub fn complete_exhausted_sync_job_from_authority(
        &self,
        job_id: &str,
        expected_operation: &serde_json::Value,
        update: &SyncJobUpdate,
    ) -> Result<()> {
        let current = self
            .get_sync_job(job_id)?
            .ok_or_else(|| anyhow::anyhow!("sync job not found: {job_id}"))?;
        if current.state != SyncJobState::Failed
            || !current.attempts_exhausted()
            || !matches!(current.phase.as_str(), "failed" | "attempts_exhausted")
            || current.operation != *expected_operation
            || update.state != SyncJobState::Completed
            || !matches!(
                update.phase.as_str(),
                "completed_from_authoritative_receipt" | "completed_from_current_bindings"
            )
            || update.result.is_none()
            || update.roots.as_ref().is_none_or(Vec::is_empty)
        {
            anyhow::bail!("sync job is not an exact exhausted authoritative-completion candidate");
        }
        self.update_sync_job_inner(job_id, update, true)
    }

    fn update_sync_job_inner(
        &self,
        job_id: &str,
        update: &SyncJobUpdate,
        reconcile_exhausted_completion: bool,
    ) -> Result<()> {
        self.with_sql(|connection| {
            validate_sync_job_id(job_id)?;
            validate_non_empty_label("phase", &update.phase)?;
            let current_state = connection
                .query_row(
                    "SELECT state FROM sync_jobs WHERE job_id = ?",
                    [job_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .context("failed to load sync job state")?
                .ok_or_else(|| anyhow::anyhow!("sync job not found: {job_id}"))?;
            let current_state = SyncJobState::from_str(&current_state)?;
            if !reconcile_exhausted_completion {
                validate_sync_job_transition(current_state, update.state)?;
            }
            if matches!(
                update.state,
                SyncJobState::Completed | SyncJobState::Failed | SyncJobState::Cancelled
            ) {
                let running_attempts: i64 = connection
                    .query_row(
                        "SELECT COUNT(*) FROM sync_job_attempts WHERE job_id = ? AND state = 'running'",
                        [job_id],
                        |row| row.get(0),
                    )
                    .context("failed to count running sync job attempts")?;
                if running_attempts > 0 {
                    anyhow::bail!(
                        "cannot mark sync job {job_id} terminal while {running_attempts} attempt(s) are still running"
                    );
                }
            }
            for hash in update
                .roots
                .iter()
                .flatten()
                .chain(update.heads.iter().flatten())
                .chain(update.uploaded_hashes.iter())
                .chain(update.fetched_hashes.iter())
            {
                validate_canonical_hash("sync job transfer hash", hash)?;
            }
            let roots_json = update
                .roots
                .as_ref()
                .map(serde_json::to_vec)
                .transpose()
                .context("failed to serialize job roots")?;
            let heads_json = update
                .heads
                .as_ref()
                .map(serde_json::to_vec)
                .transpose()
                .context("failed to serialize job heads")?;
            let uploaded_json = serde_json::to_vec(&update.uploaded_hashes)
                .context("failed to serialize uploaded hashes")?;
            let fetched_json = serde_json::to_vec(&update.fetched_hashes)
                .context("failed to serialize fetched hashes")?;
            let result_json = update
                .result
                .as_ref()
                .map(serde_json::to_vec)
                .transpose()
                .context("failed to serialize sync job result")?;
            let now = lillux::time::iso8601_now();
            let finished_at = match update.state {
                SyncJobState::Completed | SyncJobState::Failed | SyncJobState::Cancelled => {
                    Some(now.clone())
                }
                SyncJobState::Planned | SyncJobState::Running | SyncJobState::Retryable => None,
            };
            let changed = connection
                .execute(
                    "UPDATE sync_jobs SET
                state = ?, phase = ?,
                roots_json = COALESCE(?, roots_json), heads_json = COALESCE(?, heads_json),
                uploaded_hashes_json = ?, fetched_hashes_json = ?,
                last_error = ?, result_json = ?,
                updated_at = ?, finished_at = ?
             WHERE job_id = ?",
                    rusqlite::params![
                        update.state.as_str(),
                        &update.phase,
                        roots_json,
                        heads_json,
                        uploaded_json,
                        fetched_json,
                        &update.last_error,
                        result_json,
                        &now,
                        &finished_at,
                        job_id,
                    ],
                )
                .context("failed to update sync job")?;
            debug_assert_eq!(changed, 1);
            Ok(())
        })
    }

    pub fn create_sync_job_attempt(
        &self,
        attempt: &NewSyncJobAttempt,
    ) -> Result<SyncJobAttemptRecord> {
        self.immediate_transaction("create sync job attempt", || {
            self.create_sync_job_attempt_inner(attempt)
        })
    }

    fn create_sync_job_attempt_inner(
        &self,
        attempt: &NewSyncJobAttempt,
    ) -> Result<SyncJobAttemptRecord> {
        self.with_sql(|connection| {
            validate_sync_job_id(&attempt.job_id)?;
            validate_sync_job_id(&attempt.attempt_id)?;
            validate_non_empty_label("phase", &attempt.phase)?;
            if let Some(worker_id) = attempt.worker_id.as_deref() {
                validate_non_empty_label("worker_id", worker_id)?;
            }

            let (job_state, attempt_count, max_attempts) = connection
                .query_row(
                    "SELECT state, attempt_count, max_attempts FROM sync_jobs WHERE job_id = ?",
                    [&attempt.job_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    },
                )
                .optional()
                .context("failed to load sync job state for attempt")?
                .ok_or_else(|| anyhow::anyhow!("sync job not found: {}", attempt.job_id))?;
            let job_state = SyncJobState::from_str(&job_state)?;
            if !matches!(
                job_state,
                SyncJobState::Planned | SyncJobState::Running | SyncJobState::Retryable
            ) {
                anyhow::bail!(
                    "cannot create attempt for terminal sync job {} in state {}",
                    attempt.job_id,
                    job_state.as_str()
                );
            }
            if sync_job_attempts_exhausted(
                u64::try_from(attempt_count).context("negative sync job attempt count")?,
                u64::try_from(max_attempts).context("negative sync job attempt limit")?,
            ) {
                anyhow::bail!(
                    "sync job {} has exhausted attempts ({attempt_count}/{max_attempts})",
                    attempt.job_id
                );
            }
            let running_attempts: i64 = connection
                .query_row(
                    "SELECT COUNT(*) FROM sync_job_attempts WHERE job_id = ? AND state = 'running'",
                    [&attempt.job_id],
                    |row| row.get(0),
                )
                .context("failed to count running sync job attempts")?;
            if running_attempts > 0 {
                anyhow::bail!("sync job {} already has a running attempt", attempt.job_id);
            }
            if sync_job_attempts_are_unbounded(
                u64::try_from(max_attempts).context("negative sync job attempt limit")?,
            ) {
                self.prune_unbounded_sync_job_attempts_inner(&attempt.job_id)?;
            }

            let attempt_number: i64 = connection
                .query_row(
                    "SELECT COALESCE(MAX(attempt_number), 0) + 1 FROM sync_job_attempts WHERE job_id = ?",
                    [&attempt.job_id],
                    |row| row.get(0),
                )
                .context("failed to compute next sync job attempt number")?;
            let now = lillux::time::iso8601_now();
            connection
                .execute(
                    "INSERT INTO sync_job_attempts (
                    attempt_id, job_id, attempt_number, worker_id, state, phase,
                    started_at, updated_at, finished_at, error, result_json
                ) VALUES (?, ?, ?, ?, 'running', ?, ?, ?, NULL, NULL, NULL)",
                    rusqlite::params![
                        &attempt.attempt_id,
                        &attempt.job_id,
                        attempt_number,
                        &attempt.worker_id,
                        &attempt.phase,
                        &now,
                        &now,
                    ],
                )
                .context("failed to create sync job attempt")?;
            connection
                .execute(
                    "UPDATE sync_jobs SET state = 'running', phase = ?, attempt_count = attempt_count + 1, updated_at = ?, finished_at = NULL WHERE job_id = ?",
                    rusqlite::params![&attempt.phase, &now, &attempt.job_id],
                )
                .context("failed to activate sync job attempt")?;

            self.get_sync_job_attempt(&attempt.attempt_id)?
                .ok_or_else(|| {
                    anyhow::anyhow!("created sync job attempt {} not found", attempt.attempt_id)
                })
        })
    }

    pub fn finish_sync_job_attempt(
        &self,
        attempt_id: &str,
        finish: &FinishSyncJobAttempt,
    ) -> Result<()> {
        self.immediate_transaction("finish sync job attempt", || {
            self.finish_sync_job_attempt_inner(attempt_id, finish)
        })
    }

    fn finish_sync_job_attempt_inner(
        &self,
        attempt_id: &str,
        finish: &FinishSyncJobAttempt,
    ) -> Result<()> {
        self.with_sql(|connection| {
            validate_sync_job_id(attempt_id)?;
            validate_non_empty_label("phase", &finish.phase)?;
            if !finish.state.is_terminal() {
                anyhow::bail!(
                    "finish_sync_job_attempt requires terminal state, got {}",
                    finish.state.as_str()
                );
            }
            let (current_state, job_id, max_attempts) = connection
                .query_row(
                    "SELECT sync_job_attempts.state, sync_job_attempts.job_id, sync_jobs.max_attempts
                   FROM sync_job_attempts
                   JOIN sync_jobs ON sync_jobs.job_id = sync_job_attempts.job_id
                  WHERE sync_job_attempts.attempt_id = ?",
                    [attempt_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    },
                )
                .optional()
                .context("failed to load sync job attempt state")?
                .ok_or_else(|| anyhow::anyhow!("sync job attempt not found: {attempt_id}"))?;
            let current_state = SyncJobAttemptState::from_str(&current_state)?;
            if current_state.is_terminal() {
                anyhow::bail!(
                    "sync job attempt {attempt_id} is already terminal in state {}",
                    current_state.as_str()
                );
            }
            let result_json = finish
                .result
                .as_ref()
                .map(serde_json::to_vec)
                .transpose()
                .context("failed to serialize sync job attempt result")?;
            let now = lillux::time::iso8601_now();
            let changed = connection
                .execute(
                    "UPDATE sync_job_attempts SET
                    state = ?, phase = ?, updated_at = ?, finished_at = ?, error = ?, result_json = ?
                 WHERE attempt_id = ?",
                    rusqlite::params![
                        finish.state.as_str(),
                        &finish.phase,
                        &now,
                        &now,
                        &finish.error,
                        result_json,
                        attempt_id,
                    ],
                )
                .context("failed to finish sync job attempt")?;
            debug_assert_eq!(changed, 1);
            if sync_job_attempts_are_unbounded(
                u64::try_from(max_attempts).context("negative sync job attempt limit")?,
            ) {
                self.prune_unbounded_sync_job_attempts_inner(&job_id)?;
            }
            Ok(())
        })
    }

    fn prune_unbounded_sync_job_attempts_inner(&self, job_id: &str) -> Result<()> {
        self.with_sql(|connection| {
            let retained = i64::try_from(SYNC_JOB_UNBOUNDED_RETAINED_TERMINAL_ATTEMPTS)?;
            connection
                .execute(
                    "DELETE FROM sync_job_attempts
                  WHERE job_id = ?1
                    AND state != 'running'
                    AND attempt_id NOT IN (
                        SELECT attempt_id FROM sync_job_attempts
                         WHERE job_id = ?1 AND state != 'running'
                         ORDER BY attempt_number DESC
                         LIMIT ?2
                    )",
                    rusqlite::params![job_id, retained],
                )
                .context("failed to compact unbounded sync-job attempt diagnostics")?;
            Ok(())
        })
    }

    pub fn finish_sync_job_attempt_and_update_job(
        &self,
        attempt_id: &str,
        finish: &FinishSyncJobAttempt,
        job_id: &str,
        update: &SyncJobUpdate,
    ) -> Result<()> {
        self.with_sql(|connection| {
            self.immediate_transaction("finish sync job attempt and update job", || {
                let attempt_job_id: String = connection
                    .query_row(
                        "SELECT job_id FROM sync_job_attempts WHERE attempt_id = ?",
                        [attempt_id],
                        |row| row.get(0),
                    )
                    .optional()
                    .context("failed to load sync job attempt owner")?
                    .ok_or_else(|| anyhow::anyhow!("sync job attempt not found: {attempt_id}"))?;
                if attempt_job_id != job_id {
                    anyhow::bail!(
                        "sync job attempt {attempt_id} belongs to job {attempt_job_id}, not {job_id}"
                    );
                }
                self.finish_sync_job_attempt_inner(attempt_id, finish)?;
                self.update_sync_job(job_id, update)?;
                Ok(())
            })
        })
    }

    pub fn get_sync_job_attempt(&self, attempt_id: &str) -> Result<Option<SyncJobAttemptRecord>> {
        self.with_sql(|connection| {
            validate_sync_job_id(attempt_id)?;
            connection
                .query_row(
                    "SELECT attempt_id, job_id, attempt_number, worker_id, state, phase,
                    started_at, updated_at, finished_at, error, result_json
                 FROM sync_job_attempts WHERE attempt_id = ?",
                    [attempt_id],
                    sync_job_attempt_from_row,
                )
                .optional()
                .context("failed to get sync job attempt")
        })
    }

    pub fn list_sync_job_attempts(&self, job_id: &str) -> Result<Vec<SyncJobAttemptRecord>> {
        self.with_sql(|connection| {
            validate_sync_job_id(job_id)?;
            let mut stmt = connection
                .prepare_cached(
                    "SELECT attempt_id, job_id, attempt_number, worker_id, state, phase,
                    started_at, updated_at, finished_at, error, result_json
                 FROM sync_job_attempts WHERE job_id = ? ORDER BY attempt_number ASC",
                )
                .context("failed to prepare sync job attempt list query")?;
            let rows = stmt
                .query_map([job_id], sync_job_attempt_from_row)
                .context("failed to query sync job attempts")?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .context("failed to collect sync job attempts")
        })
    }

    pub fn get_sync_job(&self, job_id: &str) -> Result<Option<SyncJobRecord>> {
        self.with_sql(|connection| {
            validate_sync_job_id(job_id)?;
            connection
                .query_row(
                    "SELECT job_id, operation_type, operation_json, peer, state, phase, roots_json, heads_json,
                    uploaded_hashes_json, fetched_hashes_json, attempt_count, max_attempts,
                    last_error, result_json, created_at, updated_at, finished_at
                 FROM sync_jobs WHERE job_id = ?",
                    [job_id],
                    sync_job_from_row,
                )
                .optional()
                .context("failed to get sync job")
        })
    }

    pub fn list_sync_jobs_by_state(
        &self,
        state: Option<SyncJobState>,
        limit: usize,
    ) -> Result<Vec<SyncJobRecord>> {
        self.with_sql(|connection| {
            let limit = limit.clamp(1, 500);
            let sql = if state.is_some() {
                "SELECT job_id, operation_type, operation_json, peer, state, phase, roots_json, heads_json,
                uploaded_hashes_json, fetched_hashes_json, attempt_count, max_attempts,
                last_error, result_json, created_at, updated_at, finished_at
             FROM sync_jobs WHERE state = ? ORDER BY created_at DESC, job_id DESC LIMIT ?"
            } else {
                "SELECT job_id, operation_type, operation_json, peer, state, phase, roots_json, heads_json,
                uploaded_hashes_json, fetched_hashes_json, attempt_count, max_attempts,
                last_error, result_json, created_at, updated_at, finished_at
             FROM sync_jobs ORDER BY created_at DESC, job_id DESC LIMIT ?"
            };
            let mut stmt = connection
                .prepare_cached(sql)
                .context("failed to prepare sync job list query")?;
            let rows = if let Some(state) = state {
                stmt.query_map(
                    rusqlite::params![state.as_str(), limit as i64],
                    sync_job_from_row,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
            } else {
                stmt.query_map(rusqlite::params![limit as i64], sync_job_from_row)?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            Ok(rows)
        })
    }

    /// The jobs of one project, newest first by creation time then job id,
    /// read through the project index: those after `before` (a creation time
    /// and job id), at most `limit` (clamped to 1..=500).
    pub fn list_sync_jobs_by_project_before(
        &self,
        project_identity: &str,
        before: Option<(&str, &str)>,
        limit: usize,
    ) -> Result<Vec<SyncJobRecord>> {
        self.with_sql(|connection| {
            validate_project_identity(project_identity)?;
            let limit = i64::try_from(limit.clamp(1, 500))?;
            let (created_at, job_id) = before.unwrap_or(("\u{10FFFF}", "\u{10FFFF}"));
            let mut stmt = connection
                .prepare_cached(
                    "SELECT job_id, operation_type, operation_json, peer, state, phase, roots_json, heads_json,
                    uploaded_hashes_json, fetched_hashes_json, attempt_count, max_attempts,
                    last_error, result_json, created_at, updated_at, finished_at
                 FROM sync_jobs
                 WHERE project_identity = ?1
                   AND (created_at < ?2 OR (created_at = ?2 AND job_id < ?3))
                 ORDER BY created_at DESC, job_id DESC LIMIT ?4",
                )
                .context("failed to prepare project sync history query")?;
            let rows = stmt.query_map(
                rusqlite::params![project_identity, created_at, job_id, limit],
                sync_job_from_row,
            )?;
            let mut jobs = Vec::new();
            for row in rows {
                jobs.push(row?);
            }
            Ok(jobs)
        })
    }

    /// Newest-first keyset scan for one durable operation family, including
    /// terminal rows. The cursor is the exact immutable `(created_at, job_id)`
    /// pair from the preceding page's last row. Status and audit projections
    /// use this instead of a capped page of unrelated global jobs.
    pub fn list_sync_jobs_by_operation_type_before(
        &self,
        operation_type: &str,
        before: Option<(&str, &str)>,
        limit: usize,
    ) -> Result<Vec<SyncJobRecord>> {
        self.with_sql(|connection| {
            validate_non_empty_label("operation_type", operation_type)?;
            let limit = i64::try_from(limit.clamp(1, 500))?;
            let rows = match before {
                Some((created_at, job_id)) => {
                    let mut stmt = connection
                        .prepare_cached(
                            "SELECT job_id, operation_type, operation_json, peer, state, phase, roots_json, heads_json,
                            uploaded_hashes_json, fetched_hashes_json, attempt_count, max_attempts,
                            last_error, result_json, created_at, updated_at, finished_at
                         FROM sync_jobs
                         WHERE operation_type = ?1
                           AND (created_at < ?2 OR (created_at = ?2 AND job_id < ?3))
                         ORDER BY created_at DESC, job_id DESC LIMIT ?4",
                        )
                        .context("failed to prepare paged sync operation history query")?;
                    let rows = stmt.query_map(
                        rusqlite::params![operation_type, created_at, job_id, limit],
                        sync_job_from_row,
                    )?;
                    let mut jobs = Vec::new();
                    for row in rows {
                        jobs.push(row?);
                    }
                    jobs
                }
                None => {
                    let mut stmt = connection
                        .prepare_cached(
                            "SELECT job_id, operation_type, operation_json, peer, state, phase, roots_json, heads_json,
                            uploaded_hashes_json, fetched_hashes_json, attempt_count, max_attempts,
                            last_error, result_json, created_at, updated_at, finished_at
                         FROM sync_jobs
                         WHERE operation_type = ?1
                         ORDER BY created_at DESC, job_id DESC LIMIT ?2",
                        )
                        .context("failed to prepare sync operation history query")?;
                    let rows =
                        stmt.query_map(rusqlite::params![operation_type, limit], sync_job_from_row)?;
                    let mut jobs = Vec::new();
                    for row in rows {
                        jobs.push(row?);
                    }
                    jobs
                }
            };
            Ok(rows)
        })
    }

    /// Oldest-first bounded recovery scan for one durable operation family.
    /// Terminal rows are excluded; repeating the scan after completing a page
    /// eventually reaches every active job without loading historical jobs.
    pub fn list_active_sync_jobs_by_operation_type(
        &self,
        operation_type: &str,
        limit: usize,
    ) -> Result<Vec<SyncJobRecord>> {
        self.list_active_sync_jobs_by_operation_type_after(operation_type, None, limit)
    }

    /// Keyset-paginated active recovery scan. The cursor is the exact
    /// `(created_at, job_id)` pair from the preceding page's last row; both
    /// columns are immutable, so state transitions during recovery cannot
    /// make later jobs disappear or make an earlier row repeat.
    pub fn list_active_sync_jobs_by_operation_type_after(
        &self,
        operation_type: &str,
        after: Option<(&str, &str)>,
        limit: usize,
    ) -> Result<Vec<SyncJobRecord>> {
        self.with_sql(|connection| {
            validate_non_empty_label("operation_type", operation_type)?;
            let limit = i64::try_from(limit.clamp(1, 500))?;
            let rows = match after {
                Some((created_at, job_id)) => {
                    let mut stmt = connection
                        .prepare_cached(
                            "SELECT job_id, operation_type, operation_json, peer, state, phase, roots_json, heads_json,
                            uploaded_hashes_json, fetched_hashes_json, attempt_count, max_attempts,
                            last_error, result_json, created_at, updated_at, finished_at
                         FROM sync_jobs
                         WHERE operation_type = ?1 AND state IN ('planned','running','retryable')
                           AND (created_at > ?2 OR (created_at = ?2 AND job_id > ?3))
                         ORDER BY created_at ASC, job_id ASC LIMIT ?4",
                        )
                        .context("failed to prepare paged active sync recovery query")?;
                    let rows = stmt.query_map(
                        rusqlite::params![operation_type, created_at, job_id, limit],
                        sync_job_from_row,
                    )?;
                    let mut jobs = Vec::new();
                    for row in rows {
                        jobs.push(row?);
                    }
                    jobs
                }
                None => {
                    let mut stmt = connection
                        .prepare_cached(
                            "SELECT job_id, operation_type, operation_json, peer, state, phase, roots_json, heads_json,
                            uploaded_hashes_json, fetched_hashes_json, attempt_count, max_attempts,
                            last_error, result_json, created_at, updated_at, finished_at
                         FROM sync_jobs
                         WHERE operation_type = ?1 AND state IN ('planned','running','retryable')
                         ORDER BY created_at ASC, job_id ASC LIMIT ?2",
                        )
                        .context("failed to prepare active sync operation recovery query")?;
                    let rows =
                        stmt.query_map(rusqlite::params![operation_type, limit], sync_job_from_row)?;
                    let mut jobs = Vec::new();
                    for row in rows {
                        jobs.push(row?);
                    }
                    jobs
                }
            };
            Ok(rows)
        })
    }

    /// Oldest-first bounded scan for one exact operation family and state.
    /// Recovery owners use this for narrowly qualified terminal cleanup; it
    /// avoids searching an unrelated global terminal-job page.
    pub fn list_sync_jobs_by_operation_type_and_state(
        &self,
        operation_type: &str,
        state: SyncJobState,
        limit: usize,
    ) -> Result<Vec<SyncJobRecord>> {
        self.list_sync_jobs_by_operation_type_and_state_after(operation_type, state, None, limit)
    }

    /// Keyset-paginated oldest-first scan for one exact operation family and
    /// state. This is the terminal-state counterpart of
    /// [`Self::list_active_sync_jobs_by_operation_type_after`].
    pub fn list_sync_jobs_by_operation_type_and_state_after(
        &self,
        operation_type: &str,
        state: SyncJobState,
        after: Option<(&str, &str)>,
        limit: usize,
    ) -> Result<Vec<SyncJobRecord>> {
        self.with_sql(|connection| {
            validate_non_empty_label("operation_type", operation_type)?;
            let limit = i64::try_from(limit.clamp(1, 500))?;
            let rows = match after {
                Some((created_at, job_id)) => {
                    let mut stmt = connection
                        .prepare_cached(
                            "SELECT job_id, operation_type, operation_json, peer, state, phase, roots_json, heads_json,
                            uploaded_hashes_json, fetched_hashes_json, attempt_count, max_attempts,
                            last_error, result_json, created_at, updated_at, finished_at
                         FROM sync_jobs
                         WHERE operation_type = ?1 AND state = ?2
                           AND (created_at > ?3 OR (created_at = ?3 AND job_id > ?4))
                         ORDER BY created_at ASC, job_id ASC LIMIT ?5",
                        )
                        .context("failed to prepare paged exact sync operation state query")?;
                    let rows = stmt.query_map(
                        rusqlite::params![operation_type, state.as_str(), created_at, job_id, limit],
                        sync_job_from_row,
                    )?;
                    let mut jobs = Vec::new();
                    for row in rows {
                        jobs.push(row?);
                    }
                    jobs
                }
                None => {
                    let mut stmt = connection
                        .prepare_cached(
                            "SELECT job_id, operation_type, operation_json, peer, state, phase, roots_json, heads_json,
                            uploaded_hashes_json, fetched_hashes_json, attempt_count, max_attempts,
                            last_error, result_json, created_at, updated_at, finished_at
                         FROM sync_jobs
                         WHERE operation_type = ?1 AND state = ?2
                         ORDER BY created_at ASC, job_id ASC LIMIT ?3",
                        )
                        .context("failed to prepare exact sync operation state query")?;
                    let rows = stmt.query_map(
                        rusqlite::params![operation_type, state.as_str(), limit],
                        sync_job_from_row,
                    )?;
                    let mut jobs = Vec::new();
                    for row in rows {
                        jobs.push(row?);
                    }
                    jobs
                }
            };
            Ok(rows)
        })
    }

    pub fn count_active_sync_jobs(&self) -> Result<u64> {
        self.with_sql(|connection| {
            let count: i64 = connection
                .query_row(
                    "SELECT COUNT(*) FROM sync_jobs WHERE state IN ('planned', 'running', 'retryable')",
                    [],
                    |row| row.get(0),
                )
                .context("failed to count active sync jobs")?;
            u64::try_from(count).context("active sync job count was negative")
        })
    }

    /// Delete terminal sync jobs finished before `cutoff_iso`, together with
    /// their attempt rows. Active jobs are never removed.
    pub fn delete_terminal_sync_jobs_before(&self, cutoff_iso: &str) -> Result<(usize, usize)> {
        self.with_sql(|connection| {
            self.immediate_transaction("sync-job retention", || {
                let attempts = connection
                    .execute(
                        "DELETE FROM sync_job_attempts WHERE job_id IN (
                        SELECT job_id FROM sync_jobs
                        WHERE state IN ('completed', 'failed', 'cancelled')
                          AND COALESCE(finished_at, updated_at) < ?1
                    )",
                        rusqlite::params![cutoff_iso],
                    )
                    .context("failed to delete retired sync job attempts")?;
                let jobs = connection
                    .execute(
                        "DELETE FROM sync_jobs
                     WHERE state IN ('completed', 'failed', 'cancelled')
                       AND COALESCE(finished_at, updated_at) < ?1",
                        rusqlite::params![cutoff_iso],
                    )
                    .context("failed to delete retired sync jobs")?;
                Ok((jobs, attempts))
            })
        })
    }
}

fn validate_sync_job_id(job_id: &str) -> Result<()> {
    validate_non_empty_label("job_id", job_id)?;
    if job_id.len() > 128
        || !job_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        anyhow::bail!("invalid sync job id: {job_id}");
    }
    Ok(())
}

fn validate_canonical_hash(label: &str, hash: &str) -> Result<()> {
    if !lillux::valid_hash(hash) || hash.bytes().any(|b| b.is_ascii_uppercase()) {
        anyhow::bail!("invalid {label}: {hash}");
    }
    Ok(())
}

fn validate_replay_index_record(record: &ReplayIndexRecord) -> Result<()> {
    validate_canonical_hash("replay cache key", &record.cache_key)?;
    validate_canonical_hash("replay answer digest", &record.answer_digest)?;
    validate_canonical_hash("replay record hash", &record.record_hash)
}

fn cas_entry_transition_allowed(current: CasEntryState, next: CasEntryState) -> bool {
    !matches!(
        (current, next),
        (
            CasEntryState::Local | CasEntryState::Accepted | CasEntryState::Mirrored,
            CasEntryState::Staged | CasEntryState::Rejected
        ) | (CasEntryState::Rejected, CasEntryState::Staged)
    )
}

fn validate_sync_job_transition(from: SyncJobState, to: SyncJobState) -> Result<()> {
    use SyncJobState::*;
    let allowed = match from {
        // A durable external authority may prove completion before the local
        // attempt is settled (for example, a receipt/head publication followed
        // by daemon death). Direct completion remains guarded by the absence
        // of running attempts in `update_sync_job`.
        Planned => matches!(to, Planned | Running | Completed | Failed | Cancelled),
        Running => matches!(to, Running | Completed | Failed | Retryable | Cancelled),
        Retryable => matches!(to, Retryable | Running | Completed | Failed | Cancelled),
        Completed | Failed | Cancelled => false,
    };
    if !allowed {
        anyhow::bail!(
            "invalid sync job state transition: {} -> {}",
            from.as_str(),
            to.as_str()
        );
    }
    Ok(())
}

/// A project identity is stored and matched in its one canonical form.
fn validate_project_identity(value: &str) -> Result<()> {
    let identity: crate::project_identity::ProjectIdentity = value
        .parse()
        .with_context(|| format!("invalid project_identity: {value}"))?;
    if identity.to_string() != value {
        anyhow::bail!("project_identity is not in its canonical form: {value}");
    }
    Ok(())
}

fn validate_non_empty_label(label: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 256 || value.contains('/') || value.contains("..") {
        anyhow::bail!("invalid {label}: {value}");
    }
    Ok(())
}

fn admission_attestation_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AdmissionAttestationRecord> {
    let state: String = row.get("state")?;
    Ok(AdmissionAttestationRecord {
        attestation_hash: row.get("attestation_hash")?,
        subject_hash: row.get("subject_hash")?,
        policy: row.get("policy")?,
        claim: row.get("claim")?,
        issuer: row.get("issuer")?,
        issued_at: row.get("issued_at")?,
        expires_at: row.get("expires_at")?,
        head_ref_path: row.get("head_ref_path")?,
        indexed_at: row.get("indexed_at")?,
        state: AdmissionAttestationState::from_str(&state)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
    })
}

fn sync_job_attempt_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SyncJobAttemptRecord> {
    let state: String = row.get("state")?;
    let attempt_number: i64 = row.get("attempt_number")?;
    let result_json: Option<Vec<u8>> = row.get("result_json")?;
    Ok(SyncJobAttemptRecord {
        attempt_id: row.get("attempt_id")?,
        job_id: row.get("job_id")?,
        attempt_number: u64::try_from(attempt_number).map_err(|_| rusqlite::Error::InvalidQuery)?,
        worker_id: row.get("worker_id")?,
        state: SyncJobAttemptState::from_str(&state).map_err(|_| rusqlite::Error::InvalidQuery)?,
        phase: row.get("phase")?,
        started_at: row.get("started_at")?,
        updated_at: row.get("updated_at")?,
        finished_at: row.get("finished_at")?,
        error: row.get("error")?,
        result: result_json
            .map(|bytes| serde_json::from_slice(&bytes).map_err(|_| rusqlite::Error::InvalidQuery))
            .transpose()?,
    })
}

fn sync_job_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SyncJobRecord> {
    let state: String = row.get("state")?;
    let roots_json: Vec<u8> = row.get("roots_json")?;
    let heads_json: Vec<u8> = row.get("heads_json")?;
    let uploaded_json: Vec<u8> = row.get("uploaded_hashes_json")?;
    let fetched_json: Vec<u8> = row.get("fetched_hashes_json")?;
    let result_json: Option<Vec<u8>> = row.get("result_json")?;
    let operation_json: Vec<u8> = row.get("operation_json")?;
    let attempt_count: i64 = row.get("attempt_count")?;
    let max_attempts: i64 = row.get("max_attempts")?;
    Ok(SyncJobRecord {
        job_id: row.get("job_id")?,
        operation_type: row.get("operation_type")?,
        operation: serde_json::from_slice(&operation_json)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        peer: row.get("peer")?,
        state: SyncJobState::from_str(&state).map_err(|_| rusqlite::Error::InvalidQuery)?,
        phase: row.get("phase")?,
        roots: serde_json::from_slice(&roots_json).map_err(|_| rusqlite::Error::InvalidQuery)?,
        heads: serde_json::from_slice(&heads_json).map_err(|_| rusqlite::Error::InvalidQuery)?,
        uploaded_hashes: serde_json::from_slice(&uploaded_json)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        fetched_hashes: serde_json::from_slice(&fetched_json)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        attempt_count: u64::try_from(attempt_count).map_err(|_| rusqlite::Error::InvalidQuery)?,
        max_attempts: u64::try_from(max_attempts).map_err(|_| rusqlite::Error::InvalidQuery)?,
        last_error: row.get("last_error")?,
        result: result_json
            .map(|bytes| serde_json::from_slice(&bytes).map_err(|_| rusqlite::Error::InvalidQuery))
            .transpose()?,
        created_at: row.get("created_at")?,
        updated_at: row.get("updated_at")?,
        finished_at: row.get("finished_at")?,
    })
}

fn cas_entry_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CasEntryAttribution> {
    let entry_kind: String = row.get("entry_kind")?;
    let state: String = row.get("state")?;
    let bytes: i64 = row.get("bytes")?;
    Ok(CasEntryAttribution {
        hash: row.get("hash")?,
        entry_kind: match entry_kind.as_str() {
            "object" => CasEntryKind::Object,
            "blob" => CasEntryKind::Blob,
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        bytes: u64::try_from(bytes).map_err(|_| rusqlite::Error::InvalidQuery)?,
        first_seen_at: row.get("first_seen_at")?,
        updated_at: row.get("updated_at")?,
        source_principal: row.get("source_principal")?,
        source_peer: row.get("source_peer")?,
        job_id: row.get("job_id")?,
        state: CasEntryState::from_str(&state).map_err(|_| rusqlite::Error::InvalidQuery)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Operational store of a live test State opened the way a node
    /// opens it, in the directory of `path` (the database file path).
    struct TestOperational {
        state: crate::test_support::TestState,
    }

    impl TestOperational {
        fn open(path: &Path) -> Self {
            Self::at(path.parent().expect("Operational database parent")).unwrap()
        }

        fn at(runtime_state_dir: &Path) -> Result<Self> {
            let state = crate::test_support::TestState::open(
                runtime_state_dir,
                std::sync::Arc::new(crate::refs::TrustStore::new()),
            )?;
            Ok(Self { state })
        }
    }

    impl std::ops::Deref for TestOperational {
        type Target = OperationalDb;
        fn deref(&self) -> &OperationalDb {
            self.state.test_operational()
        }
    }

    #[test]
    fn open_creates_exact_stable_schema() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join(OPERATIONAL_DB_FILENAME);
        let db = TestOperational::open(&path);

        let app_id: i32 = db
            .with_sql(|connection| {
                Ok(connection.query_row("PRAGMA application_id", [], |row| row.get(0))?)
            })
            .unwrap();
        let version: i32 = db
            .with_sql(|connection| {
                Ok(connection.query_row("PRAGMA user_version", [], |row| row.get(0))?)
            })
            .unwrap();
        let synchronous: i32 = db
            .with_sql(|connection| {
                Ok(connection.query_row("PRAGMA synchronous", [], |row| row.get(0))?)
            })
            .unwrap();
        let tables: i64 = db.with_sql(|connection| Ok(connection.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
                [],
                |row| row.get(0),
            )?))
            .unwrap();
        let indexes: i64 = db.with_sql(|connection| Ok(connection.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'",
                [],
                |row| row.get(0),
            )?))
            .unwrap();

        assert_eq!(app_id, OPERATIONAL_APP_ID);
        assert_eq!(version, OPERATIONAL_SCHEMA_VERSION);
        assert_eq!(synchronous, 2, "SQLite FULL synchronous mode");
        assert_eq!(tables, 7);
        assert_eq!(indexes, 18);
        assert_eq!(db.with_sql(replay_index_epoch).unwrap(), REPLAY_INDEX_EPOCH);
    }

    fn replay_record(key: char, answer: char, object: char) -> ReplayIndexRecord {
        ReplayIndexRecord {
            cache_key: key.to_string().repeat(64),
            answer_digest: answer.to_string().repeat(64),
            record_hash: object.to_string().repeat(64),
        }
    }

    fn namespace(value: &str) -> ReplayIndexNamespace {
        ReplayIndexNamespace::new(value).unwrap()
    }

    fn publish_verified(
        db: &OperationalDb,
        namespace: &ReplayIndexNamespace,
        record: &ReplayIndexRecord,
    ) -> ReplayPublishOutcome {
        db.publish_replay_record(namespace, record, |_| ReplayRecordVerification::Verified)
            .unwrap()
    }

    #[test]
    fn immutable_replay_insert_fold_conflict_and_lookup_matrix() {
        for kind in [&namespace("dispatch.effect"), &namespace("provider.call")] {
            let tempdir = tempfile::tempdir().unwrap();
            let path = tempdir.path().join(OPERATIONAL_DB_FILENAME);
            let db = TestOperational::open(&path);
            let first = replay_record('a', 'b', 'c');
            assert_eq!(
                db.lookup_replay_record(kind, &first.cache_key, |_| {
                    ReplayRecordVerification::Verified
                })
                .unwrap(),
                ReplayLookupOutcome::Absent
            );
            assert_eq!(
                db.publish_replay_record(kind, &first, |_| { ReplayRecordVerification::Verified })
                    .unwrap(),
                ReplayPublishOutcome::Inserted {
                    record_hash: first.record_hash.clone()
                }
            );

            let equivalent = replay_record('a', 'b', 'd');
            assert_eq!(
                db.publish_replay_record(kind, &equivalent, |_| {
                    ReplayRecordVerification::Verified
                })
                .unwrap(),
                ReplayPublishOutcome::Folded {
                    record_hash: first.record_hash.clone()
                }
            );
            assert_eq!(
                db.lookup_replay_record(kind, &first.cache_key, |_| {
                    ReplayRecordVerification::Verified
                })
                .unwrap(),
                ReplayLookupOutcome::Present(first.clone())
            );

            let divergent = replay_record('a', 'e', 'f');
            assert_eq!(
                db.publish_replay_record(kind, &divergent, |_| {
                    ReplayRecordVerification::Verified
                })
                .unwrap(),
                ReplayPublishOutcome::IntegrityConflict {
                    existing_record_hash: first.record_hash.clone(),
                    candidate_record_hash: divergent.record_hash,
                }
            );
            assert_eq!(
                db.lookup_replay_record(kind, &first.cache_key, |_| {
                    ReplayRecordVerification::Unavailable {
                        reason: "CAS temporarily unavailable".to_string(),
                    }
                })
                .unwrap(),
                ReplayLookupOutcome::Unavailable {
                    reason: "CAS temporarily unavailable".to_string()
                }
            );
            assert_eq!(
                db.lookup_replay_record(kind, &first.cache_key, |_| {
                    ReplayRecordVerification::IntegrityFailure {
                        reason: "indexed object is missing".to_string(),
                    }
                })
                .unwrap(),
                ReplayLookupOutcome::IntegrityFailure {
                    reason: "indexed object is missing".to_string()
                }
            );

            let unavailable_candidate = replay_record('b', 'c', 'd');
            assert_eq!(
                db.publish_replay_record(kind, &unavailable_candidate, |_| {
                    ReplayRecordVerification::Unavailable {
                        reason: "CAS unavailable".to_string(),
                    }
                })
                .unwrap(),
                ReplayPublishOutcome::Unavailable {
                    reason: "CAS unavailable".to_string()
                }
            );
            let same_key_candidate = replay_record('a', 'd', 'e');
            assert_eq!(
                db.publish_replay_record(kind, &same_key_candidate, |record| {
                    if record.record_hash == first.record_hash {
                        ReplayRecordVerification::IntegrityFailure {
                            reason: "indexed object is corrupt".to_string(),
                        }
                    } else {
                        ReplayRecordVerification::Verified
                    }
                })
                .unwrap(),
                ReplayPublishOutcome::IntegrityFailure {
                    reason: "indexed object is corrupt".to_string()
                }
            );
        }
    }

    #[test]
    fn immutable_replay_never_replaces_the_first_observation() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join(OPERATIONAL_DB_FILENAME);
        let db = TestOperational::open(&path);
        let first = replay_record('a', 'b', 'c');
        db.publish_replay_record(&namespace("dispatch.effect"), &first, |_| {
            ReplayRecordVerification::Verified
        })
        .unwrap();
        let equivalent = replay_record('a', 'b', 'd');
        db.publish_replay_record(&namespace("dispatch.effect"), &equivalent, |_| {
            ReplayRecordVerification::Verified
        })
        .unwrap();
        let indexed = db
            .lookup_replay_record(&namespace("dispatch.effect"), &first.cache_key, |_| {
                ReplayRecordVerification::Verified
            })
            .unwrap();
        assert_eq!(indexed, ReplayLookupOutcome::Present(first));
    }

    #[test]
    fn fresh_schema_declares_only_the_current_replay_epoch() {
        assert!(SCHEMA_SQL.contains("answer_digest TEXT NOT NULL"));
        let marker = format!(
            "INSERT INTO replay_index_epoch (singleton, epoch) VALUES (1, {REPLAY_INDEX_EPOCH});"
        );
        assert_eq!(SCHEMA_SQL.matches(&marker).count(), 1);
        assert_eq!(
            SCHEMA_SQL.matches("INSERT INTO replay_index_epoch").count(),
            1
        );
    }

    #[test]
    fn replay_epoch_fences_the_current_dispatch_effect_capsule_contract() {
        // Reviewed fence pair. Changing the launch-capsule schema fails here
        // until the replay-index epoch is bumped and this pair re-reviewed.
        assert_eq!(
            (REPLAY_INDEX_EPOCH, DISPATCH_EFFECT_REPLAY_CAPSULE_SCHEMA),
            (23, 44),
            "a launch-capsule schema change requires an explicit replay-index epoch decision",
        );
    }

    #[test]
    fn credential_profile_authority_folds_by_monotonic_revision() {
        let tempdir = tempfile::tempdir().unwrap();
        let db = TestOperational::open(&tempdir.path().join(OPERATIONAL_DB_FILENAME));
        let mut profile = OperationalCredentialProfileRecord {
            profile_id: "profile-one".to_string(),
            owner_principal: "fp:operator".to_string(),
            home_id: "credential-one".to_string(),
            authority_revision: 1,
            credential_generation: 1,
            state: "unauthenticated".to_string(),
            active_login_id: None,
            login_epoch: 0,
            login_expires_at_ms: None,
            sanitized_account: None,
            created_at_ms: 1,
            updated_at_ms: 1,
            activation_json: r#"{"kind":"ceremony"}"#.to_string(),
            slot_value_digests_json: None,
            owner_identity: TEST_OWNER_IDENTITY.parse().unwrap(),
        };
        assert_eq!(db.merge_credential_profile(&profile).unwrap(), profile);

        // A runtime-only lock changes its presentation timestamp but not the
        // stable revision or content, so an equal-revision fold is idempotent.
        profile.updated_at_ms = 2;
        assert_eq!(
            db.merge_credential_profile(&profile)
                .unwrap()
                .authority_revision,
            1
        );

        profile.authority_revision = 2;
        profile.credential_generation = 2;
        profile.state = "active".to_string();
        profile.sanitized_account = Some(serde_json::json!({"account_id":"one"}));
        assert_eq!(
            db.merge_credential_profile(&profile).unwrap().state,
            "active"
        );

        let mut stale = profile.clone();
        stale.authority_revision = 1;
        stale.state = "revoked".to_string();
        let retained = db.merge_credential_profile(&stale).unwrap();
        assert_eq!(retained.authority_revision, 2);
        assert_eq!(retained.state, "active");

        let mut divergent = profile.clone();
        divergent.state = "revoked".to_string();
        assert!(db.merge_credential_profile(&divergent).is_err());

        // A later revision that names another owner identity is refused and
        // never overwrites the stored owner.
        let mut reowned = profile.clone();
        reowned.authority_revision = 3;
        reowned.owner_identity = OTHER_OWNER_IDENTITY.parse().unwrap();
        assert!(db.merge_credential_profile(&reowned).is_err());
        assert_eq!(
            db.credential_profile("profile-one")
                .unwrap()
                .unwrap()
                .owner_identity,
            profile.owner_identity
        );
    }

    const TEST_OWNER_IDENTITY: &str =
        "pid:v1:0a7e000000000000000000000000000000000000000000000000000000000001";
    const OTHER_OWNER_IDENTITY: &str =
        "pid:v1:0a7e000000000000000000000000000000000000000000000000000000000002";

    #[test]
    fn provider_call_records_round_trip_and_prune_by_lanes() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join(OPERATIONAL_DB_FILENAME);
        let db = TestOperational::open(&path);

        let record = replay_record('a', 'b', 'c');
        let key = record.cache_key.clone();
        let hash = record.record_hash.clone();
        assert_eq!(
            db.lookup_replay_record(&namespace("provider.call"), &key, |_| {
                ReplayRecordVerification::Verified
            })
            .unwrap(),
            ReplayLookupOutcome::Absent
        );
        publish_verified(&db, &namespace("provider.call"), &record);
        assert_eq!(
            db.lookup_replay_record(&namespace("provider.call"), &key, |_| {
                ReplayRecordVerification::Verified
            })
            .unwrap(),
            ReplayLookupOutcome::Present(record)
        );
        assert_eq!(db.list_replay_record_hashes().unwrap(), vec![hash.clone()]);
        assert_eq!(
            db.delete_replay_records(&namespace("provider.call"), std::slice::from_ref(&key))
                .unwrap(),
            1
        );
        assert!(db.list_replay_record_hashes().unwrap().is_empty());

        // One banked record replayed long ago, two fresh never-replayed
        // rows: the never-replayed lane prunes first even though its
        // recency is newer.
        for (key_char, answer_char, object_char, produced, replayed) in [
            (
                'a',
                'd',
                'a',
                "2026-01-01T00:00:00Z",
                "2026-01-02T00:00:00Z",
            ),
            (
                'b',
                'e',
                'b',
                "2026-08-01T00:00:00Z",
                "2026-08-01T00:00:00Z",
            ),
            (
                'c',
                'f',
                'c',
                "2026-08-02T00:00:00Z",
                "2026-08-02T00:00:00Z",
            ),
        ] {
            let record = replay_record(key_char, answer_char, object_char);
            publish_verified(&db, &namespace("provider.call"), &record);
            db.with_sql(|connection| {
                Ok(connection.execute(
                    "UPDATE replay_records SET produced_at = ?, last_replayed_at = ?
                     WHERE namespace = ? AND cache_key = ?",
                    rusqlite::params![produced, replayed, "provider.call", record.cache_key],
                )?)
            })
            .unwrap();
        }
        assert_eq!(
            db.prune_replay_records(&namespace("provider.call"), 1)
                .unwrap(),
            2
        );
        assert_eq!(
            db.list_replay_record_hashes().unwrap(),
            vec!["a".repeat(64)]
        );
    }

    #[test]
    fn effect_record_pruning_drops_least_recently_replayed_first() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join(OPERATIONAL_DB_FILENAME);
        let db = TestOperational::open(&path);
        // Wall-clock stamps are second-granular, so recency is set
        // explicitly: `b` is oldest, `a` newest.
        for (key_char, answer_char, object_char, at) in [
            ('a', 'd', 'a', "2026-01-03T00:00:00Z"),
            ('b', 'e', 'b', "2026-01-01T00:00:00Z"),
            ('c', 'f', 'c', "2026-01-02T00:00:00Z"),
        ] {
            let record = replay_record(key_char, answer_char, object_char);
            publish_verified(&db, &namespace("dispatch.effect"), &record);
            db.with_sql(|connection| {
                Ok(connection.execute(
                    "UPDATE replay_records SET last_replayed_at = ?
                     WHERE namespace = ? AND cache_key = ?",
                    rusqlite::params![at, "dispatch.effect", record.cache_key],
                )?)
            })
            .unwrap();
        }

        assert_eq!(
            db.prune_replay_records(&namespace("dispatch.effect"), 3)
                .unwrap(),
            0
        );
        assert_eq!(
            db.prune_replay_records(&namespace("dispatch.effect"), 2)
                .unwrap(),
            1
        );
        let remaining = db.list_replay_record_hashes().unwrap();
        assert!(
            !remaining.contains(&"b".repeat(64)),
            "oldest replay pruned first"
        );
        assert_eq!(remaining.len(), 2);
        assert_eq!(
            db.prune_replay_records(&namespace("dispatch.effect"), 0)
                .unwrap(),
            2
        );
        assert!(db.list_replay_record_hashes().unwrap().is_empty());
    }

    #[test]
    fn effect_record_pruning_spares_replayed_records_from_publication_churn() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join(OPERATIONAL_DB_FILENAME);
        let db = TestOperational::open(&path);
        // One banked record replayed long ago, and two fresh never-replayed
        // rows (publication stamps both columns equal) whose recency is
        // NEWER than the banked record's last replay. Recency order alone
        // would evict the banked record first; the never-replayed lane must
        // go first instead.
        for (key_char, answer_char, object_char, produced, replayed) in [
            (
                'a',
                'd',
                'a',
                "2026-01-01T00:00:00Z",
                "2026-01-02T00:00:00Z",
            ),
            (
                'b',
                'e',
                'b',
                "2026-08-01T00:00:00Z",
                "2026-08-01T00:00:00Z",
            ),
            (
                'c',
                'f',
                'c',
                "2026-08-02T00:00:00Z",
                "2026-08-02T00:00:00Z",
            ),
        ] {
            let record = replay_record(key_char, answer_char, object_char);
            publish_verified(&db, &namespace("dispatch.effect"), &record);
            db.with_sql(|connection| {
                Ok(connection.execute(
                    "UPDATE replay_records SET produced_at = ?, last_replayed_at = ?
                     WHERE namespace = ? AND cache_key = ?",
                    rusqlite::params![produced, replayed, "dispatch.effect", record.cache_key],
                )?)
            })
            .unwrap();
        }

        assert_eq!(
            db.prune_replay_records(&namespace("dispatch.effect"), 1)
                .unwrap(),
            2
        );
        let remaining = db.list_replay_record_hashes().unwrap();
        assert_eq!(remaining, vec!["a".repeat(64)]);
    }

    #[test]
    fn transaction_commit_failure_rolls_back_source_of_truth_rows() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join(OPERATIONAL_DB_FILENAME);
        let db = TestOperational::open(&path);
        db.with_sql(|connection| {
            Ok(connection.execute_batch(
                "CREATE TABLE tx_parent (id INTEGER PRIMARY KEY);
                 CREATE TABLE tx_child (
                     parent_id INTEGER NOT NULL,
                     FOREIGN KEY (parent_id) REFERENCES tx_parent(id)
                         DEFERRABLE INITIALLY DEFERRED
                 );",
            )?)
        })
        .unwrap();

        let error = db
            .immediate_transaction("operational commit failure", || {
                db.with_sql(|connection| {
                    Ok(connection.execute("INSERT INTO tx_child (parent_id) VALUES (1)", [])?)
                })?;
                Ok(())
            })
            .unwrap_err();

        assert!(
            format!("{error:#}")
                .contains("failed to commit operational commit failure transaction")
        );
        assert!(
            db.with_sql(|connection| Ok(connection.is_autocommit()))
                .unwrap()
        );
        let rows: i64 = db
            .with_sql(|connection| {
                Ok(connection.query_row("SELECT COUNT(*) FROM tx_child", [], |row| row.get(0))?)
            })
            .unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    fn transaction_operation_failure_reports_rollback_failure() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join(OPERATIONAL_DB_FILENAME);
        let db = TestOperational::open(&path);

        let error = db
            .immediate_transaction(
                "operational rollback reporting",
                || -> anyhow::Result<()> {
                    db.with_sql(|connection| Ok(connection.execute_batch("ROLLBACK")?))?;
                    anyhow::bail!("operational operation failed")
                },
            )
            .unwrap_err();
        let message = format!("{error:#}");

        assert!(message.contains("operational operation failed"));
        assert!(message.contains(
            "failed to roll back operational rollback reporting transaction after operation failure"
        ));
    }

    #[test]
    fn initialized_marker_makes_missing_database_fail_closed() {
        let tempdir = tempfile::tempdir().unwrap();
        let db = TestOperational::at(tempdir.path()).unwrap();
        let path = db.path().to_path_buf();
        drop(db);
        std::fs::remove_file(&path).unwrap();

        let error = TestOperational::at(tempdir.path())
            .err()
            .expect("an established missing database must fail");
        assert!(
            error
                .to_string()
                .contains("established live Operational database is absent")
        );
        assert!(
            !path.exists(),
            "failure must not recreate an empty database"
        );
    }

    #[test]
    fn initialized_marker_makes_empty_database_fail_closed() {
        let tempdir = tempfile::tempdir().unwrap();
        let db = TestOperational::at(tempdir.path()).unwrap();
        let path = db.path().to_path_buf();
        drop(db);
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();

        let error = TestOperational::at(tempdir.path())
            .err()
            .expect("an established empty database must not be initialized");
        assert!(error.to_string().contains("application_id"));
    }

    #[test]
    fn stable_store_reopen_preserves_rows() {
        let tempdir = tempfile::tempdir().unwrap();
        let hash = "ab".repeat(32);
        let db = TestOperational::at(tempdir.path()).unwrap();
        db.record_cas_entry(&NewCasEntryAttribution {
            hash: hash.clone(),
            entry_kind: CasEntryKind::Object,
            bytes: 7,
            source_principal: Some("principal:test".to_string()),
            source_peer: None,
            job_id: None,
            state: CasEntryState::Accepted,
        })
        .unwrap();
        drop(db);

        let reopened = TestOperational::at(tempdir.path()).unwrap();
        let row = reopened
            .get_cas_entry(CasEntryKind::Object, &hash)
            .unwrap()
            .expect("stable row");
        assert_eq!(row.bytes, 7);
        assert_eq!(row.state, CasEntryState::Accepted);
    }

    #[test]
    fn runtime_state_open_rejects_database_symlink() {
        let tempdir = tempfile::tempdir().unwrap();
        let target = tempdir.path().join("target.sqlite3");
        std::fs::write(&target, b"").unwrap();
        let runtime_state_dir = tempdir.path().join("runtime-state");
        std::fs::create_dir(&runtime_state_dir).unwrap();
        lillux::PinnedDirectory::open(&runtime_state_dir)
            .unwrap()
            .unwrap()
            .create_symlink(
                std::ffi::OsStr::new(OPERATIONAL_DB_FILENAME),
                target.to_str().unwrap().as_bytes(),
            )
            .unwrap();

        let error = TestOperational::at(&runtime_state_dir)
            .err()
            .expect("symlink must be rejected");
        assert!(format!("{error:#}").contains("is not regular"), "{error:#}");
    }

    #[test]
    fn predecessor_operational_schema_is_refused_with_its_reset() {
        let tempdir = tempfile::tempdir().unwrap();
        let db = TestOperational::at(tempdir.path()).unwrap();
        let path = db.path().to_path_buf();
        db.with_sql(|connection| Ok(connection.execute_batch("PRAGMA user_version=7;")?))
            .unwrap();
        drop(db);

        let error = TestOperational::at(tempdir.path())
            .err()
            .expect("owned predecessor schema must fail");
        let message = format!("{error:#}");
        assert!(message.contains("schema version mismatch"), "{message}");
        assert!(message.contains("has no migration"), "{message}");
        assert!(path.is_file(), "source-of-truth file must not be reset");
    }

    #[test]
    fn exact_schema_rejects_a_stamped_database_missing_check_constraints() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join(OPERATIONAL_DB_FILENAME);
        // A transient native connection; the path only names the store in
        // messages.
        let host = crate::test_support::shared_test_host();
        // The current schema's native reference, built before the subject's
        // SQL scope.
        // SAFETY: test-only issuance under the shared host's funded factory.
        let reference_inputs = unsafe {
            lillux_sqlite::OriginalNativeTransientInputs::issued(
                lillux_sqlite::OriginalNativeDomain::NodeOperationalSchemaReference,
                host.destination(),
            )
        }
        .unwrap();
        let reference = prepare_operational_schema_reference(
            std::sync::Arc::clone(host.factory()),
            reference_inputs,
        )
        .unwrap_or_else(|failure| panic!("Operational schema reference refused: {failure}"));
        let connection = host.open_transient();
        let error = connection
            .with_sql(|conn| {
                configure_connection(conn)?;
                let weakened = SCHEMA_SQL.replace(" CHECK (bytes >= 0)", "");
                sqlite_schema::init_owned(conn, &operational_schema_spec(), &weakened, &path)?;
                Ok(assert_current(conn, &path, reference.definition()).unwrap_err())
            })
            .unwrap();
        host.close(connection);
        let (_definition, terminal) = reference.into_original_parts();
        host.retain_terminal(terminal);
        crate::test_support::release_shared_test_host(host);
        let message = format!("{error:#}");
        assert!(
            message.contains("complete schema SQL mismatch"),
            "{message}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn retention_deletes_only_old_terminal_sync_jobs() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);

        let insert_job = |job_id: &str, state: &str, ts: &str, finished_at: Option<&str>| {
            db.with_sql(|connection| {
                Ok(connection.execute(
                    "INSERT INTO sync_jobs (job_id, operation_type, peer, state, phase,
                        roots_json, heads_json, uploaded_hashes_json, fetched_hashes_json,
                        attempt_count, max_attempts, last_error, result_json,
                        created_at, updated_at, finished_at)
                     VALUES (?1,'remote_execute',NULL,?2,'done',
                        x'5b5d',x'5b5d',x'5b5d',x'5b5d',
                        1,1,NULL,NULL,?3,?3,?4)",
                    rusqlite::params![job_id, state, ts, finished_at],
                )?)
            })
            .unwrap();
        };
        let insert_attempt = |attempt_id: &str, job_id: &str, ts: &str| {
            db.with_sql(|connection| Ok(connection.execute(
                    "INSERT INTO sync_job_attempts (attempt_id, job_id, attempt_number,
                        worker_id, state, phase, started_at, updated_at, finished_at, error, result_json)
                     VALUES (?1,?2,1,'w','completed','done',?3,?3,?3,NULL,NULL)",
                    rusqlite::params![attempt_id, job_id, ts],
                )?))
                .unwrap();
        };

        // Old terminal job (+ attempt), a recent terminal job, and an active job.
        insert_job(
            "old",
            "completed",
            "2026-01-01T00:00:00Z",
            Some("2026-01-01T00:00:00Z"),
        );
        insert_attempt("old-a", "old", "2026-01-01T00:00:00Z");
        insert_job(
            "recent",
            "failed",
            "2026-06-30T00:00:00Z",
            Some("2026-06-30T00:00:00Z"),
        );
        insert_job("active", "running", "2026-01-01T00:00:00Z", None);

        let (jobs, attempts) = db
            .delete_terminal_sync_jobs_before("2026-03-01T00:00:00Z")
            .unwrap();
        assert_eq!(jobs, 1, "only the old terminal job is retired");
        assert_eq!(attempts, 1, "the old job's attempt is cascaded");

        assert!(db.get_sync_job("old").unwrap().is_none());
        assert!(db.get_sync_job("recent").unwrap().is_some(), "recent kept");
        assert!(
            db.get_sync_job("active").unwrap().is_some(),
            "active job never retired even though old"
        );
        assert!(db.list_sync_job_attempts("old").unwrap().is_empty());
    }

    #[test]
    fn record_cas_entry_preserves_first_seen_and_updates_state() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);
        let hash = "ab".repeat(32);

        db.record_cas_entry(&NewCasEntryAttribution {
            hash: hash.clone(),
            entry_kind: CasEntryKind::Object,
            bytes: 128,
            source_principal: Some("fp:source".to_string()),
            source_peer: Some("peer-a".to_string()),
            job_id: Some("job-a".to_string()),
            state: CasEntryState::Staged,
        })
        .unwrap();

        let first = db
            .get_cas_entry(CasEntryKind::Object, &hash)
            .unwrap()
            .unwrap();
        assert_eq!(first.hash, hash);
        assert_eq!(first.entry_kind, CasEntryKind::Object);
        assert_eq!(first.bytes, 128);
        assert_eq!(first.state, CasEntryState::Staged);
        assert_eq!(first.source_principal.as_deref(), Some("fp:source"));

        db.record_cas_entry(&NewCasEntryAttribution {
            hash: hash.clone(),
            entry_kind: CasEntryKind::Object,
            bytes: 256,
            source_principal: None,
            source_peer: None,
            job_id: None,
            state: CasEntryState::Accepted,
        })
        .unwrap();

        let updated = db
            .get_cas_entry(CasEntryKind::Object, &hash)
            .unwrap()
            .unwrap();
        assert_eq!(updated.first_seen_at, first.first_seen_at);
        assert_eq!(updated.bytes, 256);
        assert_eq!(updated.state, CasEntryState::Accepted);
        assert_eq!(updated.source_principal.as_deref(), Some("fp:source"));
        assert_eq!(updated.source_peer.as_deref(), Some("peer-a"));
        assert_eq!(updated.job_id.as_deref(), Some("job-a"));

        db.record_cas_entry(&NewCasEntryAttribution {
            hash: hash.clone(),
            entry_kind: CasEntryKind::Object,
            bytes: 512,
            source_principal: Some("fp:untrusted".to_string()),
            source_peer: Some("peer-untrusted".to_string()),
            job_id: Some("job-untrusted".to_string()),
            state: CasEntryState::Staged,
        })
        .unwrap();

        let still_accepted = db
            .get_cas_entry(CasEntryKind::Object, &hash)
            .unwrap()
            .unwrap();
        assert_eq!(still_accepted.bytes, 256);
        assert_eq!(still_accepted.state, CasEntryState::Accepted);

        db.record_cas_entry(&NewCasEntryAttribution {
            hash: hash.clone(),
            entry_kind: CasEntryKind::Object,
            bytes: 1024,
            source_principal: Some("fp:rejected".to_string()),
            source_peer: Some("peer-rejected".to_string()),
            job_id: Some("job-rejected".to_string()),
            state: CasEntryState::Rejected,
        })
        .unwrap();

        let not_downgraded = db
            .get_cas_entry(CasEntryKind::Object, &hash)
            .unwrap()
            .unwrap();
        assert_eq!(not_downgraded.bytes, 256);
        assert_eq!(not_downgraded.state, CasEntryState::Accepted);

        let rejected_hash = "ac".repeat(32);
        db.record_cas_entry(&NewCasEntryAttribution {
            hash: rejected_hash.clone(),
            entry_kind: CasEntryKind::Object,
            bytes: 10,
            source_principal: None,
            source_peer: None,
            job_id: None,
            state: CasEntryState::Staged,
        })
        .unwrap();
        db.record_cas_entry(&NewCasEntryAttribution {
            hash: rejected_hash.clone(),
            entry_kind: CasEntryKind::Object,
            bytes: 20,
            source_principal: None,
            source_peer: None,
            job_id: None,
            state: CasEntryState::Rejected,
        })
        .unwrap();
        db.record_cas_entry(&NewCasEntryAttribution {
            hash: rejected_hash.clone(),
            entry_kind: CasEntryKind::Object,
            bytes: 30,
            source_principal: None,
            source_peer: None,
            job_id: None,
            state: CasEntryState::Staged,
        })
        .unwrap();
        let stays_rejected = db
            .get_cas_entry(CasEntryKind::Object, &rejected_hash)
            .unwrap()
            .unwrap();
        assert_eq!(stays_rejected.bytes, 20);
        assert_eq!(stays_rejected.state, CasEntryState::Rejected);
    }

    #[test]
    fn cas_entry_state_queries_are_deterministic() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);
        let staged_hash = "cd".repeat(32);
        let mirrored_hash = "ef".repeat(32);

        db.record_cas_entry(&NewCasEntryAttribution {
            hash: staged_hash.clone(),
            entry_kind: CasEntryKind::Blob,
            bytes: 11,
            source_principal: None,
            source_peer: Some("peer-b".to_string()),
            job_id: Some("job-b".to_string()),
            state: CasEntryState::Staged,
        })
        .unwrap();
        db.record_cas_entry(&NewCasEntryAttribution {
            hash: mirrored_hash.clone(),
            entry_kind: CasEntryKind::Object,
            bytes: 22,
            source_principal: None,
            source_peer: None,
            job_id: None,
            state: CasEntryState::Mirrored,
        })
        .unwrap();
        db.set_cas_entry_state(CasEntryKind::Blob, &staged_hash, CasEntryState::Accepted)
            .unwrap();

        let accepted = db
            .list_cas_entries_by_state(CasEntryState::Accepted)
            .unwrap();
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].hash, staged_hash);
        assert_eq!(accepted[0].entry_kind, CasEntryKind::Blob);

        let summary = db.cas_entries_by_state_summary().unwrap();
        assert_eq!(summary.len(), 2);
        assert_eq!(summary[0].state, CasEntryState::Accepted);
        assert_eq!(summary[0].count, 1);
        assert_eq!(summary[0].total_bytes, 11);
        assert_eq!(summary[1].state, CasEntryState::Mirrored);
        assert_eq!(summary[1].count, 1);
        assert_eq!(summary[1].total_bytes, 22);
    }

    #[test]
    fn cas_entry_lookup_is_keyed_by_kind_and_hash() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);
        let hash = "99".repeat(32);

        db.record_cas_entry(&NewCasEntryAttribution {
            hash: hash.clone(),
            entry_kind: CasEntryKind::Object,
            bytes: 10,
            source_principal: None,
            source_peer: None,
            job_id: None,
            state: CasEntryState::Local,
        })
        .unwrap();
        db.record_cas_entry(&NewCasEntryAttribution {
            hash: hash.clone(),
            entry_kind: CasEntryKind::Blob,
            bytes: 20,
            source_principal: None,
            source_peer: None,
            job_id: None,
            state: CasEntryState::Staged,
        })
        .unwrap();

        db.set_cas_entry_state(CasEntryKind::Blob, &hash, CasEntryState::Accepted)
            .unwrap();

        let object = db
            .get_cas_entry(CasEntryKind::Object, &hash)
            .unwrap()
            .unwrap();
        let blob = db
            .get_cas_entry(CasEntryKind::Blob, &hash)
            .unwrap()
            .unwrap();
        assert_eq!(object.bytes, 10);
        assert_eq!(object.state, CasEntryState::Local);
        assert_eq!(blob.bytes, 20);
        assert_eq!(blob.state, CasEntryState::Accepted);
    }

    #[test]
    fn admission_attestation_index_is_queryable_by_subject_and_policy() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);
        let subject = "11".repeat(32);
        let attestation = "22".repeat(32);

        db.record_admission_attestation(&NewAdmissionAttestationRecord {
            attestation_hash: attestation.clone(),
            subject_hash: subject.clone(),
            policy: "local-node-v1".to_string(),
            claim: "accepted".to_string(),
            issuer: "fp:issuer".to_string(),
            issued_at: "2026-05-30T00:00:00Z".to_string(),
            expires_at: None,
            head_ref_path: Some(format!("admissions/local-node-v1/{subject}/head")),
            state: AdmissionAttestationState::Accepted,
        })
        .unwrap();

        let by_subject = db
            .list_admission_attestations_for_subject(&subject, None)
            .unwrap();
        assert_eq!(by_subject.len(), 1);
        assert_eq!(by_subject[0].attestation_hash, attestation);
        assert_eq!(by_subject[0].policy, "local-node-v1");
        assert_eq!(by_subject[0].state, AdmissionAttestationState::Accepted);

        let by_policy = db
            .list_admission_attestations_for_subject(&subject, Some("local-node-v1"))
            .unwrap();
        assert_eq!(by_policy.len(), 1);

        db.record_admission_attestation(&NewAdmissionAttestationRecord {
            attestation_hash: "33".repeat(32),
            subject_hash: subject.clone(),
            policy: "local-node-v1".to_string(),
            claim: "accepted".to_string(),
            issuer: "fp:other-issuer".to_string(),
            issued_at: "2026-05-30T00:01:00Z".to_string(),
            expires_at: None,
            head_ref_path: Some(format!("admissions/local-node-v1/{subject}/head")),
            state: AdmissionAttestationState::Accepted,
        })
        .unwrap();
        let multi_issuer = db
            .list_admission_attestations_for_subject(&subject, Some("local-node-v1"))
            .unwrap();
        assert_eq!(multi_issuer.len(), 2);

        let other_policy = db
            .list_admission_attestations_for_subject(&subject, Some("other-policy"))
            .unwrap();
        assert!(other_policy.is_empty());
    }

    #[test]
    fn record_cas_entry_rejects_invalid_hash() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);

        let err = db
            .record_cas_entry(&NewCasEntryAttribution {
                hash: "not-a-hash".to_string(),
                entry_kind: CasEntryKind::Object,
                bytes: 1,
                source_principal: None,
                source_peer: None,
                job_id: None,
                state: CasEntryState::Local,
            })
            .unwrap_err();
        assert!(err.to_string().contains("invalid CAS entry hash"));

        let err = db
            .record_cas_entry(&NewCasEntryAttribution {
                hash: "AB".repeat(32),
                entry_kind: CasEntryKind::Object,
                bytes: 1,
                source_principal: None,
                source_peer: None,
                job_id: None,
                state: CasEntryState::Local,
            })
            .unwrap_err();
        assert!(err.to_string().contains("invalid CAS entry hash"));
    }

    #[test]
    fn sync_job_lifecycle_is_persisted() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);
        let root_hash = "11".repeat(32);
        let head_hash = "22".repeat(32);
        let uploaded_hash = "33".repeat(32);
        let fetched_hash = "44".repeat(32);

        let created = db
            .create_sync_job(&NewSyncJob {
                project_identity: None,
                job_id: "job:alpha".to_string(),
                operation_type: "mirror_pull".to_string(),
                operation: serde_json::json!({"schema":1,"operation_type":"mirror_pull"}),
                peer: Some("node-a".to_string()),
                roots: vec![root_hash.clone()],
                heads: vec![head_hash.clone()],
                max_attempts: 3,
            })
            .unwrap();

        assert_eq!(created.job_id, "job:alpha");
        assert_eq!(created.operation_type, "mirror_pull");
        assert_eq!(
            created.operation,
            serde_json::json!({"schema":1,"operation_type":"mirror_pull"})
        );
        assert_eq!(created.peer.as_deref(), Some("node-a"));
        assert_eq!(created.state, SyncJobState::Planned);
        assert_eq!(created.phase, "planned");
        assert_eq!(created.roots, vec![root_hash]);
        assert_eq!(created.heads, vec![head_hash]);
        assert_eq!(created.attempt_count, 0);
        assert_eq!(created.max_attempts, 3);
        assert!(created.finished_at.is_none());

        db.update_sync_job(
            "job:alpha",
            &SyncJobUpdate {
                state: SyncJobState::Running,
                phase: "fetching_closure".to_string(),
                roots: None,
                heads: None,
                uploaded_hashes: vec![uploaded_hash.clone()],
                fetched_hashes: vec![fetched_hash.clone()],
                last_error: None,
                result: None,
            },
        )
        .unwrap();

        let running = db.get_sync_job("job:alpha").unwrap().unwrap();
        assert_eq!(running.state, SyncJobState::Running);
        assert_eq!(running.operation, created.operation);
        assert_eq!(running.phase, "fetching_closure");
        assert_eq!(running.uploaded_hashes, vec![uploaded_hash]);
        assert_eq!(running.fetched_hashes, vec![fetched_hash]);
        assert_eq!(running.attempt_count, 0);
        assert!(running.finished_at.is_none());

        db.update_sync_job(
            "job:alpha",
            &SyncJobUpdate {
                state: SyncJobState::Completed,
                phase: "done".to_string(),
                roots: None,
                heads: None,
                uploaded_hashes: running.uploaded_hashes,
                fetched_hashes: running.fetched_hashes,
                last_error: None,
                result: Some(serde_json::json!({"accepted": true})),
            },
        )
        .unwrap();

        let completed = db.get_sync_job("job:alpha").unwrap().unwrap();
        assert_eq!(completed.state, SyncJobState::Completed);
        assert_eq!(completed.operation, created.operation);
        assert_eq!(completed.phase, "done");
        assert_eq!(completed.attempt_count, 0);
        assert_eq!(
            completed.result,
            Some(serde_json::json!({"accepted": true}))
        );
        assert!(completed.finished_at.is_some());

        let completed_jobs = db
            .list_sync_jobs_by_state(Some(SyncJobState::Completed), 10)
            .unwrap();
        assert_eq!(completed_jobs.len(), 1);
        assert_eq!(completed_jobs[0].job_id, "job:alpha");
        assert_eq!(db.count_active_sync_jobs().unwrap(), 0);
    }

    #[test]
    fn sync_recovery_scans_do_not_exhaust_worker_stack() {
        std::thread::Builder::new()
            .name("sync-recovery-bounded-stack".to_string())
            // A Tokio worker's default stack. The State opens on this same
            // thread, since a live store never crosses threads.
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let tempdir = tempfile::tempdir().unwrap();
                let db = TestOperational::open(&tempdir.path().join("operational.sqlite3"));

                assert!(
                    db.list_active_sync_jobs_by_operation_type_after(
                        "managed_activation",
                        None,
                        64,
                    )
                    .unwrap()
                    .is_empty()
                );
                assert!(
                    db.list_sync_jobs_by_operation_type_and_state_after(
                        "managed_activation",
                        SyncJobState::Failed,
                        None,
                        64,
                    )
                    .unwrap()
                    .is_empty()
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn active_operation_recovery_keyset_reaches_more_than_one_page() {
        let tempdir = tempfile::tempdir().unwrap();
        let db = TestOperational::open(&tempdir.path().join("operational.sqlite3"));
        for index in 0..70 {
            db.create_sync_job(&NewSyncJob {
                project_identity: None,
                job_id: format!("job:paged:{index:03}"),
                operation_type: "managed_activation".to_string(),
                operation: serde_json::json!({
                    "schema": 1,
                    "operation_type": "managed_activation",
                    "index": index,
                }),
                peer: None,
                roots: vec![],
                heads: vec![],
                max_attempts: 1,
            })
            .unwrap();
        }

        let mut cursor: Option<(String, String)> = None;
        let mut observed = Vec::new();
        loop {
            let page = db
                .list_active_sync_jobs_by_operation_type_after(
                    "managed_activation",
                    cursor
                        .as_ref()
                        .map(|(created_at, job_id)| (created_at.as_str(), job_id.as_str())),
                    11,
                )
                .unwrap();
            let Some(last) = page.last() else {
                break;
            };
            cursor = Some((last.created_at.clone(), last.job_id.clone()));
            observed.extend(page.into_iter().map(|job| job.job_id));
        }

        assert_eq!(observed.len(), 70);
        observed.sort();
        observed.dedup();
        assert_eq!(observed.len(), 70);
        assert_eq!(observed.first().unwrap(), "job:paged:000");
        assert_eq!(observed.last().unwrap(), "job:paged:069");

        for job_id in &observed {
            db.update_sync_job(
                job_id,
                &SyncJobUpdate {
                    state: SyncJobState::Failed,
                    phase: "recoverable_terminal_cleanup".to_string(),
                    roots: None,
                    heads: None,
                    uploaded_hashes: vec![],
                    fetched_hashes: vec![],
                    last_error: Some("fixture".to_string()),
                    result: None,
                },
            )
            .unwrap();
        }
        let mut cursor: Option<(String, String)> = None;
        let mut failed = Vec::new();
        loop {
            let page = db
                .list_sync_jobs_by_operation_type_and_state_after(
                    "managed_activation",
                    SyncJobState::Failed,
                    cursor
                        .as_ref()
                        .map(|(created_at, job_id)| (created_at.as_str(), job_id.as_str())),
                    13,
                )
                .unwrap();
            let Some(last) = page.last() else {
                break;
            };
            cursor = Some((last.created_at.clone(), last.job_id.clone()));
            failed.extend(page.into_iter().map(|job| job.job_id));
        }
        failed.sort();
        failed.dedup();
        assert_eq!(failed, observed);
    }

    #[test]
    fn sync_job_can_begin_at_an_already_durable_boundary() {
        let tempdir = tempfile::tempdir().unwrap();
        let db = TestOperational::open(&tempdir.path().join("operational.sqlite3"));
        let progress = serde_json::json!({
            "schema":"ryeos.worker_session_handoff_progress.v1",
            "operation_id":"11".repeat(32),
            "phase":"source_exported",
        });

        let created = db
            .create_sync_job_with_initial_progress(
                &NewSyncJob {
                    project_identity: None,
                    job_id: "job:source-exported".to_owned(),
                    operation_type: "worker_session_handoff".to_owned(),
                    operation: serde_json::json!({
                        "schema":1,
                        "operation_type":"worker_session_handoff",
                    }),
                    peer: Some("site:b".to_owned()),
                    roots: vec!["22".repeat(32)],
                    heads: vec!["33".repeat(32)],
                    max_attempts: 3,
                },
                SyncJobState::Running,
                "source_exported",
                Some(&progress),
            )
            .unwrap();

        assert_eq!(created.state, SyncJobState::Running);
        assert_eq!(created.phase, "source_exported");
        assert_eq!(created.result, Some(progress));
        assert_eq!(created.attempt_count, 0);
        assert!(created.finished_at.is_none());
    }

    #[test]
    fn sync_job_refuses_an_operation_type_outside_its_canonical_payload() {
        let tempdir = tempfile::tempdir().unwrap();
        let db = TestOperational::open(&tempdir.path().join("operational.sqlite3"));
        let error = db
            .create_sync_job(&NewSyncJob {
                project_identity: None,
                job_id: "job:mismatch".to_string(),
                operation_type: "worker_session_handoff".to_string(),
                operation: serde_json::json!({
                    "schema": 1,
                    "operation_type": "remote_execute",
                    "owner_principal": "must-not-be-recovered-from-mutable-state"
                }),
                peer: Some("site:b".to_string()),
                roots: vec![],
                heads: vec![],
                max_attempts: 3,
            })
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not match its canonical operation payload")
        );
    }

    #[test]
    fn sync_job_attempt_lifecycle_is_persisted() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);

        db.create_sync_job(&NewSyncJob {
            project_identity: None,
            job_id: "job:attempts".to_string(),
            operation_type: "remote_execute".to_string(),
            operation: serde_json::json!({"schema":1,"operation_type":"remote_execute"}),
            peer: Some("node-a".to_string()),
            roots: vec![],
            heads: vec![],
            max_attempts: 2,
        })
        .unwrap();

        let first = db
            .create_sync_job_attempt(&NewSyncJobAttempt {
                attempt_id: "attempt:one".to_string(),
                job_id: "job:attempts".to_string(),
                worker_id: Some("worker-a".to_string()),
                phase: "pushing".to_string(),
            })
            .unwrap();
        assert_eq!(first.attempt_number, 1);
        assert_eq!(first.state, SyncJobAttemptState::Running);
        assert_eq!(first.phase, "pushing");
        assert_eq!(first.worker_id.as_deref(), Some("worker-a"));
        assert!(first.finished_at.is_none());
        assert_eq!(
            db.get_sync_job("job:attempts")
                .unwrap()
                .unwrap()
                .attempt_count,
            1
        );

        let err = db
            .create_sync_job_attempt(&NewSyncJobAttempt {
                attempt_id: "attempt:concurrent".to_string(),
                job_id: "job:attempts".to_string(),
                worker_id: None,
                phase: "pushing".to_string(),
            })
            .unwrap_err();
        assert!(err.to_string().contains("already has a running attempt"));

        db.finish_sync_job_attempt(
            "attempt:one",
            &FinishSyncJobAttempt {
                state: SyncJobAttemptState::Failed,
                phase: "push_failed".to_string(),
                error: Some("network".to_string()),
                result: Some(serde_json::json!({"retryable": true})),
            },
        )
        .unwrap();
        let finished = db.get_sync_job_attempt("attempt:one").unwrap().unwrap();
        assert_eq!(finished.state, SyncJobAttemptState::Failed);
        assert_eq!(finished.phase, "push_failed");
        assert_eq!(finished.error.as_deref(), Some("network"));
        assert_eq!(
            finished.result,
            Some(serde_json::json!({"retryable": true}))
        );
        assert!(finished.finished_at.is_some());

        let err = db
            .finish_sync_job_attempt(
                "attempt:one",
                &FinishSyncJobAttempt {
                    state: SyncJobAttemptState::Completed,
                    phase: "done".to_string(),
                    error: None,
                    result: None,
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("already terminal"));

        let second = db
            .create_sync_job_attempt(&NewSyncJobAttempt {
                attempt_id: "attempt:two".to_string(),
                job_id: "job:attempts".to_string(),
                worker_id: Some("worker-b".to_string()),
                phase: "retrying".to_string(),
            })
            .unwrap();
        assert_eq!(second.attempt_number, 2);
        let err = db
            .update_sync_job(
                "job:attempts",
                &SyncJobUpdate {
                    state: SyncJobState::Completed,
                    phase: "done".to_string(),
                    roots: None,
                    heads: None,
                    uploaded_hashes: vec![],
                    fetched_hashes: vec![],
                    last_error: None,
                    result: None,
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("attempt(s) are still running"));
        assert_eq!(
            db.list_sync_job_attempts("job:attempts")
                .unwrap()
                .into_iter()
                .map(|attempt| attempt.attempt_id)
                .collect::<Vec<_>>(),
            vec!["attempt:one".to_string(), "attempt:two".to_string()]
        );
    }

    #[test]
    fn daemon_restart_settles_running_attempt_and_preserves_retryable_job() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);
        db.create_sync_job(&NewSyncJob {
            project_identity: None,
            job_id: "job:interrupted".to_owned(),
            operation_type: "worker_session_handoff".to_owned(),
            operation: serde_json::json!({
                "schema":1,
                "operation_type":"worker_session_handoff"
            }),
            peer: Some("node-b".to_owned()),
            roots: vec![],
            heads: vec![],
            max_attempts: 3,
        })
        .unwrap();
        db.create_sync_job_attempt(&NewSyncJobAttempt {
            attempt_id: "attempt:interrupted".to_owned(),
            job_id: "job:interrupted".to_owned(),
            worker_id: None,
            phase: "target_prepare".to_owned(),
        })
        .unwrap();

        assert_eq!(db.reconcile_interrupted_sync_job_attempts().unwrap(), 1);
        assert_eq!(db.reconcile_interrupted_sync_job_attempts().unwrap(), 0);
        let attempt = db
            .get_sync_job_attempt("attempt:interrupted")
            .unwrap()
            .unwrap();
        assert_eq!(attempt.state, SyncJobAttemptState::Failed);
        assert!(attempt.finished_at.is_some());
        assert!(attempt.error.unwrap().contains("daemon restarted"));
        let job = db.get_sync_job("job:interrupted").unwrap().unwrap();
        assert_eq!(job.state, SyncJobState::Retryable);
        assert_eq!(job.phase, "target_prepare");
        assert_eq!(job.attempt_count, 1);
        db.create_sync_job_attempt(&NewSyncJobAttempt {
            attempt_id: "attempt:replacement".to_owned(),
            job_id: "job:interrupted".to_owned(),
            worker_id: None,
            phase: "target_prepare".to_owned(),
        })
        .unwrap();
    }

    #[test]
    fn authoritative_result_can_complete_an_exhausted_interrupted_job() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);
        db.create_sync_job(&NewSyncJob {
            project_identity: None,
            job_id: "job:authoritative-recovery".to_owned(),
            operation_type: "external_content_activation".to_owned(),
            operation: serde_json::json!({
                "schema": 1,
                "operation_type": "external_content_activation"
            }),
            peer: None,
            roots: vec![],
            heads: vec![],
            max_attempts: 1,
        })
        .unwrap();
        db.create_sync_job_attempt(&NewSyncJobAttempt {
            attempt_id: "attempt:authoritative-recovery".to_owned(),
            job_id: "job:authoritative-recovery".to_owned(),
            worker_id: None,
            phase: "publish".to_owned(),
        })
        .unwrap();
        assert_eq!(db.reconcile_interrupted_sync_job_attempts().unwrap(), 1);

        let receipt_hash = "a".repeat(64);
        db.update_sync_job(
            "job:authoritative-recovery",
            &SyncJobUpdate {
                state: SyncJobState::Completed,
                phase: "completed_from_authoritative_result".to_owned(),
                roots: Some(vec![receipt_hash.clone()]),
                heads: None,
                uploaded_hashes: Vec::new(),
                fetched_hashes: Vec::new(),
                last_error: None,
                result: Some(serde_json::json!({"receipt_hash": receipt_hash})),
            },
        )
        .unwrap();

        let job = db
            .get_sync_job("job:authoritative-recovery")
            .unwrap()
            .unwrap();
        assert_eq!(job.state, SyncJobState::Completed);
        assert_eq!(job.attempt_count, 1);
        assert_eq!(job.roots, vec!["a".repeat(64)]);
    }

    #[test]
    fn sync_job_attempt_completion_must_match_parent_job() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);

        for job_id in ["job:attempt-owner-a", "job:attempt-owner-b"] {
            db.create_sync_job(&NewSyncJob {
                project_identity: None,
                job_id: job_id.to_string(),
                operation_type: "remote_execute".to_string(),
                operation: serde_json::json!({"schema":1,"operation_type":"remote_execute"}),
                peer: None,
                roots: vec![],
                heads: vec![],
                max_attempts: 1,
            })
            .unwrap();
        }
        db.create_sync_job_attempt(&NewSyncJobAttempt {
            attempt_id: "attempt:owner".to_string(),
            job_id: "job:attempt-owner-a".to_string(),
            worker_id: None,
            phase: "running".to_string(),
        })
        .unwrap();

        let err = db
            .finish_sync_job_attempt_and_update_job(
                "attempt:owner",
                &FinishSyncJobAttempt {
                    state: SyncJobAttemptState::Completed,
                    phase: "done".to_string(),
                    error: None,
                    result: None,
                },
                "job:attempt-owner-b",
                &SyncJobUpdate {
                    state: SyncJobState::Completed,
                    phase: "done".to_string(),
                    roots: None,
                    heads: None,
                    uploaded_hashes: vec![],
                    fetched_hashes: vec![],
                    last_error: None,
                    result: None,
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("belongs to job"));

        let attempt = db.get_sync_job_attempt("attempt:owner").unwrap().unwrap();
        assert_eq!(attempt.state, SyncJobAttemptState::Running);
        let wrong_job = db.get_sync_job("job:attempt-owner-b").unwrap().unwrap();
        assert_eq!(wrong_job.state, SyncJobState::Planned);
    }

    #[test]
    fn sync_job_attempts_respect_parent_limits_and_state() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);

        db.create_sync_job(&NewSyncJob {
            project_identity: None,
            job_id: "job:limited".to_string(),
            operation_type: "remote_execute".to_string(),
            operation: serde_json::json!({"schema":1,"operation_type":"remote_execute"}),
            peer: None,
            roots: vec![],
            heads: vec![],
            max_attempts: 1,
        })
        .unwrap();
        db.create_sync_job_attempt(&NewSyncJobAttempt {
            attempt_id: "attempt:limited:one".to_string(),
            job_id: "job:limited".to_string(),
            worker_id: None,
            phase: "running".to_string(),
        })
        .unwrap();
        db.finish_sync_job_attempt(
            "attempt:limited:one",
            &FinishSyncJobAttempt {
                state: SyncJobAttemptState::Failed,
                phase: "failed".to_string(),
                error: None,
                result: None,
            },
        )
        .unwrap();
        let err = db
            .create_sync_job_attempt(&NewSyncJobAttempt {
                attempt_id: "attempt:limited:two".to_string(),
                job_id: "job:limited".to_string(),
                worker_id: None,
                phase: "retrying".to_string(),
            })
            .unwrap_err();
        assert!(err.to_string().contains("has exhausted attempts"));

        db.create_sync_job(&NewSyncJob {
            project_identity: None,
            job_id: "job:terminal".to_string(),
            operation_type: "remote_execute".to_string(),
            operation: serde_json::json!({"schema":1,"operation_type":"remote_execute"}),
            peer: None,
            roots: vec![],
            heads: vec![],
            max_attempts: 1,
        })
        .unwrap();
        db.update_sync_job(
            "job:terminal",
            &SyncJobUpdate {
                state: SyncJobState::Running,
                phase: "running".to_string(),
                roots: None,
                heads: None,
                uploaded_hashes: vec![],
                fetched_hashes: vec![],
                last_error: None,
                result: None,
            },
        )
        .unwrap();
        db.update_sync_job(
            "job:terminal",
            &SyncJobUpdate {
                state: SyncJobState::Completed,
                phase: "done".to_string(),
                roots: None,
                heads: None,
                uploaded_hashes: vec![],
                fetched_hashes: vec![],
                last_error: None,
                result: None,
            },
        )
        .unwrap();
        let err = db
            .create_sync_job_attempt(&NewSyncJobAttempt {
                attempt_id: "attempt:terminal".to_string(),
                job_id: "job:terminal".to_string(),
                worker_id: None,
                phase: "too_late".to_string(),
            })
            .unwrap_err();
        assert!(err.to_string().contains("cannot create attempt"));
    }

    #[test]
    fn zero_attempt_limit_is_an_unbounded_exact_operation_lane() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);

        db.create_sync_job(&NewSyncJob {
            project_identity: None,
            job_id: "job:unbounded".to_owned(),
            operation_type: "durable_authority_recovery".to_owned(),
            operation: serde_json::json!({
                "schema": 1,
                "operation_type": "durable_authority_recovery",
                "operation_id": "fixed",
            }),
            peer: Some("peer-offline".to_owned()),
            roots: Vec::new(),
            heads: Vec::new(),
            max_attempts: SYNC_JOB_UNBOUNDED_ATTEMPTS,
        })
        .unwrap();

        let total_attempts = SYNC_JOB_UNBOUNDED_RETAINED_TERMINAL_ATTEMPTS + 36;
        for number in 1..=total_attempts {
            let attempt_id = format!("attempt:unbounded:{number}");
            db.create_sync_job_attempt(&NewSyncJobAttempt {
                attempt_id: attempt_id.clone(),
                job_id: "job:unbounded".to_owned(),
                worker_id: None,
                phase: "peer_contact".to_owned(),
            })
            .unwrap();
            db.finish_sync_job_attempt(
                &attempt_id,
                &FinishSyncJobAttempt {
                    state: SyncJobAttemptState::Failed,
                    phase: "peer_offline".to_owned(),
                    error: Some("peer offline".to_owned()),
                    result: None,
                },
            )
            .unwrap();
        }

        let retained = db.get_sync_job("job:unbounded").unwrap().unwrap();
        assert!(retained.attempts_are_unbounded());
        assert!(!retained.attempts_exhausted());
        assert!(retained.attempt_count_is_valid());
        assert_eq!(retained.attempt_count, total_attempts);
        let attempts = db.list_sync_job_attempts("job:unbounded").unwrap();
        assert_eq!(
            u64::try_from(attempts.len()).unwrap(),
            SYNC_JOB_UNBOUNDED_RETAINED_TERMINAL_ATTEMPTS
        );
        assert_eq!(attempts.first().unwrap().attempt_number, 37);
        assert_eq!(attempts.last().unwrap().attempt_number, total_attempts);
    }

    #[test]
    fn startup_reconciliation_prunes_the_interrupted_unbounded_attempt_at_the_cap() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);

        db.create_sync_job(&NewSyncJob {
            project_identity: None,
            job_id: "job:restart-at-cap".to_owned(),
            operation_type: "durable_authority_recovery".to_owned(),
            operation: serde_json::json!({
                "schema": 1,
                "operation_type": "durable_authority_recovery",
                "operation_id": "restart-at-cap",
            }),
            peer: Some("peer-offline".to_owned()),
            roots: Vec::new(),
            heads: Vec::new(),
            max_attempts: SYNC_JOB_UNBOUNDED_ATTEMPTS,
        })
        .unwrap();

        for number in 1..=SYNC_JOB_UNBOUNDED_RETAINED_TERMINAL_ATTEMPTS {
            let attempt_id = format!("attempt:restart-at-cap:{number}");
            db.create_sync_job_attempt(&NewSyncJobAttempt {
                attempt_id: attempt_id.clone(),
                job_id: "job:restart-at-cap".to_owned(),
                worker_id: None,
                phase: "peer_contact".to_owned(),
            })
            .unwrap();
            db.finish_sync_job_attempt(
                &attempt_id,
                &FinishSyncJobAttempt {
                    state: SyncJobAttemptState::Failed,
                    phase: "peer_offline".to_owned(),
                    error: Some("peer offline".to_owned()),
                    result: None,
                },
            )
            .unwrap();
        }
        let interrupted_number = SYNC_JOB_UNBOUNDED_RETAINED_TERMINAL_ATTEMPTS + 1;
        db.create_sync_job_attempt(&NewSyncJobAttempt {
            attempt_id: format!("attempt:restart-at-cap:{interrupted_number}"),
            job_id: "job:restart-at-cap".to_owned(),
            worker_id: None,
            phase: "peer_contact".to_owned(),
        })
        .unwrap();
        assert_eq!(
            u64::try_from(
                db.list_sync_job_attempts("job:restart-at-cap")
                    .unwrap()
                    .len()
            )
            .unwrap(),
            SYNC_JOB_UNBOUNDED_RETAINED_TERMINAL_ATTEMPTS + 1
        );

        assert_eq!(db.reconcile_interrupted_sync_job_attempts().unwrap(), 1);
        let job = db.get_sync_job("job:restart-at-cap").unwrap().unwrap();
        let attempts = db.list_sync_job_attempts("job:restart-at-cap").unwrap();
        assert_eq!(job.state, SyncJobState::Retryable);
        assert_eq!(job.attempt_count, interrupted_number);
        assert_eq!(
            u64::try_from(attempts.len()).unwrap(),
            SYNC_JOB_UNBOUNDED_RETAINED_TERMINAL_ATTEMPTS
        );
        assert!(attempts.iter().all(|attempt| attempt.state.is_terminal()));
        assert_eq!(attempts.first().unwrap().attempt_number, 2);
        assert_eq!(attempts.last().unwrap().attempt_number, interrupted_number);
    }

    #[test]
    fn active_sync_job_count_only_includes_non_terminal_jobs() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);

        db.create_sync_job(&NewSyncJob {
            project_identity: None,
            job_id: "job-running".to_string(),
            operation_type: "mirror_pull".to_string(),
            operation: serde_json::json!({"schema":1,"operation_type":"mirror_pull"}),
            peer: None,
            roots: vec![],
            heads: vec![],
            max_attempts: 3,
        })
        .unwrap();
        db.create_sync_job(&NewSyncJob {
            project_identity: None,
            job_id: "job-completed".to_string(),
            operation_type: "mirror_pull".to_string(),
            operation: serde_json::json!({"schema":1,"operation_type":"mirror_pull"}),
            peer: None,
            roots: vec![],
            heads: vec![],
            max_attempts: 3,
        })
        .unwrap();
        db.update_sync_job(
            "job-completed",
            &SyncJobUpdate {
                state: SyncJobState::Running,
                phase: "running".to_string(),
                roots: None,
                heads: None,
                uploaded_hashes: vec![],
                fetched_hashes: vec![],
                last_error: None,
                result: None,
            },
        )
        .unwrap();
        db.update_sync_job(
            "job-completed",
            &SyncJobUpdate {
                state: SyncJobState::Completed,
                phase: "done".to_string(),
                roots: None,
                heads: None,
                uploaded_hashes: vec![],
                fetched_hashes: vec![],
                last_error: None,
                result: None,
            },
        )
        .unwrap();

        assert_eq!(db.count_active_sync_jobs().unwrap(), 1);
    }

    #[test]
    fn sync_job_rejects_illegal_and_terminal_transitions() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);

        db.create_sync_job(&NewSyncJob {
            project_identity: None,
            job_id: "job-transition".to_string(),
            operation_type: "mirror_pull".to_string(),
            operation: serde_json::json!({"schema":1,"operation_type":"mirror_pull"}),
            peer: None,
            roots: vec![],
            heads: vec![],
            max_attempts: 3,
        })
        .unwrap();

        let err = db
            .update_sync_job(
                "job-transition",
                &SyncJobUpdate {
                    state: SyncJobState::Retryable,
                    phase: "retryable".to_string(),
                    roots: None,
                    heads: None,
                    uploaded_hashes: vec![],
                    fetched_hashes: vec![],
                    last_error: None,
                    result: None,
                },
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid sync job state transition")
        );

        db.update_sync_job(
            "job-transition",
            &SyncJobUpdate {
                state: SyncJobState::Running,
                phase: "running".to_string(),
                roots: None,
                heads: None,
                uploaded_hashes: vec![],
                fetched_hashes: vec![],
                last_error: None,
                result: None,
            },
        )
        .unwrap();
        db.update_sync_job(
            "job-transition",
            &SyncJobUpdate {
                state: SyncJobState::Failed,
                phase: "failed".to_string(),
                roots: None,
                heads: None,
                uploaded_hashes: vec![],
                fetched_hashes: vec![],
                last_error: Some("boom".to_string()),
                result: None,
            },
        )
        .unwrap();

        let err = db
            .update_sync_job(
                "job-transition",
                &SyncJobUpdate {
                    state: SyncJobState::Running,
                    phase: "reactivated".to_string(),
                    roots: None,
                    heads: None,
                    uploaded_hashes: vec![],
                    fetched_hashes: vec![],
                    last_error: None,
                    result: None,
                },
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid sync job state transition")
        );
    }

    #[test]
    fn exhausted_failed_sync_job_requires_exact_authoritative_completion() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);
        let operation = serde_json::json!({
            "schema":"fixture.v1",
            "operation_type":"external_content_activation"
        });
        db.create_sync_job(&NewSyncJob {
            project_identity: None,
            job_id: "job:activation".to_owned(),
            operation_type: "external_content_activation".to_owned(),
            operation: operation.clone(),
            peer: None,
            roots: vec![],
            heads: vec![],
            max_attempts: 1,
        })
        .unwrap();
        let attempt = db
            .create_sync_job_attempt(&NewSyncJobAttempt {
                attempt_id: "attempt:activation".to_owned(),
                job_id: "job:activation".to_owned(),
                worker_id: Some("fixture".to_owned()),
                phase: "publishing".to_owned(),
            })
            .unwrap();
        db.finish_sync_job_attempt_and_update_job(
            &attempt.attempt_id,
            &FinishSyncJobAttempt {
                state: SyncJobAttemptState::Failed,
                phase: "failed".to_owned(),
                error: Some("publication interrupted".to_owned()),
                result: None,
            },
            "job:activation",
            &SyncJobUpdate {
                state: SyncJobState::Failed,
                phase: "failed".to_owned(),
                roots: None,
                heads: None,
                uploaded_hashes: vec![],
                fetched_hashes: vec![],
                last_error: Some("publication interrupted".to_owned()),
                result: None,
            },
        )
        .unwrap();
        let receipt = "a".repeat(64);
        let completion = SyncJobUpdate {
            state: SyncJobState::Completed,
            phase: "completed_from_current_bindings".to_owned(),
            roots: Some(vec![receipt.clone()]),
            heads: None,
            uploaded_hashes: vec![],
            fetched_hashes: vec![],
            last_error: None,
            result: Some(serde_json::json!({"receipt_hash":receipt})),
        };

        assert!(db.update_sync_job("job:activation", &completion).is_err());
        assert!(
            db.complete_exhausted_sync_job_from_authority(
                "job:activation",
                &serde_json::json!({"wrong":true}),
                &completion,
            )
            .is_err()
        );
        db.complete_exhausted_sync_job_from_authority("job:activation", &operation, &completion)
            .unwrap();
        let completed = db.get_sync_job("job:activation").unwrap().unwrap();
        assert_eq!(completed.state, SyncJobState::Completed);
        assert_eq!(completed.attempt_count, 1);
        assert_eq!(completed.roots, vec!["a".repeat(64)]);
    }

    #[test]
    fn sync_job_rejects_invalid_hashes() {
        let tempdir = tempfile::tempdir().unwrap();
        let path = tempdir.path().join("operational.sqlite3");
        let db = TestOperational::open(&path);

        let err = db
            .create_sync_job(&NewSyncJob {
                project_identity: None,
                job_id: "job-invalid".to_string(),
                operation_type: "mirror_pull".to_string(),
                operation: serde_json::json!({"schema":1,"operation_type":"mirror_pull"}),
                peer: None,
                roots: vec!["not-a-hash".to_string()],
                heads: vec![],
                max_attempts: 1,
            })
            .unwrap_err();

        assert!(err.to_string().contains("invalid sync job root/head hash"));

        let err = db
            .create_sync_job(&NewSyncJob {
                project_identity: None,
                job_id: "job-uppercase".to_string(),
                operation_type: "mirror_pull".to_string(),
                operation: serde_json::json!({"schema":1,"operation_type":"mirror_pull"}),
                peer: None,
                roots: vec!["AA".repeat(32)],
                heads: vec![],
                max_attempts: 1,
            })
            .unwrap_err();

        assert!(err.to_string().contains("invalid sync job root/head hash"));
    }
}
