//! Why a launch failed, kept once per thread.
//!
//! A thread that started has a runtime row, and its reason is stored on that
//! row. A thread that failed before it started has none, so its reason is kept
//! in `thread_failure_reason`. The first reason recorded for a thread wins in
//! either place, and a reason recorded before the start is still there once the
//! thread has a runtime row and is finalized.
//!
//! Only this module reads or writes `thread_failure_reason`: the answer a
//! caller gets is still gated by the diagnostics capability at the handler.

use anyhow::{Context, Result};
use rusqlite::{OptionalExtension, params};

use super::{RuntimeDb, ThreadFailureDiagnostics};

/// What one attempt to record a failure reason did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureRecord {
    /// This call stored the reason.
    Written,
    /// The thread already holds a reason, here or on its runtime row; it is
    /// left as it was.
    AlreadyHeld,
    /// The store accepted the call and stored nothing, though the thread holds
    /// no reason. The caller logs this as a fault.
    NothingWritten,
}

impl RuntimeDb {
    /// Record why the thread's launch failed, once. The reason goes on the
    /// thread's runtime row when it has one, otherwise in the failure table.
    pub fn record_thread_failure_diagnostics(
        &self,
        thread_id: &str,
        diagnostics: &ThreadFailureDiagnostics,
    ) -> Result<FailureRecord> {
        diagnostics.validate()?;
        let encoded =
            serde_json::to_string(diagnostics).context("encode thread failure diagnostics")?;
        self.conn.with_sql(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(
                conn,
                rusqlite::TransactionBehavior::Immediate,
            )?;
            let held_beside_start: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM thread_failure_reason WHERE thread_id = ?1)",
                params![thread_id],
                |row| row.get(0),
            )?;
            let runtime_row: Option<bool> = tx
                .query_row(
                    "SELECT failure_diagnostics IS NOT NULL FROM thread_runtime
                      WHERE thread_id = ?1",
                    params![thread_id],
                    |row| row.get(0),
                )
                .optional()?;
            let changed = match runtime_row {
                _ if held_beside_start => return Ok(FailureRecord::AlreadyHeld),
                Some(true) => return Ok(FailureRecord::AlreadyHeld),
                Some(false) => tx.execute(
                    "UPDATE thread_runtime SET failure_diagnostics = ?2
                      WHERE thread_id = ?1 AND failure_diagnostics IS NULL",
                    params![thread_id, encoded],
                )?,
                None => tx.execute(
                    "INSERT INTO thread_failure_reason (thread_id, failure_diagnostics)
                     VALUES (?1, ?2) ON CONFLICT(thread_id) DO NOTHING",
                    params![thread_id, encoded],
                )?,
            };
            tx.commit().context("commit thread failure reason")?;
            Ok(if changed == 1 {
                FailureRecord::Written
            } else {
                FailureRecord::NothingWritten
            })
        })
    }

    /// The stored failure diagnostics of the thread, or `None` when none was
    /// recorded. A stored document of another version or beyond its bound is
    /// an error.
    pub fn read_thread_failure_diagnostics(
        &self,
        thread_id: &str,
    ) -> Result<Option<ThreadFailureDiagnostics>> {
        self.conn.with_sql(|conn| {
            let on_runtime_row: Option<Option<String>> = conn
                .query_row(
                    "SELECT failure_diagnostics FROM thread_runtime WHERE thread_id = ?1",
                    params![thread_id],
                    |row| row.get(0),
                )
                .optional()?;
            let text = match on_runtime_row.flatten() {
                Some(text) => Some(text),
                None => conn
                    .query_row(
                        "SELECT failure_diagnostics FROM thread_failure_reason
                          WHERE thread_id = ?1",
                        params![thread_id],
                        |row| row.get(0),
                    )
                    .optional()?,
            };
            text.map(|raw| {
                let diagnostics: ThreadFailureDiagnostics = serde_json::from_str(&raw)
                    .context("decode stored thread failure diagnostics")?;
                diagnostics.validate()?;
                Ok(diagnostics)
            })
            .transpose()
        })
    }
}
