//! Runs parked before a step their owner's grant no longer holds.
//!
//! `run_authority_wait` is the resume sweep's index of parked runs, one row per
//! thread that holds a wait. The run's own chain is the record: its
//! `run_stopped` event is written before the row and names the row's
//! `stopped_event_chain_seq`, and `run_resumed` is written when the row goes.
//! A row begins on the refused thread; when that thread continues, the row
//! moves to its unlaunched successor, which the sweep launches once the owner
//! holds the step's capabilities again. A row goes when the run resumes, is
//! cancelled or settles, and with its chain.
//!
//! Only this module reads or writes `run_authority_wait`.

use anyhow::{Context, Result, bail};
use rusqlite::{OptionalExtension, params};

use super::RuntimeDb;

/// One parked run as the sweep reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunAuthorityWait {
    /// The thread that holds the wait: the refused thread, then its successor.
    pub thread_id: String,
    pub chain_root_id: String,
    /// The thread whose act was refused, whose chain holds `run_stopped`.
    pub stopped_thread_id: String,
    pub stopped_event_chain_seq: i64,
    /// The refused thread's own item, judged again with the step's capabilities.
    pub item_ref: Option<String>,
    /// What the refused step needed, judged again before it resumes.
    pub step_capabilities: Vec<String>,
    /// The one check's code the act was refused with.
    pub refused_code: String,
    pub stopped_at_ms: i64,
    /// The authority-log head the daemon saw when it stopped the run.
    pub seen_log_seq: Option<i64>,
    pub seen_log_hash: Option<String>,
    /// The wait has moved to a prepared successor the sweep may launch.
    pub successor_ready: bool,
}

const COLUMNS: &str = "thread_id, chain_root_id, stopped_thread_id, stopped_event_chain_seq, \
     item_ref, step_capabilities, refused_code, stopped_at_ms, seen_log_seq, seen_log_hash, \
     successor_ready";

fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(RunAuthorityWait, String)> {
    Ok((
        RunAuthorityWait {
            thread_id: row.get(0)?,
            chain_root_id: row.get(1)?,
            stopped_thread_id: row.get(2)?,
            stopped_event_chain_seq: row.get(3)?,
            item_ref: row.get(4)?,
            step_capabilities: Vec::new(),
            refused_code: row.get(6)?,
            stopped_at_ms: row.get(7)?,
            seen_log_seq: row.get(8)?,
            seen_log_hash: row.get(9)?,
            successor_ready: row.get::<_, i64>(10)? != 0,
        },
        row.get(5)?,
    ))
}

fn decoded((mut wait, capabilities): (RunAuthorityWait, String)) -> Result<RunAuthorityWait> {
    wait.step_capabilities = serde_json::from_str(&capabilities)
        .with_context(|| format!("run authority wait of {} is malformed", wait.thread_id))?;
    Ok(wait)
}

impl RuntimeDb {
    /// Record that `wait.thread_id` is parked. A thread already parked keeps
    /// its first wait: a second refusal before it continues changes nothing.
    pub fn record_run_authority_wait(&self, wait: &RunAuthorityWait) -> Result<()> {
        let capabilities = serde_json::to_string(&wait.step_capabilities)
            .context("encode a run authority wait's capabilities")?;
        self.conn.with_sql(|conn| {
            conn.execute(
                &format!(
                    "INSERT INTO run_authority_wait ({COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0)
                     ON CONFLICT(thread_id) DO NOTHING"
                ),
                params![
                    wait.thread_id,
                    wait.chain_root_id,
                    wait.stopped_thread_id,
                    wait.stopped_event_chain_seq,
                    wait.item_ref,
                    capabilities,
                    wait.refused_code,
                    wait.stopped_at_ms,
                    wait.seen_log_seq,
                    wait.seen_log_hash,
                ],
            )?;
            Ok(())
        })
    }

    /// The wait `thread_id` holds, if any.
    pub fn run_authority_wait(&self, thread_id: &str) -> Result<Option<RunAuthorityWait>> {
        self.conn.with_sql(|conn| {
            conn.query_row(
                &format!("SELECT {COLUMNS} FROM run_authority_wait WHERE thread_id = ?1"),
                params![thread_id],
                read_row,
            )
            .optional()?
            .map(decoded)
            .transpose()
        })
    }

    /// Move the wait `thread_id` holds to its prepared, unlaunched
    /// `successor_thread_id`, which the sweep may now launch.
    pub fn move_run_authority_wait(
        &self,
        thread_id: &str,
        successor_thread_id: &str,
    ) -> Result<()> {
        self.conn.with_sql(|conn| {
            let moved = conn.execute(
                "UPDATE run_authority_wait SET thread_id = ?2, successor_ready = 1
                  WHERE thread_id = ?1",
                params![thread_id, successor_thread_id],
            )?;
            if moved != 1 {
                bail!("thread {thread_id} holds no run authority wait to move");
            }
            Ok(())
        })
    }

    /// Every wait, oldest stop first; the sweep reads `successor_ready`.
    pub fn run_authority_waits(&self) -> Result<Vec<RunAuthorityWait>> {
        self.conn.with_sql(|conn| {
            let mut statement = conn.prepare(&format!(
                "SELECT {COLUMNS} FROM run_authority_wait ORDER BY stopped_at_ms, thread_id"
            ))?;
            let rows = statement
                .query_map([], read_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows.into_iter().map(decoded).collect()
        })
    }

    /// Remove the wait `thread_id` holds: the run resumed, was cancelled or
    /// settled. Returns whether a row went.
    pub fn clear_run_authority_wait(&self, thread_id: &str) -> Result<bool> {
        self.conn.with_sql(|conn| {
            Ok(conn.execute(
                "DELETE FROM run_authority_wait WHERE thread_id = ?1",
                params![thread_id],
            )? == 1)
        })
    }
}

#[cfg(test)]
#[path = "run_authority_wait_tests.rs"]
mod tests;
