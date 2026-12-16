//! Operator report of the threads a startup sweep ended because they are not
//! resumable.
//!
//! The thread rows and their outcome codes are the authority. `ryeos node
//! doctor` runs offline and never opens the runtime database, so the daemon
//! writes this report once per start, from the startup sweep alone, and
//! removes it when that sweep ended no such thread. The periodic recovery pass
//! never writes it, so it cannot erase the list a person has not yet seen.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const RESTART_SKIPPED_REPORT_FILE: &str = "restart-skipped.json";

/// One thread the sweep finalized without resuming it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartSkippedThread {
    pub thread_id: String,
    /// `interrupted_spawn` or `interrupted_by_restart`.
    pub outcome_code: String,
    /// The status the thread held when the sweep found it.
    pub prior_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartSkippedReport {
    pub written_at: String,
    pub threads: Vec<RestartSkippedThread>,
}

pub fn report_path(state_dir: &Path) -> PathBuf {
    state_dir.join(RESTART_SKIPPED_REPORT_FILE)
}

/// Write the startup sweep's set. An empty set removes the report.
pub fn write_report(state_dir: &Path, threads: Vec<RestartSkippedThread>) -> Result<()> {
    let path = report_path(state_dir);
    if threads.is_empty() {
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error)
                .with_context(|| format!("remove restart skipped report {}", path.display())),
        };
    }
    let report = RestartSkippedReport {
        written_at: lillux::time::iso8601_now(),
        threads,
    };
    let bytes = serde_json::to_vec_pretty(&report)?;
    anyhow::ensure!(
        u64::try_from(bytes.len())?
            <= crate::detached_birth_refusal_report::MAX_DETACHED_BIRTH_REFUSAL_REPORT_BYTES,
        "restart skipped report exceeds its bound"
    );
    lillux::atomic_fs::atomic_write(&path, &bytes)
        .with_context(|| format!("write restart skipped report {}", path.display()))
}

/// Read the last startup's report. `None` when that sweep ended no such thread.
pub fn read_report(state_dir: &Path) -> Result<Option<RestartSkippedReport>> {
    let bound = crate::detached_birth_refusal_report::MAX_DETACHED_BIRTH_REFUSAL_REPORT_BYTES;
    let Some(directory) = lillux::PinnedDirectory::open(state_dir)? else {
        return Ok(None);
    };
    let Some(record) =
        directory.open_pinned_regular(std::ffi::OsStr::new(RESTART_SKIPPED_REPORT_FILE), false)?
    else {
        return Ok(None);
    };
    let observation = record.observation()?;
    let raw = record.read_stable_bounded(&observation, bound)?;
    serde_json::from_slice(&raw)
        .map(Some)
        .context("restart skipped report is unreadable")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn skipped(thread: &str, code: &str) -> RestartSkippedThread {
        RestartSkippedThread {
            thread_id: thread.to_owned(),
            outcome_code: code.to_owned(),
            prior_status: "running".to_owned(),
        }
    }

    #[test]
    fn report_round_trips_and_an_empty_set_removes_it() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(read_report(dir.path()).unwrap().is_none());
        let threads = vec![
            skipped("T-one", "interrupted_by_restart"),
            skipped("T-two", "interrupted_spawn"),
        ];
        write_report(dir.path(), threads.clone()).unwrap();
        assert_eq!(read_report(dir.path()).unwrap().unwrap().threads, threads);
        write_report(dir.path(), Vec::new()).unwrap();
        assert!(read_report(dir.path()).unwrap().is_none());
        write_report(dir.path(), Vec::new()).unwrap();
    }
}
