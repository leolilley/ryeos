//! Operator report of stranded job scopes.
//!
//! At daemon start a sweep looks for scope leaves of generic jobs that no
//! record names and nothing populates, and removes the empty ones. The
//! sweep's outcome is mirrored here because `ryeos node doctor` runs offline
//! and never opens the runtime database. The report carries no authority; it
//! only lets the doctor name what the last sweep removed, refused or kept.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const STRANDED_JOB_SCOPES_REPORT_FILE: &str = "stranded-job-scopes.json";
const MAX_STRANDED_JOB_SCOPES_REPORT_BYTES: u64 = 1024 * 1024;

/// A leaf the sweep left in place and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptLeaf {
    pub name: String,
    /// `populated`, `child_cgroups` or `removal_failed`.
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrandedJobScopesReport {
    pub written_at: String,
    /// Removal was permitted and attempted.
    pub swept: bool,
    /// Why removal was not attempted, when it was not.
    pub refused_reason: Option<String>,
    pub removed: Vec<String>,
    pub kept: Vec<KeptLeaf>,
    /// Stranded leaves still present after the sweep.
    pub stranded_remaining: Vec<String>,
    /// The sweep could not list the delegation or read its owners; nothing
    /// was judged or removed.
    #[serde(default)]
    pub sweep_error: Option<String>,
}

/// Where the report of the node whose runtime state directory is
/// `state_dir` lives.
pub fn report_path(state_dir: &Path) -> PathBuf {
    state_dir.join(STRANDED_JOB_SCOPES_REPORT_FILE)
}

/// Replace the report with the latest sweep's outcome.
pub fn write_report(state_dir: &Path, report: &StrandedJobScopesReport) -> Result<()> {
    let path = report_path(state_dir);
    let bytes = serde_json::to_vec_pretty(report)?;
    anyhow::ensure!(
        u64::try_from(bytes.len())? <= MAX_STRANDED_JOB_SCOPES_REPORT_BYTES,
        "stranded job scopes report exceeds its bound"
    );
    lillux::atomic_fs::atomic_write(&path, &bytes)
        .with_context(|| format!("write stranded job scopes report {}", path.display()))
}

/// Read the last report. `None` when the daemon recorded none.
pub fn read_report(state_dir: &Path) -> Result<Option<StrandedJobScopesReport>> {
    let Some(directory) = lillux::PinnedDirectory::open(state_dir)? else {
        return Ok(None);
    };
    let Some(record) = directory
        .open_pinned_regular(std::ffi::OsStr::new(STRANDED_JOB_SCOPES_REPORT_FILE), false)?
    else {
        return Ok(None);
    };
    let observation = record.observation()?;
    let raw = record.read_stable_bounded(&observation, MAX_STRANDED_JOB_SCOPES_REPORT_BYTES)?;
    serde_json::from_slice(&raw)
        .map(Some)
        .context("stranded job scopes report is unreadable")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_round_trips() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(read_report(dir.path()).unwrap().is_none());
        let report = StrandedJobScopesReport {
            written_at: "2026-12-05T00:00:00Z".to_owned(),
            swept: true,
            refused_reason: None,
            removed: vec!["thread-00000000000000000000000000000000".to_owned()],
            kept: vec![KeptLeaf {
                name: "resource-11111111111111111111111111111111".to_owned(),
                reason: "populated".to_owned(),
            }],
            stranded_remaining: Vec::new(),
            sweep_error: None,
        };
        write_report(dir.path(), &report).unwrap();
        assert_eq!(read_report(dir.path()).unwrap().unwrap(), report);
    }
}
