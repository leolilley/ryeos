//! Operator report of detached reservations whose child cannot be born.
//!
//! The runtime row (`runtime_action_intent.birth_refusal`) is the authority.
//! `ryeos node doctor` runs offline and never opens the runtime database, so
//! the daemon mirrors the refused reservations into this report after each
//! recovery pass, and removes it when none remain. The report carries no
//! authority; it only lets the doctor name each reservation the node is
//! keeping and the code it was refused with.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::runtime_db::RuntimeActionIntent;

pub const DETACHED_BIRTH_REFUSAL_REPORT_FILE: &str = "detached-birth-refusals.json";
pub(crate) const MAX_DETACHED_BIRTH_REFUSAL_REPORT_BYTES: u64 = 1024 * 1024;

/// One kept reservation and why its child was not born.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachedBirthRefusal {
    pub operation_id: String,
    pub child_thread_id: String,
    pub parent_thread_id: String,
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachedBirthRefusalReport {
    pub written_at: String,
    pub reservations: Vec<DetachedBirthRefusal>,
}

/// The refusals among `intents`, in the order given.
pub fn refusals_of(intents: &[RuntimeActionIntent]) -> Vec<DetachedBirthRefusal> {
    intents
        .iter()
        .filter_map(|intent| {
            intent
                .birth_refusal
                .as_ref()
                .map(|code| DetachedBirthRefusal {
                    operation_id: intent.operation_id.clone(),
                    child_thread_id: intent.child_thread_id.clone(),
                    parent_thread_id: intent.first_caller_thread_id.clone(),
                    code: code.clone(),
                })
        })
        .collect()
}

/// Where the report of the node whose runtime state directory is
/// `state_dir` lives.
pub fn report_path(state_dir: &Path) -> PathBuf {
    state_dir.join(DETACHED_BIRTH_REFUSAL_REPORT_FILE)
}

/// Mirror the current refusals. An empty set removes the report.
pub fn write_report(state_dir: &Path, reservations: Vec<DetachedBirthRefusal>) -> Result<()> {
    let path = report_path(state_dir);
    if reservations.is_empty() {
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| {
                format!("remove detached birth refusal report {}", path.display())
            }),
        };
    }
    let report = DetachedBirthRefusalReport {
        written_at: lillux::time::iso8601_now(),
        reservations,
    };
    let bytes = serde_json::to_vec_pretty(&report)?;
    anyhow::ensure!(
        u64::try_from(bytes.len())? <= MAX_DETACHED_BIRTH_REFUSAL_REPORT_BYTES,
        "detached birth refusal report exceeds its bound"
    );
    lillux::atomic_fs::atomic_write(&path, &bytes)
        .with_context(|| format!("write detached birth refusal report {}", path.display()))
}

/// Read the last mirrored report. `None` when the daemon recorded none.
pub fn read_report(state_dir: &Path) -> Result<Option<DetachedBirthRefusalReport>> {
    let Some(directory) = lillux::PinnedDirectory::open(state_dir)? else {
        return Ok(None);
    };
    let Some(record) = directory.open_pinned_regular(
        std::ffi::OsStr::new(DETACHED_BIRTH_REFUSAL_REPORT_FILE),
        false,
    )?
    else {
        return Ok(None);
    };
    let observation = record.observation()?;
    let raw = record.read_stable_bounded(&observation, MAX_DETACHED_BIRTH_REFUSAL_REPORT_BYTES)?;
    serde_json::from_slice(&raw)
        .map(Some)
        .context("detached birth refusal report is unreadable")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(operation: &str) -> DetachedBirthRefusal {
        DetachedBirthRefusal {
            operation_id: operation.to_owned(),
            child_thread_id: format!("T-child-{operation}"),
            parent_thread_id: "T-parent".to_owned(),
            code: "resume_project_not_admitted".to_owned(),
        }
    }

    #[test]
    fn report_round_trips_and_an_empty_set_removes_it() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(read_report(dir.path()).unwrap().is_none());
        let reservations = vec![refusal("one"), refusal("two")];
        write_report(dir.path(), reservations.clone()).unwrap();
        assert_eq!(
            read_report(dir.path()).unwrap().unwrap().reservations,
            reservations
        );
        write_report(dir.path(), Vec::new()).unwrap();
        assert!(read_report(dir.path()).unwrap().is_none());
        write_report(dir.path(), Vec::new()).unwrap();
    }
}
