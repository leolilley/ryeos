//! The digests of the host's setuid id-mapping tools, as they were when the
//! node last started.
//!
//! `newuidmap` and `newgidmap` are host-owned and trusted as the host. The
//! daemon writes this record once per start; `ryeos node doctor` runs offline,
//! digests the same tools now and shows a difference. Nothing reads the record
//! to refuse a launch: a changed tool is shown, never blocked.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const HOST_ID_MAP_TOOL_RECORD_FILE: &str = "host-id-map-tools.json";

/// The record is a few lines; a larger file is not one this code wrote.
const MAX_RECORD_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedTool {
    pub path: String,
    /// `None` when the host had no such tool at the start.
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIdMapToolRecord {
    pub recorded_at: String,
    pub tools: Vec<RecordedTool>,
}

pub fn record_path(state_dir: &Path) -> PathBuf {
    state_dir.join(HOST_ID_MAP_TOOL_RECORD_FILE)
}

/// Record the digests of the tools at `paths` (the host's own when the caller
/// passes `lillux::host_id_map_tools::ID_MAP_TOOL_PATHS`).
pub fn write_record(state_dir: &Path, paths: &[&Path]) -> Result<()> {
    let tools = lillux::host_id_map_tools::id_map_tool_digests_at(paths)
        .map_err(anyhow::Error::msg)?
        .into_iter()
        .map(|tool| RecordedTool {
            path: tool.path,
            sha256: tool.sha256,
        })
        .collect();
    let bytes = serde_json::to_vec_pretty(&HostIdMapToolRecord {
        recorded_at: lillux::time::iso8601_now(),
        tools,
    })?;
    let path = record_path(state_dir);
    lillux::atomic_fs::atomic_write(&path, &bytes)
        .with_context(|| format!("write host id-map tool record {}", path.display()))
}

/// Read the last start's record; `None` when no start has written one.
pub fn read_record(state_dir: &Path) -> Result<Option<HostIdMapToolRecord>> {
    let Some(directory) = lillux::PinnedDirectory::open(state_dir)? else {
        return Ok(None);
    };
    let Some(record) =
        directory.open_pinned_regular(std::ffi::OsStr::new(HOST_ID_MAP_TOOL_RECORD_FILE), false)?
    else {
        return Ok(None);
    };
    let observation = record.observation()?;
    let raw = record.read_stable_bounded(&observation, MAX_RECORD_BYTES)?;
    serde_json::from_slice(&raw)
        .map(Some)
        .context("host id-map tool record is unreadable")
}

/// One tool as the doctor shows it: where it is, the digest recorded at start
/// and the digest now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolComparison {
    pub path: String,
    pub recorded: Option<String>,
    pub now: Option<String>,
}

impl ToolComparison {
    pub fn changed(&self) -> bool {
        self.recorded != self.now
    }
}

/// Compare the recorded tools with `now`, by path. A path only one side names
/// counts as changed.
pub fn compare(
    record: &HostIdMapToolRecord,
    now: &[lillux::host_id_map_tools::IdMapToolDigest],
) -> Vec<ToolComparison> {
    let mut out: Vec<ToolComparison> = record
        .tools
        .iter()
        .map(|tool| ToolComparison {
            path: tool.path.clone(),
            recorded: tool.sha256.clone(),
            now: now
                .iter()
                .find(|current| current.path == tool.path)
                .and_then(|current| current.sha256.clone()),
        })
        .collect();
    for current in now {
        if !record.tools.iter().any(|tool| tool.path == current.path) {
            out.push(ToolComparison {
                path: current.path.clone(),
                recorded: None,
                now: current.sha256.clone(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_round_trips_and_a_changed_tool_is_found_by_path() {
        let state = tempfile::tempdir().unwrap();
        let tools = tempfile::tempdir().unwrap();
        let uid = tools.path().join("newuidmap");
        let gid = tools.path().join("newgidmap");
        std::fs::write(&uid, b"uid v1").unwrap();
        assert!(read_record(state.path()).unwrap().is_none());
        write_record(state.path(), &[&uid, &gid]).unwrap();
        let record = read_record(state.path()).unwrap().unwrap();
        assert_eq!(record.tools.len(), 2);
        let now =
            |paths: &[&Path]| lillux::host_id_map_tools::id_map_tool_digests_at(paths).unwrap();
        assert!(
            compare(&record, &now(&[&uid, &gid]))
                .iter()
                .all(|tool| !tool.changed())
        );
        // A planted change to one tool and an appearance of the other.
        std::fs::write(&uid, b"uid v2").unwrap();
        std::fs::write(&gid, b"gid new").unwrap();
        let compared = compare(&record, &now(&[&uid, &gid]));
        assert!(compared.iter().all(ToolComparison::changed));
        assert_eq!(compared[0].path, uid.display().to_string());
    }
}
