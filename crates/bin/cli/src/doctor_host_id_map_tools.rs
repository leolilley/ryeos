//! Doctor row `host_id_map_tools`: the host's setuid id-mapping tools
//! (`newuidmap`, `newgidmap`) and whether either differs from the digest the
//! node recorded at its last start.
//!
//! The tools are the host's and are trusted as the host; a launch that maps
//! ids never checks them. The row only shows: it lists each tool's path and
//! digest and WARNs on one whose bytes differ from the record. It reads the
//! record the daemon wrote at start and digests the tools now, offline.

use std::path::Path;

use ryeos_app::host_id_map_tool_record::{ToolComparison, compare, read_record};
use ryeos_core_tools::actions::doctor::{CheckResult, NA, OK, WARN};
use serde_json::{Value, json};

pub(crate) const ROW: &str = "host_id_map_tools";

fn row(status: &str, detail: Value) -> CheckResult {
    CheckResult {
        name: ROW.to_owned(),
        status: status.to_owned(),
        detail,
    }
}

/// The row for a node that was never set up, so has recorded nothing.
pub(crate) fn not_checked(note: &str) -> CheckResult {
    row(NA, json!({ "state": "not_checked", "note": note }))
}

pub(crate) fn check(app_root: &Path) -> CheckResult {
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).state();
    let paths: Vec<&Path> = lillux::host_id_map_tools::ID_MAP_TOOL_PATHS
        .iter()
        .map(Path::new)
        .collect();
    check_at(&state_dir, &paths)
}

pub(crate) fn check_at(state_dir: &Path, paths: &[&Path]) -> CheckResult {
    let record = match read_record(state_dir) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return row(
                NA,
                json!({
                    "state": "not_checked",
                    "note": "the node has not recorded the host's id-mapping tools: it records them each time it starts",
                }),
            );
        }
        Err(error) => return row(WARN, json!({ "error": format!("{error:#}") })),
    };
    let now = match lillux::host_id_map_tools::id_map_tool_digests_at(paths) {
        Ok(now) => now,
        Err(error) => return row(WARN, json!({ "error": error })),
    };
    let compared = compare(&record, &now);
    let shown = |tool: &ToolComparison| {
        json!({
            "path": tool.path,
            "recorded_sha256": tool.recorded,
            "sha256": tool.now,
            "changed": tool.changed(),
        })
    };
    let tools: Vec<Value> = compared.iter().map(shown).collect();
    if compared.iter().any(ToolComparison::changed) {
        return row(
            WARN,
            json!({
                "message": "a host id-mapping tool differs from the digest recorded when the node last started",
                "recorded_at": record.recorded_at,
                "tools": tools,
                "note": "these tools belong to the host and are trusted as the host; nothing is refused because of a change",
                "fix": "if the change is a host package update, restart the node to record the new digests",
            }),
        );
    }
    row(
        OK,
        json!({ "recorded_at": record.recorded_at, "tools": tools }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_app::host_id_map_tool_record::write_record;

    #[test]
    fn the_row_lists_both_tools_and_marks_one_whose_bytes_changed() {
        let state = tempfile::tempdir().unwrap();
        let host = tempfile::tempdir().unwrap();
        let uid = host.path().join("newuidmap");
        let gid = host.path().join("newgidmap");
        std::fs::write(&uid, b"uid v1").unwrap();
        std::fs::write(&gid, b"gid v1").unwrap();
        let paths: [&Path; 2] = [&uid, &gid];
        assert_eq!(check_at(state.path(), &paths).status, NA);
        write_record(state.path(), &paths).unwrap();
        let unchanged = check_at(state.path(), &paths);
        assert_eq!(unchanged.status, OK);
        assert_eq!(unchanged.detail["tools"].as_array().unwrap().len(), 2);
        std::fs::write(&gid, b"gid v2").unwrap();
        let changed = check_at(state.path(), &paths);
        assert_eq!(changed.status, WARN);
        let tools = changed.detail["tools"].as_array().unwrap();
        assert_eq!(tools[0]["changed"], false);
        assert_eq!(tools[1]["changed"], true);
        assert_ne!(tools[1]["recorded_sha256"], tools[1]["sha256"]);
    }
}
