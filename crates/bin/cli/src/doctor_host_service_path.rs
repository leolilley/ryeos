//! Doctor row `host_service_path`: the `PATH` the node's host service was set
//! up with, as the host binding records it.
//!
//! The row lists the recorded entries and WARNs on an entry whose directory is
//! not there now (a tool may be installed later, so setup keeps it). A node
//! with no host service, or one this account cannot read, shows NA.

use std::path::{Path, PathBuf};

use ryeos_core_tools::actions::doctor::{CheckResult, NA, OK, WARN};
use serde_json::{Value, json};

pub(crate) const ROW: &str = "host_service_path";

fn row(status: &str, detail: Value) -> CheckResult {
    CheckResult {
        name: ROW.to_owned(),
        status: status.to_owned(),
        detail,
    }
}

pub(crate) fn not_checked(note: &str) -> CheckResult {
    row(NA, json!({ "state": "not_checked", "note": note }))
}

pub(crate) fn check(app_root: &Path) -> CheckResult {
    match ryeos_node::supervision::InstalledService::discover_app_root(app_root) {
        Ok(Some(service)) => check_entries(&service.binding.service_path),
        Ok(None) => not_checked("no host service is set up for this node"),
        Err(error) => not_checked(&format!("the host association cannot be read: {error:#}")),
    }
}

pub(crate) fn check_entries(entries: &[PathBuf]) -> CheckResult {
    let listed: Vec<String> = entries
        .iter()
        .map(|entry| entry.to_string_lossy().into_owned())
        .collect();
    let missing: Vec<&String> = entries
        .iter()
        .zip(&listed)
        .filter(|(entry, _)| !entry.is_dir())
        .map(|(_, text)| text)
        .collect();
    if entries.is_empty() {
        return row(
            OK,
            json!({ "service_path": listed, "note": "the service's launch carries no PATH" }),
        );
    }
    if missing.is_empty() {
        row(OK, json!({ "service_path": listed }))
    } else {
        row(
            WARN,
            json!({
                "service_path": listed,
                "missing_directories": missing,
                "note": "these directories are not present now; install the tool or set the host service up again from a shell whose PATH is current",
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_row_lists_the_recorded_path_and_flags_a_missing_directory() {
        let present = tempfile::tempdir().unwrap();
        let missing = present.path().join("later");
        let ok = check_entries(&[present.path().to_path_buf()]);
        assert_eq!(ok.status, OK);
        let warn = check_entries(&[present.path().to_path_buf(), missing.clone()]);
        assert_eq!(warn.status, WARN);
        assert_eq!(
            warn.detail["missing_directories"],
            json!([missing.to_string_lossy()])
        );
        let empty = check_entries(&[]);
        assert_eq!(empty.status, OK);
        assert_eq!(empty.detail["service_path"], json!([]));
    }
}
