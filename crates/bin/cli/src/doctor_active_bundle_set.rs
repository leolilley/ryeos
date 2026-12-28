//! Doctor row `active_bundle_set`: the bundle set the node last applied.
//!
//! The row names the set's selection hash, or says none was applied. A record
//! that cannot be read is the row's own failure and names the error: a read
//! error is never an answer about content. It reads the same record, through
//! the same function, as the node's capability report.

use std::path::Path;

use ryeos_core_tools::actions::doctor::{CheckResult, FAIL, OK};
use serde_json::json;

pub(crate) const ROW: &str = "active_bundle_set";

pub(crate) fn check(app_root: &Path) -> CheckResult {
    row_for(ryeos_node::capability_report::read_active_bundle_set(
        app_root,
    ))
}

fn row_for(
    read: anyhow::Result<Option<ryeos_node::capability_report::ActiveBundleSet>>,
) -> CheckResult {
    let (status, detail) = match read {
        Ok(Some(set)) => (OK, json!({ "selection_hash": set.selection_hash })),
        Ok(None) => (
            OK,
            json!({ "selection_hash": null, "note": "none applied" }),
        ),
        Err(error) => (
            FAIL,
            json!({
                "error": format!("{error:#}"),
                "fix": "the active bundle-selection record could not be read; run ryeos node doctor again after the node's own recovery, or see the error",
            }),
        ),
    };
    CheckResult {
        name: ROW.to_owned(),
        status: status.to_owned(),
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_node::capability_report::ActiveBundleSet;

    #[test]
    fn a_hash_names_it() {
        let row = row_for(Ok(Some(ActiveBundleSet {
            selection_hash: "a".repeat(64),
        })));
        assert_eq!(row.status, OK);
        assert_eq!(row.detail["selection_hash"], "a".repeat(64));
    }

    #[test]
    fn none_applied_is_ok_and_says_so() {
        let row = row_for(Ok(None));
        assert_eq!(row.status, OK);
        assert_eq!(row.detail["note"], "none applied");
    }

    #[test]
    fn an_unreadable_record_fails_and_names_the_error_never_none_applied() {
        let row = row_for(Err(anyhow::anyhow!("unsafe active bundle-selection file")));
        assert_eq!(row.status, FAIL);
        assert!(row.detail["error"].as_str().unwrap().contains("unsafe"));
        assert!(row.detail.get("note").is_none());
    }

    #[test]
    fn the_row_reads_the_record_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(check(dir.path()).detail["note"], "none applied");
        let path = ryeos_app::bundle_set_transaction::active_selection_path(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"not json").unwrap();
        assert_eq!(check(dir.path()).status, FAIL);
    }
}
