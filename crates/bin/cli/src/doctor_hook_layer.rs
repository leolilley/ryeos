//! The `hook_layer_renamed` doctor row: a node that still holds its own hooks
//! at the node hook layer's earlier item path refuses every launch, so the
//! row reports the file and the rename before the first launch fails.

use std::path::Path;

use ryeos_core_tools::actions::doctor::{CheckResult, FAIL, OK};
use serde_json::json;

const ROW: &str = ryeos_engine::hooks::HOOK_LAYER_RENAMED;

/// The row for the node at `app_root`.
pub(crate) fn hook_layer_renamed(app_root: &Path) -> CheckResult {
    let file = ryeos_engine::hooks::renamed_node_hooks_file(app_root);
    let (status, detail) = match std::fs::symlink_metadata(&file) {
        Ok(_) => (
            FAIL,
            json!({
                "code": ROW,
                "file": file.display().to_string(),
                "fix": ryeos_engine::hooks::hook_layer_renamed_cure(
                Some(app_root),
                file.with_file_name("node.yaml").exists(),
            ),
            }),
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            (OK, json!({ "file": "absent" }))
        }
        Err(error) => (
            FAIL,
            json!({ "file": file.display().to_string(), "error": error.to_string() }),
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

    #[test]
    fn a_node_without_the_earlier_file_passes() {
        let app = tempfile::tempdir().unwrap();
        let row = hook_layer_renamed(app.path());
        assert_eq!(row.status, OK);
    }

    #[test]
    fn a_node_holding_its_hooks_at_the_earlier_path_fails_naming_the_rename() {
        let app = tempfile::tempdir().unwrap();
        let file = ryeos_engine::hooks::renamed_node_hooks_file(app.path());
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "category: ryeos-runtime/hooks\n").unwrap();
        let row = hook_layer_renamed(app.path());
        assert_eq!(row.status, FAIL);
        assert_eq!(row.detail["code"], "hook_layer_renamed");
        let fix = row.detail["fix"].as_str().unwrap();
        assert!(fix.contains("hooks/node.yaml"), "{fix}");
        assert!(fix.contains("`node:`"), "{fix}");
        assert!(
            fix.contains(ryeos_engine::hooks::NODE_HOOKS_SIGN_COMMAND),
            "{fix}"
        );
        assert!(fix.contains("rename"), "{fix}");
    }

    #[test]
    fn a_node_holding_both_files_is_told_to_merge_not_to_rename_over_its_node_hooks() {
        let app = tempfile::tempdir().unwrap();
        let file = ryeos_engine::hooks::renamed_node_hooks_file(app.path());
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "category: ryeos-runtime/hooks\n").unwrap();
        std::fs::write(
            file.with_file_name("node.yaml"),
            "category: ryeos-runtime/hooks\n",
        )
        .unwrap();
        let row = hook_layer_renamed(app.path());
        assert_eq!(row.status, FAIL);
        let fix = row.detail["fix"].as_str().unwrap();
        assert!(fix.contains("do not rename over it"), "{fix}");
        assert!(fix.contains("delete"), "{fix}");
        assert!(!fix.starts_with("rename"), "{fix}");
        assert!(
            fix.contains(ryeos_engine::hooks::NODE_HOOKS_SIGN_COMMAND),
            "{fix}"
        );
    }
}
