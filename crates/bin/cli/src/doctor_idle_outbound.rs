//! Doctor row `idle_outbound`: the destinations a node with no configured
//! peers may reach at boot and while idle.
//!
//! The row prints the allowed set shipped in the installed core bundle. It
//! never runs the recorder: whether a build stayed inside the set is proved by
//! the idle-outbound test on the build's own CI run, so the row says "not
//! checked on this node" and reads no result file.

use std::path::Path;

use ryeos_core_tools::actions::doctor::{CheckResult, NA, WARN};
use serde_json::{Value, json};

pub(crate) const ROW: &str = "idle_outbound";
const SET_PATH: &str = ".ryeos/bundles/core/.ryeos/config/ryeos/core/idle-outbound-allowed.yaml";
const NOTE: &str = "the destinations a node with no configured peers may reach at boot and while idle; the idle-outbound test proves a build stays inside this set on CI, and this node has not checked it";

fn row(status: &str, detail: Value) -> CheckResult {
    CheckResult {
        name: ROW.to_owned(),
        status: status.to_owned(),
        detail,
    }
}

/// The row for a node whose installed core bundle is read from disk.
pub(crate) fn check(app_root: &Path) -> CheckResult {
    let path = app_root.join(SET_PATH);
    match std::fs::read_to_string(&path) {
        Ok(text) => from_text(&text),
        Err(error) => row(
            WARN,
            json!({
                "state": "not_checked",
                "error": format!("{}: {error}", path.display()),
                "note": "the allowed set is not readable in the installed core bundle",
            }),
        ),
    }
}

/// The row for a node that is not initialized.
pub(crate) fn not_checked(note: &str) -> CheckResult {
    row(NA, json!({ "state": "not_checked", "note": note }))
}

fn from_text(text: &str) -> CheckResult {
    let parsed: Value = match serde_yaml::from_str(text) {
        Ok(value) => value,
        Err(error) => {
            return row(
                WARN,
                json!({
                    "state": "not_checked",
                    "error": format!("the allowed set does not parse: {error}"),
                    "note": "the allowed set shipped in the installed core bundle is unreadable",
                }),
            );
        }
    };
    row(
        NA,
        json!({
            "state": "not_checked",
            "note": NOTE,
            "idle_seconds": parsed["idle_seconds"],
            "allowed": parsed["allowed"],
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SET: &str = "idle_seconds: 30\nallowed:\n  - address: \"127.0.0.0/8\"\n    port: any\n    why: \"loopback\"\n";

    #[test]
    fn the_shipped_set_is_printed_and_the_row_says_it_was_not_checked() {
        let check = from_text(SET);
        assert_eq!(check.status, NA);
        assert_eq!(check.detail["state"], "not_checked");
        assert_eq!(check.detail["allowed"][0]["address"], "127.0.0.0/8");
        assert_eq!(check.detail["idle_seconds"], 30);
    }

    #[test]
    fn an_unreadable_set_warns() {
        assert_eq!(from_text("allowed: [").status, WARN);
        assert_eq!(check(Path::new("/nonexistent-ryeos-root")).status, WARN);
    }
}
