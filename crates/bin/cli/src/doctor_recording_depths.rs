//! Doctor row `recording_depths`: what the installed runtimes and workers
//! declare they record.
//!
//! The row asks the running daemon through `service:bundle/list`, which lists
//! the declarations of the bundles it lists. It is information, never a
//! guarantee: the depths are declared by installed items, not measured by the
//! node, and a run's own record is on its thread. Only the node's operator
//! receives the listing. The row WARNs only when an installed item's
//! declaration was refused (it names a protocol the item does not run under).

use std::path::Path;
use std::time::Duration;

use ryeos_core_tools::actions::doctor::{CheckResult, NA, OK, WARN};
use serde_json::{Value, json};

pub(crate) const ROW: &str = "recording_depths";
const LIST_REF: &str = "service:bundle/list";
const DEADLINE: Duration = Duration::from_secs(10);

fn row(status: &str, detail: Value) -> CheckResult {
    CheckResult {
        name: ROW.to_owned(),
        status: status.to_owned(),
        detail,
    }
}

/// The row for a node whose daemon was not asked.
pub(crate) fn not_checked(note: &str, fix: Option<&str>) -> CheckResult {
    let mut detail = json!({ "state": "not_checked", "note": note });
    if let Some(fix) = fix {
        detail["fix"] = json!(fix);
    }
    row(NA, detail)
}

/// The row for a running node, asked live.
pub(crate) async fn check(app_root: &Path) -> CheckResult {
    match tokio::time::timeout(
        DEADLINE,
        crate::dispatcher::execute_service(app_root, LIST_REF, json!({})),
    )
    .await
    {
        Ok(Ok(answer)) => from_answer(&answer),
        Ok(Err(error)) => unanswered(&format!("{error:#}")),
        Err(_) => unanswered(&format!(
            "the daemon did not answer within {} s",
            DEADLINE.as_secs()
        )),
    }
}

fn unanswered(error: &str) -> CheckResult {
    row(
        WARN,
        json!({
            "state": "not_checked",
            "error": error,
            "note": "the running daemon did not answer the bundle list call",
        }),
    )
}

fn from_answer(answer: &Value) -> CheckResult {
    let view = &answer["recording_depths"];
    if view.is_null() {
        return row(
            NA,
            json!({
                "state": "not_checked",
                "note": "the daemon's bundle list returned no recording depths: it is an older daemon, or the caller is not the node's operator (only an operator receives them)",
            }),
        );
    }
    if let Some(reason) = view.get("unavailable") {
        return row(
            WARN,
            json!({
                "state": "not_checked",
                "error": reason,
                "note": "the daemon could not list what installed items declare",
            }),
        );
    }
    let refused = view["refused"].as_array().cloned().unwrap_or_default();
    let mut detail = json!({
        "note": "declared by installed items (not measured)",
        "declared": view["declared"],
    });
    if refused.is_empty() {
        return row(OK, detail);
    }
    detail["refused"] = json!(refused);
    detail["fix"] = json!(
        "an installed item declares a recording depth for a protocol it does not run under; remove or re-sign that item with its own protocol's depth"
    );
    row(WARN, detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_depths_are_listed_as_declared_not_measured() {
        let answer = json!({ "recording_depths": {
            "note": "declared by installed items (not measured)",
            "declared": [{ "protocol": "protocol:ryeos/core/structured_session",
                           "depth": "structured", "declared_by_items": 3 }],
        }});
        let check = from_answer(&answer);
        assert_eq!(check.status, OK);
        assert_eq!(
            check.detail["note"],
            "declared by installed items (not measured)"
        );
        assert_eq!(check.detail["declared"][0]["declared_by_items"], 3);
    }

    #[test]
    fn a_refused_declaration_warns_and_is_named() {
        let answer = json!({ "recording_depths": {
            "declared": [],
            "refused": [{ "item": "worker:x/y", "code": "recording_depth_foreign_protocol",
                          "reason": "r" }],
        }});
        let check = from_answer(&answer);
        assert_eq!(check.status, WARN);
        assert_eq!(
            check.detail["refused"][0]["code"],
            "recording_depth_foreign_protocol"
        );
    }

    #[test]
    fn an_answer_without_the_field_is_not_checked_and_says_why() {
        let check = from_answer(&json!({ "bundles": [] }));
        assert_eq!(check.status, NA);
        let note = check.detail["note"].as_str().unwrap();
        assert!(
            note.contains("older daemon") && note.contains("not the node's operator"),
            "{note}"
        );
    }
}
