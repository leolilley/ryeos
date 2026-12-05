//! Doctor row `external_content_bindings`: project-product content bindings
//! that can no longer be used.
//!
//! The running daemon judges them through `service:external-content/stranded`,
//! which only the local configured operator may call; this row asks it, with a
//! deadline. A stopped node, or one that does not answer, reports the row
//! `not_checked`. The row WARNs while any binding is offered for release.
//! Nothing here releases one.

use std::path::Path;
use std::time::Duration;

use ryeos_core_tools::actions::doctor::{CheckResult, NA, OK, WARN};
use serde_json::{Value, json};

pub(crate) const ROW: &str = "external_content_bindings";
const STRANDED_REF: &str = "service:external-content/stranded";
/// The daemon reads one published project generation per bound project.
const DEADLINE: Duration = Duration::from_secs(60);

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
        crate::dispatcher::execute_service(app_root, STRANDED_REF, json!({})),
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
            "note": "the running daemon did not answer the binding listing",
        }),
    )
}

fn from_answer(answer: &Value) -> CheckResult {
    let (Some(examined), Some(bindings)) =
        (answer["examined"].as_u64(), answer["bindings"].as_array())
    else {
        return unanswered("the binding listing has an unexpected shape");
    };
    let releasable = bindings
        .iter()
        .any(|binding| binding["release"].is_string());
    let detail = json!({ "examined": examined, "bindings": bindings });
    row(if releasable { WARN } else { OK }, detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_row_warns_only_when_a_release_is_offered() {
        let none = from_answer(&json!({ "examined": 2, "bindings": [] }));
        assert_eq!(none.status, OK);
        let unjudged = from_answer(&json!({
            "examined": 1,
            "bindings": [{ "class": "not_judged_no_head", "release": null }]
        }));
        assert_eq!(unjudged.status, OK);
        assert_eq!(
            unjudged.detail["bindings"][0]["class"],
            "not_judged_no_head"
        );
        let offered = from_answer(&json!({
            "examined": 1,
            "bindings": [{ "class": "other_node", "release": "ryeos external-content release x" }]
        }));
        assert_eq!(offered.status, WARN);
    }

    #[test]
    fn an_answer_of_another_shape_is_not_ok() {
        assert_eq!(from_answer(&json!({})).status, WARN);
    }
}
