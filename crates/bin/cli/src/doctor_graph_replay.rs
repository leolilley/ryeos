//! Doctor row `graph_replay`: recorded or sealed graph nodes that never
//! replay.
//!
//! The running daemon reads the graph runs' node receipts through
//! `service:graph/replay-report`; this row asks it, with a deadline. A node is
//! named when each of its newest N observed runs published a new durable
//! record and none replayed, which usually means a run-scoped value reaches
//! the node's action key. The row is advisory: it WARNs, never FAILs.
//!
//! What bounds the window: only runs whose node receipts are still kept are
//! seen. A run whose receipts were removed is unobserved, never a miss. A
//! stopped node, a node without the graph bundle, or one that does not answer
//! reports the row `not_checked`.

use std::path::Path;
use std::time::Duration;

use ryeos_core_tools::actions::doctor::{CheckResult, NA, OK, WARN};
use serde_json::{Value, json};

pub(crate) const ROW: &str = "graph_replay";
const REPORT_REF: &str = "service:graph/replay-report";
const DEADLINE: Duration = Duration::from_secs(30);
/// Stated on every answer, so an empty row never reads as a clean bill.
const WINDOW_NOTE: &str = "only runs whose node receipts are still kept are seen; a run whose receipts were removed is unobserved, never a miss";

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
        crate::dispatcher::execute_service(app_root, REPORT_REF, json!({})),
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
        NA,
        json!({
            "state": "not_checked",
            "error": error,
            "note": "the running daemon did not answer the replay report; the graph bundle may not be installed",
        }),
    )
}

fn from_answer(answer: &Value) -> CheckResult {
    let (Some(runs), Some(nodes)) = (
        answer["never_replayed_after_runs"].as_u64(),
        answer["nodes"].as_array(),
    ) else {
        return unanswered("the replay report has an unexpected shape");
    };
    let detail = json!({
        "never_replayed_after_runs": runs,
        "max_runs_per_graph": answer["max_runs_per_graph"],
        "max_threads_scanned": answer["max_threads_scanned"],
        "threads_scanned": answer["threads_scanned"],
        "runs_with_receipts": answer["runs_with_receipts"],
        "unreadable_threads": answer["unreadable_threads"],
        "runs_without_graph_name": answer["runs_without_graph_name"],
        "window": WINDOW_NOTE,
        "nodes": nodes.iter().map(|node| json!({
            "graph": node["graph"],
            "node": node["node"],
            "runs_observed": node["runs_observed"],
            "last_miss_thread": node["last_miss_thread"],
            "meaning": format!(
                "published a new durable record on each of its last {runs} observed runs and never replayed: its action key likely carries a run-scoped value"
            ),
        })).collect::<Vec<_>>(),
    });
    row(if nodes.is_empty() { OK } else { WARN }, detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(nodes: Value) -> Value {
        json!({
            "never_replayed_after_runs": 3,
            "max_runs_per_graph": 50,
            "max_threads_scanned": 2000,
            "threads_scanned": 12,
            "runs_with_receipts": 5,
            "unreadable_threads": 0,
            "runs_without_graph_name": 0,
            "nodes": nodes,
        })
    }

    #[test]
    fn the_row_is_ok_when_no_node_is_named_and_still_states_its_window() {
        let ok = from_answer(&answer(json!([])));
        assert_eq!(ok.status, OK);
        assert!(ok.detail["window"].as_str().unwrap().contains("unobserved"));
        assert_eq!(ok.detail["max_runs_per_graph"], 50);
    }

    #[test]
    fn a_named_node_warns_with_its_graph_node_and_meaning() {
        let warn = from_answer(&answer(json!([{
            "graph": "graph:flows/fetch",
            "node": "fetch",
            "runs_observed": 3,
            "misses": 3,
            "last_miss_thread": "T-9",
        }])));
        assert_eq!(warn.status, WARN);
        assert_eq!(warn.detail["nodes"][0]["graph"], "graph:flows/fetch");
        assert_eq!(warn.detail["nodes"][0]["node"], "fetch");
        assert!(
            warn.detail["nodes"][0]["meaning"]
                .as_str()
                .unwrap()
                .contains("run-scoped")
        );
    }

    #[test]
    fn a_stopped_node_or_an_unexpected_answer_is_not_checked() {
        assert_eq!(not_checked("stopped", None).status, NA);
        assert_eq!(from_answer(&json!({})).status, NA);
    }
}
