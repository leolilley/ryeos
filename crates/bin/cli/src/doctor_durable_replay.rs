//! Doctor row `durable_replay`: recorded or sealed graph nodes whose last N
//! observed runs each published a new effect record and never replayed, as
//! the graph runtime recorded it in each run's node receipts.
//!
//! The thread store belongs to the running daemon, so this row asks it
//! through `service:graph/replay-report` with a short deadline. A stopped
//! node, or a daemon that does not answer, reports the row `not_checked`. The
//! row is advisory: it WARNs while any node is reported and is OK otherwise;
//! it never FAILs, because a lost receipt write can leave older misses in the
//! window. `--json` lists every reported node either way.

use std::path::Path;
use std::time::Duration;

use ryeos_app::graph_replay_report::GraphReplayReport;
use ryeos_core_tools::actions::doctor::{CheckResult, NA, OK, WARN};
use serde_json::{Value, json};

pub(crate) const ROW: &str = "durable_replay";
const REPORT_REF: &str = "service:graph/replay-report";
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
    match tokio::time::timeout(DEADLINE, fetch(app_root)).await {
        Ok(Ok(report)) => from_report(&report),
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
            "note": "the running daemon did not answer the graph replay-report call",
        }),
    )
}

async fn fetch(app_root: &Path) -> anyhow::Result<GraphReplayReport> {
    let result = crate::dispatcher::execute_service(app_root, REPORT_REF, json!({})).await?;
    Ok(serde_json::from_value(result)?)
}

/// The row from one report answer.
pub(crate) fn from_report(report: &GraphReplayReport) -> CheckResult {
    let runs = report.never_replayed_after_runs;
    let nodes: Vec<Value> = report
        .rows
        .iter()
        .map(|reported| {
            json!({
                "graph": reported.graph_item_ref,
                "node": reported.node,
                "runs_observed": reported.runs_observed,
                "misses": reported.misses,
                "last_miss_thread_id": reported.last_miss_thread_id,
                "last_record_hash": reported.last_record_hash,
                "note": format!(
                    "{} node `{}`, as the runtime recorded it, published a new record on each of its last {runs} runs and never replayed: its action key likely carries a run-scoped value",
                    reported.graph_item_ref, reported.node
                ),
            })
        })
        .collect();
    let status = if nodes.is_empty() { OK } else { WARN };
    row(
        status,
        json!({
            "never_replayed_after_runs": runs,
            "truncated": report.truncated,
            "nodes": nodes,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_app::graph_replay_report::{REPORT_SCHEMA, ReplayReportRow};

    fn report(rows: Vec<ReplayReportRow>) -> GraphReplayReport {
        GraphReplayReport {
            schema: REPORT_SCHEMA.to_owned(),
            never_replayed_after_runs: 3,
            truncated: false,
            rows,
        }
    }

    #[test]
    fn doctor_durable_replay_row_is_not_checked_when_stopped() {
        let checked = not_checked("the node is not running", Some("ryeos start"));
        assert_eq!(checked.name, ROW);
        assert_eq!(checked.status, NA);
        assert_eq!(checked.detail["state"], "not_checked");
        assert_eq!(checked.detail["fix"], "ryeos start");
    }

    #[test]
    fn doctor_durable_replay_row_is_ok_when_nothing_is_reported() {
        let checked = from_report(&report(Vec::new()));
        assert_eq!(checked.status, OK, "{}", checked.detail);
        assert_eq!(checked.detail["nodes"], json!([]));
    }

    #[test]
    fn doctor_durable_replay_row_warns_naming_graph_and_node() {
        let checked = from_report(&report(vec![ReplayReportRow {
            graph_item_ref: "graph:test/recorded".to_owned(),
            node: "fetch".to_owned(),
            runs_observed: 3,
            misses: 3,
            last_miss_thread_id: "T-3".to_owned(),
            last_record_hash: Some("c".repeat(64)),
        }]));
        assert_eq!(checked.status, WARN);
        let node = &checked.detail["nodes"][0];
        assert_eq!(node["graph"], "graph:test/recorded");
        assert_eq!(node["node"], "fetch");
        let note = node["note"].as_str().unwrap();
        assert!(
            note.contains(
                "published a new record on each of its last 3 runs and never replayed: \
                 its action key likely carries a run-scoped value"
            ),
            "{note}"
        );
        assert!(note.contains("as the runtime recorded it"), "{note}");
    }

    #[test]
    fn doctor_durable_replay_row_warns_not_checked_when_unanswered() {
        let checked = unanswered("connection refused");
        assert_eq!(checked.status, WARN);
        assert_eq!(checked.detail["state"], "not_checked");
        assert_eq!(checked.detail["error"], "connection refused");
    }
}
