//! Doctor row `restart_skipped_threads`: the threads the last startup sweep
//! ended because they are not resumable.
//!
//! The daemon writes a report once per start from its startup sweep and
//! removes it when that sweep ended none. The thread rows stay the authority;
//! the row only names each thread and why it ended.

use std::path::Path;

use ryeos_core_tools::actions::doctor::{CheckResult, OK, WARN};
use serde_json::{Value, json};

pub(crate) const ROW: &str = "restart_skipped_threads";

fn row(status: &str, detail: Value) -> CheckResult {
    CheckResult {
        name: ROW.to_owned(),
        status: status.to_owned(),
        detail,
    }
}

fn meaning(outcome_code: &str) -> &'static str {
    match outcome_code {
        "interrupted_by_restart" => "its process was running when the daemon stopped",
        "interrupted_spawn" => {
            "its process was being started when the daemon stopped and never attached"
        }
        _ => "its outcome code is not one this row knows",
    }
}

pub(crate) fn check(app_root: &Path) -> CheckResult {
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).state();
    match ryeos_app::restart_skipped_report::read_report(&state_dir) {
        Ok(None) => row(OK, json!({})),
        Ok(Some(report)) => row(
            WARN,
            json!({
                "message": format!(
                    "{} thread(s) ended at the last restart because they are not resumable",
                    u64::try_from(report.threads.len()).unwrap_or(u64::MAX).saturating_add(report.omitted)
                ),
                "written_at": report.written_at,
                "omitted": report.omitted,
                "threads": report.threads.iter().map(|thread| json!({
                    "thread_id": thread.thread_id,
                    "outcome_code": thread.outcome_code,
                    "meaning": meaning(&thread.outcome_code),
                })).collect::<Vec<_>>(),
                "note": "each thread is finalized failed; the list is that of the last restart only",
                "fix": "start the work again if it is still wanted",
            }),
        ),
        Err(error) => row(
            WARN,
            json!({
                "error": format!("{error:#}"),
                "path": ryeos_app::restart_skipped_report::report_path(&state_dir),
            }),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_app::restart_skipped_report::{RestartSkippedThread, write_report};

    #[test]
    fn the_row_names_each_skipped_thread_with_its_code_and_is_ok_when_none() {
        let app_root = tempfile::tempdir().unwrap();
        let state_dir =
            ryeos_engine::roots::RuntimeRoot::new(app_root.path().to_path_buf()).state();
        std::fs::create_dir_all(&state_dir).unwrap();
        let clean = check(app_root.path());
        assert_eq!(clean.name, ROW);
        assert_eq!(clean.status, OK);

        write_report(
            &state_dir,
            vec![
                RestartSkippedThread {
                    thread_id: "T-ran".to_owned(),
                    outcome_code: "interrupted_by_restart".to_owned(),
                    prior_status: "running".to_owned(),
                },
                RestartSkippedThread {
                    thread_id: "T-never".to_owned(),
                    outcome_code: "interrupted_spawn".to_owned(),
                    prior_status: "created".to_owned(),
                },
            ],
        )
        .unwrap();
        let listed = check(app_root.path());
        assert_eq!(listed.status, WARN);
        assert_eq!(
            listed.detail["message"],
            "2 thread(s) ended at the last restart because they are not resumable"
        );
        assert_eq!(listed.detail["omitted"], 0);
        assert_eq!(listed.detail["threads"][0]["thread_id"], "T-ran");
        assert_eq!(
            listed.detail["threads"][0]["outcome_code"],
            "interrupted_by_restart"
        );
        assert_eq!(
            listed.detail["threads"][1]["meaning"],
            "its process was being started when the daemon stopped and never attached"
        );
    }
}
