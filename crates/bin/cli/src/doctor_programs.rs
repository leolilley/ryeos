//! The isolation program rows: the system programs the node has launched under
//! isolation, each recorded at its first launch, and the ones whose bytes no
//! longer match that record.

use std::path::Path;

use ryeos_app::runtime_db::isolation_program_record::{ProgramRecordRow, read_program_records};
use ryeos_core_tools::actions::doctor::{CheckResult, OK, WARN};
use serde_json::json;

const RECORDED: &str = "isolation_programs_recorded";
const CHANGED: &str = "isolation_program_changed";
/// The most records one doctor run reads.
const RECORD_LIMIT: usize = 512;
/// A program larger than this is not re-read to compare, as at launch.
const COMPARE_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// The rows for the node at `app_root`.
pub(crate) fn isolation_program_rows(app_root: &Path) -> Vec<CheckResult> {
    let db_path =
        match ryeos_node_runtime::config::Config::load(&ryeos_node_runtime::config::ConfigSources {
            app_root: Some(app_root.to_path_buf()),
            ..Default::default()
        }) {
            Ok(config) => config.db_path,
            Err(error) => {
                return vec![CheckResult {
                    name: RECORDED.to_owned(),
                    status: WARN.to_owned(),
                    detail: json!({ "error": format!("{error:#}") }),
                }];
            }
        };
    match read_program_records(&db_path, RECORD_LIMIT) {
        Ok(records) => rows_for(&records, &|path| current_digest(Path::new(path))),
        Err(error) => vec![CheckResult {
            name: RECORDED.to_owned(),
            status: WARN.to_owned(),
            detail: json!({ "error": format!("{error:#}") }),
        }],
    }
}

fn current_digest(path: &Path) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > COMPARE_MAX_BYTES {
        return None;
    }
    std::fs::read(path)
        .ok()
        .map(|bytes| lillux::cas::sha256_hex(&bytes))
}

/// The rows for `records`, comparing each open record with the bytes
/// `digest_now` reads at its path.
pub(crate) fn rows_for(
    records: &[ProgramRecordRow],
    digest_now: &dyn Fn(&str) -> Option<String>,
) -> Vec<CheckResult> {
    let mut programs = Vec::new();
    let mut changed = Vec::new();
    for record in records {
        let first_launch =
            lillux::time::iso8601_from_unix_secs(record.recorded_at_ms.max(0) as u64 / 1000);
        let superseded = record
            .superseded_at_ms
            .map(|at| lillux::time::iso8601_from_unix_secs(at.max(0) as u64 / 1000));
        programs.push(json!({
            "path": record.path,
            "recorded_at_first_launch": first_launch,
            "digest": record.digest,
            "superseded_at": superseded,
        }));
        if record.superseded_at_ms.is_none()
            && let Some(now) = digest_now(&record.path)
            && now != record.digest
        {
            changed.push(json!({
                "path": record.path,
                "recorded_digest": record.digest,
                "digest_now": now,
                "recorded_at_first_launch": first_launch,
            }));
        }
    }
    let mut rows = vec![CheckResult {
        name: RECORDED.to_owned(),
        status: OK.to_owned(),
        detail: json!({ "recorded": programs.len(), "programs": programs }),
    }];
    if !changed.is_empty() {
        rows.push(CheckResult {
            name: CHANGED.to_owned(),
            status: WARN.to_owned(),
            detail: json!({
                "code": CHANGED,
                "changed": changed,
                "fix": "a hosted or central class refuses to launch a recorded program whose bytes changed; a local development node records the new bytes at its next launch. If the change is expected, stop the node, run `ryeos node reset policy-generation --node-profile <profile> --host-class <recorded class> --confirm` and `ryeos node reset execution-history`, then start it",
            }),
        });
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(path: &str, digest: &str, superseded: Option<i64>) -> ProgramRecordRow {
        ProgramRecordRow {
            path: path.to_owned(),
            digest: digest.to_owned(),
            recorded_at_ms: 1_700_000_000_000,
            superseded_at_ms: superseded,
        }
    }

    #[test]
    fn a_node_with_no_record_shows_none_and_nothing_changed() {
        let rows = rows_for(&[], &|_| None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, RECORDED);
        assert_eq!(rows[0].detail["recorded"], 0);
    }

    #[test]
    fn a_program_whose_bytes_match_is_listed_with_its_first_launch() {
        let rows = rows_for(&[record("/usr/bin/true", "aa", None)], &|_| {
            Some("aa".to_owned())
        });
        assert_eq!(rows.len(), 1);
        let program = &rows[0].detail["programs"][0];
        assert_eq!(program["path"], "/usr/bin/true");
        assert!(
            program["recorded_at_first_launch"]
                .as_str()
                .unwrap()
                .starts_with("2023-11-14"),
            "{program}"
        );
    }

    #[test]
    fn a_program_whose_bytes_changed_is_marked_with_both_digests() {
        let rows = rows_for(&[record("/usr/bin/true", "aa", None)], &|_| {
            Some("bb".to_owned())
        });
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].name, CHANGED);
        assert_eq!(rows[1].status, WARN);
        assert_eq!(rows[1].detail["changed"][0]["recorded_digest"], "aa");
        assert_eq!(rows[1].detail["changed"][0]["digest_now"], "bb");
    }

    #[test]
    fn a_closed_record_is_listed_and_never_compared() {
        let rows = rows_for(&[record("/usr/bin/true", "aa", Some(5))], &|_| {
            Some("bb".to_owned())
        });
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].detail["programs"][0]["superseded_at"].is_null());
    }
}
