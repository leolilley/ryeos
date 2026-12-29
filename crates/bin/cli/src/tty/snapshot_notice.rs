//! The "snapshot still being written" notice of a command result.
//!
//! A run that ended while the daemon was still writing its project snapshot
//! carries a typed `snapshot_in_progress` marker (in the result, its inner
//! result, or its error). That is not a failure of the snapshot: the write
//! goes on, and the marker names the command that reads the outcome.

use serde_json::Value;

const MARKER: &str = "snapshot_in_progress";

/// The marker's `how_to_read` text, wherever the daemon put it in `result`.
fn marker_text(result: &Value) -> Option<String> {
    let places = [
        result.get(MARKER),
        result.get("error").and_then(|error| error.get(MARKER)),
        result.get("result").and_then(|inner| inner.get(MARKER)),
    ];
    places.into_iter().flatten().find_map(|marker| {
        let how = marker.get("how_to_read").and_then(Value::as_str)?;
        Some(how.to_owned())
    })
}

/// The row to show for a result that carries the marker, or none.
pub(super) fn rows(result: &Value) -> Vec<(String, String)> {
    marker_text(result)
        .map(|how| vec![("snapshot".to_owned(), format!("still being written: {how}"))])
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn marker() -> Value {
        json!({"code": "snapshot_in_progress",
               "how_to_read": "read the project head with `ryeos snapshot status`"})
    }

    #[test]
    fn a_marker_in_the_result_error_or_inner_result_names_the_command() {
        for result in [
            json!({"snapshot_in_progress": marker()}),
            json!({"error": {"snapshot_in_progress": marker()}}),
            json!({"result": {"snapshot_in_progress": marker()}}),
        ] {
            let rows = rows(&result);
            assert_eq!(rows.len(), 1, "{result}");
            assert_eq!(rows[0].0, "snapshot");
            assert!(rows[0].1.contains("`ryeos snapshot status`"), "{rows:?}");
            assert!(rows[0].1.starts_with("still being written"), "{rows:?}");
        }
    }

    #[test]
    fn a_result_without_the_marker_or_a_failure_keeps_its_own_rows() {
        assert!(rows(&json!({"outcome_code": "completed"})).is_empty());
        assert!(rows(&json!({"error": {"code": "snapshot_write_failed"}})).is_empty());
        assert!(
            rows(&json!({"snapshot_in_progress": {"code": "snapshot_in_progress"}})).is_empty()
        );
    }
}
