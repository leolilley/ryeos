//! The chain's status line, worded by the timeline definition. The service
//! resolves the status against the definition's vocabulary table and the
//! response carries the words, so both clients draw the same text and no
//! status word lives in client code.

use serde_json::Value;

use super::timeline::RyeosTimelineEntryVm;
use super::view_model::{RyeosTone, tone_from_name};

/// The status line a response's summary words, if it carries the words.
/// A status the table did not list draws as its raw name marked unworded. A
/// listed status draws the table's label and tone and names the item that ran;
/// with no item to name it draws the label alone in a neutral tone, so no
/// success styling stands without naming what it is for.
pub(crate) fn status_entry(response: &Value) -> Option<RyeosTimelineEntryVm> {
    let summary = response.get("summary")?;
    let label = summary
        .get("status_label")
        .and_then(Value::as_str)
        .filter(|label| !label.is_empty())?;
    let unworded = summary
        .get("unworded")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let item = summary
        .get("item_ref")
        .and_then(Value::as_str)
        .filter(|item| !item.is_empty());
    let (primary, meta, tone) = if unworded {
        (
            label.to_string(),
            Some("unworded".to_string()),
            RyeosTone::Neutral,
        )
    } else if let Some(item) = item {
        (
            format!("{label}: {item}"),
            None,
            tone_from_name(summary.get("status_tone").and_then(Value::as_str)),
        )
    } else {
        (label.to_string(), None, RyeosTone::Neutral)
    };
    Some(RyeosTimelineEntryVm::Line {
        primary,
        meta,
        tone,
        intent: None,
        secondary_intent: None,
        state: None,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::ui::timeline::timeline_text;

    fn response(summary: Value) -> Value {
        json!({"chain_root_id": "T-1", "older": 0, "items": [], "summary": summary})
    }

    #[test]
    fn a_listed_status_draws_its_words_and_names_what_ran() {
        let done = response(json!({
            "status": "completed", "status_label": "Completed", "status_tone": "good",
            "unworded": false, "item_ref": "directive:ops/scan"
        }));
        let text = timeline_text(&done);
        assert_eq!(text.lead[0].text, "Completed: directive:ops/scan");
        assert_eq!(text.lead[0].tone, RyeosTone::Good);
    }

    #[test]
    fn a_status_the_table_lacks_draws_its_raw_name_marked_unworded() {
        let odd = response(json!({
            "status": "exploded", "status_label": "exploded", "status_tone": null,
            "unworded": true, "item_ref": "directive:ops/scan"
        }));
        let text = timeline_text(&odd);
        assert!(
            text.lead[0].text.contains("exploded"),
            "{}",
            text.lead[0].text
        );
        assert!(
            text.lead[0].text.contains("unworded"),
            "{}",
            text.lead[0].text
        );
        assert_eq!(text.lead[0].tone, RyeosTone::Neutral);
    }

    #[test]
    fn a_run_with_no_item_to_name_draws_no_success_styling() {
        let nameless = response(json!({
            "status": "completed", "status_label": "Completed", "status_tone": "good",
            "unworded": false, "item_ref": ""
        }));
        let entry = status_entry(&nameless).unwrap();
        assert!(matches!(
            entry,
            RyeosTimelineEntryVm::Line { ref primary, tone: RyeosTone::Neutral, .. }
                if primary == "Completed"
        ));
    }
}
