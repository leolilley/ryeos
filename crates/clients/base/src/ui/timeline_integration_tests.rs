//! A candidate whose integration process completed draws as a timeline row in
//! the layout the web client mounts and as a line in the terminal's text, from
//! the shipped timeline definition.

use std::path::PathBuf;

use ryeos_timeline::{Definition, fold};
use serde_json::{Value, json};

use super::timeline::{RyeosTimelineEntryVm, timeline_layout, timeline_text};

const CANDIDATE: &str = "00000000000000000000000000000000000000000000000000000000000000c1";

fn events() -> Vec<Value> {
    let ev = |seq: i64, event_type: &str, payload: Value| {
        json!({"chain_seq": seq, "chain_root_id": "T-1", "thread_id": "T-1",
               "ts": "2026-12-17T00:00:00Z", "event_type": event_type, "payload": payload})
    };
    vec![
        ev(
            1,
            "hosted_candidate.captured",
            json!({"candidate_snapshot_hash": CANDIDATE}),
        ),
        ev(
            2,
            "hosted_candidate.integration_process_completed",
            json!({"source_candidate_snapshot_hash": CANDIDATE,
                   "terminal_status": "succeeded", "terminal_outcome_code": "integrated_clean"}),
        ),
    ]
}

fn items() -> Vec<Value> {
    let text = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/ryeos-ui/.ryeos/config/ryeos/ui/timeline/thread.yaml"),
    )
    .unwrap();
    let definition = Definition::from_yaml(&text).unwrap();
    let timeline = fold(&events(), &definition).unwrap();
    assert!(timeline.undeclared.is_empty(), "{:?}", timeline.undeclared);
    timeline
        .items
        .iter()
        .map(|item| serde_json::to_value(item).unwrap())
        .collect()
}

#[test]
fn the_web_layout_draws_the_integrated_candidate_as_one_row() {
    let layout = timeline_layout(&items(), "T-1", Vec::new());
    assert_eq!(layout.entries.len(), 1, "{:?}", layout.entries);
    match &layout.entries[0] {
        RyeosTimelineEntryVm::Pair {
            summary,
            meta,
            state,
            ..
        } => {
            assert_eq!(summary, "candidate 00000000");
            assert_eq!(meta.as_deref(), Some("integrated_clean"));
            assert_eq!(state.as_deref(), Some("integrated"));
        }
        other => panic!("expected a pair row, got {other:?}"),
    }
}

#[test]
fn the_terminal_draws_the_integrated_candidate_as_one_text_line() {
    let response = json!({"chain_root_id": "T-1", "older": 0, "items": items(),
        "summary": {"status": "running", "input_tokens": 0, "output_tokens": 0,
                    "spend_usd": 0.0, "turns": 0}});
    let text = timeline_text(&response);
    assert_eq!(text.lines.len(), 1, "{:?}", text.lines);
    let line = &text.lines[0].text;
    assert!(line.starts_with("candidate "), "{line}");
    assert!(line.contains("integrated"), "{line}");
    assert!(line.contains("integrated_clean"), "{line}");
}
