//! An empty-reply correction draws as one row in the layout the web client
//! mounts and as one line in the terminal's text, reading carried until the
//! run records that it stopped carrying it and answered after, from the
//! shipped timeline definition.

use std::path::PathBuf;

use ryeos_timeline::{Definition, fold};
use serde_json::{Value, json};

use super::timeline::{RyeosTimelineEntryVm, timeline_layout, timeline_text};

const KIND: &str = "empty_reply_turn_4_streak_1";

fn ev(seq: i64, event_type: &str, payload: Value) -> Value {
    json!({"chain_seq": seq, "chain_root_id": "T-1", "thread_id": "T-1",
           "ts": "2026-12-19T00:00:00Z", "event_type": event_type, "payload": payload})
}

fn events(answered: bool) -> Vec<Value> {
    let mut events = vec![ev(
        1,
        "cognition_in",
        json!({"origin": "harness", "kind": KIND,
               "parts": [{"type": "text", "text": "reply with a tool call or text"}]}),
    )];
    if answered {
        events.push(ev(
            2,
            "cognition_input_dropped",
            json!({"kind": KIND, "reason": "answered"}),
        ));
    }
    events
}

fn items(answered: bool) -> Vec<Value> {
    let text = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/ryeos-ui/.ryeos/config/ryeos/ui/timeline/thread.yaml"),
    )
    .unwrap();
    let definition = Definition::from_yaml(&text).unwrap();
    let timeline = fold(&events(answered), &definition).unwrap();
    assert!(timeline.undeclared.is_empty(), "{:?}", timeline.undeclared);
    timeline
        .items
        .iter()
        .map(|item| serde_json::to_value(item).unwrap())
        .collect()
}

fn layout_state(answered: bool) -> Option<String> {
    let layout = timeline_layout(&items(answered), "T-1", Vec::new());
    assert_eq!(layout.entries.len(), 1, "{:?}", layout.entries);
    match &layout.entries[0] {
        RyeosTimelineEntryVm::Pair { summary, state, .. } => {
            assert!(summary.contains(KIND), "{summary}");
            state.clone()
        }
        other => panic!("expected a pair row, got {other:?}"),
    }
}

fn text_line(answered: bool) -> String {
    let response = json!({"chain_root_id": "T-1", "older": 0, "items": items(answered),
        "summary": {"status": "running", "input_tokens": 0, "output_tokens": 0,
                    "spend_usd": 0.0, "turns": 0}});
    let text = timeline_text(&response);
    assert_eq!(text.lines.len(), 1, "{:?}", text.lines);
    text.lines[0].text.clone()
}

#[test]
fn the_web_layout_draws_an_open_correction_as_carried() {
    assert_eq!(layout_state(false).as_deref(), Some("carried"));
}

#[test]
fn the_web_layout_draws_a_dropped_correction_as_answered() {
    assert_eq!(layout_state(true).as_deref(), Some("answered"));
}

#[test]
fn the_terminal_draws_an_open_correction_as_carried() {
    let line = text_line(false);
    assert!(line.contains(KIND) && line.contains("carried"), "{line}");
}

#[test]
fn the_terminal_draws_a_dropped_correction_as_answered() {
    let line = text_line(true);
    assert!(line.contains(KIND) && line.contains("answered"), "{line}");
}
