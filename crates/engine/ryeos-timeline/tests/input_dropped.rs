//! An empty-reply correction is one entry keyed by its recorded kind: carried
//! until the run records that it stopped carrying it, then answered.

use std::path::PathBuf;

use ryeos_timeline::{Definition, fold};
use serde_json::{Value, json};

fn definition() -> Definition {
    let text = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/ryeos-ui/.ryeos/config/ryeos/ui/timeline/thread.yaml"),
    )
    .unwrap();
    Definition::from_yaml(&text).unwrap()
}

fn event(seq: i64, event_type: &str, payload: Value) -> Value {
    json!({"chain_seq": seq, "chain_root_id": "T-1", "thread_id": "T-1",
           "ts": "2026-12-19T00:00:00Z", "event_type": event_type, "payload": payload})
}

fn correction(seq: i64, kind: &str, origin: &str) -> Value {
    event(
        seq,
        "cognition_in",
        json!({"origin": origin, "kind": kind,
               "parts": [{"type": "text", "text": "reply with a tool call or text"}]}),
    )
}

fn final_reply(seq: i64, turn: i64) -> Value {
    event(
        seq,
        "cognition_out",
        json!({"turn": turn, "finish": "stop", "parts": [{"type": "text", "text": "done"}]}),
    )
}

/// The `state` of every activity the fold drew, in order.
fn activity_states(events: &[Value]) -> Vec<String> {
    let timeline = fold(events, &definition()).unwrap();
    assert!(timeline.undeclared.is_empty(), "{:?}", timeline.undeclared);
    timeline
        .items
        .iter()
        .map(|item| serde_json::to_value(item).unwrap())
        .filter(|item| item.pointer("/entry/type").and_then(Value::as_str) == Some("activity"))
        .map(|item| {
            item.pointer("/entry/state")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned()
        })
        .collect()
}

const KIND: &str = "empty_reply_turn_4_streak_1";

#[test]
fn a_correction_with_no_record_of_being_dropped_is_carried() {
    // A refusal final answers nothing, so the runtime writes no drop record.
    let events = [correction(1, KIND, "harness"), final_reply(2, 5)];
    assert_eq!(activity_states(&events), ["carried"]);
}

#[test]
fn a_correction_the_run_recorded_as_dropped_is_answered() {
    let events = [
        correction(1, KIND, "harness"),
        final_reply(2, 5),
        event(
            3,
            "cognition_input_dropped",
            json!({"kind": KIND, "reason": "answered"}),
        ),
    ];
    assert_eq!(activity_states(&events), ["answered"]);
}

#[test]
fn a_drop_of_one_correction_leaves_another_carried() {
    let other = "empty_reply_turn_6_streak_1";
    let events = [
        correction(1, KIND, "harness"),
        correction(2, other, "harness"),
        event(
            3,
            "cognition_input_dropped",
            json!({"kind": KIND, "reason": "answered"}),
        ),
    ];
    let mut states = activity_states(&events);
    states.sort();
    assert_eq!(states, ["answered", "carried"]);
}

#[test]
fn another_harness_input_is_not_drawn_as_a_correction() {
    let events = [correction(1, "wrap_up_turn_limit", "harness")];
    assert!(activity_states(&events).is_empty());
}

#[test]
fn only_a_harness_input_is_a_correction() {
    let events = [correction(1, KIND, "input")];
    assert!(activity_states(&events).is_empty());
}
