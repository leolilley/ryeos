//! A decline's reason reaches the folded ask as its own slots, from the shipped
//! definition.

use std::path::PathBuf;

use ryeos_timeline::{Definition, Item, fold};
use serde_json::{Value, json};

fn definition() -> Definition {
    let text = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/ryeos-ui/.ryeos/config/ryeos/ui/timeline/thread.yaml"),
    )
    .unwrap();
    Definition::from_yaml(&text).unwrap()
}

fn ev(seq: i64, event_type: &str, payload: Value) -> Value {
    json!({"chain_seq": seq, "chain_root_id": "T-1", "thread_id": "T-1",
           "ts": "2026-12-05T00:00:00Z", "event_type": event_type, "payload": payload})
}

fn folded_ask(decision: Value) -> ryeos_timeline::Entry {
    let events = [
        ev(
            1,
            "hosted_session.approval_requested",
            json!({"approval_id": "ap-1", "observation": {"operation_class": "write"}}),
        ),
        ev(2, "hosted_approval.decision_reserved", decision),
    ];
    let timeline = fold(&events, &definition()).unwrap();
    timeline
        .items
        .iter()
        .find_map(|item| match item {
            Item::Entry(e) if e.id == "ask:ap-1" => Some(e.clone()),
            _ => None,
        })
        .expect("the ask is folded")
}

#[test]
fn a_decline_with_a_reason_folds_the_reason_and_who_decided() {
    let ask = folded_ask(json!({
        "approval_id": "ap-1", "decision": "decline",
        "reason": "use the other file", "decider_is_owner": true
    }));
    assert_eq!(ask.state.as_deref(), Some("declined"));
    assert_eq!(ask.slots["reason"], "use the other file");
    assert_eq!(ask.slots["decided_by_owner"], true);
}

#[test]
fn a_decline_without_a_reason_folds_none() {
    let ask = folded_ask(json!({
        "approval_id": "ap-1", "decision": "decline", "decider_is_owner": false
    }));
    assert_eq!(ask.state.as_deref(), Some("declined"));
    assert!(ask.slots.get("reason").is_none_or(|v| v.is_null()));
}
