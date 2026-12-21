//! A command sent to a hosted worker folds to one entry whose state follows
//! its lifecycle events, keyed by the command's sequence in the session.

use std::path::PathBuf;

use ryeos_timeline::{Definition, Item, Timeline, fold};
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

fn command(seq: i64, event_type: &str, command_sequence: u64, extra: Value) -> Value {
    command_on(seq, event_type, "T-1", command_sequence, extra)
}

fn command_on(
    seq: i64,
    event_type: &str,
    placement: &str,
    command_sequence: u64,
    extra: Value,
) -> Value {
    let mut payload = json!({
        "schema": 1,
        "placement_thread_id": placement,
        "command_sequence": command_sequence,
    });
    for (key, value) in extra.as_object().unwrap() {
        payload[key] = value.clone();
    }
    ev(seq, event_type, payload)
}

fn committed(seq: i64, command_sequence: u64) -> Value {
    command(
        seq,
        "hosted_command.committed",
        command_sequence,
        json!({"command_kind": "route", "route_id": "turn.interrupt"}),
    )
}

fn entry_state(timeline: &Timeline, id: &str) -> Option<String> {
    timeline.items.iter().find_map(|item| match item {
        Item::Entry(e) if e.id == format!("act:{id}") => e.state.clone(),
        Item::Cluster(c) => c
            .members
            .iter()
            .find(|e| e.id == format!("act:{id}"))
            .and_then(|e| e.state.clone()),
        _ => None,
    })
}

fn state_after(events: &[Value]) -> Option<String> {
    let timeline = fold(events, &definition()).unwrap();
    assert!(timeline.undeclared.is_empty(), "{:?}", timeline.undeclared);
    entry_state(&timeline, "T-1/1")
}

#[test]
fn a_command_moves_through_its_lifecycle_as_one_entry() {
    let contacting = command(2, "hosted_command.contacting", 1, json!({}));
    let settled = |ok: bool| command(3, "hosted_command.settled", 1, json!({"succeeded": ok}));
    assert_eq!(
        state_after(&[committed(1, 1)]).as_deref(),
        Some("committed")
    );
    assert_eq!(
        state_after(&[committed(1, 1), contacting.clone()]).as_deref(),
        Some("contacting")
    );
    assert_eq!(
        state_after(&[committed(1, 1), contacting.clone(), settled(true)]).as_deref(),
        Some("settled")
    );
    assert_eq!(
        state_after(&[committed(1, 1), contacting.clone(), settled(false)]).as_deref(),
        Some("failed")
    );
    let unknown = command(3, "hosted_command.outcome_unknown", 1, json!({}));
    assert_eq!(
        state_after(&[committed(1, 1), contacting, unknown]).as_deref(),
        Some("unknown")
    );
    let not_sent = command(2, "hosted_command.failed_uncontacted", 1, json!({}));
    assert_eq!(
        state_after(&[committed(1, 1), not_sent]).as_deref(),
        Some("not_sent")
    );
}

#[test]
fn two_commands_are_two_entries() {
    let events = [
        committed(1, 1),
        committed(2, 2),
        command(3, "hosted_command.settled", 2, json!({"succeeded": true})),
    ];
    let timeline = fold(&events, &definition()).unwrap();
    assert_eq!(
        entry_state(&timeline, "T-1/1").as_deref(),
        Some("committed")
    );
    assert_eq!(entry_state(&timeline, "T-1/2").as_deref(), Some("settled"));
}

/// A command sequence restarts at 1 on each placement thread, so two sessions'
/// command 1 in one chain are two entries, and one's unknown outcome never
/// becomes the other's state.
#[test]
fn two_placement_threads_command_one_are_two_entries() {
    let events = [
        command_on(
            1,
            "hosted_command.committed",
            "T-1",
            1,
            json!({"command_kind": "route"}),
        ),
        command_on(2, "hosted_command.outcome_unknown", "T-1", 1, json!({})),
        command_on(
            3,
            "hosted_command.committed",
            "T-2",
            1,
            json!({"command_kind": "route"}),
        ),
        command_on(
            4,
            "hosted_command.settled",
            "T-2",
            1,
            json!({"succeeded": true}),
        ),
    ];
    let timeline = fold(&events, &definition()).unwrap();
    assert_eq!(entry_state(&timeline, "T-1/1").as_deref(), Some("unknown"));
    assert_eq!(entry_state(&timeline, "T-2/1").as_deref(), Some("settled"));
}
