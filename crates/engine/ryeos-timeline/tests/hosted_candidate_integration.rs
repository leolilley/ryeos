//! The integration process of a hosted candidate folds to a timeline row on
//! the candidate's own entry, so a person sees it ran and how it ended.

use std::path::PathBuf;

use ryeos_timeline::{Definition, Item, fold};
use serde_json::{Value, json};

const CANDIDATE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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

#[test]
fn the_integration_process_completing_draws_a_row_on_the_candidates_entry() {
    let events = [
        ev(
            1,
            "hosted_candidate.captured",
            json!({"candidate_snapshot_hash": CANDIDATE}),
        ),
        ev(
            2,
            "hosted_candidate.integration_process_completed",
            json!({
                "schema_version": 1,
                "source_candidate_snapshot_hash": CANDIDATE,
                "terminal_status": "completed",
                "terminal_outcome_code": "ok",
            }),
        ),
    ];
    let timeline = fold(&events, &definition()).unwrap();
    assert!(timeline.undeclared.is_empty(), "{:?}", timeline.undeclared);
    let entry = timeline
        .items
        .iter()
        .find_map(|item| match item {
            Item::Entry(e) => Some(e),
            _ => None,
        })
        .expect("the candidate has one entry");
    assert_eq!(entry.state.as_deref(), Some("integrated"));
}
