//! Turn metrics written at terminal settle, on an injected clock.
use super::*;

const ROOT: &str = "T-metrics";

fn settle(store: &StateStore, status: ThreadStatus) {
    store
        .finalize_thread(
            ROOT,
            &FinalizeThreadRecord {
                status: status.as_str().to_string(),
                outcome_code: Some(status.as_str().to_string()),
                result_json: None,
                error_json: None,
                artifacts: Vec::new(),
                final_cost: None,
                managed_envelope: None,
                result_project_snapshot_hash: None,
                result_workspace_output_capture_hash: None,
            },
        )
        .expect("settle");
}

fn snapshot(store: &StateStore) -> ThreadSnapshot {
    let inner = store.lock().expect("lock state store");
    authoritative_snapshot_for_transition(&inner, ROOT, ROOT).expect("snapshot")
}

fn seconds(stamp: &str) -> i64 {
    ryeos_state::objects::parse_canonical_timestamp(stamp).expect("canonical stamp")
}

fn events(types: &[(&str, usize)]) -> Vec<NewEventRecord> {
    types
        .iter()
        .flat_map(|(event_type, count)| {
            (0..*count).map(move |index| NewEventRecord {
                event_type: (*event_type).to_string(),
                storage_class: "indexed".to_string(),
                payload: json!({"index": index}),
            })
        })
        .collect()
}

fn approval_event(event_type: &str, approval_id: &str) -> NewEventRecord {
    NewEventRecord {
        event_type: event_type.to_string(),
        storage_class: "indexed".to_string(),
        payload: json!({"approval_id": approval_id}),
    }
}

/// A created thread, and the instant `after` whole seconds past its birth.
fn born(store: &StateStore) -> (i64, impl Fn(u64) -> String) {
    store
        .create_thread_for_test(&thread_record(ROOT, ROOT))
        .expect("thread");
    let created = seconds(&snapshot(store).created_at);
    (created, move |after: u64| {
        lillux::time::iso8601_from_unix_secs(created as u64 + after)
    })
}

#[test]
fn elapsed_is_exact_on_an_injected_clock_and_nothing_pauses_without_an_approval() {
    let store = test_store();
    let (_, at) = born(&store);
    store
        .append_events(
            ROOT,
            ROOT,
            &events(&[
                ("tool_call_start", 2),
                ("tool_call_result", 2),
                ("graph_step_started", 1),
                ("cognition_in", 3),
                ("cognition_out", 3),
                ("cognition_compaction", 2),
            ]),
        )
        .expect("events");
    store.pin_settle_clock_for_test(&at(10));
    settle(&store, ThreadStatus::Completed);

    let settled = snapshot(&store);
    assert_eq!(settled.finished_at.as_deref(), Some(at(10).as_str()));
    let metrics = settled.turn_metrics.expect("turn metrics");
    // Tolerance 0: whole seconds, from created_at because no start was recorded.
    assert_eq!(metrics.elapsed_ms, 10_000);
    assert_eq!(metrics.paused_ms, 0);
    assert!(!metrics.pause_open_at_settle);
    // Two tool calls and one graph step; model turns and results are not steps.
    assert_eq!(metrics.steps, 3);
    assert_eq!(metrics.compactions, 2);
    assert_eq!(metrics.checks, None);
    assert_eq!(metrics.checks_reason.as_deref(), Some("check_not_recorded"));
    assert_eq!(metrics.context_left_out, None);
    assert_eq!(
        metrics.context_left_out_reason.as_deref(),
        Some("context_budget_not_reported")
    );
}

#[test]
fn a_thread_without_a_cost_still_has_metrics_and_the_read_shows_them() {
    let store = test_store();
    let (_, at) = born(&store);
    store.pin_settle_clock_for_test(&at(4));
    settle(&store, ThreadStatus::Failed);

    let settled = snapshot(&store);
    assert!(settled.budget.is_none(), "no ThreadUsage was recorded");
    let metrics = settled.turn_metrics.clone().expect("turn metrics");
    assert_eq!(metrics.elapsed_ms, 4_000);
    let detail = store.get_thread(ROOT).expect("read").expect("thread");
    assert_eq!(detail.turn_metrics, Some(metrics));
    let wire = serde_json::to_value(&detail).expect("serialize");
    assert_eq!(wire["turn_metrics"]["elapsed_ms"], 4_000);
    assert!(wire["turn_metrics"]["checks"].is_null());
}

#[test]
fn an_unsettled_thread_has_no_metrics_to_read() {
    let store = test_store();
    let _ = born(&store);
    assert!(snapshot(&store).turn_metrics.is_none());
    let detail = store.get_thread(ROOT).expect("read").expect("thread");
    assert!(detail.turn_metrics.is_none());
    let wire = serde_json::to_value(&detail).expect("serialize");
    assert!(wire.get("turn_metrics").is_none());
}

#[test]
fn an_approval_still_open_at_settle_counts_to_finished_at() {
    let store = test_store();
    let (created, at) = born(&store);
    store
        .append_events(
            ROOT,
            ROOT,
            &[approval_event("hosted_session.approval_requested", "a1")],
        )
        .expect("request");
    let requested = {
        let inner = store.lock().expect("lock state store");
        let stamps = ryeos_state::queries::thread_event_stamps(
            inner.state_db.projection(),
            ROOT,
            ROOT,
            crate::turn_metrics::PAUSE_EVENT_TYPES,
        )
        .expect("stamps");
        assert_eq!(stamps.len(), 1);
        assert_eq!(stamps[0].approval_id.as_deref(), Some("a1"));
        seconds(&stamps[0].ts)
    };
    store.pin_settle_clock_for_test(&at(30));
    settle(&store, ThreadStatus::Completed);

    let metrics = snapshot(&store).turn_metrics.expect("turn metrics");
    assert!(metrics.pause_open_at_settle);
    assert_eq!(metrics.elapsed_ms, 30_000);
    assert_eq!(metrics.paused_ms, (created + 30 - requested) as u64 * 1_000);
    assert!(metrics.paused_ms > 0);
}

#[test]
fn delivery_unknown_does_not_end_a_pause_but_a_decision_does() {
    let store = test_store();
    let (created, at) = born(&store);
    store
        .append_events(
            ROOT,
            ROOT,
            &[
                approval_event("hosted_session.approval_requested", "open"),
                approval_event("hosted_session.approval_requested", "decided"),
                approval_event("hosted_approval.decision_reserved", "decided"),
                approval_event("hosted_approval.delivery_unknown", "decided"),
                approval_event("hosted_approval.delivery_unknown", "open"),
            ],
        )
        .expect("approval facts");
    let (requested, decided) = {
        let inner = store.lock().expect("lock state store");
        let stamps = ryeos_state::queries::thread_event_stamps(
            inner.state_db.projection(),
            ROOT,
            ROOT,
            crate::turn_metrics::PAUSE_EVENT_TYPES,
        )
        .expect("stamps");
        let stamp = |event_type: &str, id: &str| {
            stamps
                .iter()
                .find(|stamp| {
                    stamp.event_type == event_type && stamp.approval_id.as_deref() == Some(id)
                })
                .map(|stamp| seconds(&stamp.ts))
                .expect("stamped")
        };
        (
            stamp("hosted_session.approval_requested", "open"),
            stamp("hosted_approval.decision_reserved", "decided"),
        )
    };
    store.pin_settle_clock_for_test(&at(20));
    settle(&store, ThreadStatus::Completed);

    let metrics = snapshot(&store).turn_metrics.expect("turn metrics");
    // `open` stays open despite its delivery_unknown, counted to the settle;
    // `decided` ended at its decision, inside the same window, so the union is
    // the open approval's wait alone.
    assert!(metrics.pause_open_at_settle);
    assert!(decided >= requested);
    assert_eq!(metrics.paused_ms, (created + 20 - requested) as u64 * 1_000);
}
