//! Collect decided over a live state store: the link, the thread row and the
//! recorded result are read from the daemon's own records, not supplied.

use super::tests::{collect_grant, session_thread};
use super::*;
use ryeos_app::state_store::FinalizeThreadRecord;

fn live_store() -> (tempfile::TempDir, impl Sized, AppState) {
    let root = tempfile::tempdir().expect("tempdir");
    let (owner, state) = ryeos_app::state::test_support::build(root.path()).expect("compose");
    (root, owner, state)
}

/// A running thread asked for by `requested_by`.
fn running(state: &AppState, id: &str, chain_root: &str, requested_by: &str) {
    let mut thread = session_thread(id);
    if chain_root != id {
        // A non-root thread of a chain carries no history policy of its own.
        thread.captured_history_policy = None;
        thread.upstream_thread_id = Some(chain_root.to_owned());
    }
    thread.chain_root_id = chain_root.to_owned();
    thread.requested_by = Some(requested_by.to_owned());
    state.state_store.create_thread_for_test(&thread).unwrap();
    state.state_store.mark_thread_running(id, None).unwrap();
}

fn completed(result: Value) -> FinalizeThreadRecord {
    FinalizeThreadRecord {
        status: "completed".to_owned(),
        outcome_code: Some("ok".to_owned()),
        result_json: Some(result),
        error_json: None,
        artifacts: Vec::new(),
        final_cost: None,
        managed_envelope: None,
        result_project_snapshot_hash: None,
        result_workspace_output_capture_hash: None,
    }
}

#[test]
fn a_collected_child_is_the_stored_thread_row_and_its_recorded_result() {
    let (_root, _owner, state) = live_store();
    let grant = collect_grant(true, true);
    let owner = grant.owner_principal.clone();
    let session = grant.chain_root_id.clone();
    running(&state, &session, &session, &owner);
    running(&state, "T-live-child", "T-live-child", &owner);
    state
        .state_store
        .record_child_link(&session, "T-live-child", "dispatch")
        .unwrap();

    // Still running: the row is returned and no result is read.
    let WorkloadClientOutcome::Collected { child } =
        collect_from_records(&state, &grant, "T-live-child").unwrap()
    else {
        panic!("a running child of this session is collectable");
    };
    let stored = state.threads.get_thread("T-live-child").unwrap().unwrap();
    assert_eq!(child.thread_id, stored.thread_id);
    assert_eq!(child.status, "running");
    assert_eq!(child.kind, stored.kind);
    assert_eq!(child.item_ref, stored.item_ref);
    assert_eq!(child.created_at, stored.created_at);
    assert_eq!(child.started_at, stored.started_at);
    assert!(child.finished_at.is_none() && child.result.is_none());

    // Terminal: the recorded result is the one the store holds.
    state
        .state_store
        .finalize_thread("T-live-child", &completed(json!({"answer": 42})))
        .unwrap();
    let WorkloadClientOutcome::Collected { child } =
        collect_from_records(&state, &grant, "T-live-child").unwrap()
    else {
        panic!("a terminal child of this session is collectable");
    };
    assert_eq!(child.status, "completed");
    assert!(child.finished_at.is_some());
    let result = child.result.expect("the recorded result");
    assert_eq!(result.outcome_code.as_deref(), Some("ok"));
    assert_eq!(result.result, Some(json!({"answer": 42})));
    assert!(result.error.is_none());
}

#[test]
fn an_inline_sub_threads_detached_child_of_another_key_is_refused_like_an_unknown_one() {
    let (_root, _owner, state) = live_store();
    let grant = collect_grant(true, true);
    let owner = grant.owner_principal.clone();
    let other = format!("fp:{}", "9".repeat(64));
    let session = grant.chain_root_id.clone();
    running(&state, &session, &session, &owner);
    // An inline sub-thread of the session: it shares the session's chain, so
    // its own detached children link to a parent in this chain.
    running(&state, "T-inline-sub", &session, &owner);
    state
        .state_store
        .record_child_link(&session, "T-inline-sub", "dispatch")
        .unwrap();
    running(&state, "T-detached-own", "T-detached-own", &owner);
    running(&state, "T-detached-other", "T-detached-other", &other);
    for child in ["T-detached-own", "T-detached-other"] {
        state
            .state_store
            .record_child_link("T-inline-sub", child, "dispatch")
            .unwrap();
    }

    assert!(matches!(
        collect_from_records(&state, &grant, "T-detached-own").unwrap(),
        WorkloadClientOutcome::Collected { .. }
    ));
    let unknown =
        collect_from_records(&state, &grant, "T-00000000-0000-4000-8000-0000000000ff").unwrap();
    assert!(matches!(unknown, WorkloadClientOutcome::Failed { .. }));
    assert_eq!(
        collect_from_records(&state, &grant, "T-detached-other").unwrap(),
        unknown,
        "another key's child answers exactly as an unknown one does"
    );
}

fn sorted_keys(value: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = value
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

#[test]
fn a_terminal_collected_child_carries_exactly_the_allow_listed_keys() {
    let (_root, _owner, state) = live_store();
    let grant = collect_grant(true, true);
    let owner = grant.owner_principal.clone();
    let session = grant.chain_root_id.clone();
    running(&state, &session, &session, &owner);
    running(&state, "T-keys-child", "T-keys-child", &owner);
    state
        .state_store
        .record_child_link(&session, "T-keys-child", "dispatch")
        .unwrap();
    state
        .state_store
        .finalize_thread("T-keys-child", &completed(json!({"answer": 42})))
        .unwrap();
    let WorkloadClientOutcome::Collected { child } =
        collect_from_records(&state, &grant, "T-keys-child").unwrap()
    else {
        panic!("a terminal child of this session is collectable");
    };
    let value = serde_json::to_value(&child).unwrap();
    // The thread row's keys, and once terminal the recorded result under one
    // key: no project path, authority, capsule, lineage, requester, artifact
    // or cost crosses the worker boundary.
    assert_eq!(
        sorted_keys(&value),
        [
            "created_at",
            "finished_at",
            "item_ref",
            "kind",
            "result",
            "started_at",
            "status",
            "thread_id"
        ]
    );
    assert_eq!(
        sorted_keys(&value["result"]),
        ["error", "outcome_code", "result"]
    );
}
