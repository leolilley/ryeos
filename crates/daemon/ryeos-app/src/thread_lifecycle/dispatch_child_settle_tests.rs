//! A chain member whose admission failed after its birth committed is a
//! created, never-launched row; the executor settles it failed through this
//! conditional transition, and only while it is still exactly that.

use super::dispatch_child_lineage_tests::{admit_member, running_parent, thread_record};
use super::{FinalizeCreatedUnattachedOutcome, ThreadFinalizeParams};
use crate::state_store::{ChildAdmission, ChildBirth, ChildLineageAppendOutcome};

fn link_failure(thread_id: &str) -> ThreadFinalizeParams {
    ThreadFinalizeParams {
        thread_id: thread_id.to_string(),
        status: "failed".to_string(),
        outcome_code: Some("child_link_failed".to_string()),
        result: None,
        error: Some(serde_json::json!({"code": "child_link_failed"})),
        metadata: None,
        artifacts: Vec::new(),
        final_cost: None,
        summary_json: None,
    }
}

#[test]
fn a_born_member_is_settled_failed_once_and_a_second_settle_changes_nothing() {
    let root = tempfile::tempdir().expect("tempdir");
    let (_owner, state) = crate::state::test_support::build(root.path()).expect("compose");
    running_parent(&state, "T-parent");
    admit_member(&state, "T-parent", "T-member");

    let params = link_failure("T-member");
    let first = state
        .threads
        .finalize_created_unattached_if_current(&params)
        .expect("settle");
    match first {
        FinalizeCreatedUnattachedOutcome::Finalized(thread) => {
            assert_eq!(thread.status, "failed");
        }
        other => panic!("a never-launched member settles failed, got {other:?}"),
    }
    let second = state
        .threads
        .finalize_created_unattached_if_current(&params)
        .expect("settle again");
    assert!(matches!(
        second,
        FinalizeCreatedUnattachedOutcome::AlreadyTerminal(_)
    ));
}

/// A hook's own dispatch: a root child of the parent, linked, no event.
fn admit_hook(state: &crate::state::AppState, parent: &str, child: &str) -> ChildAdmission {
    let record = thread_record(child);
    state
        .state_store
        .admit_link_only_child(
            parent,
            parent,
            child,
            ChildBirth {
                thread: &record,
                initial_events: Vec::new(),
                launch_metadata: None,
            },
            "dispatch",
            false,
        )
        .expect("admission runs")
}

fn spawned_event_count(state: &crate::state::AppState, parent: &str) -> usize {
    state
        .state_store
        .replay_events(parent, Some(parent), None, 64, 1024 * 1024)
        .expect("replay parent events")
        .events
        .into_iter()
        .filter(|event| event.event_type == "child_thread_spawned")
        .count()
}

#[test]
fn a_hook_child_is_born_and_linked_with_no_lineage_event() {
    let root = tempfile::tempdir().expect("tempdir");
    let (_owner, state) = crate::state::test_support::build(root.path()).expect("compose");
    running_parent(&state, "T-parent");

    match admit_hook(&state, "T-parent", "T-hook") {
        ChildAdmission::Admitted {
            lineage, persisted, ..
        } => {
            assert_eq!(lineage, ChildLineageAppendOutcome::NotAuthored);
            assert!(persisted.is_empty(), "no event is authored");
        }
        other => panic!("a running parent admits a hook child, got {other:?}"),
    }
    assert!(state.state_store.get_thread("T-hook").unwrap().is_some());
    assert_eq!(
        state
            .state_store
            .child_link_relation("T-hook")
            .unwrap()
            .as_deref(),
        Some("dispatch")
    );
    assert_eq!(spawned_event_count(&state, "T-parent"), 0);
}

#[test]
fn a_hook_child_under_a_settled_or_stopped_or_absent_parent_leaves_nothing() {
    let root = tempfile::tempdir().expect("tempdir");
    let (_owner, state) = crate::state::test_support::build(root.path()).expect("compose");
    assert!(matches!(
        admit_hook(&state, "T-gone", "T-hook-a"),
        ChildAdmission::ParentSettled
    ));
    running_parent(&state, "T-stopped");
    state
        .state_store
        .request_thread_stop(
            "T-stopped",
            &crate::state_store::StopRequest::new(
                crate::runtime_db::StopIntent::Cancel,
                crate::state_store::StopRequestOrigin::Explicit,
                crate::state_store::StopRequester::Node("test".to_owned()),
            ),
        )
        .expect("request stop");
    assert!(matches!(
        admit_hook(&state, "T-stopped", "T-hook-b"),
        ChildAdmission::ParentSettled
    ));
    for child in ["T-hook-a", "T-hook-b"] {
        assert!(state.state_store.get_thread(child).unwrap().is_none());
        assert_eq!(state.state_store.child_link_relation(child).unwrap(), None);
    }
}

#[test]
fn a_child_of_a_parent_with_no_retained_action_intent_is_refused_and_leaves_nothing() {
    let root = tempfile::tempdir().expect("tempdir");
    let (_owner, state) = crate::state::test_support::build(root.path()).expect("compose");
    running_parent(&state, "T-parent");
    let params = super::ThreadCreateParams {
        run_owner: None,
        thread_id: "T-orphan".to_string(),
        chain_root_id: "T-parent".to_string(),
        kind: "tool".to_string(),
        item_ref: "tool:test/orphan".to_string(),
        executor_ref: "native:test".to_string(),
        launch_mode: "wait".to_string(),
        current_site_id: "site:test".to_string(),
        origin_site_id: "site:test".to_string(),
        upstream_thread_id: Some("T-parent".to_string()),
        requested_by: None,
        project_root: None,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        base_project_snapshot_hash: None,
        usage_subject: None,
        usage_subject_asserted_by: None,
        captured_history_policy: None,
    };

    let refused = state.threads.admit_dispatch_chain_child(&params, false);

    assert!(
        refused.is_err(),
        "a child with no intent has no event author"
    );
    assert!(state.state_store.get_thread("T-orphan").unwrap().is_none());
    assert_eq!(
        state.state_store.child_link_relation("T-orphan").unwrap(),
        None
    );
    assert_eq!(spawned_event_count(&state, "T-parent"), 0);
}
