//! A chain member whose admission failed after its birth committed is a
//! created, never-launched row; the executor settles it failed through this
//! conditional transition, and only while it is still exactly that.

use super::dispatch_child_lineage_tests::{admit_member, running_parent};
use super::{FinalizeCreatedUnattachedOutcome, ThreadFinalizeParams};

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
