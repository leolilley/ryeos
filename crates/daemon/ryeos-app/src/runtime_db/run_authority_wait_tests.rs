//! The parked-run index: one wait per holding thread, moved to the successor
//! when the refused thread continues, gone when the run resumes or settles
//! and with its chain.

use super::*;

fn db() -> (
    tempfile::TempDir,
    crate::runtime_db::test_native::TestRuntime,
) {
    let tmp = tempfile::TempDir::new().unwrap();
    let db = crate::runtime_db::test_native::TestRuntime::open(&tmp.path().join("runtime.db"));
    (tmp, db)
}

fn wait(thread_id: &str) -> RunAuthorityWait {
    RunAuthorityWait {
        thread_id: thread_id.to_owned(),
        chain_root_id: "chain".to_owned(),
        stopped_thread_id: thread_id.to_owned(),
        stopped_event_chain_seq: 7,
        item_ref: Some("graph:test/three-steps".to_owned()),
        step_capabilities: vec!["ryeos.execute.tool.test/two".to_owned()],
        refused_code: "capability_missing".to_owned(),
        stopped_at_ms: 1_000,
        seen_log_seq: Some(4),
        seen_log_hash: Some("a".repeat(64)),
        successor_ready: false,
    }
}

#[test]
fn run_narrowing_a_wait_moves_to_the_successor_and_goes_when_cleared() {
    let (_tmp, db) = db();
    db.record_run_authority_wait(&wait("T-refused")).unwrap();
    assert_eq!(
        db.run_authority_wait("T-refused").unwrap(),
        Some(wait("T-refused"))
    );
    assert!(!db.run_authority_waits().unwrap()[0].successor_ready);

    // A second refusal before the thread continues keeps the first wait.
    let mut again = wait("T-refused");
    again.refused_code = "launch_grant_missing".to_owned();
    db.record_run_authority_wait(&again).unwrap();
    assert_eq!(
        db.run_authority_wait("T-refused")
            .unwrap()
            .unwrap()
            .refused_code,
        "capability_missing"
    );

    db.move_run_authority_wait("T-refused", "T-successor")
        .unwrap();
    assert_eq!(db.run_authority_wait("T-refused").unwrap(), None);
    let ready = db.run_authority_waits().unwrap();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].thread_id, "T-successor");
    assert_eq!(ready[0].stopped_thread_id, "T-refused");
    assert!(ready[0].successor_ready);
    assert!(db.move_run_authority_wait("T-refused", "T-other").is_err());

    assert!(db.clear_run_authority_wait("T-successor").unwrap());
    assert!(!db.clear_run_authority_wait("T-successor").unwrap());
    assert!(db.run_authority_waits().unwrap().is_empty());
}

#[test]
fn run_narrowing_a_wait_goes_with_its_chain_and_with_a_reset() {
    let (_tmp, db) = db();
    for thread in ["a", "b"] {
        db.record_run_authority_wait(&wait(thread)).unwrap();
    }
    assert_eq!(
        db.inspect_thread_history_discard()
            .unwrap()
            .run_authority_waits,
        2
    );
    db.fixture_delete_chain_runtime("chain", &["a".to_owned()])
        .unwrap();
    assert_eq!(db.run_authority_wait("a").unwrap(), None);
    assert!(db.run_authority_wait("b").unwrap().is_some());
}
