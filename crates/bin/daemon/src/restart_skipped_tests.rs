//! The startup sweep reports the threads it ended as not resumable for
//! `ryeos node doctor`; the periodic pass leaves that report alone.

use ryeos_app::restart_skipped_report::{RestartSkippedThread, read_report};

use super::recovery_tests::{build_test_state, thread_record};

fn plain_thread(db: &ryeos_app::state_store::StateStore, thread_id: &str) {
    db.create_thread_for_test(&thread_record(
        thread_id,
        None,
        ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
    ))
    .unwrap();
}

/// A thread that ran when the daemon stopped and one whose spawn never
/// attached, neither with a resume policy: the startup entry point ends both
/// and writes a report naming each with its code. The next start, with
/// nothing to end, removes it.
#[tokio::test]
async fn the_startup_sweep_names_each_non_resumable_thread_and_a_clean_start_removes_it() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let db = &state.state_store;
    let state_dir = state.config.runtime_root().state();
    plain_thread(db, "T-ran-at-stop");
    db.mark_thread_running("T-ran-at-stop", None).unwrap();
    plain_thread(db, "T-never-attached");

    super::reconcile::reconcile_active_threads_after_latched_stop(&state, None)
        .await
        .unwrap();

    let mut listed = read_report(&state_dir).unwrap().unwrap().threads;
    listed.sort_by(|a, b| a.thread_id.cmp(&b.thread_id));
    assert_eq!(
        listed,
        vec![
            RestartSkippedThread {
                thread_id: "T-never-attached".to_owned(),
                outcome_code: "interrupted_spawn".to_owned(),
                prior_status: "created".to_owned(),
            },
            RestartSkippedThread {
                thread_id: "T-ran-at-stop".to_owned(),
                outcome_code: "interrupted_by_restart".to_owned(),
                prior_status: "running".to_owned(),
            },
        ]
    );
    assert_eq!(
        db.get_thread_result("T-ran-at-stop")
            .unwrap()
            .unwrap()
            .outcome_code
            .as_deref(),
        Some("interrupted_by_restart")
    );

    // The next start finds nothing to end: no report.
    super::reconcile::reconcile_active_threads_after_latched_stop(&state, None)
        .await
        .unwrap();
    assert!(read_report(&state_dir).unwrap().is_none());
}

/// The periodic pass ends a non-resumable thread too, but never writes or
/// removes the report: the list of the last start is what a person reads.
#[tokio::test]
async fn the_periodic_pass_leaves_the_startup_report_alone() {
    let (_tmpdir, _state_owner, state) = build_test_state();
    let db = &state.state_store;
    let state_dir = state.config.runtime_root().state();
    let startup = vec![RestartSkippedThread {
        thread_id: "T-from-startup".to_owned(),
        outcome_code: "interrupted_by_restart".to_owned(),
        prior_status: "running".to_owned(),
    }];
    ryeos_app::restart_skipped_report::write_report(&state_dir, startup.clone()).unwrap();
    let before = read_report(&state_dir).unwrap().unwrap();

    plain_thread(db, "T-found-by-periodic-pass");
    db.mark_thread_running("T-found-by-periodic-pass", None)
        .unwrap();
    let report = super::reconcile::reconcile_live_threads(&state)
        .await
        .unwrap();

    // Control: the periodic pass did find and end a thread of its own.
    let ended = db.get_thread("T-found-by-periodic-pass").unwrap().unwrap();
    assert_eq!(ended.status, "failed", "{report:?}");
    assert_eq!(read_report(&state_dir).unwrap().unwrap(), before);
    assert_eq!(before.threads, startup);
}
