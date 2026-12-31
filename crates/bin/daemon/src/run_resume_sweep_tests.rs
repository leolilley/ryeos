//! The resume sweep keeps a parked run's wait until its successor launches.

use super::*;
use crate::uds::server::tests::{granted_runner_key, make_create_params, setup_app_state};
use ryeos_app::run_stop::{StopReason, StopWhen, StoppedStep, stop_at_step, successor_is_parked};

const ROOT: &str = "T-sweep-root";
const SUCCESSOR: &str = "T-sweep-successor";

fn parked(state: &AppState) {
    let runner = granted_runner_key(state);
    let mut root = make_create_params(ROOT, ROOT);
    root.requested_by = Some(runner.clone());
    state.threads.create_thread_for_test(&root).unwrap();
    state.threads.mark_running(ROOT).unwrap();
    stop_at_step(
        state,
        StoppedStep {
            thread_id: ROOT,
            when: StopWhen::BeforeStep,
            item_ref: Some("directive:test/directive"),
            step_capabilities: &[],
            refused_code: "capability_missing",
            message: "the launch needs the thread's item",
        },
        StopReason::OwnerGrantNarrowed,
    )
    .unwrap();
    let mut successor = make_create_params(SUCCESSOR, ROOT);
    successor.upstream_thread_id = Some(ROOT.to_owned());
    successor.requested_by = Some(runner);
    state.threads.create_thread_for_test(&successor).unwrap();
    assert!(successor_is_parked(state, ROOT, SUCCESSOR).unwrap());
}

/// The owner holds the step again, so the pass resumes the run, but no
/// launcher can take the successor (the daemon's task admission is closed).
/// The wait stays for the next pass rather than leaving the successor
/// unlaunched until a restart, and the resume is written once.
#[tokio::test(flavor = "multi_thread")]
async fn a_resume_that_cannot_launch_keeps_the_wait_for_the_next_pass() {
    let (_tmp, _owner, state) = setup_app_state();
    parked(&state);
    state
        .state_tasks
        .close_and_join(std::time::Duration::from_secs(5))
        .await;

    for _ in 0..2 {
        let report = sweep(&state).unwrap();
        assert!(report.resumed.is_empty(), "{report:?}");
        assert!(
            state
                .state_store
                .run_authority_wait(SUCCESSOR)
                .unwrap()
                .is_some()
        );
    }
    let wanted = [ryeos_state::event_types::RUN_RESUMED.to_owned()];
    let resumed = state
        .state_store
        .replay_events_of_types(ROOT, None, None, 10, 1 << 20, Some(&wanted))
        .unwrap()
        .events;
    assert_eq!(resumed.len(), 1);
}

/// A resumed run whose launch a launcher takes lets its wait go.
#[tokio::test(flavor = "multi_thread")]
async fn a_resume_whose_launch_is_taken_lets_the_wait_go() {
    let (_tmp, _owner, state) = setup_app_state();
    parked(&state);

    let report = sweep(&state).unwrap();
    assert_eq!(report.resumed, vec![SUCCESSOR.to_owned()]);
    assert!(
        state
            .state_store
            .run_authority_wait(SUCCESSOR)
            .unwrap()
            .is_none()
    );
}
