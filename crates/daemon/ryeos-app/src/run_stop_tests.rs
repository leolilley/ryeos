//! The one stop-and-resume mechanism: a run stopped before a step its owner's
//! grant no longer holds, and resumed there once it does.

use super::*;
use crate::run_live_authority::tests::{
    EXECUTE, ITEM, STEP_TWO, grant, running_in_chain, state, with_narrowing_policy,
};

const ROOT: &str = "T-stop-root";
const SUCCESSOR: &str = "T-stop-successor";

fn events_of(state: &AppState, event_type: &str) -> Vec<serde_json::Value> {
    let wanted = [event_type.to_owned()];
    state
        .state_store
        .replay_events_of_types(ROOT, None, None, 100, 1 << 20, Some(&wanted))
        .unwrap()
        .events
        .into_iter()
        .map(|event| event.payload)
        .collect()
}

fn step_two() -> Vec<String> {
    vec![STEP_TWO.to_owned()]
}

fn stopped(state: &AppState, step_capabilities: &[String]) -> RunAuthorityWait {
    stop_at_step(
        state,
        StoppedStep {
            thread_id: ROOT,
            when: StopWhen::BeforeStep,
            item_ref: Some(ITEM),
            step_capabilities,
            refused_code: "capability_missing",
            message: "the launch needs `ryeos.execute.tool.test/step-two`",
        },
        StopReason::OwnerGrantNarrowed,
    )
    .unwrap()
    .wait
    .unwrap()
}

/// The stop writes `run_stopped` to the run's chain before the row, naming
/// the reason, what the step needed and the authority-log head seen; a second
/// refusal before the run continues keeps the first stop.
#[test]
fn stop_at_step_records_the_owner_grant_narrowed_stop_on_the_chain_first() {
    let (_root, _store, state) = state();
    let owner = grant(&state, 41, &[EXECUTE]);
    running_in_chain(&state, ROOT, ROOT, &owner);

    let wait = stopped(&state, &step_two());
    let stops = events_of(&state, ryeos_state::event_types::RUN_STOPPED);
    assert_eq!(stops.len(), 1);
    let stop = &stops[0];
    assert_eq!(stop["reason"], "owner_grant_narrowed");
    assert_eq!(stop["capability"], STEP_TWO);
    assert_eq!(stop["refused_code"], "capability_missing");
    assert!(stop.get("seen_log_seq").is_some());
    assert!(stop.get("seen_log_hash").is_some());
    assert_eq!(stop["seen_log_seq"], serde_json::json!(wait.seen_log_seq));
    assert!(stop_recorded(&state, &wait).unwrap());
    assert_eq!(
        state.state_store.run_authority_wait(ROOT).unwrap(),
        Some(wait.clone())
    );

    assert_eq!(stopped(&state, &step_two()), wait);
    assert_eq!(
        events_of(&state, ryeos_state::event_types::RUN_STOPPED).len(),
        1
    );
}

/// The sweep judges the refused step's own capability: a run whose owner can
/// still run the thread's item but not step 2 stays parked, and resumes once
/// step 2's capability returns, writing `run_resumed` and letting the row go.
#[test]
fn run_narrowing_a_run_still_missing_step_twos_capability_stays_parked() {
    let (_root, _store, state) = state();
    let owner = grant(&state, 42, &[EXECUTE]);
    running_in_chain(&state, ROOT, ROOT, &owner);
    stopped(&state, &step_two());
    running_in_chain(&state, ROOT, SUCCESSOR, &owner);
    state
        .state_store
        .move_run_authority_wait(ROOT, SUCCESSOR)
        .unwrap();
    let ready = state.state_store.run_authority_waits().unwrap();
    assert!(ready[0].successor_ready);
    assert_eq!(ready.len(), 1);

    assert!(matches!(
        resume_ready(&state, &ready[0]).unwrap(),
        ResumeOutcome::StillWaiting(_)
    ));
    assert!(
        state
            .state_store
            .run_authority_wait(SUCCESSOR)
            .unwrap()
            .is_some()
    );
    assert!(events_of(&state, ryeos_state::event_types::RUN_RESUMED).is_empty());

    grant(&state, 42, &[EXECUTE, STEP_TWO]);
    assert_eq!(
        resume_ready(&state, &ready[0]).unwrap(),
        ResumeOutcome::Resumed
    );
    // The row stays until the sweep has launched the successor: a launch
    // that fails leaves the run parked, and the retry writes no second
    // resume.
    assert!(
        state
            .state_store
            .run_authority_wait(SUCCESSOR)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        resume_ready(&state, &ready[0]).unwrap(),
        ResumeOutcome::Resumed
    );
    let resumed = events_of(&state, ryeos_state::event_types::RUN_RESUMED);
    assert_eq!(resumed.len(), 1);
    assert_eq!(
        resumed[0]["stopped_event_chain_seq"],
        ready[0].stopped_event_chain_seq
    );
    assert!(resumed[0].get("seen_log_seq").is_some());
}

/// A grant withdrawn outright, not only narrowed, also keeps the run parked,
/// and a new grant holding the step resumes it.
#[test]
fn run_narrowing_a_withdrawn_grant_keeps_the_run_parked() {
    let (_root, _store, state) = state();
    let owner = grant(&state, 43, &[EXECUTE, STEP_TWO]);
    running_in_chain(&state, ROOT, ROOT, &owner);
    stopped(&state, &step_two());
    running_in_chain(&state, ROOT, SUCCESSOR, &owner);
    state
        .state_store
        .move_run_authority_wait(ROOT, SUCCESSOR)
        .unwrap();
    let wait = state
        .state_store
        .run_authority_wait(SUCCESSOR)
        .unwrap()
        .unwrap();
    std::fs::remove_file(
        state
            .config
            .authorized_keys_dir
            .join(format!("{owner}.toml")),
    )
    .unwrap();

    assert!(matches!(
        resume_ready(&state, &wait).unwrap(),
        ResumeOutcome::StillWaiting(_)
    ));
    grant(&state, 43, &[EXECUTE, STEP_TWO]);
    assert_eq!(resume_ready(&state, &wait).unwrap(), ResumeOutcome::Resumed);
}

/// A stop recorded on the parked successor closes the fence: the owner
/// holding the step again resumes nothing and writes no `run_resumed`.
#[test]
fn a_parked_successor_that_holds_a_stop_is_never_resumed() {
    let (_root, _store, state) = state();
    let owner = grant(&state, 44, &[EXECUTE, STEP_TWO]);
    running_in_chain(&state, ROOT, ROOT, &owner);
    stopped(&state, &step_two());
    running_in_chain(&state, ROOT, SUCCESSOR, &owner);
    state
        .state_store
        .move_run_authority_wait(ROOT, SUCCESSOR)
        .unwrap();
    let wait = state
        .state_store
        .run_authority_wait(SUCCESSOR)
        .unwrap()
        .unwrap();
    state
        .state_store
        .request_thread_stop(
            SUCCESSOR,
            &crate::state_store::StopRequest::new(
                crate::runtime_db::StopIntent::Cancel,
                crate::state_store::StopRequestOrigin::Explicit,
                crate::state_store::StopRequester::Node("test".to_owned()),
            ),
        )
        .unwrap();

    assert!(matches!(
        resume_ready(&state, &wait).unwrap(),
        ResumeOutcome::StillWaiting(_)
    ));
    assert!(events_of(&state, ryeos_state::event_types::RUN_RESUMED).is_empty());
}

/// A row whose `run_stopped` its chain does not hold is reported, never
/// resumed, even when the owner holds the step.
#[test]
fn a_parked_run_without_its_stop_event_is_never_resumed() {
    let (_root, _store, state) = state();
    let owner = grant(&state, 44, &[EXECUTE, STEP_TWO]);
    running_in_chain(&state, ROOT, ROOT, &owner);
    let unrecorded = RunAuthorityWait {
        thread_id: ROOT.to_owned(),
        chain_root_id: ROOT.to_owned(),
        stopped_thread_id: ROOT.to_owned(),
        stopped_event_chain_seq: 9_999,
        item_ref: Some(ITEM.to_owned()),
        step_capabilities: step_two(),
        refused_code: "capability_missing".to_owned(),
        stopped_at_ms: 1,
        seen_log_seq: None,
        seen_log_hash: None,
        successor_ready: true,
    };
    state
        .state_store
        .record_run_authority_wait(&unrecorded)
        .unwrap();

    assert_eq!(
        resume_ready(&state, &unrecorded).unwrap(),
        ResumeOutcome::StopRecordMissing
    );
    assert!(
        state
            .state_store
            .run_authority_wait(ROOT)
            .unwrap()
            .is_some()
    );
    assert!(events_of(&state, ryeos_state::event_types::RUN_RESUMED).is_empty());
}

/// A refused thread that settles without ever asking to continue lets its
/// wait go with the settle, so nothing is left for the sweep to resume.
#[test]
fn a_stopped_thread_that_settles_without_continuing_lets_its_wait_go() {
    let (_root, _store, state) = state();
    let owner = grant(&state, 46, &[EXECUTE]);
    running_in_chain(&state, ROOT, ROOT, &owner);
    stopped(&state, &step_two());

    state
        .state_store
        .finalize_thread(
            ROOT,
            &crate::state_store::FinalizeThreadRecord {
                status: "failed".to_owned(),
                outcome_code: Some("run_waiting_on_capability".to_owned()),
                result_json: None,
                error_json: Some(serde_json::json!({"reason": "refused"})),
                artifacts: Vec::new(),
                final_cost: None,
                managed_envelope: None,
                result_project_snapshot_hash: None,
                result_workspace_output_capture_hash: None,
            },
        )
        .unwrap();
    assert!(
        state
            .state_store
            .run_authority_wait(ROOT)
            .unwrap()
            .is_none()
    );
}

/// The sweep's retry: a wait left on a thread that settled is let go, and
/// one left on a thread still running is kept.
#[test]
fn the_sweep_lets_a_settled_threads_wait_go_and_keeps_a_running_ones() {
    let (_root, _store, state) = state();
    let owner = grant(&state, 47, &[EXECUTE]);
    running_in_chain(&state, ROOT, ROOT, &owner);
    let wait = stopped(&state, &step_two());
    assert_eq!(settle_unready(&state, &wait).unwrap(), SettledWait::Kept);
    assert!(
        state
            .state_store
            .run_authority_wait(ROOT)
            .unwrap()
            .is_some()
    );

    let mut orphan = wait.clone();
    orphan.thread_id = "T-stop-gone".to_owned();
    state
        .state_store
        .record_run_authority_wait(&orphan)
        .unwrap();
    assert_eq!(
        settle_unready(&state, &orphan).unwrap(),
        SettledWait::Cleared
    );
    assert!(
        state
            .state_store
            .run_authority_wait("T-stop-gone")
            .unwrap()
            .is_none()
    );
}

/// A continuation of a stopped thread finds its successor parked, and the
/// wait moves to it; a successor of an unstopped thread is not parked.
#[test]
fn a_stopped_threads_successor_is_parked_and_takes_the_wait() {
    let (_root, _store, state) = state();
    let owner = grant(&state, 48, &[EXECUTE]);
    running_in_chain(&state, ROOT, ROOT, &owner);
    assert!(!successor_is_parked(&state, ROOT, SUCCESSOR).unwrap());
    stopped(&state, &step_two());
    assert!(successor_is_parked(&state, ROOT, SUCCESSOR).unwrap());
    assert!(
        state
            .state_store
            .run_authority_wait(ROOT)
            .unwrap()
            .is_none()
    );
    let moved = state
        .state_store
        .run_authority_wait(SUCCESSOR)
        .unwrap()
        .unwrap();
    assert!(moved.successor_ready);
    assert_eq!(moved.stopped_thread_id, ROOT);
    assert!(successor_is_parked(&state, ROOT, SUCCESSOR).unwrap());
}

/// Under `at_once`, one pass judges every running thread, not only one key's:
/// each owner whose grant no longer admits its run is stopped at once (a
/// `run_stopped` "now", written once, with no parked-run row), and an owner
/// who still holds it is left running. Under `next_step` nothing is stopped
/// here; such a run stops at its next step instead.
#[test]
fn at_once_stops_every_running_owner_a_change_narrowed_and_no_other() {
    use ryeos_node_runtime::node_policy::sections::authority_change::RunOnGrantNarrowing;
    let (_root, _store, mut state) = state();
    let narrowed_a = grant(&state, 51, &[EXECUTE]);
    let narrowed_b = grant(&state, 52, &[EXECUTE]);
    let holds = grant(&state, 53, &[EXECUTE]);
    for (thread_id, owner) in [
        ("T-now-a", &narrowed_a),
        ("T-now-b", &narrowed_b),
        ("T-now-held", &holds),
    ] {
        running_in_chain(&state, thread_id, thread_id, owner);
        state
            .state_store
            .mark_thread_running(thread_id, None)
            .unwrap();
    }
    // One change takes the item from two owners at once.
    grant(&state, 51, &[STEP_TWO]);
    grant(&state, 52, &[STEP_TWO]);

    with_narrowing_policy(&mut state, RunOnGrantNarrowing::NextStep);
    assert!(runs_to_stop_at_once(&state).unwrap().is_empty());

    with_narrowing_policy(&mut state, RunOnGrantNarrowing::AtOnce);
    let mut stopped = runs_to_stop_at_once(&state)
        .unwrap()
        .into_iter()
        .map(|stop| stop.thread_id)
        .collect::<Vec<_>>();
    stopped.sort();
    assert_eq!(stopped, ["T-now-a", "T-now-b"]);
    // A pass again (the cancel not yet settled) writes no second stop.
    assert_eq!(runs_to_stop_at_once(&state).unwrap().len(), 2);
    for thread_id in ["T-now-a", "T-now-b"] {
        let wanted = [ryeos_state::event_types::RUN_STOPPED.to_owned()];
        let stops = state
            .state_store
            .replay_events_of_types(thread_id, None, None, 10, 1 << 20, Some(&wanted))
            .unwrap()
            .events;
        assert_eq!(stops.len(), 1, "{thread_id}");
        assert_eq!(stops[0].payload["when"], "now");
        assert_eq!(stops[0].payload["reason"], "owner_grant_narrowed");
        assert!(stops[0].payload.get("seen_log_seq").is_some());
        assert!(
            state
                .state_store
                .run_authority_wait(thread_id)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn only_a_grant_narrowing_lets_a_parked_runs_continuation_wait() {
    for code in [
        "capability_missing",
        "scope_outside",
        "launch_grant_missing",
        "grant_revoked",
    ] {
        assert!(
            continuation_waits_on_grant(code),
            "{code} narrows the grant"
        );
    }
    for code in [
        "caller_capability_not_covered",
        "ref_binding_unauthorized",
        "resume_project_not_admitted",
        "authority_unavailable",
        "launch_principal_unrecognised",
        "run_waiting_on_capability",
    ] {
        assert!(
            !continuation_waits_on_grant(code),
            "{code} is no grant narrowing: the continuation fails"
        );
    }
}
