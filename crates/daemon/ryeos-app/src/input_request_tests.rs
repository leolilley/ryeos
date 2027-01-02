//! A run's request for input: raised and parked, refused when nobody may
//! answer, answered once, and never resumed over a stop.

use super::*;
use crate::run_live_authority::tests::{EXECUTE, grant, running_in_chain, state};
use crate::run_stop::{ResumeOutcome, resume_ready};
use crate::state_store::{StopRequest, StopRequestOrigin, StopRequester};

const ROOT: &str = "T-ask-root";
const SUCCESSOR: &str = "T-ask-successor";

fn options() -> Vec<InputOption> {
    vec![
        InputOption {
            option_id: "yes".to_owned(),
            label: "Go ahead".to_owned(),
        },
        InputOption {
            option_id: "no".to_owned(),
            label: "Leave it".to_owned(),
        },
    ]
}

fn request() -> InputRequest {
    InputRequest {
        thread_id: ROOT.to_owned(),
        ask_id: "ask-1".to_owned(),
        prompt: "Shall I delete the scratch branch?".to_owned(),
        options: options(),
        source: InputSource::Directive,
        call_id: None,
    }
}

/// A thread of its own chain acting for `owner`, running.
fn run_for(state: &AppState, owner: &str) {
    running_in_chain(state, ROOT, ROOT, owner);
    state
        .state_store
        .claim_thread_launch(ROOT, "claim-ask", "daemon:test")
        .unwrap();
    state.state_store.mark_thread_running(ROOT, None).unwrap();
}

fn events_of(state: &AppState, event_type: &str) -> Vec<Value> {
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

fn code(result: Result<impl std::fmt::Debug, InputRefusal>) -> &'static str {
    match result {
        Err(InputRefusal::Refused { code, .. }) => code,
        other => panic!("expected a typed refusal, got {other:?}"),
    }
}

type Asking = (
    tempfile::TempDir,
    crate::state_store::test_native::TestStateStore,
    AppState,
    Raised,
);

/// A run whose owner may answer, asking.
fn asking() -> Asking {
    let (root, store, state) = state();
    let owner = grant(&state, 61, &[EXECUTE, ANSWER_CAPABILITY]);
    run_for(&state, &owner);
    let raised = raise(&state, &request()).unwrap();
    (root, store, state, raised)
}

fn answer_for<'a>(raised: &'a Raised, option_id: &'a str) -> Answer<'a> {
    Answer {
        thread_id: ROOT,
        ask_id: &raised.ask_id,
        request_digest: &raised.request_digest,
        option_set_digest: &raised.option_set_digest,
        option_id,
        answered_by: "fp:answerer",
    }
}

/// The successor the parked row moves to once the run continues.
fn parked_on_successor(state: &AppState) -> RunAuthorityWait {
    let owner = grant(state, 61, &[EXECUTE, ANSWER_CAPABILITY]);
    running_in_chain(state, ROOT, SUCCESSOR, &owner);
    state
        .state_store
        .move_run_authority_wait(ROOT, SUCCESSOR)
        .unwrap();
    state
        .state_store
        .run_authority_wait(SUCCESSOR)
        .unwrap()
        .unwrap()
}

#[test]
fn a_raised_request_is_recorded_and_parks_the_run_awaiting_input() {
    let (_root, _store, state, raised) = asking();
    let requested = events_of(&state, ryeos_state::event_types::THREAD_INPUT_REQUESTED);
    assert_eq!(requested.len(), 1);
    assert_eq!(requested[0]["ask_id"], "ask-1");
    assert_eq!(requested[0]["source"], "directive");
    assert_eq!(requested[0]["options"].as_array().unwrap().len(), 2);
    assert_eq!(
        requested[0]["request_digest"],
        raised.request_digest.as_str()
    );
    let stopped = events_of(&state, ryeos_state::event_types::RUN_STOPPED);
    assert_eq!(stopped.len(), 1);
    assert_eq!(stopped[0]["reason"], "awaiting_input");
    assert_eq!(stopped[0]["ask_id"], "ask-1");
    let wait = state.state_store.run_authority_wait(ROOT).unwrap().unwrap();
    assert_eq!(wait.refused_code, AWAITING_INPUT_CODE);
    assert_eq!(wait.stopped_event_chain_seq, raised.stopped_event_chain_seq);
}

#[test]
fn a_retried_raise_is_recognised_and_writes_nothing_more() {
    let (_root, _store, state, first) = asking();
    let second = raise(&state, &request()).unwrap();
    assert_eq!(second, first);
    assert_eq!(
        events_of(&state, ryeos_state::event_types::THREAD_INPUT_REQUESTED).len(),
        1
    );
    assert_eq!(
        events_of(&state, ryeos_state::event_types::RUN_STOPPED).len(),
        1
    );
    let mut other = request();
    other.prompt = "A different question?".to_owned();
    assert_eq!(code(raise(&state, &other)), REQUEST_INVALID);
}

#[test]
fn a_request_nobody_may_answer_is_refused_typed_and_the_run_does_not_park() {
    let (_root, _store, state) = state();
    let owner = grant(&state, 62, &[EXECUTE]);
    run_for(&state, &owner);
    assert_eq!(code(raise(&state, &request())), REQUEST_UNANSWERABLE);
    assert!(events_of(&state, ryeos_state::event_types::THREAD_INPUT_REQUESTED).is_empty());
    assert!(events_of(&state, ryeos_state::event_types::RUN_STOPPED).is_empty());
    assert!(
        state
            .state_store
            .run_authority_wait(ROOT)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_request_outside_the_node_bounds_is_refused() {
    let (_root, _store, state) = state();
    let owner = grant(&state, 63, &[EXECUTE, ANSWER_CAPABILITY]);
    run_for(&state, &owner);
    let mut too_long = request();
    too_long.prompt = "x".repeat(5000);
    assert_eq!(code(raise(&state, &too_long)), REQUEST_INVALID);
    let mut none = request();
    none.options.clear();
    assert_eq!(code(raise(&state, &none)), REQUEST_INVALID);
    let mut many = request();
    many.options = (0..17)
        .map(|index| InputOption {
            option_id: format!("o{index}"),
            label: "x".to_owned(),
        })
        .collect();
    assert_eq!(code(raise(&state, &many)), REQUEST_INVALID);
    let mut repeated = request();
    repeated.options[1].option_id = "yes".to_owned();
    assert_eq!(code(raise(&state, &repeated)), REQUEST_INVALID);
    let mut blank = request();
    blank.ask_id = String::new();
    assert_eq!(code(raise(&state, &blank)), REQUEST_INVALID);
    assert!(events_of(&state, ryeos_state::event_types::THREAD_INPUT_REQUESTED).is_empty());
}

#[test]
fn a_parked_run_waits_for_its_answer_and_an_answer_resumes_it_once() {
    let (_root, _store, state, raised) = asking();
    let wait = parked_on_successor(&state);
    assert!(matches!(
        resume_ready(&state, &wait).unwrap(),
        ResumeOutcome::StillWaiting(_)
    ));
    assert!(events_of(&state, ryeos_state::event_types::RUN_RESUMED).is_empty());

    assert_eq!(
        answer(&state, &answer_for(&raised, "yes")).unwrap(),
        Answered::Resumed
    );
    let resumed = events_of(&state, ryeos_state::event_types::RUN_RESUMED);
    assert_eq!(resumed.len(), 1);
    assert_eq!(resumed[0]["cause"]["kind"], "input_answered");
    assert_eq!(resumed[0]["cause"]["option_id"], "yes");
    assert_eq!(resumed[0]["cause"]["answered_by"], "fp:answerer");
    assert_eq!(resume_ready(&state, &wait).unwrap(), ResumeOutcome::Resumed);

    // The same answer again is a replay; another option is refused.
    assert_eq!(
        answer(&state, &answer_for(&raised, "yes")).unwrap(),
        Answered::Replay
    );
    assert_eq!(
        code(answer(&state, &answer_for(&raised, "no"))),
        ASK_ALREADY_ANSWERED
    );
    assert_eq!(
        events_of(&state, ryeos_state::event_types::RUN_RESUMED).len(),
        1
    );
}

#[test]
fn an_answer_given_before_the_wait_moves_still_resumes_the_successor() {
    let (_root, _store, state, raised) = asking();
    assert_eq!(
        answer(&state, &answer_for(&raised, "yes")).unwrap(),
        Answered::Resumed
    );
    let wait = parked_on_successor(&state);
    assert_eq!(resume_ready(&state, &wait).unwrap(), ResumeOutcome::Resumed);
    assert_eq!(
        answer(&state, &answer_for(&raised, "yes")).unwrap(),
        Answered::Replay
    );
    assert_eq!(
        events_of(&state, ryeos_state::event_types::RUN_RESUMED).len(),
        1
    );
}

#[test]
fn a_resume_pushed_past_one_page_of_other_resumes_is_still_found() {
    let (_root, _store, state, raised) = asking();
    let wait = parked_on_successor(&state);
    let mut other = wait.clone();
    other.stopped_thread_id = "T-other-stop".to_owned();
    for _ in 0..205 {
        crate::run_stop::write_resumed(&state, &other, None).unwrap();
    }
    assert!(matches!(
        resume_ready(&state, &wait).unwrap(),
        ResumeOutcome::StillWaiting(_)
    ));
    answer(&state, &answer_for(&raised, "yes")).unwrap();
    for _ in 0..205 {
        crate::run_stop::write_resumed(&state, &other, None).unwrap();
    }
    assert_eq!(resume_ready(&state, &wait).unwrap(), ResumeOutcome::Resumed);
    assert_eq!(
        answer(&state, &answer_for(&raised, "yes")).unwrap(),
        Answered::Replay
    );
}

#[test]
fn a_parked_question_is_listed_for_its_owner_until_it_is_answered() {
    let (_root, _store, state, raised) = asking();
    let principal = state.state_store.thread_owner(ROOT, ROOT).unwrap().unwrap();
    let stranger: ryeos_state::principal_id::PrincipalId =
        format!("pid:v1:{}", "8".repeat(64)).parse().unwrap();
    let stops = events_of(&state, ryeos_state::event_types::RUN_STOPPED);
    assert_eq!(
        stops[0]["request_event_chain_seq"],
        json!(raised.requested_event_chain_seq)
    );
    // Until the wait moves to the successor the run has no parked head.
    parked_on_successor(&state);
    let listed = state
        .state_store
        .pending_input_attention(&principal, None, 10)
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].ask_id, raised.ask_id);
    assert_eq!(listed[0].thread_id, SUCCESSOR);
    assert_eq!(listed[0].stopped_thread_id, ROOT);
    assert_eq!(listed[0].prompt, "Shall I delete the scratch branch?");
    assert_eq!(listed[0].options.as_array().unwrap().len(), 2);
    assert_eq!(listed[0].request_digest, raised.request_digest);
    assert!(
        state
            .state_store
            .pending_input_attention(&stranger, None, 10)
            .unwrap()
            .is_empty()
    );
    answer(&state, &answer_for(&raised, "yes")).unwrap();
    assert!(
        state
            .state_store
            .pending_input_attention(&principal, None, 10)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_stale_digest_an_unknown_option_and_an_unknown_ask_are_refused() {
    let (_root, _store, state, raised) = asking();
    let mut stale = answer_for(&raised, "yes");
    let other_digest = "0".repeat(64);
    stale.option_set_digest = &other_digest;
    assert_eq!(code(answer(&state, &stale)), ASK_STALE);
    assert_eq!(
        code(answer(&state, &answer_for(&raised, "maybe"))),
        ASK_OPTION_UNKNOWN
    );
    let mut unknown = answer_for(&raised, "yes");
    unknown.ask_id = "ask-9";
    assert_eq!(code(answer(&state, &unknown)), ASK_UNKNOWN);
    assert!(events_of(&state, ryeos_state::event_types::RUN_RESUMED).is_empty());
}

fn cancel() -> StopRequest {
    StopRequest::new(
        crate::runtime_db::StopIntent::Cancel,
        StopRequestOrigin::Explicit,
        StopRequester::Node("test".to_owned()),
    )
}

#[test]
fn a_stop_before_the_answer_refuses_the_answer() {
    let (_root, _store, state, raised) = asking();
    parked_on_successor(&state);
    state
        .state_store
        .request_thread_stop(SUCCESSOR, &cancel())
        .unwrap();
    assert_eq!(
        code(answer(&state, &answer_for(&raised, "yes"))),
        THREAD_STOPPED
    );
    assert!(events_of(&state, ryeos_state::event_types::RUN_RESUMED).is_empty());
}

#[test]
fn a_stop_after_the_answer_keeps_the_sweep_from_resuming_the_run() {
    let (_root, _store, state, raised) = asking();
    let wait = parked_on_successor(&state);
    answer(&state, &answer_for(&raised, "yes")).unwrap();
    state
        .state_store
        .request_thread_stop(SUCCESSOR, &cancel())
        .unwrap();
    assert!(matches!(
        resume_ready(&state, &wait).unwrap(),
        ResumeOutcome::StillWaiting(_)
    ));
}

#[test]
fn two_answers_arriving_together_record_exactly_one() {
    let (_root, _store, state, raised) = asking();
    parked_on_successor(&state);
    let results: Vec<Result<Answered, InputRefusal>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|index| {
                let state = &state;
                let raised = &raised;
                scope.spawn(move || {
                    let option = if index % 2 == 0 { "yes" } else { "no" };
                    answer(state, &answer_for(raised, option))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    let resumed = results
        .iter()
        .filter(|result| matches!(result, Ok(Answered::Resumed)))
        .count();
    assert_eq!(resumed, 1, "{results:?}");
    let recorded = events_of(&state, ryeos_state::event_types::RUN_RESUMED);
    assert_eq!(recorded.len(), 1);
    // Every other answer is a replay of the winner's option or refused as
    // another answer to an answered ask.
    let winner = recorded[0]["cause"]["option_id"].as_str().unwrap();
    for (index, result) in results.iter().enumerate() {
        let option = if index % 2 == 0 { "yes" } else { "no" };
        match result {
            Ok(Answered::Resumed) => assert_eq!(option, winner),
            Ok(Answered::Replay) => assert_eq!(option, winner),
            Err(InputRefusal::Refused { code, .. }) => {
                assert_eq!(*code, ASK_ALREADY_ANSWERED);
                assert_ne!(option, winner);
            }
            other => panic!("unexpected answer {other:?}"),
        }
    }
}
