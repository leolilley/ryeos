//! A directive's `ask_user` call: refused without the tool capability, parked
//! once, and given its answer back, not asked again, after the resume.

use super::*;
use crate::input_request::{ANSWER_CAPABILITY, Answer, answer};
use crate::run_live_authority::tests::{EXECUTE, grant, running_item_in_chain, state};
use crate::run_stop::{ResumeOutcome, resume_ready};

const ROOT: &str = "T-cb-root";
const SUCCESSOR: &str = "T-cb-successor";

fn holding() -> Vec<String> {
    vec![ASK_USER_CAPABILITY.to_owned()]
}

fn params() -> Value {
    json!({
        "call_id": "op-7",
        "prompt": "Shall I delete the scratch branch?",
        "options": [
            {"option_id": "yes", "label": "Go ahead"},
            {"option_id": "no", "label": "Leave it"},
        ],
    })
}

const DIRECTIVE: &str = "directive:test/asks";
const GRAPH: &str = "graph:test/asks";
const RUN_DIRECTIVE: &str = "ryeos.execute.directive.test/asks";
const RUN_GRAPH: &str = "ryeos.execute.graph.test/asks";

fn run_for(state: &AppState, owner: &str) {
    run_of(state, owner, DIRECTIVE);
}

fn run_of(state: &AppState, owner: &str, item: &str) {
    running_item_in_chain(state, ROOT, ROOT, owner, item);
    state
        .state_store
        .claim_thread_launch(ROOT, "claim-cb", "daemon:test")
        .unwrap();
    state.state_store.mark_thread_running(ROOT, None).unwrap();
}

fn events_of(state: &AppState, event_type: &str) -> usize {
    let wanted = [event_type.to_owned()];
    state
        .state_store
        .replay_events_of_types(ROOT, None, None, 100, 1 << 20, Some(&wanted))
        .unwrap()
        .events
        .len()
}

#[test]
fn a_run_without_the_ask_capability_is_refused_and_nothing_is_written() {
    let (_root, _store, state) = state();
    let owner = grant(
        &state,
        71,
        &[EXECUTE, RUN_DIRECTIVE, RUN_GRAPH, ANSWER_CAPABILITY],
    );
    run_for(&state, &owner);
    let refused = ask(
        &state,
        ROOT,
        &["ryeos.execute.tool.other".to_owned()],
        &params(),
    );
    assert!(matches!(
        refused,
        Err(InputRefusal::Refused {
            code: ASK_NOT_PERMITTED,
            ..
        })
    ));
    assert_eq!(
        events_of(&state, ryeos_state::event_types::THREAD_INPUT_REQUESTED),
        0
    );
    assert_eq!(events_of(&state, ryeos_state::event_types::RUN_STOPPED), 0);
    assert!(state.state_store.run_authority_waits().unwrap().is_empty());
}

#[test]
fn a_call_parks_the_run_and_the_resumed_call_gets_the_answer_not_a_new_ask() {
    parks_is_answered_and_is_not_asked_again(DIRECTIVE);
}

#[test]
fn a_graph_step_whose_prompt_inputs_changed_gets_the_recorded_answer_by_its_id() {
    parks_is_answered_and_is_not_asked_again(GRAPH);
}

fn parks_is_answered_and_is_not_asked_again(item: &str) {
    let (_root, _store, state) = state();
    let owner = grant(
        &state,
        71,
        &[EXECUTE, RUN_DIRECTIVE, RUN_GRAPH, ANSWER_CAPABILITY],
    );
    run_of(&state, &owner, item);
    let parked = ask(&state, ROOT, &holding(), &params()).unwrap();
    assert_eq!(parked["state"], "parked");
    let ask_id = parked["ask_id"].as_str().unwrap().to_owned();
    assert_eq!(ask_id, ask_id_for(ROOT, "op-7"));
    // The same call retried before any answer is the same ask.
    let again = ask(&state, ROOT, &holding(), &params()).unwrap();
    assert_eq!(again["ask_id"], ask_id.as_str());
    assert_eq!(
        events_of(&state, ryeos_state::event_types::THREAD_INPUT_REQUESTED),
        1
    );

    // The run continues as a successor on the same chain, and a person answers.
    running_item_in_chain(&state, ROOT, SUCCESSOR, &owner, item);
    state
        .state_store
        .move_run_authority_wait(ROOT, SUCCESSOR)
        .unwrap();
    let requested = state
        .state_store
        .replay_events_of_types(
            ROOT,
            Some(ROOT),
            None,
            10,
            1 << 20,
            Some(&[ryeos_state::event_types::THREAD_INPUT_REQUESTED.to_owned()]),
        )
        .unwrap()
        .events
        .remove(0)
        .payload;
    answer(
        &state,
        &Answer {
            thread_id: ROOT,
            ask_id: &ask_id,
            request_digest: requested["request_digest"].as_str().unwrap(),
            option_set_digest: requested["option_set_digest"].as_str().unwrap(),
            option_id: "no",
            answered_by: "fp:answerer",
        },
    )
    .unwrap();
    let wait = state
        .state_store
        .run_authority_wait(SUCCESSOR)
        .unwrap()
        .unwrap();
    assert_eq!(resume_ready(&state, &wait).unwrap(), ResumeOutcome::Resumed);

    // The successor re-drives the same call: the answer comes back, and
    // nothing is asked again.
    // Its prompt may render differently now; the recorded answer comes back
    // before anything is raised.
    let mut reworded = params();
    reworded["prompt"] = json!("A different prompt than the one that was asked");
    let resumed = ask(&state, SUCCESSOR, &holding(), &reworded).unwrap();
    assert_eq!(resumed["state"], "answered");
    assert_eq!(resumed["option_id"], "no");
    assert_eq!(
        events_of(&state, ryeos_state::event_types::THREAD_INPUT_REQUESTED),
        1
    );
}

#[test]
fn a_graph_step_asks_with_its_own_source_and_only_a_bound_source_is_accepted() {
    let (_root, _store, state) = state();
    let owner = grant(
        &state,
        71,
        &[EXECUTE, RUN_DIRECTIVE, RUN_GRAPH, ANSWER_CAPABILITY],
    );
    run_of(&state, &owner, GRAPH);
    let mut graph = params();
    graph["source"] = json!("graph_step");
    let parked = ask(&state, ROOT, &holding(), &graph).unwrap();
    assert_eq!(parked["state"], "parked");
    let requested = state
        .state_store
        .replay_events_of_types(
            ROOT,
            None,
            None,
            10,
            1 << 20,
            Some(&[ryeos_state::event_types::THREAD_INPUT_REQUESTED.to_owned()]),
        )
        .unwrap()
        .events
        .remove(0)
        .payload;
    assert_eq!(requested["source"], "graph_step");
    // The same question retried is the same ask; other words under the same
    // ask are refused, never written as a second question.
    let again = ask(&state, ROOT, &holding(), &graph).unwrap();
    assert_eq!(again["ask_id"], parked["ask_id"]);
    graph["prompt"] = json!("Reworded before any answer");
    assert!(matches!(
        ask(&state, ROOT, &holding(), &graph),
        Err(InputRefusal::Refused { .. })
    ));
    assert_eq!(
        events_of(&state, ryeos_state::event_types::THREAD_INPUT_REQUESTED),
        1
    );
    graph["source"] = json!("worker");
    assert!(matches!(
        ask(&state, ROOT, &holding(), &graph),
        Err(InputRefusal::Refused { .. })
    ));
}

#[test]
fn a_question_is_labelled_by_the_runs_own_item_not_by_the_request() {
    let (_root, _store, state) = state();
    let owner = grant(
        &state,
        71,
        &[EXECUTE, RUN_DIRECTIVE, RUN_GRAPH, ANSWER_CAPABILITY],
    );
    run_for(&state, &owner);
    let mut claims_graph = params();
    claims_graph["source"] = json!("graph_step");
    assert!(matches!(
        ask(&state, ROOT, &holding(), &claims_graph),
        Err(InputRefusal::Refused { .. })
    ));
    assert_eq!(
        events_of(&state, ryeos_state::event_types::THREAD_INPUT_REQUESTED),
        0
    );
    // Saying nothing takes the run's own label.
    ask(&state, ROOT, &holding(), &params()).unwrap();
    let requested = state
        .state_store
        .replay_events_of_types(
            ROOT,
            None,
            None,
            10,
            1 << 20,
            Some(&[ryeos_state::event_types::THREAD_INPUT_REQUESTED.to_owned()]),
        )
        .unwrap()
        .events
        .remove(0)
        .payload;
    assert_eq!(requested["source"], "directive");
}

#[test]
fn a_run_that_is_neither_a_directive_nor_a_graph_does_not_ask() {
    let (_root, _store, state) = state();
    let owner = grant(
        &state,
        71,
        &[EXECUTE, RUN_DIRECTIVE, RUN_GRAPH, ANSWER_CAPABILITY],
    );
    run_of(&state, &owner, "tool:test/running-job");
    assert!(matches!(
        ask(&state, ROOT, &holding(), &params()),
        Err(InputRefusal::Refused { .. })
    ));
    assert_eq!(
        events_of(&state, ryeos_state::event_types::THREAD_INPUT_REQUESTED),
        0
    );
}

#[test]
fn the_ask_id_is_the_chains_and_the_calls_not_the_threads() {
    assert_eq!(ask_id_for("chain-a", "op-1"), ask_id_for("chain-a", "op-1"));
    assert_ne!(ask_id_for("chain-a", "op-1"), ask_id_for("chain-b", "op-1"));
    assert_ne!(ask_id_for("chain-a", "op-1"), ask_id_for("chain-a", "op-2"));
}

#[test]
fn a_malformed_request_is_refused_typed() {
    let (_root, _store, state) = state();
    let refused = ask(&state, ROOT, &holding(), &json!({"call_id": "x"}));
    assert!(matches!(
        refused,
        Err(InputRefusal::Refused {
            code: crate::input_request::REQUEST_INVALID,
            ..
        })
    ));
}
