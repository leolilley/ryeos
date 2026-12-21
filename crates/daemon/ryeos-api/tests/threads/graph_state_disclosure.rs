//! A graph thread's owner reads its recorded state: the `threads/graph-state`
//! item names the state in the `principal` tier, so a non-operator caller
//! (who sees no free text) still receives it, and a state at the shipped
//! bound fits the non-operator result size.

use std::path::{Path, PathBuf};

use ryeos_node_runtime::disclosure::{DisclosureClass, ServiceDisclosure, shape_result};
use serde_json::{Value, json};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn yaml(relative: &str) -> Value {
    serde_yaml::from_str(&std::fs::read_to_string(repo().join(relative)).unwrap()).unwrap()
}

fn shipped_bound() -> u64 {
    yaml("bundles/graph/.ryeos/runtimes/graph-runtime.yaml")
        .pointer("/launch_contract/preparation/config/walker_limits/step_state_max_bytes")
        .and_then(Value::as_u64)
        .expect("the graph runtime item ships the step state bound")
}

fn disclosure() -> ServiceDisclosure {
    let item = yaml("bundles/core/.ryeos/services/threads/graph-state.yaml");
    ServiceDisclosure::parse(item.get("disclosure").expect("disclosure block")).unwrap()
}

/// An answer whose state is as large as the shipped bound allows.
fn answer_at_the_bound() -> Value {
    let overhead = serde_json::to_vec(&json!({"filler": ""})).unwrap().len() as u64;
    let state = json!({"filler": "x".repeat((shipped_bound() - overhead) as usize)});
    assert_eq!(
        serde_json::to_vec(&state).unwrap().len() as u64,
        shipped_bound()
    );
    json!({
        "thread_id": "T-1",
        "graph_run_id": "G-1",
        "step": 3,
        "next_node": "n",
        "retry_attempt": 0,
        "state": state,
    })
}

#[test]
fn a_non_operator_owner_receives_the_recorded_state() {
    let disclosure = disclosure();
    let answer = answer_at_the_bound();
    let shaped = shape_result(
        DisclosureClass::Principal,
        Some(&disclosure),
        answer.clone(),
        disclosure.bounds(),
    )
    .expect("a state at the shipped bound fits the non-operator result size");
    assert_eq!(shaped["state"], answer["state"]);
    assert_eq!(shaped["step"], 3);
}

#[test]
fn an_omitted_state_shows_its_size_to_a_non_operator_owner() {
    let disclosure = disclosure();
    let answer = json!({"thread_id": "T-1", "step": 3, "state_omitted": {"bytes": 99999}});
    let shaped = shape_result(
        DisclosureClass::Principal,
        Some(&disclosure),
        answer,
        disclosure.bounds(),
    )
    .unwrap();
    assert_eq!(shaped["state_omitted"]["bytes"], 99999);
}

#[test]
fn a_caller_with_no_key_receives_nothing() {
    let disclosure = disclosure();
    let shaped = shape_result(
        DisclosureClass::Public,
        Some(&disclosure),
        answer_at_the_bound(),
        disclosure.bounds(),
    );
    assert!(
        matches!(shaped, Ok(Value::Null) | Err(_)),
        "the public tier names no leaf: {shaped:?}"
    );
}
