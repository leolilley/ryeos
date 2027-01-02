//! The `ask` node: answered, parked and refused.

use std::sync::Arc;

use ryeos_runtime::callback_client::CallbackClient;
use ryeos_runtime::graph_result::GraphRunStatus;
use serde_json::{Value, json};

use super::Walker;
use super::tests::{MockClient, make_graph};

const GRAPH: &str = r#"
version: "1.0.0"
category: test
config:
  start: confirm
  state: {version: "2.1"}
  nodes:
    confirm:
      node_type: ask
      ask:
        prompt: "Ship ${state.version}?"
        options:
          - {id: ship, label: "Ship it"}
          - {id: hold, label: "Hold"}
      assign: {decision: "${result.option_id}", said: "${result.label}"}
      next:
        type: conditional
        branches:
          - {when: 'result.option_id == "ship"', to: shipped}
          - {to: held}
    shipped:
      node_type: return
      output: {outcome: shipped}
    held:
      node_type: return
      output: {outcome: held}
"#;

fn walker_with(replies: Vec<Value>) -> (Walker, Arc<MockClient>) {
    let mock = Arc::new(MockClient::new(Vec::new()));
    *mock.ask_replies.lock().unwrap() = replies;
    let client =
        CallbackClient::from_inner(mock.clone(), "thread-test", "/tmp/test-project", "tat-test");
    let walker = Walker::new(
        make_graph(GRAPH),
        "/tmp/test-project".to_string(),
        "thread-test".to_string(),
        client,
        None,
    );
    (walker, mock)
}

#[tokio::test]
async fn an_answered_question_carries_on_with_the_chosen_option() {
    let (walker, mock) = walker_with(vec![
        json!({"state": "answered", "ask_id": "ask-1", "option_id": "ship"}),
    ]);
    let result = walker.execute(json!({}), None).await;
    assert_eq!(
        result.status,
        GraphRunStatus::Completed,
        "{:?}",
        result.error
    );
    assert_eq!(result.result, Some(json!({"outcome": "shipped"})));
    assert_eq!(result.state["decision"], "ship");
    assert_eq!(result.state["said"], "Ship it");

    let asked = mock.asked.lock().unwrap();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["source"], "graph_step");
    assert_eq!(asked[0]["prompt"], "Ship 2.1?");
    assert_eq!(
        asked[0]["options"],
        json!([
            {"option_id": "ship", "label": "Ship it"},
            {"option_id": "hold", "label": "Hold"},
        ])
    );
    assert!(!asked[0]["call_id"].as_str().unwrap().is_empty());
}

#[tokio::test]
async fn the_other_option_takes_the_other_branch() {
    let (walker, _mock) = walker_with(vec![
        json!({"state": "answered", "ask_id": "ask-1", "option_id": "hold"}),
    ]);
    let result = walker.execute(json!({}), None).await;
    assert_eq!(result.result, Some(json!({"outcome": "held"})));
}

#[tokio::test]
async fn a_parked_question_leaves_the_node_uncommitted_and_continues_the_run() {
    let (walker, mock) = walker_with(vec![json!({"state": "parked", "ask_id": "ask-1"})]);
    let result = walker.execute(json!({}), None).await;
    assert_eq!(
        result.status,
        GraphRunStatus::Continued,
        "{:?}",
        result.error
    );
    assert_eq!(result.steps, 0);
    assert!(result.state.get("decision").is_none());
    assert_eq!(mock.asked.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_question_the_run_may_not_ask_fails_the_node_with_the_daemons_code() {
    let (walker, _mock) = walker_with(vec![json!({"__error": "input_request_not_permitted"})]);
    let result = walker.execute(json!({}), None).await;
    assert_ne!(result.status, GraphRunStatus::Completed);
    assert!(
        result
            .error
            .as_deref()
            .is_some_and(|error| error.contains("input_request_not_permitted")),
        "{:?}",
        result.error
    );
}

#[tokio::test]
async fn an_answer_that_is_not_an_option_fails_the_node() {
    let (walker, _mock) = walker_with(vec![
        json!({"state": "answered", "ask_id": "ask-1", "option_id": "maybe"}),
    ]);
    let result = walker.execute(json!({}), None).await;
    assert_ne!(result.status, GraphRunStatus::Completed);
    assert!(result.error.as_deref().is_some_and(|e| e.contains("maybe")));
}

const INPUT_GRAPH: &str = r#"
version: "1.0.0"
category: test
config:
  start: confirm
  nodes:
    confirm:
      node_type: ask
      ask:
        prompt: "Deploy build ${inputs.build}?"
        options:
          - {id: ship, label: "Ship it"}
          - {id: hold, label: "Hold"}
      assign: {decision: "${result.option_id}", ask_id: "${result.ask_id}"}
      next:
        type: unconditional
        to: done
    done:
      node_type: return
      output: {decision: "${state.decision}"}
"#;

fn input_walker(mock: &Arc<MockClient>) -> Walker {
    let client =
        CallbackClient::from_inner(mock.clone(), "thread-test", "/tmp/test-project", "tat-test");
    Walker::new(
        make_graph(INPUT_GRAPH),
        "/tmp/test-project".to_string(),
        "thread-test".to_string(),
        client,
        None,
    )
}

#[tokio::test]
async fn a_resume_whose_prompt_inputs_changed_asks_the_same_question_and_takes_the_answer() {
    let mock = Arc::new(MockClient::new(Vec::new()));
    *mock.ask_replies.lock().unwrap() = vec![
        json!({"state": "parked", "ask_id": "ask-9"}),
        json!({"state": "answered", "ask_id": "ask-9", "option_id": "ship"}),
    ];
    let first = input_walker(&mock)
        .execute(json!({"inputs": {"build": 41}}), Some("run-1".to_string()))
        .await;
    assert_eq!(first.status, GraphRunStatus::Continued, "{:?}", first.error);
    // The resumed run renders its prompt from inputs that changed since.
    let second = input_walker(&mock)
        .execute(json!({"inputs": {"build": 42}}), Some("run-1".to_string()))
        .await;
    assert_eq!(
        second.status,
        GraphRunStatus::Completed,
        "{:?}",
        second.error
    );
    assert_eq!(second.result, Some(json!({"decision": "ship"})));
    assert_eq!(second.state["ask_id"], "ask-9");

    let asked = mock.asked.lock().unwrap();
    assert_eq!(asked.len(), 2, "one call per run, no second question");
    assert_eq!(asked[0]["prompt"], "Deploy build 41?");
    assert_eq!(asked[1]["prompt"], "Deploy build 42?");
    assert_eq!(
        asked[0]["call_id"], asked[1]["call_id"],
        "the same node occurrence is the same ask however its prompt renders"
    );
}
