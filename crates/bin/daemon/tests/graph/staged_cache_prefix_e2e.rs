//! A graph of two followed directives on the scripted chat stub, run to
//! measure what a fresh thread per stage costs: each stage's start time from
//! the graph's launch to its first provider request, and how much of the
//! previous stage's marked prefix the next stage's first request still
//! carries.
//!
//! The stub shows the mechanism, not a real cache hit rate.
//!
//! These need the bundle bins, so run them with a bundle state that matches
//! the branch.

use crate::stub_rig;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use stub_rig::{Rig, RigOptions, TERMINAL, launch_graph_on, plant_graph, start_rig};

const MARK: &str = "cache_control";

/// A route that caches only at explicit marks.
const CACHE_MARKS: &str = "cache_marks:\n  mark: {cache_control: {type: ephemeral}}\n  text_part_template: {type: text, text: \"{text}\"}\n  max_marks: 4\n  positions: [system, newest, previous_tail]\n";

/// Stage one calls a tool and then answers, so its final request is longer
/// than the first. Stage two answers at once.
fn script() -> String {
    "steps:\n  - tool_calls:\n      - { id: call_0, name: noop_noop, arguments: {} }\n  - text: \"stage one done\"\n  - text: \"stage two done\"\n".to_string()
}

fn graph(first: &str, second: &str) -> String {
    format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.directive.probe/run
      - "ryeos.execute.tool.*"
config:
  start: stage_one
  nodes:
    stage_one:
      node_type: action
      follow: true
      action:
        item_id: "directive:probe/run"
        ref_bindings: {{ model: "directive:probe/run" }}
        params: {{ name: {first} }}
      next: {{ type: unconditional, to: stage_two }}
    stage_two:
      node_type: action
      follow: true
      action:
        item_id: "directive:probe/run"
        ref_bindings: {{ model: "directive:probe/run" }}
        params: {{ name: {second} }}
      next: {{ type: unconditional, to: done }}
    done:
      node_type: return
      output:
        outcome: "staged"
"#
    )
}

fn messages(body: &Value) -> Vec<Value> {
    body["messages"].as_array().cloned().unwrap_or_default()
}

fn without_marks(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, _)| key.as_str() != MARK)
                .map(|(key, value)| (key.clone(), without_marks(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(without_marks).collect()),
        other => other.clone(),
    }
}

/// Whether a JSON value holds the mark as an object key anywhere inside it.
fn holds_mark(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.contains_key(MARK) || map.values().any(holds_mark),
        Value::Array(items) => items.iter().any(holds_mark),
        _ => false,
    }
}

/// How many leading messages the last mark covers: the prefix the route would
/// have cached after this request.
fn marked_prefix_len(body: &Value) -> usize {
    messages(body)
        .iter()
        .rposition(holds_mark)
        .map_or(0, |index| index + 1)
}

/// How many leading messages two requests share, marks aside.
fn shared_messages(earlier: &Value, later: &Value) -> usize {
    messages(earlier)
        .iter()
        .zip(messages(later).iter())
        .take_while(|(a, b)| without_marks(a) == without_marks(b))
        .count()
}

async fn chain_threads(rig: &Rig, root: &str) -> Vec<(String, String)> {
    rig.h
        .list_threads(2000)
        .await
        .map(|listed| {
            listed
                .into_iter()
                .filter(|t| t.chain_root_id == root || t.thread_id == root)
                .map(|t| (t.thread_id, t.status))
                .collect()
        })
        .unwrap_or_default()
}

/// Wait until every thread of the chain is terminal and the count has held
/// across several polls.
async fn wait_chain_settled(rig: &Rig, root: &str) -> Vec<(String, String)> {
    let deadline = std::time::Instant::now() + Duration::from_secs(300);
    let (mut stable, mut last_count) = (0u32, 0usize);
    loop {
        let chain = chain_threads(rig, root).await;
        let terminal =
            !chain.is_empty() && chain.iter().all(|(_, s)| TERMINAL.contains(&s.as_str()));
        stable = if terminal && chain.len() == last_count {
            stable + 1
        } else {
            0
        };
        last_count = chain.len();
        if stable >= 6 || std::time::Instant::now() >= deadline {
            return chain;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Runs the two stages with the given `name` inputs and prints the
/// measurement. Returns what stage two's first request shares with stage
/// one's final request, and the size of stage two's first request.
async fn measure(label: &str, first: &str, second: &str) -> (usize, usize) {
    let rig = start_rig(
        &script(),
        RigOptions {
            provider_top_extra: CACHE_MARKS.to_string(),
            graph_vault: true,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    plant_graph(&rig, "staged", &graph(first, second)).expect("plant graph");
    let launched_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis();
    let id = launch_graph_on(&rig, "graph:staged", json!({}))
        .await
        .expect("launch graph");
    let chain = wait_chain_settled(&rig, &id).await;
    // Each followed stage leaves a node receipt with no error and a cost on
    // the graph's threads, and the graph ends as a success.
    let mut receipts: Vec<Value> = Vec::new();
    let mut succeeded = false;
    for (thread, _) in &chain {
        let record = rig
            .h
            .get_thread(thread)
            .await
            .expect("read thread")
            .expect("thread exists");
        for artifact in record["artifacts"].as_array().into_iter().flatten() {
            if artifact["artifact_type"] == "graph_node_receipt" {
                receipts.push(artifact["metadata"].clone());
            }
        }
        succeeded |= record["result"]["result"]["success"] == true
            && record["result"]["result"]["status"] == "completed";
    }
    assert!(succeeded, "no graph thread ended as a success: {chain:?}");
    for stage in ["stage_one", "stage_two"] {
        let receipt = receipts
            .iter()
            .find(|receipt| receipt["node"] == stage)
            .unwrap_or_else(|| panic!("{stage} left no receipt: {receipts:?}"));
        assert!(receipt["error"].is_null(), "{receipt}");
        assert!(
            receipt["cost"]["input_tokens"].as_u64().unwrap_or(0) > 0,
            "{receipt}"
        );
    }

    let requests = rig.stub.requests().await;
    assert_eq!(requests.len(), 3, "stage one: two requests; stage two: one");
    let (one_first, one_final, two_first) =
        (&requests[0].body, &requests[1].body, &requests[2].body);

    // Stage one's final request is longer than stage two's first, and its
    // marks sit past the opening.
    let cached = marked_prefix_len(one_final);
    let shared = shared_messages(one_final, two_first);
    assert!(messages(one_final).len() > messages(two_first).len());
    assert!(cached > shared, "{cached} {shared}");

    let start_ms = |index: usize| requests[index].received_ms.saturating_sub(launched_ms);
    println!(
        "STAGED_CACHE_MEASURE {label} stage_one_start_ms={} stage_two_start_ms={} stage_one_final_marked_prefix_messages={cached} stage_two_first_messages={} shared_messages={shared} first_differing_message_index={shared}",
        start_ms(0),
        start_ms(2),
        messages(two_first).len(),
    );
    (shared, messages(two_first).len())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_stage_with_the_same_inputs_keeps_its_whole_opening_of_the_first_stages_prefix() {
    let (shared, opening) = measure("same_inputs", "probe", "probe").await;
    assert_eq!(
        shared, opening,
        "stage two's opening is a prefix of stage one's final request"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_stage_with_other_inputs_keeps_none_of_the_first_stages_prefix() {
    let (shared, opening) = measure("other_inputs", "one", "two").await;
    assert!(opening > 0);
    assert_eq!(shared, 0, "the first message already differs");
}
