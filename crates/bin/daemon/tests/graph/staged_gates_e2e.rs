//! A graph of four followed directives (investigate, plan, build, verify) with
//! a gate between each two, on the scripted chat stub.
//!
//! Each stage is a followed directive, so each runs in its own thread. A gate
//! is a graph condition on a fact the daemon recorded for the stage
//! (`dispatch.reads`, projected from the stage's own tool calls), never on what
//! the model said about itself. A gate that does not hold sends the graph to a
//! return node with `fail`, so it ends failed with its own typed code and the
//! later stages never launch.
//!
//! The stub shows the mechanism, not a model's behaviour, and this is a graph
//! planted in a test project, not any application's own graph file.
//!
//! These need the bundle bins, so run them with a bundle state that matches
//! the branch.

use crate::stub_rig;

use crate::staged_cache_prefix_e2e::wait_chain_settled;

use serde_json::{Value, json};
use stub_rig::{Rig, RigOptions, chain_event_list, launch_graph_on, plant_graph, start_rig};

/// Every stage answers at once, so each stage is one provider request.
const SCRIPT: &str = "steps:\n  - text: \"investigated\"\n  - text: \"planned\"\n  - text: \"built\"\n  - text: \"verified\"\n";

/// The gate between the investigation and the plan stages: the daemon
/// reports the stage's reads as covering only declared read tools.
const COVERED: &str = r#"state.reads.covered == "declared-read-tools-only""#;
/// A gate no stage of this script can meet: it asks for one recorded read, and
/// the stages call no read tool.
const ONE_READ: &str = "length(state.reads.refs) == 1";

/// The graph with the given gate conditions in front of `plan`, `build` and
/// `verify`. The step budget is the one the staged design freezes.
fn graph(first_gate: &str, second_gate: &str, third_gate: &str) -> String {
    let stage = |name: &str, to: &str| {
        format!(
            r#"    {name}:
      node_type: action
      follow: true
      action:
        item_id: "directive:probe/run"
        ref_bindings: {{ model: "directive:probe/run" }}
        params: {{ name: {name} }}
      assign:
        reads: "${{dispatch.reads}}"
      next: {{ type: unconditional, to: {to} }}
"#
        )
    };
    let gate = |name: &str, when: &str, to: &str| {
        format!(
            r#"    {name}:
      node_type: gate
      next:
        type: conditional
        branches:
          - when: '{when}'
            to: {to}
          - to: stage_gate_failed
"#
        )
    };
    format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.directive.probe/run
      - "ryeos.execute.tool.*"
config:
  max_steps: 48
  start: investigate
  nodes:
{}{}{}{}{}{}{}    stage_gate_failed:
      node_type: return
      fail: {{code: staged_gate_failed, message: "a stage gate did not hold"}}
    done:
      node_type: return
      output:
        outcome: "staged"
"#,
        stage("investigate", "gate_investigate"),
        gate("gate_investigate", first_gate, "plan"),
        stage("plan", "gate_plan"),
        gate("gate_plan", second_gate, "build"),
        stage("build", "gate_build"),
        gate("gate_build", third_gate, "verify"),
        stage("verify", "done"),
    )
}

/// The nodes the graph's threads started, in chain order.
fn nodes_started(events: &[(String, String, Value)]) -> Vec<String> {
    let mut nodes: Vec<String> = events
        .iter()
        .filter(|(_, kind, _)| kind == "graph_step_started")
        .filter_map(|(_, _, payload)| payload["node"].as_str().map(str::to_owned))
        .collect();
    nodes.dedup();
    nodes
}

async fn run(
    first_gate: &str,
    second_gate: &str,
    third_gate: &str,
) -> (Rig, Vec<(String, String, Value)>, usize) {
    let rig = start_rig(
        SCRIPT,
        RigOptions {
            graph_vault: true,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    plant_graph(&rig, "staged", &graph(first_gate, second_gate, third_gate)).expect("plant graph");
    let id = launch_graph_on(&rig, "graph:staged", json!({}))
        .await
        .expect("launch graph");
    let chain = wait_chain_settled(&rig, &id).await;
    let events = chain_event_list(&rig.h, &id).await;
    (rig, events, chain.len())
}

#[tokio::test(flavor = "multi_thread")]
async fn four_followed_stages_with_a_gate_between_each_run_in_order_each_in_its_own_thread() {
    let (rig, events, threads) = run(COVERED, COVERED, COVERED).await;
    assert_eq!(
        nodes_started(&events),
        [
            "investigate",
            "gate_investigate",
            "plan",
            "gate_plan",
            "build",
            "gate_build",
            "verify",
            "done"
        ],
        "{events:#?}"
    );
    assert!(
        !events.iter().any(|(_, kind, _)| kind == "thread_failed"),
        "no thread failed: {events:#?}"
    );
    // One provider request per stage, and each stage is a followed directive
    // in a thread of its own beside the graph's own threads.
    assert_eq!(rig.stub.requests().await.len(), 4);
    assert!(threads >= 5, "{threads} threads in the chain");
    // The run used 8 of the 48 steps the graph allows.
    let steps = events
        .iter()
        .filter(|(_, kind, _)| kind == "graph_step_started")
        .count();
    assert!(steps <= 8, "{steps} steps");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_planted_gate_that_does_not_hold_ends_the_graph_failed_with_its_code_and_launches_no_later_stage()
 {
    let (rig, events, _) = run(COVERED, ONE_READ, COVERED).await;
    assert_eq!(
        nodes_started(&events),
        [
            "investigate",
            "gate_investigate",
            "plan",
            "gate_plan",
            "stage_gate_failed"
        ],
        "{events:#?}"
    );
    assert!(
        events.iter().any(|(_, kind, payload)| {
            kind == "thread_failed" && payload.to_string().contains("staged_gate_failed")
        }),
        "the graph thread failed with its code: {events:#?}"
    );
    // No stage past the failed gate asked the provider for anything.
    assert_eq!(rig.stub.requests().await.len(), 2);
}

#[test]
fn the_staged_graph_allows_forty_eight_steps() {
    let document: serde_yaml::Value =
        serde_yaml::from_str(&graph(COVERED, COVERED, COVERED)).expect("graph parses");
    assert_eq!(document["config"]["max_steps"], 48);
}
