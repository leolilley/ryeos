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
use stub_rig::{
    Rig, RigOptions, chain_event_list, launch_graph_on, plant_graph, plant_python_tool_with_header,
    start_rig,
};

/// Each stage makes one declared-read call and then answers, so each stage
/// leaves exactly one recorded read of `notes/a`.
const SCRIPT: &str = "steps:\n  - tool_calls:\n      - { id: call_0, name: reader_reader, arguments: { path: \"notes/a\" } }\n  - text: \"investigated\"\n  - tool_calls:\n      - { id: call_1, name: reader_reader, arguments: { path: \"notes/a\" } }\n  - text: \"planned\"\n  - tool_calls:\n      - { id: call_2, name: reader_reader, arguments: { path: \"notes/a\" } }\n  - text: \"built\"\n  - tool_calls:\n      - { id: call_3, name: reader_reader, arguments: { path: \"notes/a\" } }\n  - text: \"verified\"\n";

/// The gate between two stages: the daemon recorded exactly one read, of the
/// ref the stage asked for, through a declared read tool. A stage that read
/// nothing, or another ref, does not meet it, so it cannot pass on a default.
const READ_NOTES_A: &str = r#"state.reads.covered == "declared-read-tools-only" && length(state.reads.refs) == 1 && state.reads.refs[0].ref == "notes/a""#;
/// A gate no stage of this script can meet: it asks for a ref the script never
/// reads.
const READ_NOTES_OTHER: &str =
    r#"length(state.reads.refs) == 1 && state.reads.refs[0].ref == "notes/other""#;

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

/// Each thread of the chain with the item it ran and the nodes it started, in
/// order, with no de-duplication.
fn steps_by_thread(events: &[(String, String, Value)]) -> Vec<(String, String, Vec<String>)> {
    let mut threads: Vec<(String, String, Vec<String>)> = Vec::new();
    for (thread, kind, payload) in events {
        if threads.iter().all(|(id, _, _)| id != thread) {
            threads.push((thread.clone(), String::new(), Vec::new()));
        }
        let entry = threads
            .iter_mut()
            .find(|(id, _, _)| id == thread)
            .expect("thread entry");
        if kind == "thread_created" {
            entry.1 = payload["item_ref"].as_str().unwrap_or_default().to_owned();
        }
        if kind == "graph_step_started" {
            entry
                .2
                .push(payload["node"].as_str().unwrap_or_default().to_owned());
        }
    }
    threads
}

/// The nodes each graph thread started, in chain order, one list per thread.
fn graph_steps(events: &[(String, String, Value)]) -> Vec<Vec<String>> {
    steps_by_thread(events)
        .into_iter()
        .filter(|(_, item, _)| item.starts_with("graph:"))
        .map(|(_, _, nodes)| nodes)
        .collect()
}

/// Exactly `count` threads ran the followed stage directive, and none of them
/// started a graph step: a stage is one thread of its own, not graph work.
async fn assert_stage_threads(rig: &Rig, count: usize) {
    let all = rig.h.principal_events().await;
    let stages: Vec<&String> = all
        .iter()
        .filter(|(_, kind, payload)| {
            kind == "thread_created" && payload["item_ref"] == "directive:probe/run"
        })
        .map(|(thread, _, _)| thread)
        .collect();
    assert_eq!(stages.len(), count, "{all:#?}");
    assert!(
        !all.iter()
            .any(|(thread, kind, _)| { kind == "graph_step_started" && stages.contains(&thread) }),
        "a stage thread started a graph step: {all:#?}"
    );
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
    // A project tool that declares `reads: {argument: path}`: the daemon
    // records each successful call as a read of its `path`.
    plant_python_tool_with_header(
        rig.project.path(),
        "reader",
        "#   reads:\n#     argument: \"path\"\n",
        "print(json.dumps({\"ok\": True}))",
        &rig.publisher,
    )
    .expect("plant reader");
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
    let (rig, events, _) = run(READ_NOTES_A, READ_NOTES_A, READ_NOTES_A).await;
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
    // Two provider requests per stage (the read, then the answer), and each
    // stage is a followed directive in a thread of its own beside the graph's
    // own threads.
    assert_eq!(rig.stub.requests().await.len(), 8);
    assert_stage_threads(&rig, 4).await;
    // Each graph thread holds exactly the steps it ran, in order, with no
    // de-duplication: a thread that follows a stage ends on the node that
    // followed it, and the thread that resumes begins on that same node, so
    // each hand-off shows once in each of its two threads. A stage that ran
    // twice would show here as an extra entry.
    assert_eq!(
        graph_steps(&events),
        [
            vec!["investigate"],
            vec!["investigate", "gate_investigate", "plan"],
            vec!["plan", "gate_plan", "build"],
            vec!["build", "gate_build", "verify"],
            vec!["verify", "done"],
        ],
        "{events:#?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_planted_gate_that_does_not_hold_ends_the_graph_failed_with_its_code_and_launches_no_later_stage()
 {
    let (rig, events, _) = run(READ_NOTES_A, READ_NOTES_OTHER, READ_NOTES_A).await;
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
    // The graph's own thread, the one that reached the fail node, is the
    // thread that failed with the code.
    let graph_thread = events
        .iter()
        .find(|(_, kind, payload)| {
            kind == "graph_step_started" && payload["node"] == "stage_gate_failed"
        })
        .map(|(thread, _, _)| thread.clone())
        .expect("a thread reached the fail node");
    assert!(
        events.iter().any(|(thread, kind, payload)| {
            *thread == graph_thread
                && kind == "thread_failed"
                && payload.to_string().contains("staged_gate_failed")
        }),
        "the graph's thread failed with its code: {events:#?}"
    );
    // Neither later stage started a step or asked the provider for anything:
    // two stages, two requests each.
    assert!(
        !events.iter().any(|(_, kind, payload)| {
            kind == "graph_step_started"
                && (payload["node"] == "build" || payload["node"] == "verify")
        }),
        "{events:#?}"
    );
    assert_eq!(
        graph_steps(&events),
        [
            vec!["investigate"],
            vec!["investigate", "gate_investigate", "plan"],
            vec!["plan", "gate_plan", "stage_gate_failed"],
        ],
        "{events:#?}"
    );
    assert_stage_threads(&rig, 2).await;
    assert_eq!(rig.stub.requests().await.len(), 4);
}
