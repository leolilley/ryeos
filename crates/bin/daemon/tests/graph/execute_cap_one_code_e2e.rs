//! A parent that holds no execute capability for the item it calls is refused
//! with one code, `missing_cap`, naming the capability, whether it calls a
//! child by following it or calls a tool inline.
//!
//! Each parent graph declares only the capability to run itself. One follows
//! the stub rig's probe directive; the other calls a project tool inline.
//! Neither child runs (the provider stub sees no request). The inline
//! parent reads the refusal on its `on_error` branch; a refused follow ends the
//! parent's own thread, failed with the code. These need the bundle bins, so
//! run them with a bundle state that matches the branch.

use crate::stub_rig;

use crate::staged_cache_prefix_e2e::wait_chain_settled;

use serde_json::{Value, json};
use stub_rig::{
    Rig, RigOptions, chain_event_list, launch_graph_on, plant_graph, plant_python_tool_with_header,
    start_rig,
};

const SCRIPT: &str = "steps:\n  - text: \"child ran\"\n";

/// A parent graph whose one action node calls `item_id` (following it when
/// `follow` is set). It declares a capability to run itself and, when
/// `also_declares` names one, that capability too; with none it holds no
/// execute capability for the item it calls.
fn graph(item_id: &str, follow: bool, also_declares: Option<&str>) -> String {
    let extra = also_declares
        .map(|cap| format!("\n      - {cap}"))
        .unwrap_or_default();
    format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.graph.parent_exec{extra}
config:
  start: call
  nodes:
    call:
      node_type: action
      follow: {follow}
      action:
        item_id: "{item_id}"
        ref_bindings: {{}}
        params: {{}}
      on_error: recover
      next: {{ type: unconditional, to: done }}
    recover:
      node_type: return
      output:
        code: "${{state._outcome.failure_code}}"
    done:
      node_type: return
      output:
        outcome: "child ran"
"#
    )
}

/// Run the parent graph and return what it left: every event of the chain,
/// and the records of the thread that took the `recover` branch.
async fn run(
    item_id: &str,
    follow: bool,
    also_declares: Option<&str>,
) -> (Rig, Vec<(String, String, Value)>, String) {
    let rig = start_rig(
        SCRIPT,
        RigOptions {
            graph_vault: true,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    plant_python_tool_with_header(
        rig.project.path(),
        "reader",
        "",
        "print(json.dumps({\"ok\": True}))",
        &rig.publisher,
    )
    .expect("plant reader");
    plant_graph(&rig, "parent_exec", &graph(item_id, follow, also_declares)).expect("plant graph");
    let id = launch_graph_on(&rig, "graph:parent_exec", json!({}))
        .await
        .expect("launch graph");
    wait_chain_settled(&rig, &id).await;
    let events = chain_event_list(&rig.h, &id).await;
    let mut text = serde_json::to_string(&events).expect("events serialise");
    for (thread, kind, payload) in &events {
        if kind == "graph_step_started"
            && payload["node"] == "recover"
            && let Some(record) = rig.h.get_thread(thread).await.expect("read thread")
        {
            text.push_str(&record.to_string());
        }
    }
    (rig, events, text)
}

fn nodes_started(events: &[(String, String, Value)]) -> Vec<String> {
    let mut nodes: Vec<String> = events
        .iter()
        .filter(|(_, kind, _)| kind == "graph_step_started")
        .filter_map(|(_, _, payload)| payload["node"].as_str().map(str::to_owned))
        .collect();
    nodes.dedup();
    nodes
}

#[tokio::test(flavor = "multi_thread")]
async fn a_followed_child_the_parent_cannot_execute_is_refused_with_missing_cap() {
    let (rig, events, text) = run("directive:probe/run", true, None).await;
    // A refused follow ends the parent's own thread, failed with the code, and
    // its `on_error` branch does not run. This pins today's behaviour, until a
    // refused follow resumes its parent with the typed failure.
    assert_eq!(nodes_started(&events), ["call"], "{events:#?}");
    assert!(text.contains("missing_cap"), "{text}");
    assert!(text.contains("ryeos.execute.directive.probe/run"), "{text}");
    assert_eq!(rig.stub.requests().await.len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_inline_tool_the_parent_cannot_execute_is_refused_with_missing_cap() {
    let (_rig, events, text) = run("tool:reader/reader", false, None).await;
    assert_eq!(nodes_started(&events), ["call", "recover"], "{events:#?}");
    assert!(text.contains("missing_cap"), "{text}");
    assert!(text.contains("ryeos.execute.tool.reader/reader"), "{text}");
}

/// The same inline call, with the parent holding the execute capability for
/// the tool: the call is admitted, the tool runs, and the graph reaches its
/// `done` node instead of `recover`.
#[tokio::test(flavor = "multi_thread")]
async fn an_inline_tool_the_parent_can_execute_runs() {
    let (_rig, events, text) = run(
        "tool:reader/reader",
        false,
        Some("ryeos.execute.tool.reader/reader"),
    )
    .await;
    assert_eq!(nodes_started(&events), ["call", "done"], "{events:#?}");
    assert!(!text.contains("missing_cap"), "{text}");
}
