//! A followed child never holds a capability its parent lacks.
//!
//! A parent graph follows the stub rig's probe directive, which declares
//! `ryeos.execute.tool.*`. When the parent declares only the capability to
//! execute that directive, the child's own declared capability is not covered
//! by the parent, so the launch is refused with `capability_rejected`, the
//! child runs nothing (the provider stub sees no request), and the parent
//! reads the refusal through its `on_error` branch. When the parent declares
//! the tool capability too, the same child runs.
//!
//! The stub shows the mechanism, not a model's behaviour. These need the
//! bundle bins, so run them with a bundle state that matches the branch.

use crate::stub_rig;

use crate::staged_cache_prefix_e2e::wait_chain_settled;

use serde_json::{Value, json};
use stub_rig::{Rig, RigOptions, chain_event_list, launch_graph_on, plant_graph, start_rig};

const SCRIPT: &str = "steps:\n  - text: \"child ran\"\n";

/// The parent graph, declaring `extra` capabilities beside the one that lets
/// it execute the child directive.
fn graph(extra: &[&str]) -> String {
    let extra: String = extra
        .iter()
        .map(|cap| format!("      - \"{cap}\"\n"))
        .collect();
    format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.directive.probe/run
{extra}config:
  start: fetch
  nodes:
    fetch:
      node_type: action
      follow: true
      action:
        item_id: "directive:probe/run"
        ref_bindings: {{ model: "directive:probe/run" }}
        params: {{ name: child }}
      on_error: recover
      next: {{ type: unconditional, to: done }}
    recover:
      node_type: return
      output:
        code: "${{state._outcome.failure_code}}"
        kind: "${{state._outcome.outcome_kind}}"
    done:
      node_type: return
      output:
        outcome: "child ran"
"#
    )
}

async fn run(extra: &[&str]) -> (Rig, Vec<(String, String, Value)>) {
    let rig = start_rig(
        SCRIPT,
        RigOptions {
            graph_vault: true,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    plant_graph(&rig, "parent_caps", &graph(extra)).expect("plant graph");
    let id = launch_graph_on(&rig, "graph:parent_caps", json!({}))
        .await
        .expect("launch graph");
    wait_chain_settled(&rig, &id).await;
    let events = chain_event_list(&rig.h, &id).await;
    (rig, events)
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
async fn a_followed_child_declaring_a_capability_its_parent_lacks_is_refused_and_runs_nothing() {
    let (rig, events) = run(&[]).await;
    let text = serde_json::to_string(&events).expect("events serialise");
    assert!(text.contains("capability_rejected"), "{events:#?}");
    // The parent read the refusal on its error branch, never its success one.
    assert_eq!(nodes_started(&events), ["fetch", "recover"], "{events:#?}");
    // The child never reached the provider.
    assert_eq!(rig.stub.requests().await.len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_followed_child_whose_capabilities_the_parent_covers_runs() {
    let (rig, events) = run(&["ryeos.execute.tool.*"]).await;
    let text = serde_json::to_string(&events).expect("events serialise");
    assert!(!text.contains("capability_rejected"), "{events:#?}");
    assert_eq!(nodes_started(&events), ["fetch", "done"], "{events:#?}");
    assert_eq!(rig.stub.requests().await.len(), 1);
}
