//! A followed child never holds a capability its parent lacks.
//!
//! A parent graph follows the stub rig's probe directive, which declares
//! `ryeos.execute.tool.*`. When the parent declares only the capability to
//! execute that directive, the child's own declared capability is not covered
//! by the parent, so the launch is refused with `caller_capability_not_covered`, the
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

/// The probe directive's own header declares `ryeos.execute.tool.*` as a
/// delegated capability. Runtime-manifest authority skips the parent check,
/// so the refusal below can only come from a declared one.
fn probe_declares_tool_capability(rig: &Rig) {
    let source = std::fs::read_to_string(rig.project.path().join(".ryeos/directives/probe/run.md"))
        .expect("read the probe directive");
    // The signed file opens with its signature comment, so the front matter
    // is not at a fixed offset. Read the entries listed under `declared:`.
    let declared: Vec<&str> = source
        .lines()
        .skip_while(|line| line.trim() != "declared:")
        .skip(1)
        .map_while(|line| line.trim().strip_prefix("- "))
        .map(|entry| entry.trim_matches('"'))
        .collect();
    assert!(
        declared.contains(&"ryeos.execute.tool.*"),
        "the probe's `declared:` entries are {declared:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_followed_child_declaring_a_capability_its_parent_lacks_is_refused_and_runs_nothing() {
    let (rig, events) = run(&[]).await;
    probe_declares_tool_capability(&rig);
    // The parent read the refusal on its error branch, never its success one.
    assert_eq!(nodes_started(&events), ["fetch", "recover"], "{events:#?}");
    let all = rig.h.principal_events().await;
    // The child thread exists only to end failed: its terminal event names the
    // typed coverage refusal and the capability the parent lacks.
    let child = all
        .iter()
        .find(|(_, kind, payload)| {
            kind == "thread_created" && payload["item_ref"] == "directive:probe/run"
        })
        .map(|(thread, _, _)| thread.clone())
        .expect("the refused child left a thread");
    let failure = all
        .iter()
        .find(|(thread, kind, _)| *thread == child && kind == "thread_failed")
        .map(|(_, _, payload)| payload.to_string())
        .unwrap_or_else(|| panic!("the child never failed: {all:#?}"));
    assert!(
        failure.contains("caller_capability_not_covered"),
        "the follow path refuses with the one code a root launch gets: {failure}"
    );
    assert!(
        failure.contains("does not hold every capability"),
        "{failure}"
    );
    assert!(failure.contains("ryeos.execute.tool.*"), "{failure}");
    // No child thread started anything: its events are its creation and its
    // failure, and the provider stub saw no request.
    let child_events: Vec<&str> = all
        .iter()
        .filter(|(thread, _, _)| *thread == child)
        .map(|(_, kind, _)| kind.as_str())
        .collect();
    assert!(
        child_events
            .iter()
            .all(|kind| matches!(*kind, "thread_created" | "thread_failed")),
        "{child_events:?}"
    );
    assert_eq!(rig.stub.requests().await.len(), 0);
    // The parent's `recover` node read the code from the typed outcome.
    let parent_threads: Vec<String> = events
        .iter()
        .filter(|(_, kind, payload)| kind == "graph_step_started" && payload["node"] == "recover")
        .map(|(thread, _, _)| thread.clone())
        .collect();
    assert!(!parent_threads.is_empty(), "{events:#?}");
    let mut recovered = false;
    for thread in parent_threads {
        let record = rig.h.get_thread(&thread).await.expect("read thread");
        recovered |= record
            .is_some_and(|record| record.to_string().contains("caller_capability_not_covered"));
    }
    assert!(recovered, "recover returned the code: {events:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_followed_child_whose_capabilities_the_parent_covers_runs() {
    let (rig, events) = run(&["ryeos.execute.tool.*"]).await;
    let text = serde_json::to_string(&events).expect("events serialise");
    assert!(
        !text.contains("caller_capability_not_covered"),
        "{events:#?}"
    );
    assert_eq!(nodes_started(&events), ["fetch", "done"], "{events:#?}");
    assert_eq!(rig.stub.requests().await.len(), 1);
}
