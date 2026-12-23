//! An inline child never holds a capability its parent lacks.
//!
//! A parent graph runs a child graph as an ordinary (inline) action. The
//! child declares `ryeos.execute.tool.echo/echo`. The child is admitted as a
//! fresh root whose caller is the parent, lending only the parent's own
//! effective capabilities, so a parent that does not declare that capability
//! cannot launch the child: the launch is refused with
//! `caller_capability_not_covered` naming the capability, the child runs
//! nothing, and the parent reads the failure on its `on_error` branch. When the
//! parent declares the capability too, the same child runs.
//!
//! The stub shows the mechanism only. These need the bundle bins, so run them
//! with a bundle state that matches the branch.

use crate::stub_rig;

use crate::staged_cache_prefix_e2e::wait_chain_settled;

use serde_json::{Value, json};
use stub_rig::{Rig, RigOptions, chain_event_list, launch_graph_on, plant_graph, start_rig};

const CHILD_CAP: &str = "ryeos.execute.tool.echo/echo";

/// The child declares a capability it never uses: the declaration alone is
/// what is judged against the caller at admission.
const CHILD: &str = r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.tool.echo/echo
config:
  start: done
  nodes:
    done:
      node_type: return
      output:
        outcome: "child ran"
"#;

/// The parent, declaring `extra` beside the capability to execute the child.
fn parent(extra: &[&str]) -> String {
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
      - ryeos.execute.graph.child_inline
{extra}config:
  start: call_child
  nodes:
    call_child:
      node_type: action
      action:
        item_id: "graph:child_inline"
        ref_bindings: {{}}
        params: {{}}
      on_error: recover
      next: {{ type: unconditional, to: done }}
    recover:
      node_type: return
      output:
        outcome: "child refused"
    done:
      node_type: return
      output:
        outcome: "child ran"
"#
    )
}

async fn run(extra: &[&str]) -> (Rig, Vec<(String, String, Value)>) {
    let rig = start_rig(
        "steps:\n  - text: \"unused\"\n",
        RigOptions {
            graph_vault: true,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    plant_graph(&rig, "child_inline", CHILD).expect("plant child");
    plant_graph(&rig, "parent_inline", &parent(extra)).expect("plant parent");
    let id = launch_graph_on(&rig, "graph:parent_inline", json!({}))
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

/// The thread of the child graph the parent ran inline: the one created for
/// `graph:child_inline`.
fn child_thread(all: &[(String, String, Value)]) -> Option<String> {
    all.iter()
        .find(|(_, kind, payload)| {
            kind == "thread_created" && payload["item_ref"] == "graph:child_inline"
        })
        .map(|(thread, _, _)| thread.clone())
}

/// Whether a thread started a step at `node`.
fn thread_started_node(all: &[(String, String, Value)], thread: &str, node: &str) -> bool {
    all.iter().any(|(owner, kind, payload)| {
        owner == thread && kind == "graph_step_started" && payload["node"] == node
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn an_inline_child_declaring_a_capability_its_parent_lacks_is_refused_and_runs_nothing() {
    let (rig, events) = run(&[]).await;
    // The parent's own declaration, not the child's, is what the test varies.
    assert!(!parent(&[]).contains(CHILD_CAP));
    let all = rig.h.principal_events().await;
    // One refusal event names the code, the child item and the uncovered
    // capability together.
    assert!(
        all.iter().any(|(_, _, payload)| {
            let text = payload.to_string();
            text.contains("caller_capability_not_covered")
                && text.contains("graph:child_inline")
                && text.contains(CHILD_CAP)
        }),
        "{all:#?}"
    );
    // The parent took its error branch.
    assert_eq!(
        nodes_started(&events),
        ["call_child", "recover"],
        "{events:#?}"
    );
    // The child, whichever thread it left, started no step of its own; the
    // parent's and the child's final nodes share the name `done`, so this is
    // judged by thread.
    if let Some(child) = child_thread(&all) {
        assert!(
            !all.iter()
                .any(|(owner, kind, _)| *owner == child && kind == "graph_step_started"),
            "{all:#?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_inline_child_whose_capabilities_the_parent_covers_runs() {
    let (rig, events) = run(&[CHILD_CAP]).await;
    let all = rig.h.principal_events().await;
    assert!(
        !all.iter().any(|(_, _, payload)| payload
            .to_string()
            .contains("caller_capability_not_covered")),
        "{all:#?}"
    );
    assert_eq!(
        nodes_started(&events),
        ["call_child", "done"],
        "{events:#?}"
    );
    // The child's own thread ran its return node.
    let child = child_thread(&all).expect("the child left a thread");
    assert!(thread_started_node(&all, &child, "done"), "{all:#?}");
}
