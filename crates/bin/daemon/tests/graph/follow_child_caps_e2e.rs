//! A followed child never holds a capability its parent lacks.
//!
//! A parent graph follows the stub rig's probe directive, which declares
//! `ryeos.execute.tool.*`. When the parent declares only the capability to
//! execute that directive, the child's own declared capability is not covered
//! by the parent, so the launch is refused with `caller_capability_not_covered`
//! and the child runs nothing (the provider stub sees no request). The child is
//! launched after the parent has suspended for it, so the refusal is the
//! follow step's failure: the parent resumes at the follow node, the graph's
//! `on_error` branch runs with the code in `state._outcome.failure_code`, and
//! a follow with no `on_error` fails carrying the same code. When the parent
//! declares the tool capability too, the same child runs.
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
fn graph(extra: &[&str], on_error: bool) -> String {
    let on_error_line = if on_error {
        "      on_error: recover\n"
    } else {
        ""
    };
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
{on_error_line}      next: {{ type: unconditional, to: done }}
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

async fn run(extra: &[&str], on_error: bool) -> (Rig, Vec<(String, String, Value)>) {
    run_with(extra, on_error, None).await
}

/// As [`run`], with the daemon's launch fault seam armed at `fault` when
/// given (compiled only under the test feature, set only on this daemon).
async fn run_with(
    extra: &[&str],
    on_error: bool,
    fault: Option<&str>,
) -> (Rig, Vec<(String, String, Value)>) {
    let daemon_env = fault
        .map(|site| {
            vec![(
                ryeos_app::env_contract::CALLER_ERROR_FAULT_TEST_ENV.to_owned(),
                site.to_owned(),
            )]
        })
        .unwrap_or_default();
    let rig = start_rig(
        SCRIPT,
        RigOptions {
            graph_vault: true,
            daemon_env,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    plant_graph(&rig, "parent_caps", &graph(extra, on_error)).expect("plant graph");
    let id = launch_graph_on(&rig, "graph:parent_caps", json!({}))
        .await
        .expect("launch graph");
    wait_chain_settled(&rig, &id).await;
    let events = chain_event_list(&rig.h, &id).await;
    (rig, events)
}

/// How many `graph_step_started` events `node` has across the chain: a step
/// is started once, however it ends.
fn starts_of(events: &[(String, String, Value)], node: &str) -> usize {
    events
        .iter()
        .filter(|(_, kind, payload)| kind == "graph_step_started" && payload["node"] == node)
        .count()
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

/// The graph's terminal events after the parent resumed: the text of every
/// event that closes a graph or a thread.
fn closing_events(events: &[(String, String, Value)]) -> String {
    events
        .iter()
        .filter(|(_, kind, _)| {
            matches!(
                kind.as_str(),
                "graph_completed" | "thread_completed" | "thread_failed" | "graph_failed"
            )
        })
        .map(|(_, kind, payload)| format!("{kind}: {payload}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The child launched for the follow left only its creation and its failure,
/// and the provider stub saw no request.
async fn child_ran_nothing(rig: &Rig) {
    let all = rig.h.principal_events().await;
    let child_events: Vec<&str> = all
        .iter()
        .filter(|(thread, _, _)| {
            all.iter().any(|(other, kind, payload)| {
                other == thread
                    && kind == "thread_created"
                    && payload["item_ref"] == "directive:probe/run"
            })
        })
        .map(|(_, kind, _)| kind.as_str())
        .collect();
    assert!(
        child_events
            .iter()
            .all(|kind| matches!(*kind, "thread_created" | "thread_failed")),
        "{child_events:?}"
    );
    assert_eq!(rig.stub.requests().await.len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_followed_child_declaring_a_capability_its_parent_lacks_reaches_the_on_error_branch_with_its_code()
 {
    let (rig, events) = run(&[], true).await;
    probe_declares_tool_capability(&rig);
    // The parent resumed at the follow node and its `on_error` branch ran;
    // the `done` branch after a followed child did not.
    assert_eq!(nodes_started(&events), ["fetch", "recover"], "{events:#?}");
    let closing = closing_events(&events);
    assert!(
        !closing.contains("thread_failed"),
        "the refusal no longer ends the parent's thread: {closing}"
    );
    let (graph_thread, completed) = events
        .iter()
        .find(|(_, kind, _)| kind == "graph_completed")
        .map(|(thread, _, payload)| (thread.clone(), payload.clone()))
        .unwrap_or_else(|| panic!("the graph never completed: {closing}"));
    assert_eq!(completed["status"], "completed", "{closing}");
    // The graph ended on `recover`, which returns the code it read from state.
    let thread = rig
        .h
        .get_thread(&graph_thread)
        .await
        .expect("read the graph thread")
        .expect("the graph thread exists");
    assert!(
        thread.to_string().contains("caller_capability_not_covered"),
        "the graph's result carries the refusal's code: {thread:#}"
    );
    assert_eq!(starts_of(&events, "fetch"), 1, "{events:#?}");
    assert_eq!(starts_of(&events, "recover"), 1, "{events:#?}");
    child_ran_nothing(&rig).await;
}

/// A child refused after the parent suspended for it (it is admitted, then
/// its launch is refused by the test seam, as a launch-time refusal is): the parent
/// resumes once, through its successor, with the member failed. The
/// predecessor does not also run `on_error`.
#[tokio::test(flavor = "multi_thread")]
async fn a_child_refused_after_the_parent_suspended_resumes_the_parent_once() {
    let (rig, events) = run_with(&["ryeos.execute.tool.*"], true, Some("follow_launch")).await;
    // The follow node starts once when the parent suspends and once when the
    // successor resumes at it, as for every follow; the predecessor did not
    // also continue past it.
    assert_eq!(starts_of(&events, "fetch"), 2, "{events:#?}");
    let continued = events
        .iter()
        .filter(|(_, kind, _)| kind == "thread_continued")
        .count();
    assert_eq!(continued, 1, "{events:#?}");
    assert_eq!(starts_of(&events, "recover"), 1, "{events:#?}");
    assert_eq!(starts_of(&events, "done"), 0, "{events:#?}");
    let completed = events
        .iter()
        .filter(|(_, kind, _)| kind == "graph_completed")
        .count();
    assert_eq!(completed, 1, "one resume, not two: {events:#?}");
    assert_eq!(rig.stub.requests().await.len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_followed_child_refused_at_launch_with_no_on_error_fails_the_parent_with_its_code() {
    let (rig, events) = run(&[], false).await;
    probe_declares_tool_capability(&rig);
    assert_eq!(nodes_started(&events), ["fetch"], "{events:#?}");
    let closing = closing_events(&events);
    assert!(
        closing.contains("caller_capability_not_covered"),
        "a follow step with no `on_error` fails as any failed step does, with the code: {closing}"
    );
    assert!(
        closing.contains("directive:probe/run") && closing.contains("ryeos.execute.tool.*"),
        "{closing}"
    );
    child_ran_nothing(&rig).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_followed_child_whose_capabilities_the_parent_covers_runs() {
    let (rig, events) = run(&["ryeos.execute.tool.*"], true).await;
    let text = serde_json::to_string(&events).expect("events serialise");
    assert!(
        !text.contains("caller_capability_not_covered"),
        "{events:#?}"
    );
    assert_eq!(nodes_started(&events), ["fetch", "done"], "{events:#?}");
    assert_eq!(rig.stub.requests().await.len(), 1);
}
