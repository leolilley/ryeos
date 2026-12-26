//! A group follow whose member is refused at launch: the refused member is a
//! failed member.
//!
//! A parent graph follows the stub rig's probe directive over two items. The
//! daemon's launch fault seam (compiled only under the executor's
//! `test-support` feature, selected by the daemon's own environment variable
//! that this test sets) refuses the launch of whichever member launches first,
//! once, with a typed launch-preparation refusal; the other member runs. The
//! seam is used because a plain follow member's launch is refused for the
//! whole call at admission, never for one member alone.
//!
//! Which member the seam refuses is not assumed: it is read from the records.
//! The refused member's error record has the shape a failed member's has, with
//! the refusal's code in its text, and the branch taken is the one a failed
//! member takes: the node's `on_error` target when it names one, and the
//! graph's continue policy otherwise.
//!
//! These need the bundle bins, so run them with a bundle state that matches
//! the branch.

use crate::stub_rig;

use crate::staged_cache_prefix_e2e::wait_chain_settled;

use serde_json::{Value, json};
use stub_rig::{Rig, RigOptions, chain_event_list, launch_graph_on, plant_graph, start_rig};

const SCRIPT: &str = "steps:\n  - text: \"child ran\"\n";
const CODE: &str = "follow_launch_planted_refusal";

#[derive(Clone, Copy)]
enum Policy {
    NodeOnError,
    Continue,
    Fail,
}

/// A parent graph that follows the probe directive over two items. With
/// `node_on_error` the follow node names a recovery node; without it the
/// graph's own policy is `continue`.
fn graph(policy: Policy) -> String {
    let (config_policy, node_target) = match policy {
        Policy::NodeOnError => ("", "      on_error: recover\n"),
        Policy::Continue => ("  on_error: continue\n", ""),
        Policy::Fail => ("", ""),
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
  start: fan
{config_policy}  nodes:
    fan:
      node_type: action
      over: "${{inputs.jobs}}"
      as: job
      parallel: true
      max_concurrency: 2
      follow: true
      action:
        item_id: "directive:probe/run"
        ref_bindings: {{ model: "directive:probe/run" }}
        params: {{ name: "${{job}}" }}
      collect: results
{node_target}      next: {{ type: unconditional, to: done }}
    recover:
      node_type: return
      output:
        branch: "recover"
        code: "${{state._outcome.failure_code}}"
    done:
      node_type: return
      output:
        branch: "done"
        results: "${{state.results}}"
"#
    )
}

async fn run(policy: Policy) -> (Rig, Vec<(String, String, Value)>, String, Value) {
    let rig = start_rig(
        SCRIPT,
        RigOptions {
            graph_vault: true,
            daemon_env: vec![(
                ryeos_app::env_contract::CALLER_ERROR_FAULT_TEST_ENV.to_owned(),
                "follow_launch".to_owned(),
            )],
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    plant_graph(&rig, "cohort_refusal", &graph(policy)).expect("plant graph");
    let id = launch_graph_on(&rig, "graph:cohort_refusal", json!({"jobs": ["a", "b"]}))
        .await
        .expect("launch graph");
    wait_chain_settled(&rig, &id).await;
    let events = chain_event_list(&rig.h, &id).await;
    let graph_thread = events
        .iter()
        .find(|(_, kind, _)| kind == "graph_completed")
        .map(|(thread, _, _)| thread.clone())
        .unwrap_or_else(|| panic!("the graph never completed: {events:#?}"));
    let result = rig
        .h
        .get_thread(&graph_thread)
        .await
        .expect("read the graph thread")
        .expect("the graph thread exists");
    (rig, events, graph_thread, result)
}

/// A graph with no `on_error` anywhere fails: the failure events of the graph's
/// own thread (not a member's), and the rig.
async fn run_failing() -> (Rig, Vec<(String, String, Value)>, String, Value) {
    let rig = start_rig(
        SCRIPT,
        RigOptions {
            graph_vault: true,
            daemon_env: vec![(
                ryeos_app::env_contract::CALLER_ERROR_FAULT_TEST_ENV.to_owned(),
                "follow_launch".to_owned(),
            )],
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    plant_graph(&rig, "cohort_refusal", &graph(Policy::Fail)).expect("plant graph");
    let id = launch_graph_on(&rig, "graph:cohort_refusal", json!({"jobs": ["a", "b"]}))
        .await
        .expect("launch graph");
    wait_chain_settled(&rig, &id).await;
    let events = chain_event_list(&rig.h, &id).await;
    let member_threads: Vec<String> = members(&rig).await.into_iter().map(|(t, _)| t).collect();
    let graph_failures: Vec<Value> = events
        .iter()
        .filter(|(thread, kind, _)| kind == "thread_failed" && !member_threads.contains(thread))
        .map(|(_, _, payload)| payload.clone())
        .collect();
    assert_eq!(graph_failures.len(), 1, "the graph fails once: {events:#?}");
    (rig, events, id, graph_failures[0].clone())
}

fn starts_of(events: &[(String, String, Value)], node: &str) -> usize {
    events
        .iter()
        .filter(|(_, kind, payload)| kind == "graph_step_started" && payload["node"] == node)
        .count()
}

/// The member threads the follow launched, and for each whether it failed with
/// the seam's refusal: read from the principal's event records, not assumed.
async fn members(rig: &Rig) -> Vec<(String, bool)> {
    let all = rig.h.principal_events().await;
    let ids: Vec<String> = all
        .iter()
        .filter(|(_, kind, payload)| {
            kind == "thread_created" && payload["item_ref"] == "directive:probe/run"
        })
        .map(|(thread, _, _)| thread.clone())
        .collect();
    ids.into_iter()
        .map(|thread| {
            let refused = all.iter().any(|(other, kind, payload)| {
                *other == thread && kind == "thread_failed" && payload.to_string().contains(CODE)
            });
            (thread, refused)
        })
        .collect()
}

/// Every object in `value` that has the three fields of an error record.
fn error_records<'a>(value: &'a Value, found: &mut Vec<&'a Value>) {
    match value {
        Value::Object(map) => {
            if map.contains_key("step") && map.contains_key("node") && map.contains_key("error") {
                found.push(value);
            }
            map.values().for_each(|inner| error_records(inner, found));
        }
        Value::Array(items) => items.iter().for_each(|inner| error_records(inner, found)),
        _ => {}
    }
}

async fn assert_one_refused_one_ran(rig: &Rig) {
    let members = members(rig).await;
    assert_eq!(members.len(), 2, "two members were launched: {members:?}");
    assert_eq!(
        members.iter().filter(|(_, refused)| *refused).count(),
        1,
        "the seam refuses exactly one member, whichever launched first: {members:?}"
    );
    assert_eq!(
        rig.stub.requests().await.len(),
        1,
        "the other member ran: the provider stub saw its request"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_member_refused_at_launch_takes_the_failed_members_on_error_branch() {
    let (rig, events, _thread, result) = run(Policy::NodeOnError).await;
    assert_one_refused_one_ran(&rig).await;
    // A failed member under a node `on_error` target sends the graph there,
    // once; the branch after the follow does not run.
    assert_eq!(starts_of(&events, "recover"), 1, "{events:#?}");
    assert_eq!(starts_of(&events, "done"), 0, "{events:#?}");
    assert!(result.to_string().contains("recover"), "{result:#}");
    // The branch reads the refused member's code from `state._outcome`.
    assert!(
        result.to_string().contains(&format!(r#""code":"{CODE}""#)),
        "the on_error branch holds the refused member's code: {result:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_member_refused_at_launch_fails_a_graph_with_no_on_error_carrying_its_code() {
    let (rig, events, _thread, result) = run_failing().await;
    assert_one_refused_one_ran(&rig).await;
    let _ = events;
    assert!(
        result.to_string().contains(&format!(r#""code":"{CODE}""#)),
        "the graph's failure carries the refused member's code: {result:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_member_refused_at_launch_is_a_failed_member_under_a_continue_policy() {
    let (rig, events, _thread, result) = run(Policy::Continue).await;
    assert_one_refused_one_ran(&rig).await;
    // Under `continue` the graph goes on to `done` with the failed member's
    // slot recorded as an error.
    assert_eq!(starts_of(&events, "done"), 1, "{events:#?}");
    assert_eq!(starts_of(&events, "recover"), 0, "{events:#?}");
    let mut records = Vec::new();
    error_records(&result, &mut records);
    assert!(
        !records.is_empty(),
        "a failed member leaves an error record: {result:#}"
    );
    // The receipt also counts the cohort: one member failed, one completed.
    assert!(
        result.to_string().contains(r#""failed":1"#),
        "the cohort counts one failed member: {result:#}"
    );
    // The same record is held by the node's receipt and the thread's result,
    // so every one found must be the one failed member's.
    for record in &records {
        assert!(record["step"].is_number(), "{record:#}");
        assert_eq!(record["node"], "fan", "{record:#}");
        assert!(
            record["error"]
                .as_str()
                .is_some_and(|text| text.contains(CODE) && text.contains("follow item")),
            "the record's text names the refusal's code: {record:#}"
        );
    }
}
