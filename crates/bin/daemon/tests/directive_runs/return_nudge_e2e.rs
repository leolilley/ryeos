//! `return_nudge` end to end against the scripted chat stub: it is advice, not
//! enforcement. With declared outputs and the nudge on, a stub that answers
//! "done" twice gets exactly one `nudge` input, then the run settles Completed
//! with outcome success, no outputs and a warning that the declared outputs
//! were never emitted. With no declared outputs the nudge does nothing.
//!
//! Every test here shows the mechanism: what the model is sent and how the run
//! ends. None shows that a model does better work.
//!
//! These need the bundle bins, so run them with a bundle state that matches
//! the branch.

use crate::stub_rig;

use std::time::Duration;

use serde_json::Value;
use stub_rig::{RigOptions, chain_event_list, launch_on, start_rig, wait_terminal};

const MAX_WAIT: Duration = Duration::from_secs(120);

const NUDGE_ON_WITH_OUTPUTS: &str =
    "return_nudge: true\noutputs:\n  - name: answer\n    type: string\n";
const NUDGE_ON_NO_OUTPUTS: &str = "return_nudge: true\n";

fn execution() -> String {
    "category: \"ryeos-runtime\"\nretries: 3\nbackoff_base_ms: 100\nbackoff_max_ms: 1000\n"
        .to_string()
}

fn options(header: &'static str) -> RigOptions<'static> {
    RigOptions {
        header_extra: header,
        exec_yaml: Some(execution()),
        marker_sleep_seconds: 0,
        ..RigOptions::default()
    }
}

fn nudge_inputs(events: &[(String, String, Value)]) -> Vec<&Value> {
    events
        .iter()
        .filter(|(_, kind, payload)| {
            kind == "cognition_in" && payload["origin"] == "harness" && payload["kind"] == "nudge"
        })
        .map(|(_, _, payload)| payload)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_nudge_is_one_extra_turn_then_the_run_settles_success_with_no_outputs() {
    let script = "steps:\n  - repeat: 4\n    text: done\n";
    let rig = start_rig(script, options(NUDGE_ON_WITH_OUTPUTS))
        .await
        .expect("start rig");
    let id = launch_on(&rig).await.expect("launch");
    let (status, _) = wait_terminal(&rig.h, &id, MAX_WAIT).await;
    assert_eq!(status, "completed", "the nudge is never enforcement");
    let bodies = rig.stub.request_bodies().await;
    assert_eq!(
        bodies.len(),
        2,
        "the first reply, then exactly one nudged turn"
    );
    assert!(
        bodies[1]["messages"]
            .to_string()
            .contains("declares structured outputs (answer)"),
        "{}",
        bodies[1]["messages"]
    );
    let events = chain_event_list(&rig.h, &id).await;
    assert_eq!(nudge_inputs(&events).len(), 1);
    let record = rig
        .h
        .get_thread(&id)
        .await
        .ok()
        .flatten()
        .map(|record| record.to_string())
        .unwrap_or_default();
    assert!(record.contains("success"), "{record}");
    let recorded = events
        .iter()
        .map(|(_, _, payload)| payload.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        recorded.contains("were never emitted via directive_return"),
        "{recorded}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn with_no_declared_outputs_the_nudge_does_nothing() {
    let script = "steps:\n  - repeat: 4\n    text: done\n";
    let rig = start_rig(script, options(NUDGE_ON_NO_OUTPUTS))
        .await
        .expect("start rig");
    let id = launch_on(&rig).await.expect("launch");
    let (status, _) = wait_terminal(&rig.h, &id, MAX_WAIT).await;
    assert_eq!(status, "completed");
    assert_eq!(
        rig.stub.requests().await.len(),
        1,
        "the first reply ends it"
    );
    let events = chain_event_list(&rig.h, &id).await;
    assert!(nudge_inputs(&events).is_empty());
}
