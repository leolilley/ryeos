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

use ryeosd::test_support::build_signed_headers_for_bytes;
use serde_json::{Value, json};
use stub_rig::{DIRECTIVE_REF, RigOptions, chain_event_list, launch_on, start_rig, wait_terminal};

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

/// Launch the probe directive and wait for its terminal answer, which carries
/// the run's warnings and outputs.
async fn launch_and_wait(rig: &stub_rig::Rig) -> Value {
    let path = "/execute";
    let body = json!({
        "item_ref": DIRECTIVE_REF,
        "ref_bindings": {},
        "project_path": rig.project_str(),
        "parameters": { "name": "probe" },
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_pinned_capture(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        )
        .retain_child_results()
        .expect("a waited policy that keeps child results"),
    });
    let bytes = serde_json::to_vec(&body).expect("encode launch");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{path}", rig.h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in build_signed_headers_for_bytes(
        rig.h.user_key.as_ref().expect("user key"),
        rig.h.node_key.as_ref().expect("node key"),
        "POST",
        path,
        &bytes,
    ) {
        request = request.header(name, value);
    }
    let response = request.send().await.expect("send launch");
    let status = response.status();
    let answer: Value = response.json().await.expect("launch answer");
    assert_eq!(status, reqwest::StatusCode::OK, "{answer:#}");
    answer
}

#[tokio::test(flavor = "multi_thread")]
async fn a_nudge_is_one_extra_turn_then_the_run_settles_success_with_no_outputs() {
    let script = "steps:\n  - repeat: 4\n    text: done\n";
    let rig = start_rig(script, options(NUDGE_ON_WITH_OUTPUTS))
        .await
        .expect("start rig");
    let body = launch_and_wait(&rig).await;
    let result = body.get("result").unwrap_or(&body);
    assert_eq!(
        result["status"], "completed",
        "the nudge is never enforcement: {body:#}"
    );
    assert_eq!(result["outputs"], json!({}), "{body:#}");
    let warnings = result["warnings"].to_string();
    assert!(
        warnings.contains(
            "declared outputs (answer) were never emitted via directive_return; settling with empty outputs"
        ),
        "{body:#}"
    );
    // The chain holds exactly one recorded `nudge` input, and the thread's
    // outcome is success.
    let id = body["thread"]["thread_id"]
        .as_str()
        .unwrap_or_else(|| panic!("the answer names the thread: {body:#}"))
        .to_string();
    let events = chain_event_list(&rig.h, &id).await;
    assert_eq!(nudge_inputs(&events).len(), 1, "{events:?}");
    let record = rig
        .h
        .get_thread(&id)
        .await
        .ok()
        .flatten()
        .expect("the thread record");
    assert_eq!(record["result"]["outcome_code"], "success", "{record:#}");
    let bodies = rig.stub.request_bodies().await;
    assert_eq!(
        bodies.len(),
        2,
        "the first reply, then exactly one nudged turn"
    );
    let second = bodies[1]["messages"].to_string();
    assert_eq!(
        second
            .matches("declares structured outputs (answer)")
            .count(),
        1,
        "exactly one nudge is sent: {second}"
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
