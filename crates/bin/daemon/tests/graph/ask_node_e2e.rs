//! A graph's `ask` node end to end: the run stops at the node and waits for a
//! person across a node restart, an answer resumes it at the node with the
//! chosen option, and a graph that does not hold the ask permission fails the
//! node without writing a question.
//!
//! These need the bundle bins, so run them with a bundle state that matches
//! the branch.

use crate::stub_rig;

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use stub_rig::{
    Rig, RigOptions, chain_event_list, chain_payloads, launch_graph_on, start_rig, wait_terminal,
};

const MAX_WAIT: Duration = Duration::from_secs(180);

const GRAPH_BODY: &str = r#"category: test
version: "1.0.0"
REQUIRES
config:
  start: confirm
  state: {version: "2.1"}
  nodes:
    confirm:
      node_type: ask
      ask:
        prompt: "Ship ${state.version}?"
        options:
          - {id: ship, label: "Ship it"}
          - {id: hold, label: "Hold"}
      assign: {decision: "${result.option_id}"}
      next:
        type: conditional
        branches:
          - {when: 'result.option_id == "ship"', to: shipped}
          - {to: held}
    shipped:
      node_type: return
      output: {outcome: shipped}
    held:
      node_type: return
      output: {outcome: held}
"#;

const HOLDS_ASK: &str =
    "requires:\n  capabilities:\n    declared:\n      - ryeos.execute.tool.ryeos/core/ask_user\n";

async fn rig() -> Rig {
    start_rig(
        "steps:\n  - text: unused\n",
        RigOptions {
            graph_vault: true,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig")
}

fn plant(rig: &Rig, requires: &str) {
    let dir = rig.project.path().join(".ryeos/graphs");
    std::fs::create_dir_all(&dir).expect("graphs dir");
    let body = GRAPH_BODY.replace("REQUIRES\n", requires);
    let signed = lillux::signature::sign_content(&body, &rig.publisher, "#", None);
    std::fs::write(dir.join("ask_graph.yaml"), signed).expect("plant graph");
}

async fn until<T, F, Fut>(what: &str, mut probe: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let start = Instant::now();
    loop {
        if let Some(found) = probe().await {
            return found;
        }
        assert!(start.elapsed() < MAX_WAIT, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// `Some(())` once every thread of the chain has settled and one completed.
async fn completed_chain(rig: &Rig, id: &str) -> Option<()> {
    let mut threads = std::collections::BTreeSet::new();
    for (thread, _, _) in chain_event_list(&rig.h, id).await {
        threads.insert(thread);
    }
    let mut completed = false;
    for thread in &threads {
        match stub_rig::status_of(&rig.h, thread).await.as_str() {
            "completed" => completed = true,
            "continued" => {}
            _ => return None,
        }
    }
    completed.then_some(())
}

async fn nodes_started(rig: &Rig, id: &str) -> Vec<String> {
    chain_payloads(&rig.h, id, "graph_step_started")
        .await
        .iter()
        .filter_map(|event| event["node"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_graph_asks_waits_across_a_restart_and_carries_on_with_the_answer() {
    let mut rig = rig().await;
    plant(&rig, HOLDS_ASK);
    let id = launch_graph_on(&rig, "graph:ask_graph", json!({}))
        .await
        .expect("launch");

    let requested = until("the request", || async {
        chain_payloads(&rig.h, &id, "thread_input_requested")
            .await
            .into_iter()
            .next()
    })
    .await;
    assert_eq!(requested["source"], "graph_step");
    assert_eq!(requested["prompt"], "Ship 2.1?");
    let ask_id = requested["ask_id"].as_str().expect("ask id").to_owned();
    until("the run to stop awaiting input", || async {
        chain_payloads(&rig.h, &id, "run_stopped")
            .await
            .into_iter()
            .find(|stop| stop["ask_id"] == ask_id.as_str())
    })
    .await;

    rig.h.restart().await.expect("restart the node");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        chain_payloads(&rig.h, &id, "run_resumed").await.is_empty(),
        "a restart must not resume a run that waits for an answer"
    );
    assert!(
        !nodes_started(&rig, &id)
            .await
            .contains(&"shipped".to_owned())
    );

    let (status, body) = rig
        .h
        .post_execute(
            "service:threads/answer",
            ".",
            json!({
                "thread_id": id,
                "ask_id": ask_id,
                "request_digest": requested["request_digest"],
                "option_set_digest": requested["option_set_digest"],
                "option_id": "ship",
            }),
        )
        .await
        .expect("answer");
    assert!(status.is_success(), "answer refused: {status} {body}");

    // The run finishes on whichever thread carries it: a successor cut when
    // the run parked, or the asking thread when a restart recovered it first.
    until("the resumed run to finish", || completed_chain(&rig, &id)).await;
    let nodes = nodes_started(&rig, &id).await;
    assert!(nodes.contains(&"shipped".to_owned()), "{nodes:?}");
    assert!(!nodes.contains(&"held".to_owned()), "{nodes:?}");
    assert_eq!(
        chain_payloads(&rig.h, &id, "thread_input_requested")
            .await
            .len(),
        1,
        "the resumed node found its answer and asked nothing"
    );
    let resumed = chain_payloads(&rig.h, &id, "run_resumed").await;
    assert_eq!(resumed.len(), 1);
    assert_eq!(resumed[0]["cause"]["kind"], "input_answered");
    assert_eq!(resumed[0]["cause"]["option_id"], "ship");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_graph_without_the_ask_permission_fails_the_node_and_parks_nothing() {
    let rig = rig().await;
    plant(&rig, "");
    let id = launch_graph_on(&rig, "graph:ask_graph", json!({}))
        .await
        .expect("launch");
    let (status, _) = wait_terminal(&rig.h, &id, MAX_WAIT).await;
    assert_ne!(status, "completed");
    let failed: Vec<Value> = chain_payloads(&rig.h, &id, "thread_failed").await;
    let shown = format!("{failed:?} {:?}", chain_event_list(&rig.h, &id).await.len());
    assert!(
        chain_payloads(&rig.h, &id, "thread_input_requested")
            .await
            .is_empty(),
        "{shown}"
    );
    assert!(chain_payloads(&rig.h, &id, "run_stopped").await.is_empty());
    assert!(
        failed
            .iter()
            .any(|event| event.to_string().contains("input_request_not_permitted")),
        "{shown}"
    );
}
