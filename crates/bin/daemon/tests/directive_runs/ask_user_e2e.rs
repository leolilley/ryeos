//! The built-in `ask_user` tool end to end against the scripted chat stub: a
//! directive asks a person, the run waits across a node restart, an answer
//! resumes it, and the model is not sampled again for the ask. A directive
//! that does not hold the tool's capability is never offered the tool, and a
//! call it makes anyway writes no request and parks nothing.
//!
//! These need the bundle bins, so run them with a bundle state that matches
//! the branch.

use crate::stub_rig;

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use stub_rig::{
    Rig, RigOptions, chain_event_list, chain_payloads, event_histogram, launch_on, start_rig,
    status_of, wait_terminal,
};

const MAX_WAIT: Duration = Duration::from_secs(180);

fn execution() -> String {
    "category: \"ryeos-runtime\"\nretries: 3\nbackoff_base_ms: 100\nbackoff_max_ms: 1000\n"
        .to_string()
}

const ASK_SCRIPT: &str = "steps:
  - tool_calls:
      - { id: \"ask1\", name: ask_user, arguments: { prompt: \"Delete the scratch branch?\", options: [{ id: \"yes\", label: \"Go ahead\" }, { id: \"no\", label: \"Leave it\" }] } }
  - text: done
";

fn offers(body: &Value, tool: &str) -> bool {
    body.get("tools")
        .and_then(Value::as_array)
        .is_some_and(|tools| tools.iter().any(|entry| entry.to_string().contains(tool)))
}

/// What the rig shows of a run that did not do what the test waited for.
async fn describe(rig: &Rig, id: &str) -> String {
    let requests = rig.stub.requests().await;
    let last = requests
        .last()
        .map(|request| request.body.to_string())
        .unwrap_or_default();
    let tail: String = last
        .chars()
        .rev()
        .take(1500)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let results = chain_payloads(&rig.h, id, "tool_call_result").await;
    let results: String = results
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join(" | ");
    let results: String = results.chars().take(1500).collect();
    let failed = chain_payloads(&rig.h, id, "thread_failed").await;
    let failed: String = failed
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join(" | ");
    let failed: String = failed
        .chars()
        .rev()
        .take(4000)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let mut threads = std::collections::BTreeSet::new();
    for (thread, _, _) in chain_event_list(&rig.h, id).await {
        threads.insert(thread);
    }
    let mut statuses = Vec::new();
    for thread in &threads {
        statuses.push(format!("{thread}={}", status_of(&rig.h, thread).await));
    }
    format!(
        "thread_statuses=[{}] status={} chain={} model_requests={} tool_results={results} thread_failed={failed} last_request_tail={tail}",
        statuses.join(", "),
        status_of(&rig.h, id).await,
        event_histogram(&rig.h, id).await,
        requests.len(),
    )
}

/// `Some(())` once every thread of the chain has settled and one of them
/// completed.
async fn completed_chain(rig: &Rig, id: &str) -> Option<()> {
    let mut threads = std::collections::BTreeSet::new();
    for (thread, _, _) in chain_event_list(&rig.h, id).await {
        threads.insert(thread);
    }
    let mut completed = false;
    for thread in &threads {
        match status_of(&rig.h, thread).await.as_str() {
            "completed" => completed = true,
            "continued" => {}
            _ => return None,
        }
    }
    completed.then_some(())
}

async fn until<T, F, Fut>(rig: &Rig, id: &str, what: &str, mut probe: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let start = Instant::now();
    loop {
        if let Some(found) = probe().await {
            return found;
        }
        if start.elapsed() >= MAX_WAIT {
            panic!("timed out waiting for {what}: {}", describe(rig, id).await);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Run `script` to its ask, optionally restart the node while it waits,
/// answer `no`, and check the run finished having sampled the model twice and
/// asked once. Returns the rig and the chain root.
async fn ask_and_answer(script: &str, restart: bool) -> (Rig, String) {
    let mut rig = start_rig(
        script,
        RigOptions {
            exec_yaml: Some(execution()),
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    let id = launch_on(&rig).await.expect("launch");

    // The run asks and parks: the request is on its chain, and the model has
    // been sampled once.
    let requested = until(&rig, &id, "the request", || async {
        chain_payloads(&rig.h, &id, "thread_input_requested")
            .await
            .into_iter()
            .next()
    })
    .await;
    assert_eq!(requested["source"], "directive");
    let ask_id = requested["ask_id"].as_str().expect("ask id").to_owned();
    until(&rig, &id, "the run to stop awaiting input", || async {
        chain_payloads(&rig.h, &id, "run_stopped")
            .await
            .into_iter()
            .find(|stop| stop["ask_id"] == ask_id.as_str())
    })
    .await;
    assert_eq!(rig.stub.requests().await.len(), 1);
    assert!(offers(&rig.stub.requests().await[0].body, "ask_user"));

    // The node restarts while the run waits; nothing resumes it.
    if restart {
        rig.h.restart().await.expect("restart the node");
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(
            chain_payloads(&rig.h, &id, "run_resumed").await.is_empty(),
            "a restart must not resume a run that waits for an answer"
        );
        assert_eq!(rig.stub.requests().await.len(), 1);
    }

    // A person answers; the run resumes and finishes with the answer.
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
                "option_id": "no",
            }),
        )
        .await
        .expect("answer");
    assert!(status.is_success(), "answer refused: {status} {body}");

    // The run finishes on whichever thread carries it: a successor cut when
    // the run parked, or the same thread when a restart recovered it before
    // that cut committed. Either way the chain holds one completed thread and
    // no thread still live.
    until(&rig, &id, "the resumed run to finish", || async {
        completed_chain(&rig, &id).await
    })
    .await;

    // The model was sampled once for the ask and once after the answer, whose
    // tool result is the chosen option; it was not asked to choose again.
    let requests = rig.stub.requests().await;
    assert_eq!(requests.len(), 2, "one sample before the ask, one after");
    let after = requests[1].body.to_string();
    assert!(
        after.contains("Leave it"),
        "the tool result carries the chosen option: {after}"
    );
    assert_eq!(
        chain_payloads(&rig.h, &id, "thread_input_requested")
            .await
            .len(),
        1,
        "the resumed call found its answer and asked nothing"
    );
    let resumed = chain_payloads(&rig.h, &id, "run_resumed").await;
    assert_eq!(resumed.len(), 1);
    assert_eq!(resumed[0]["cause"]["kind"], "input_answered");
    assert_eq!(resumed[0]["cause"]["option_id"], "no");
    (rig, id)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directive_asks_waits_across_a_restart_and_carries_on_with_the_answer() {
    let (_rig, _id) = ask_and_answer(ASK_SCRIPT, true).await;
}

/// The number of times the plain tool ran on the chain: its start and its
/// result are each recorded once per run of the call.
async fn plain_runs(rig: &Rig, id: &str) -> (usize, usize) {
    let starts = chain_payloads(&rig.h, id, "tool_call_start").await;
    let results = chain_payloads(&rig.h, id, "tool_call_result").await;
    let count = |events: &[Value]| {
        events
            .iter()
            .filter(|event| event.to_string().contains("bulk_bulk"))
            .count()
    };
    (count(&starts), count(&results))
}

const ASK_THEN_PLAIN: &str = "steps:
  - tool_calls:
      - { id: \"ask1\", name: ask_user, arguments: { prompt: \"Delete the scratch branch?\", options: [{ id: \"yes\", label: \"Go ahead\" }, { id: \"no\", label: \"Leave it\" }] } }
      - { id: \"plain1\", name: bulk_bulk, arguments: {} }
  - text: done
";

const PLAIN_THEN_ASK: &str = "steps:
  - tool_calls:
      - { id: \"plain1\", name: bulk_bulk, arguments: {} }
      - { id: \"ask1\", name: ask_user, arguments: { prompt: \"Delete the scratch branch?\", options: [{ id: \"yes\", label: \"Go ahead\" }, { id: \"no\", label: \"Leave it\" }] } }
  - text: done
";

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_call_after_the_ask_in_one_step_runs_once_after_the_answer() {
    let (rig, id) = ask_and_answer(ASK_THEN_PLAIN, false).await;
    assert_eq!(
        plain_runs(&rig, &id).await,
        (1, 1),
        "the call after the question never ran before the answer and ran once after"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_call_before_the_ask_in_one_step_runs_once_and_is_not_repeated() {
    let (rig, id) = ask_and_answer(PLAIN_THEN_ASK, false).await;
    assert_eq!(
        plain_runs(&rig, &id).await,
        (1, 1),
        "the call before the question ran once and the resume did not repeat it"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directive_without_the_ask_capability_is_not_offered_the_tool_and_parks_nothing() {
    let rig = start_rig(
        ASK_SCRIPT,
        RigOptions {
            exec_yaml: Some(execution()),
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    // The probe directive declares every tool; this one declares only a tool
    // that is not `ask_user`.
    let path = rig.project.path().join(".ryeos/directives/probe/run.md");
    let body = "---\nname: run\ncategory: \"probe\"\ndescription: \"no ask\"\ninputs:\n  - name: name\n    type: string\n    required: false\nmodel:\n  tier: general\nrequires:\n  capabilities:\n    declared:\n      - \"ryeos.execute.tool.bulk/*\"\n---\nReport completion.\n";
    std::fs::write(
        &path,
        lillux::signature::sign_content(body, &rig.publisher, "<!--", Some("-->")),
    )
    .expect("replant the directive");
    let id = launch_on(&rig).await.expect("launch");
    let (status, _) = wait_terminal(&rig.h, &id, MAX_WAIT).await;
    assert_eq!(status, "completed");
    let requests = rig.stub.requests().await;
    assert!(
        !offers(&requests[0].body, "ask_user"),
        "the tool is not offered"
    );
    assert!(
        chain_payloads(&rig.h, &id, "thread_input_requested")
            .await
            .is_empty()
    );
    assert!(chain_payloads(&rig.h, &id, "run_stopped").await.is_empty());
}
