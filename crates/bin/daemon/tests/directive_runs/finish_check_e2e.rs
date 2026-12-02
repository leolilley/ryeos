//! The signed finish check end to end against the scripted chat stub: a reply
//! with no tool call does not end the run while a `finish_check` hook rejects
//! it, the model is shown only the hook's signed text, and a check that cannot
//! be satisfied, cannot run or answers outside its shape ends the run failed
//! with a typed code, never as a success.
//!
//! Every test here shows the mechanism: the runtime sends a different request
//! and ends the run differently. None shows that a real model does better work.
//!
//! These need the bundle bins, so run them with a bundle state that matches
//! the branch.

#[path = "../common/stub_rig.rs"]
mod stub_rig;

use std::time::{Duration, Instant};

use serde_json::Value;
use stub_rig::{RigOptions, chain_event_list, launch_on, start_rig, wait_terminal};

const MAX_WAIT: Duration = Duration::from_secs(120);

fn execution() -> String {
    "category: \"ryeos-runtime\"\nretries: 3\nbackoff_base_ms: 100\nbackoff_max_ms: 1000\n"
        .to_string()
}

fn restart_execution() -> String {
    let mut yaml = execution();
    yaml.push_str("unknown_outcome_retry:\n  max_retries: 2\n  on: [timeout, send, mid_stream]\n");
    yaml
}

/// A `finish_check` hook running `$tool`, with one signed text and `$limit`
/// rejections allowed in the run, as directive frontmatter.
macro_rules! check_header {
    ($tool:literal, $limit:literal) => {
        check_header!($tool, $limit, "")
    };
    ($tool:literal, $limit:literal, $prefix:literal) => {
        concat!(
            $prefix,
            "hooks:\n  - id: finish\n    event: finish_check\n    result: verdict\n    steer:\n      limit: ",
            $limit,
            "\n      texts:\n        unread: \"SIGNED_WORDS attempt {attempt} turn {turn} left {remaining}\"\n    action:\n      primary: execute\n      item_id: \"tool:",
            $tool,
            "/",
            $tool,
            "\"\n      ref_bindings: {}\n      params: {}\n"
        )
    };
}

fn options(header: &'static str) -> RigOptions<'static> {
    RigOptions {
        header_extra: header,
        exec_yaml: Some(execution()),
        marker_sleep_seconds: 0,
        ..RigOptions::default()
    }
}

async fn run(script: &str, options: RigOptions<'_>) -> (stub_rig::Rig, String, String) {
    let rig = start_rig(script, options).await.expect("start rig");
    let id = launch_on(&rig).await.expect("launch");
    let (status, _) = wait_terminal(&rig.h, &id, MAX_WAIT).await;
    (rig, id, status)
}

async fn wait_for_held_request(rig: &stub_rig::Rig) {
    let until = Instant::now() + MAX_WAIT;
    while rig.stub.requests().await.len() < 2 {
        assert!(Instant::now() < until, "the held request never arrived");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn restart_mid_call(rig: &mut stub_rig::Rig) {
    rig.h.kill_daemon().await.expect("kill the node mid-call");
    let db = rig
        .h
        .state_path
        .join(ryeos_engine::AI_DIR)
        .join("state/runtime.sqlite3");
    ryeos_app::test_support::read_existing_runtime(&db, |connection| {
        connection.execute("UPDATE thread_runtime SET resume_attempts = 0", [])?;
        Ok(())
    });
    rig.h.respawn_with(|_| {}).await.expect("restart the node");
}

async fn record(rig: &stub_rig::Rig, thread_id: &str) -> String {
    rig.h
        .get_thread(thread_id)
        .await
        .ok()
        .flatten()
        .map(|record| record.to_string())
        .unwrap_or_default()
}

fn finish_check_inputs(events: &[(String, String, Value)]) -> Vec<&Value> {
    events
        .iter()
        .filter(|(_, kind, payload)| {
            kind == "cognition_in"
                && payload["origin"] == "harness"
                && payload["kind"]
                    .as_str()
                    .is_some_and(|kind| kind.starts_with("finish_check_turn_"))
        })
        .map(|(_, _, payload)| payload)
        .collect()
}

const DONE_CALL_DONE: &str = "steps:\n  - text: done\n  - tool_calls:\n      - name: noop\n        arguments: {}\n  - text: done\n";

#[tokio::test(flavor = "multi_thread")]
async fn without_a_check_a_plain_done_ends_the_run_at_turn_one() {
    let (rig, _, status) = run(DONE_CALL_DONE, options("")).await;
    assert_eq!(status, "completed");
    assert_eq!(rig.stub.requests().await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_finish_takes_another_turn_with_only_the_signed_words() {
    let (rig, id, status) = run(DONE_CALL_DONE, options(check_header!("verdict_once", 2))).await;
    assert_eq!(status, "completed");
    let bodies = rig.stub.request_bodies().await;
    assert_eq!(bodies.len(), 3, "the rejected finish, the call, the finish");
    let second = bodies[1]["messages"].to_string();
    assert!(
        second.contains("SIGNED_WORDS attempt 1 turn 1 left 1"),
        "{second}"
    );
    let events = chain_event_list(&rig.h, &id).await;
    let inputs = finish_check_inputs(&events);
    assert_eq!(inputs.len(), 1, "{inputs:?}");
    assert_eq!(inputs[0]["kind"], "finish_check_turn_1_attempt_1");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_check_that_never_passes_ends_the_run_failed_with_its_code() {
    let script = "steps:\n  - repeat: 6\n    text: done\n";
    let (rig, id, status) = run(script, options(check_header!("verdict_never", 2))).await;
    assert_eq!(status, "failed", "never a success");
    assert_eq!(rig.stub.requests().await.len(), 3);
    let record = record(&rig, &id).await;
    assert!(
        record.contains("finish_check_retries_exhausted"),
        "{record}"
    );
    let events = chain_event_list(&rig.h, &id).await;
    assert_eq!(finish_check_inputs(&events).len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_result_carrying_free_text_fails_the_run_and_the_text_never_reaches_the_model() {
    let script = "steps:\n  - repeat: 3\n    text: done\n";
    let (rig, id, status) = run(script, options(check_header!("verdict_free", 2))).await;
    assert_eq!(status, "failed");
    let bodies = rig.stub.request_bodies().await;
    assert_eq!(bodies.len(), 1);
    assert!(!bodies[0].to_string().contains("FREE_TEXT_FROM_A_TOOL"));
    let record = record(&rig, &id).await;
    assert!(record.contains("finish_check_invalid"), "{record}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_the_hook_did_not_sign_fails_the_run() {
    let script = "steps:\n  - repeat: 3\n    text: done\n";
    let (rig, id, status) = run(script, options(check_header!("verdict_unknown", 2))).await;
    assert_eq!(status, "failed");
    assert_eq!(rig.stub.requests().await.len(), 1);
    assert!(record(&rig, &id).await.contains("finish_check_invalid"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_check_that_cannot_run_fails_the_run_closed() {
    let script = "steps:\n  - repeat: 3\n    text: done\n";
    let (rig, id, status) = run(script, options(check_header!("verdict_broken", 2))).await;
    assert_eq!(status, "failed");
    assert_eq!(rig.stub.requests().await.len(), 1);
    assert!(record(&rig, &id).await.contains("finish_check_failed"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejection_with_no_turn_left_ends_with_the_turn_limits_own_code() {
    let script = "steps:\n  - repeat: 3\n    text: done\n";
    let mut opts = options(check_header!("verdict_never", 2));
    opts.limits = Some((1, 5));
    let (rig, id, status) = run(script, opts).await;
    assert_eq!(status, "failed");
    assert_eq!(
        rig.stub.requests().await.len(),
        1,
        "a rejection adds no turn"
    );
    let record = record(&rig, &id).await;
    assert!(record.contains("turn_limit_exceeded"), "{record}");
    assert!(
        !record.contains("finish_check_retries_exhausted"),
        "the limit ended the run first: {record}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_finish_survives_a_mid_run_restart_and_completes() {
    let script = "steps:\n  - text: done\n  - delay_ms: 600000\n    text: \"never delivered\"\n  - tool_calls:\n      - name: noop\n        arguments: {}\n  - text: done\n";
    let mut rig = start_rig(
        script,
        RigOptions {
            header_extra: check_header!(
                "verdict_once",
                2,
                "provider_contact: repeatable\nlimits:\n  spend_usd: \"3\"\n"
            ),
            exec_yaml: Some(restart_execution()),
            marker_sleep_seconds: 0,
            paid_provider: true,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    let id = launch_on(&rig).await.expect("launch");

    wait_for_held_request(&rig).await;
    let requests = rig.stub.requests().await;
    let second = requests[1].body["messages"].to_string();
    assert!(
        second.contains("SIGNED_WORDS attempt 1 turn 1 left 1"),
        "{second}"
    );

    restart_mid_call(&mut rig).await;
    let (status, _) = wait_terminal(&rig.h, &id, MAX_WAIT).await;
    assert_eq!(status, "completed");
    let bodies = rig.stub.request_bodies().await;
    assert_eq!(
        bodies.len(),
        4,
        "the cut call was retried once, then the tool answer and finish"
    );
    let third = bodies[2]["messages"].to_string();
    assert!(
        third.contains("SIGNED_WORDS attempt 1 turn 1 left 1"),
        "the resumed request kept the signed rejection: {third}"
    );
    let events = chain_event_list(&rig.h, &id).await;
    assert_eq!(
        finish_check_inputs(&events).len(),
        1,
        "the restart did not reject turn 1 again"
    );
    rig.h.kill_daemon().await.expect("stop the node");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejection_on_the_last_turn_under_a_spend_limit_ends_with_budget_exceeded() {
    let script = "steps:\n  - repeat: 3\n    text: done\n";
    let mut opts = options(check_header!(
        "verdict_never",
        2,
        "limits:\n  spend_usd: \"0.72769\"\n"
    ));
    opts.paid_provider = true;
    let (rig, id, status) = run(script, opts).await;
    assert_eq!(status, "failed");
    assert_eq!(
        rig.stub.requests().await.len(),
        1,
        "turn 1 settled for 70_000 nanos, leaving less than turn 2's reservation"
    );
    let record = record(&rig, &id).await;
    assert!(record.contains("budget_exceeded"), "{record}");
    assert!(
        !record.contains("finish_check_retries_exhausted"),
        "the spend limit ended the run first: {record}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_notice_appears_in_the_next_request_body_is_bounded_and_survives_restart() {
    let script = "steps:\n  - tool_calls:\n      - name: noop\n        arguments: {}\n  - delay_ms: 600000\n    text: \"never delivered\"\n  - tool_calls:\n      - name: noop\n        arguments: {}\n  - text: done\n";
    let header = "provider_contact: repeatable\nlimits:\n  spend_usd: \"3\"\nhooks:\n  - id: remind\n    event: after_step\n    result: notice\n    steer:\n      limit: 1\n      texts:\n        remind: \"NOTICE_WORDS turn {turn} seq {attempt} left {remaining}\"\n    action:\n      primary: execute\n      item_id: \"tool:notice_always/notice_always\"\n      ref_bindings: {}\n      params: {}\n";
    let mut rig = start_rig(
        script,
        RigOptions {
            header_extra: header,
            exec_yaml: Some(restart_execution()),
            marker_sleep_seconds: 0,
            paid_provider: true,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    let id = launch_on(&rig).await.expect("launch");

    wait_for_held_request(&rig).await;
    let requests = rig.stub.requests().await;
    let second = requests[1].body["messages"].to_string();
    assert!(
        second.contains("NOTICE_WORDS turn 1 seq 1 left 0"),
        "the next request carries the signed notice: {second}"
    );

    restart_mid_call(&mut rig).await;
    let (status, _) = wait_terminal(&rig.h, &id, MAX_WAIT).await;
    assert_eq!(status, "completed");
    let bodies = rig.stub.request_bodies().await;
    assert_eq!(
        bodies.len(),
        4,
        "the cut call was retried once, then the bounded hook and finish"
    );
    let third = bodies[2]["messages"].to_string();
    assert!(
        third.contains("NOTICE_WORDS turn 1 seq 1 left 0"),
        "the resumed request kept the signed notice: {third}"
    );
    let events = chain_event_list(&rig.h, &id).await;
    let notices: Vec<&Value> = events
        .iter()
        .filter(|(_, kind, payload)| {
            kind == "cognition_in"
                && payload["origin"] == "harness"
                && payload["kind"]
                    .as_str()
                    .is_some_and(|kind| kind.starts_with("notice_turn_"))
        })
        .map(|(_, _, payload)| payload)
        .collect();
    assert_eq!(
        notices.len(),
        1,
        "the second after_step notice was dropped at the rebuilt limit: {notices:?}"
    );
    assert_eq!(notices[0]["kind"], "notice_turn_1_seq_1");
    rig.h.kill_daemon().await.expect("stop the node");
}

/// The provider's signed wire form for a required tool call, spliced under
/// its `schemas:` (the chat-completions form; the rig indents it).
const TOOL_CHOICE_SCHEMA: &str = "tool_choice:\n  any: {tool_choice: required}\n  named: {tool_choice: {type: function, function: {name: \"{name}\"}}}\n";

fn forced_options(header: &'static str) -> RigOptions<'static> {
    RigOptions {
        provider_schemas_extra: TOOL_CHOICE_SCHEMA.to_string(),
        ..options(header)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_finish_requires_a_tool_call_on_the_next_turn_only() {
    let header = check_header!("verdict_once", 2, "require_tool_after_rejection: true\n");
    let (rig, _, status) = run(DONE_CALL_DONE, forced_options(header)).await;
    assert_eq!(status, "completed");
    let bodies = rig.stub.request_bodies().await;
    assert_eq!(bodies.len(), 3, "the rejected finish, the call, the finish");
    assert!(
        bodies[0].get("tool_choice").is_none(),
        "the first turn is not forced: {}",
        bodies[0]
    );
    assert_eq!(
        bodies[1]["tool_choice"], "required",
        "the turn after the rejection carries the provider's signed form"
    );
    assert!(
        bodies[2].get("tool_choice").is_none(),
        "the call answered the requirement; the next turn is free: {}",
        bodies[2]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forced_turn_a_provider_ignores_is_still_caught_by_the_finish_check() {
    // The stub ignores `tool_choice` and answers with text: the request
    // carried the requirement, and the no-call finish goes back through the
    // check, which ends the run with its own code.
    let script = "steps:\n  - repeat: 6\n    text: done\n";
    let header = check_header!("verdict_never", 2, "require_tool_after_rejection: true\n");
    let (rig, id, status) = run(script, forced_options(header)).await;
    assert_eq!(status, "failed", "never a success");
    let bodies = rig.stub.request_bodies().await;
    assert_eq!(bodies.len(), 3, "{bodies:?}");
    assert!(bodies[0].get("tool_choice").is_none());
    assert_eq!(bodies[1]["tool_choice"], "required");
    assert_eq!(bodies[2]["tool_choice"], "required");
    let record = record(&rig, &id).await;
    assert!(
        record.contains("finish_check_retries_exhausted"),
        "{record}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_required_call_the_provider_cannot_express_is_refused_at_admission() {
    for header in ["tool_choice: any\n", "require_tool_after_rejection: true\n"] {
        let mut rig = start_rig(DONE_CALL_DONE, options(header))
            .await
            .expect("start rig");
        let error = launch_on(&rig)
            .await
            .expect_err("a provider with no tool_choice form must refuse the launch");
        let message = format!("{error:#}");
        assert!(message.contains("tool_choice_unsupported"), "{message}");
        assert!(
            rig.stub.requests().await.is_empty(),
            "nothing reached the provider, and no prompt line stood in"
        );
        rig.h.kill_daemon().await.expect("stop the node");
    }
}

/// The code of the run's recorded runtime failure.
async fn failure_code(rig: &stub_rig::Rig, thread_id: &str) -> String {
    fn find(value: &Value) -> Option<String> {
        match value {
            Value::Object(map) => (map.get("kind").and_then(Value::as_str)
                == Some("runtime_failure"))
            .then(|| map.get("code").and_then(Value::as_str).map(str::to_owned))
            .flatten()
            .or_else(|| map.values().find_map(find)),
            Value::Array(items) => items.iter().find_map(find),
            _ => None,
        }
    }
    let record = rig
        .h
        .get_thread(thread_id)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    find(&record).unwrap_or_else(|| format!("no runtime failure in {record}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_named_tool_the_turn_does_not_offer_ends_the_run_with_its_own_code() {
    let (rig, id, status) = run(
        DONE_CALL_DONE,
        forced_options("tool_choice: not_an_offered_tool\n"),
    )
    .await;
    assert_eq!(status, "failed", "never a success");
    assert_eq!(
        failure_code(&rig, &id).await,
        "tool_choice_tool_unavailable"
    );
    assert!(
        rig.stub.requests().await.is_empty(),
        "nothing reached the provider"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_forced_turn_after_a_rejection_survives_a_mid_call_restart() {
    let script = "steps:\n  - text: done\n  - delay_ms: 600000\n    text: \"never delivered\"\n  - tool_calls:\n      - name: noop\n        arguments: {}\n  - text: done\n";
    let mut rig = start_rig(
        script,
        RigOptions {
            header_extra: check_header!(
                "verdict_once",
                2,
                "provider_contact: repeatable\nrequire_tool_after_rejection: true\nlimits:\n  spend_usd: \"3\"\n"
            ),
            exec_yaml: Some(restart_execution()),
            marker_sleep_seconds: 0,
            paid_provider: true,
            provider_schemas_extra: TOOL_CHOICE_SCHEMA.to_string(),
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    let id = launch_on(&rig).await.expect("launch");

    wait_for_held_request(&rig).await;
    assert_eq!(rig.stub.requests().await[1].body["tool_choice"], "required");

    restart_mid_call(&mut rig).await;
    let (status, _) = wait_terminal(&rig.h, &id, MAX_WAIT).await;
    assert_eq!(status, "completed");
    let bodies = rig.stub.request_bodies().await;
    assert_eq!(
        bodies.len(),
        4,
        "the cut call retried, the call, the finish"
    );
    assert_eq!(
        bodies[2]["tool_choice"], "required",
        "the resumed turn is still the one after the rejection"
    );
    assert!(bodies[3].get("tool_choice").is_none(), "{}", bodies[3]);
    rig.h.kill_daemon().await.expect("stop the node");
}
