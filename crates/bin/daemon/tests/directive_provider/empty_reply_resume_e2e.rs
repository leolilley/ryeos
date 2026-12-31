//! An answered empty-reply correction leaves the request, and a run resumed
//! after a restart sends the same request the live run held when it was cut.
//!
//! These need the bundle bins, so run them with a bundle state that matches
//! the branch.

use crate::stub_rig;

use std::time::{Duration, Instant};

use serde_json::Value;
use stub_rig::{RigOptions, launch_on, start_rig, wait_terminal};

const MAX_WAIT: Duration = Duration::from_secs(120);

const CORRECTION: &str = "Call a tool or give your answer.";

const REASONING_CAPTURE: &str =
    "reasoning:\n  capture:\n    - {id: text, kind: text_delta, fields: [reasoning_content]}\n";

const HELD_REPLY: &str = "  - delay_ms: 600000\n    text: \"never delivered\"\n";

fn execution() -> String {
    "category: \"ryeos-runtime\"\nretries: 3\nbackoff_base_ms: 100\nbackoff_max_ms: 1000\nunknown_outcome_retry:\n  max_retries: 2\n  on: [timeout, send, mid_stream]\n".to_string()
}

async fn wait_for_requests(rig: &stub_rig::Rig, count: usize) {
    let until = Instant::now() + MAX_WAIT;
    while rig.stub.requests().await.len() < count {
        assert!(Instant::now() < until, "request {count} never arrived");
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

/// Runs `script` until request number `held` is cut by a restart, and returns
/// the live request body for that turn and the one the resumed run sent in its
/// place.
async fn live_and_resumed(script: &str, held: usize, policy_extra: &str) -> (Value, Value) {
    let mut rig = start_rig(
        script,
        RigOptions {
            header_extra: "provider_contact: repeatable\nlimits:\n  spend_usd: \"3\"\n",
            exec_yaml: Some(execution()),
            provider_top_extra: format!(
                "empty_replies:\n  max_consecutive: 3\n  message: \"{CORRECTION}\"\n{policy_extra}"
            ),
            provider_schemas_extra: REASONING_CAPTURE.to_string(),
            marker_sleep_seconds: 0,
            paid_provider: true,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    let id = launch_on(&rig).await.expect("launch");
    wait_for_requests(&rig, held).await;
    let live = rig.stub.request_bodies().await[held - 1].clone();
    restart_mid_call(&mut rig).await;
    let (status, _) = wait_terminal(&rig.h, &id, MAX_WAIT).await;
    assert_eq!(status, "completed");
    let bodies = rig.stub.request_bodies().await;
    let resumed = bodies[held].clone();
    rig.h.kill_daemon().await.expect("stop the node");
    (live, resumed)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_holding_an_unanswered_correction_is_the_same_after_a_restart() {
    let script = format!(
        "steps:\n  - reasoning: \"EMPTY_REPLY_REASONING\"\n{HELD_REPLY}  - text: \"the real answer\"\n"
    );
    let (live, resumed) = live_and_resumed(&script, 2, "").await;
    assert!(live["messages"].to_string().contains(CORRECTION), "{live}");
    assert_eq!(live["messages"], resumed["messages"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_after_an_answered_correction_is_the_same_after_a_restart() {
    let script = format!(
        "steps:\n  - reasoning: \"EMPTY_REPLY_REASONING\"\n  - tool_calls:\n      - name: noop\n        arguments: {{}}\n{HELD_REPLY}  - text: \"the real answer\"\n"
    );
    let (live, resumed) = live_and_resumed(&script, 3, "").await;
    assert!(!live["messages"].to_string().contains(CORRECTION), "{live}");
    assert_eq!(live["messages"], resumed["messages"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_after_a_second_empty_streak_is_the_same_after_a_restart() {
    let script = format!(
        "steps:\n  - reasoning: \"EMPTY_REPLY_REASONING\"\n  - tool_calls:\n      - name: noop\n        arguments: {{}}\n  - reasoning: \"EMPTY_REPLY_REASONING\"\n{HELD_REPLY}  - text: \"the real answer\"\n"
    );
    let (live, resumed) = live_and_resumed(&script, 4, "").await;
    assert_eq!(live["messages"], resumed["messages"]);
}
