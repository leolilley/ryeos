//! A daemon restart in the middle of a run with a run deadline, held at a
//! durable stage instead of raced.
//!
//! The directive runtime reports the stage `tool_observation_recorded` (a tool
//! result is durable, no provider attempt is open) and blocks there; the test
//! kills the daemon at that known boundary and brings it back, with no sleeps
//! and no polling for a moment to strike. Two classes follow from the sealed
//! reserve:
//!
//! - a restart with at least the sealed reserve left resumes the run, which
//!   ends at its own hard stop with the structured deadline result, one
//!   wrap-up, and the same deadline row;
//! - a restart with less than the reserve left cannot start a runtime that
//!   could settle, so the daemon settles the thread itself with the typed
//!   deadline stop, again with the same deadline row.
//!
//! Neither ends with `runtime_exited_without_callback_finalization`. These
//! need a daemon built with `crash-qualification-test-support` and populated
//! bundles.
#![cfg(all(unix, feature = "crash-qualification-test-support"))]

use ryeosd::test_support as common;

#[path = "common/stub_rig.rs"]
mod stub_rig;
use stub_rig::*;

use std::time::Duration;

use common::DaemonHarness;
use serde_json::{Value, json};

const STAGE: &str = "tool_observation_recorded";
const RESERVE_MS: i64 = 20_000;
const WRAP_UP_HEADER: &str =
    "limits:\n  wrap_up_seconds: 20\n  deadline:\n    reserve_seconds: 20\n";
const NO_WRAP_UP_HEADER: &str =
    "limits:\n  wrap_up_seconds: 0\n  deadline:\n    reserve_seconds: 20\n";
const FALLBACK: &str = "runtime_exited_without_callback_finalization";

fn find_deadline_result(value: &Value) -> Option<&Value> {
    match value {
        Value::Object(map) => {
            if map.contains_key("phase") && map.contains_key("stopped_at_ms") {
                return Some(value);
            }
            map.values().find_map(find_deadline_result)
        }
        Value::Array(items) => items.iter().find_map(find_deadline_result),
        _ => None,
    }
}

async fn deadline_result(h: &DaemonHarness, id: &str) -> Option<Value> {
    let record = h.get_thread(id).await.ok().flatten()?;
    find_deadline_result(&record).cloned()
}

async fn wrap_up_inputs(rig: &Rig, root: &str) -> Vec<Value> {
    chain_payloads(&rig.h, root, "cognition_in")
        .await
        .into_iter()
        .filter(|payload| payload.get("kind").and_then(Value::as_str) == Some("deadline_wrap_up"))
        .collect()
}

fn accounting_deadlines(h: &DaemonHarness) -> Vec<i64> {
    let db = h
        .state_path
        .join(ryeos_engine::AI_DIR)
        .join("state")
        .join(ryeos_app::accounting_db::ACCOUNTING_DB_FILENAME);
    ryeos_app::test_support::read_existing_accounting(&db, |connection| {
        let mut statement =
            connection.prepare("SELECT deadline_at_ms FROM execution_resource_budget")?;
        let rows = statement
            .query_map([], |row| row.get::<_, i64>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    })
}

/// Launch, hold the runtime at the stage, kill the node there and bring it back.
async fn restart_at_the_stage(rig: &mut Rig, run_timeout: u64) -> (String, Vec<i64>) {
    let id = launch_on_with(rig, json!({"run_timeout": run_timeout}))
        .await
        .expect("launch");
    rig.phase_gate
        .as_mut()
        .expect("the rig has a phase gate")
        .wait_reached()
        .await
        .expect("the runtime reached the stage");
    rig.h
        .kill_daemon()
        .await
        .expect("kill the node at the stage");
    let before = accounting_deadlines(&rig.h);
    assert_eq!(before.len(), 1, "one execution budget row: {before:?}");
    rig.h.respawn_with(|_| {}).await.expect("restart the node");
    (id, before)
}

/// A restart at a durable stage with the whole reserve still left resumes the
/// run; it ends at the runtime's own hard stop with the structured result.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_with_the_reserve_left_resumes_to_the_runtimes_own_hard_stop() {
    let script = "steps:\n  - repeat: 300\n    delay_ms: 1000\n    tool_calls:\n      - { id: \"call_{n}\", name: noop_noop, arguments: {} }\n";
    let mut rig = start_rig(
        script,
        RigOptions {
            header_extra: WRAP_UP_HEADER,
            phase_cut: Some(STAGE),
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    let (id, before) = restart_at_the_stage(&mut rig, 70).await;

    let (status, _) = wait_terminal(&rig.h, &id, Duration::from_secs(150)).await;
    let detail = thread_detail(&rig.h, &id, 4000).await;
    assert_eq!(status, "timed_out", "detail: {detail}");
    assert!(!detail.contains(FALLBACK), "no lost finalization: {detail}");
    let result = deadline_result(&rig.h, &id)
        .await
        .unwrap_or_else(|| panic!("no structured deadline result: {detail}"));
    assert_eq!(result["outcome"], "deadline", "{result}");
    assert_eq!(
        result["phase"], "hard_stop",
        "the runtime stopped itself: {result}"
    );
    assert_eq!(result["deadline_at_ms"], before[0], "{result}");
    let stopped = result["stopped_at_ms"].as_i64().expect("stopped_at_ms");
    assert!(
        stopped >= before[0] - RESERVE_MS && stopped <= before[0],
        "{result}"
    );
    assert_eq!(
        wrap_up_inputs(&rig, &id).await.len(),
        1,
        "exactly one wrap-up across the restart"
    );
    rig.h.kill_daemon().await.expect("stop the node");
    assert_eq!(
        accounting_deadlines(&rig.h),
        before,
        "the deadline row is unchanged"
    );
}

/// A restart with less than the sealed reserve left cannot start a runtime that
/// could settle: the daemon settles the thread with the typed deadline stop.
/// The first tool call is a nap longer than the run's time minus the reserve,
/// so the stage is only reached once less than the reserve remains.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_with_less_than_the_reserve_left_is_settled_as_a_deadline_stop() {
    let script = "steps:\n  - repeat: 300\n    tool_calls:\n      - { id: \"call_{n}\", name: nap_nap, arguments: {} }\n";
    let mut rig = start_rig(
        script,
        RigOptions {
            header_extra: NO_WRAP_UP_HEADER,
            phase_cut: Some(STAGE),
            // The run lasts 25 s with a 20 s reserve; the tool takes 8 s, so
            // at the stage at most 17 s remain.
            nap_seconds: 8.0,
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    let (id, before) = restart_at_the_stage(&mut rig, 25).await;

    let (status, _) = wait_terminal(&rig.h, &id, Duration::from_secs(60)).await;
    let detail = thread_detail(&rig.h, &id, 4000).await;
    assert_eq!(status, "timed_out", "detail: {detail}");
    assert!(!detail.contains(FALLBACK), "no lost finalization: {detail}");
    let result = deadline_result(&rig.h, &id)
        .await
        .unwrap_or_else(|| panic!("no structured deadline result: {detail}"));
    assert_eq!(result["outcome"], "deadline", "{result}");
    // How long the node takes to come back decides which side of the end it
    // finds: less than the reserve left (`deadline_reserve_unmet_after_restart`)
    // or the end already passed (`deadline_elapsed_while_down`). Both are the
    // daemon's typed deadline stop; the decision function's own unit tests pin
    // which side each case lands on.
    let reason = result["reason"].as_str().unwrap_or_default();
    assert!(
        reason == "deadline_reserve_unmet_after_restart" || reason == "deadline_elapsed_while_down",
        "a typed deadline stop: {result}"
    );
    assert_eq!(result["deadline_at_ms"], before[0], "{result}");
    rig.h.kill_daemon().await.expect("stop the node");
    assert_eq!(
        accounting_deadlines(&rig.h),
        before,
        "the deadline row is unchanged"
    );
}
