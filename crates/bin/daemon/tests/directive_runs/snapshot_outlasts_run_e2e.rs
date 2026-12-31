//! A project snapshot that outlasts the run that started it.
//!
//! A directive run under a short `run_timeout` calls the snapshot tool while
//! the snapshot write is slowed past the run's end. The run ends at its
//! deadline, its outcome carries the typed in-progress result with the command
//! that reads the snapshot, and once the slowed write finishes the project head
//! is readable and holds the snapshot.

use ryeosd::test_support as common;

use crate::stub_rig;
use stub_rig::*;

use std::time::{Duration, Instant};

use common::DaemonHarness;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const MESSAGE: &str = "snapshot that outlasts its run";
/// Longer than the run, so the write is still going when the run ends.
const SLOW_WRITE_MS: u64 = 80_000;
const NO_WRAP_UP_HEADER: &str =
    "limits:\n  wrap_up_seconds: 0\n  deadline:\n    reserve_seconds: 20\n";

fn find_in_progress(value: &Value) -> Option<&Value> {
    match value {
        Value::Object(map) => map
            .get("snapshot_in_progress")
            .or_else(|| map.values().find_map(find_in_progress)),
        Value::Array(items) => items.iter().find_map(find_in_progress),
        _ => None,
    }
}

/// The probe directive, also declaring the snapshot tool so the model can call
/// it.
fn plant_snapshot_directive(rig: &Rig) {
    let body = format!(
        r#"---
name: run
category: "probe"
description: "stub probe directive"
inputs:
  - name: name
    type: string
    required: false
model:
  tier: general
requires:
  capabilities:
    declared:
      - "ryeos.execute.tool.*"
      - "ryeos.execute.tool.core/snapshot-create"
{NO_WRAP_UP_HEADER}---
Call the tools as the model directs, then report completion.
"#
    );
    let signed = lillux::signature::sign_content(&body, &rig.publisher, "<!--", Some("-->"));
    std::fs::write(
        rig.project.path().join(".ryeos/directives/probe/run.md"),
        signed,
    )
    .expect("plant directive");
}

async fn snapshot_log(h: &DaemonHarness, project: &str) -> Value {
    let (_, response) = h
        .post_json(
            "/execute",
            json!({
                "item_ref": "tool:core/snapshot-log", "ref_bindings": {},
                "project_path": project,
                "parameters": {"project_path": project},
                "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait)
                    .exclude_operator_vault(),
            }),
        )
        .await
        .expect("execute snapshot-log");
    response
}

#[tokio::test(flavor = "multi_thread")]
async fn a_snapshot_that_outlasts_its_run_is_named_in_the_outcome_and_lands_in_the_head() {
    let script = format!(
        "steps:\n  - tool_calls:\n      - {{ id: \"call_snap\", name: core_snapshot_create, arguments: {{ project_path: \"{{PROJECT_PATH}}\", message: \"{MESSAGE}\", allow_empty: true }} }}\n  - repeat: 300\n    delay_ms: 1000\n    tool_calls:\n      - {{ id: \"call_{{n}}\", name: noop_noop, arguments: {{}} }}\n"
    );
    let rig = start_rig(
        &script,
        RigOptions {
            header_extra: NO_WRAP_UP_HEADER,
            daemon_env: vec![(
                ryeos_app::env_contract::SNAPSHOT_SLOW_TEST_ENV.to_string(),
                SLOW_WRITE_MS.to_string(),
            )],
            ..RigOptions::default()
        },
    )
    .await
    .expect("start rig");
    plant_snapshot_directive(&rig);
    std::fs::write(
        rig.project.path().join(".ryeos/manifest.yaml"),
        "name: slow-snapshot\n",
    )
    .expect("manifest");
    let id = launch_on_with(&rig, json!({"run_timeout": 45}))
        .await
        .expect("launch");
    let (status, _) = wait_terminal(&rig.h, &id, Duration::from_secs(100)).await;
    let detail = thread_detail(&rig.h, &id, 4000).await;
    assert_eq!(status, "timed_out", "detail: {detail}");

    // The outcome names the snapshot still being written.
    let mut named = None;
    for thread in rig.h.list_threads(2000).await.unwrap_or_default() {
        if let Ok(Some(record)) = rig.h.get_thread(&thread.thread_id).await
            && let Some(found) = find_in_progress(&record)
        {
            named = Some(found.clone());
            break;
        }
    }
    let mut events = String::new();
    for (thread, kind, payload) in chain_event_list(&rig.h, &id).await {
        events.push_str(&format!(
            "\n  {thread} {kind} {}",
            trunc(&payload.to_string(), 300)
        ));
    }
    let in_progress = named
        .unwrap_or_else(|| panic!("no snapshot_in_progress in the outcome: {detail}\n{events}"));
    assert_eq!(in_progress["code"], "snapshot_in_progress", "{in_progress}");
    assert!(
        in_progress["how_to_read"]
            .as_str()
            .is_some_and(|text| text.contains("ryeos snapshot")),
        "{in_progress}"
    );

    // The write was not cut: once it finishes the head holds the snapshot.
    let project = rig.project_str();
    let started = Instant::now();
    loop {
        let log = snapshot_log(&rig.h, &project).await;
        if log.to_string().contains(MESSAGE) {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "the snapshot never reached the head: {log}\n--- snapshot write lines of the daemon log ---\n{}",
            {
                let stderr = rig.h.stderr_so_far();
                stderr
                    .lines()
                    .filter(|line| line.contains("snapshot write"))
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        );
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// A snapshot that finishes before its run ends is not reported as in
/// progress: the run ends on its own, no outcome names an in-progress
/// snapshot, and the head already holds the snapshot.
#[tokio::test(flavor = "multi_thread")]
async fn a_snapshot_that_finishes_before_its_run_ends_is_not_reported_as_in_progress() {
    let script = format!(
        "steps:\n  - tool_calls:\n      - {{ id: \"call_snap\", name: core_snapshot_create, arguments: {{ project_path: \"{{PROJECT_PATH}}\", message: \"{MESSAGE}\", allow_empty: true }} }}\n  - text: \"done\"\n"
    );
    let rig = start_rig(&script, RigOptions::default())
        .await
        .expect("start rig");
    plant_snapshot_directive(&rig);
    std::fs::write(
        rig.project.path().join(".ryeos/manifest.yaml"),
        "name: finished-snapshot\n",
    )
    .expect("manifest");
    let id = launch_on_with(&rig, json!({"run_timeout": 45}))
        .await
        .expect("launch");
    let (status, _) = wait_terminal(&rig.h, &id, Duration::from_secs(100)).await;
    let detail = thread_detail(&rig.h, &id, 4000).await;
    assert_ne!(status, "timed_out", "detail: {detail}");

    for thread in rig.h.list_threads(2000).await.unwrap_or_default() {
        if let Ok(Some(record)) = rig.h.get_thread(&thread.thread_id).await {
            assert!(
                find_in_progress(&record).is_none(),
                "a finished snapshot was reported as in progress: {record}"
            );
        }
    }
    for (_, kind, payload) in chain_event_list(&rig.h, &id).await {
        assert!(
            !payload.to_string().contains("snapshot_in_progress"),
            "{kind} names an in-progress snapshot: {payload}"
        );
    }
    let log = snapshot_log(&rig.h, &rig.project_str()).await;
    assert!(
        log.to_string().contains(MESSAGE),
        "the finished snapshot is not in the head: {log}"
    );
}

/// A snapshot that really fails stays a failure: the project holds a named
/// pipe, which the snapshot refuses as a non-regular file. The run ends on
/// its own, no outcome names an in-progress snapshot, and the head never
/// holds the snapshot.
#[tokio::test(flavor = "multi_thread")]
async fn a_snapshot_that_fails_stays_a_failure_and_is_not_reported_as_in_progress() {
    let script = format!(
        "steps:\n  - tool_calls:\n      - {{ id: \"call_snap\", name: core_snapshot_create, arguments: {{ project_path: \"{{PROJECT_PATH}}\", message: \"{MESSAGE}\", allow_empty: true }} }}\n  - text: \"done\"\n"
    );
    let rig = start_rig(&script, RigOptions::default())
        .await
        .expect("start rig");
    plant_snapshot_directive(&rig);
    std::fs::write(
        rig.project.path().join(".ryeos/manifest.yaml"),
        "name: failing-snapshot\n",
    )
    .expect("manifest");
    let pipe = rig.project.path().join("not-a-regular-file");
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .expect("run mkfifo");
    assert!(made.success(), "mkfifo failed");

    let id = launch_on_with(&rig, json!({"run_timeout": 45}))
        .await
        .expect("launch");
    let (status, _) = wait_terminal(&rig.h, &id, Duration::from_secs(100)).await;
    let detail = thread_detail(&rig.h, &id, 4000).await;
    assert_ne!(status, "timed_out", "detail: {detail}");

    for thread in rig.h.list_threads(2000).await.unwrap_or_default() {
        if let Ok(Some(record)) = rig.h.get_thread(&thread.thread_id).await {
            assert!(
                find_in_progress(&record).is_none(),
                "a failed snapshot was reported as in progress: {record}"
            );
        }
    }
    // The snapshot's own capture refused the pipe, so the failure is the
    // snapshot's and not a tool that never ran. The sentence is raised by
    // `lillux`'s secure file open (`secure_fs.rs`) when the capture opens the
    // pipe, and the tool reports it in its result as an error.
    let capture_refusal = format!(
        "secure input is not a regular file: {}/not-a-regular-file",
        rig.project_str()
    );
    let mut records = String::new();
    for (_, kind, payload) in chain_event_list(&rig.h, &id).await {
        assert!(
            !payload.to_string().contains("snapshot_in_progress"),
            "{kind} names an in-progress snapshot: {payload}"
        );
        records.push_str(&payload.to_string());
    }
    for thread in rig.h.list_threads(2000).await.unwrap_or_default() {
        if let Ok(Some(record)) = rig.h.get_thread(&thread.thread_id).await {
            records.push_str(&record.to_string());
        }
    }
    assert!(
        records.contains(&capture_refusal),
        "the snapshot capture's own refusal ({capture_refusal}) is not in the run's events or threads: {}",
        records
            .match_indices("core_snapshot_create")
            .map(|(at, _)| {
                let from = records.floor_char_boundary(at.saturating_sub(200));
                let to = records.floor_char_boundary((at + 1500).min(records.len()));
                records[from..to].to_string()
            })
            .collect::<Vec<_>>()
            .join("\n---\n")
    );
    let log = snapshot_log(&rig.h, &rig.project_str()).await;
    assert!(
        !log.to_string().contains(MESSAGE),
        "a failed snapshot reached the head: {log}"
    );
}
