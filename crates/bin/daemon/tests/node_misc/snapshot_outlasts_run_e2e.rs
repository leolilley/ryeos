//! A project snapshot that outlasts its run.
//!
//! The snapshot write is slowed with the test-support env value so it is still
//! running when the run's end stops the runtime. The runtime is stopped, the
//! thread's outcome carries the typed in-progress result, and the project head
//! is then readable and holds the snapshot.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::DaemonHarness;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const MESSAGE: &str = "snapshot that outlasts its run";

fn find_in_progress(value: &Value) -> Option<&Value> {
    match value {
        Value::Object(map) => map
            .get("snapshot_in_progress")
            .or_else(|| map.values().find_map(find_in_progress)),
        Value::Array(items) => items.iter().find_map(find_in_progress),
        _ => None,
    }
}

async fn execute_tool(h: &DaemonHarness, tool: &str, project: &Path, parameters: Value) -> Value {
    let mut parameters = parameters;
    parameters["project_path"] = json!(project);
    let (status, response) = h
        .post_json(
            "/execute",
            json!({
                "item_ref": tool, "ref_bindings": {},
                "project_path": project,
                "parameters": parameters,
                "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait)
                    .exclude_operator_vault(),
            }),
        )
        .await
        .expect("execute");
    assert!(
        status.is_success() || response.get("thread").is_some(),
        "{status}: {response}"
    );
    response
}

#[tokio::test(flavor = "multi_thread")]
async fn a_snapshot_that_outlasts_its_run_is_named_in_the_outcome_and_lands_in_the_head() {
    let (h, _fixture) = DaemonHarness::start_fast_with(
        |_state, _user, _fixture| Ok(()),
        |command| {
            command.env(ryeos_app::env_contract::SNAPSHOT_SLOW_TEST_ENV, "60000");
        },
    )
    .await
    .expect("start the fast-fixture daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    std::fs::create_dir_all(project.path().join(".ryeos")).expect("project dir");
    std::fs::write(
        project.path().join(".ryeos/manifest.yaml"),
        "name: slow-snapshot\n",
    )
    .expect("manifest");

    let response = execute_tool(
        &h,
        "tool:core/snapshot-create",
        project.path(),
        json!({"message": MESSAGE, "allow_empty": true, "run_timeout": 20}),
    )
    .await;
    assert_eq!(
        response.pointer("/thread/status"),
        Some(&json!("timed_out")),
        "the run ended at its deadline: {response}"
    );
    let in_progress = find_in_progress(&response)
        .unwrap_or_else(|| panic!("the outcome names no snapshot in progress: {response}"));
    assert_eq!(in_progress["code"], "snapshot_in_progress", "{in_progress}");
    assert!(
        in_progress["how_to_read"]
            .as_str()
            .is_some_and(|text| text.contains("ryeos snapshot")),
        "{in_progress}"
    );

    // The write was not cut: the head is readable and holds the snapshot.
    let started = Instant::now();
    loop {
        let log = execute_tool(&h, "tool:core/snapshot-log", project.path(), json!({})).await;
        if log.to_string().contains(MESSAGE) {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "the snapshot never reached the head: {log}"
        );
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
