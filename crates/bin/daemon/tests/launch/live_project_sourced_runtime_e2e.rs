//! A tool on a runtime that declares `source_scope` runs from a private
//! admitted-input root and never sees the live project. A request that merely
//! defaulted to the live project (`project_access: default`) runs it there
//! and records that it asked for nothing more; a request that explicitly
//! demanded the live project (`project.intent: live`, CLI `--live-project`,
//! or a schedule's `live_direct` policy) is refused with a typed code instead
//! of exiting 0 with its project writes discarded. A pinned (copy-on-write)
//! launch of the same tool runs, and an `@subprocess` tool without
//! `source_scope` gets the live project under either request.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::FastFixture;
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const CODE: &str = "live_project_unavailable_to_sourced_runtime";

const PYTHON_TOOL: &str = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "livecheck"
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "writes into the project it was given"

import os, sys

project = sys.argv[sys.argv.index("--project-path") + 1]
with open(os.path.join(project, "written-by-tool.txt"), "w") as handle:
    handle.write("hello")
print("done")
"#;

const QUIET_PYTHON_TOOL: &str = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "livecheck"
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "writes nothing"

print("done")
"#;

const SUBPROCESS_TOOL: &str = "category: livecheck
executor_id: \"@subprocess\"
execution_protocol: \"protocol:ryeos/core/opaque\"
config:
  command: /bin/sh
  args: [\"-c\", \"echo live > written-by-subprocess.txt\"]
";

fn plant(project: &Path, name: &str, ext: &str, body: &str, signer: &Ed25519SigningKey) {
    let dir = project.join(".ryeos/tools/livecheck");
    std::fs::create_dir_all(&dir).expect("create tools dir");
    std::fs::write(
        dir.join(format!("{name}.{ext}")),
        lillux::signature::sign_content(body, signer, "#", None),
    )
    .expect("write tool");
}

async fn run(
    h: &DaemonHarness,
    item_ref: &str,
    project: &Path,
    policy: ExecutionPolicy,
) -> (reqwest::StatusCode, Value) {
    h.post_json(
        "/execute",
        json!({
            "item_ref": item_ref,
            "ref_bindings": {},
            "project_path": project,
            "parameters": {},
            "execution_policy": policy,
        }),
    )
    .await
    .expect("post /execute")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scheduled_live_fire_of_a_source_scoped_tool_is_refused_typed() {
    let (h, fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");
    let project = h.user_space.path().join("live-guard-project");
    std::fs::create_dir_all(project.join(".ryeos")).expect("create project");
    std::fs::write(
        project.join(".ryeos/manifest.source.yaml"),
        "name: live-guard-project\nversion: \"0.1.0\"\n",
    )
    .expect("write manifest");
    plant(&project, "py", "py", PYTHON_TOOL, &fixture.user);
    let project = project.canonicalize().expect("canonical project");

    let fire_at = ryeos_effect_contract::rfc3339::format_unix_millis(
        lillux::time::timestamp_millis() + 8_000,
    )
    .unwrap();
    let (status, body) = h
        .post_execute(
            "service:scheduler/register",
            ".",
            json!({
                "schedule_id": "live-guard-fire",
                "item_ref": "tool:livecheck/py",
                "ref_bindings": {},
                "schedule_type": "at",
                "expression": fire_at,
                "params": {},
                "timezone": "UTC",
                "misfire_policy": "skip",
                "overlap_policy": "skip",
                "lateness_grace_secs": 60,
                "enabled": true,
                "project_root": project.display().to_string(),
                "capabilities": [
                    "ryeos.execute.tool.livecheck/py",
                    "ryeos.write.project.live"
                ],
                "execution_policy": {
                    "schema_version": 2,
                    "ownership": "daemon_owned",
                    "recovery": "restart_recoverable",
                    "response": "accepted",
                    "target": {"kind": "here"},
                    "environment": {"kind": "none"},
                    "project": {
                        "kind": "live_direct",
                        "access": "read_write",
                        "child_policy": {"kind": "inherit"}
                    }
                },
            }),
        )
        .await
        .expect("register schedule");
    assert!(status.is_success(), "register: {status}: {body}");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let evidence = loop {
        let (status, body) = h
            .post_execute(
                "service:scheduler/show_fires",
                ".",
                json!({"schedule_id": "live-guard-fire"}),
            )
            .await
            .expect("show fires");
        assert!(status.is_success(), "show_fires: {status}: {body}");
        if let Some(fire) = body["result"]["fires"]
            .as_array()
            .and_then(|fires| fires.first())
            .filter(|fire| matches!(fire["status"].as_str(), Some("failed" | "completed")))
        {
            let mut text = fire.to_string();
            if let Some(thread_id) = fire["thread_id"].as_str() {
                let (_, thread) = h
                    .post_execute("service:threads/get", ".", json!({"thread_id": thread_id}))
                    .await
                    .expect("get thread");
                text.push_str(&thread.to_string());
            }
            break text;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the scheduled fire never reached a terminal state"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    // The retained fire and thread keep the refusal's fixed code, never its
    // detail; the detail is in the daemon's own log.
    assert!(
        evidence.contains(&format!("\"outcome\":\"{CODE}\"")),
        "the fire must record the typed refusal as its outcome: {evidence}"
    );
    assert!(
        !evidence.contains("launch_preparation_failed"),
        "a refusal of the closed set must not fall back to the class: {evidence}"
    );
    assert!(
        !project.join("written-by-tool.txt").exists(),
        "the refused tool must not have run"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_tool_runs_pinned_and_a_subprocess_tool_still_writes_live() {
    let (h, fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant(project.path(), "py", "py", PYTHON_TOOL, &fixture.user);
    plant(
        project.path(),
        "sub",
        "yaml",
        SUBPROCESS_TOOL,
        &fixture.user,
    );

    let (status, body) = run(
        &h,
        "tool:livecheck/py",
        project.path(),
        ExecutionPolicy::local_pinned_capture(ExecutionResponse::Wait),
    )
    .await;
    assert!(status.is_success(), "pinned launch: {status}: {body:#}");
    assert_eq!(
        body.pointer("/thread/status"),
        Some(&json!("completed")),
        "{body:#}"
    );
    assert_eq!(
        recorded_root(&h, &body).await.as_deref(),
        Some("pinned"),
        "a pinned launch records its pinned root: {body:#}"
    );

    let (status, body) = run(
        &h,
        "tool:livecheck/sub",
        project.path(),
        ExecutionPolicy::local_live(ExecutionResponse::Wait),
    )
    .await;
    assert!(status.is_success(), "subprocess launch: {status}: {body:#}");
    assert!(
        project.path().join("written-by-subprocess.txt").is_file(),
        "an @subprocess tool without source_scope must write the live project: {body:#}"
    );
}

fn explicit_live_policy_json() -> Value {
    // The body the CLI sends for `ryeos execute --live-project`.
    let mut policy = serde_json::to_value(ExecutionPolicy::local_live(ExecutionResponse::Wait))
        .expect("policy json");
    policy["project"]["intent"] = json!("live");
    policy
}

/// The synchronous refusal: HTTP 403 whose body carries the typed code at
/// the top level `code`. The launch never reaches a completed thread.
fn assert_refused(status: reqwest::StatusCode, body: &Value, what: &str) {
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "{what} must be refused with 403: {body:#}"
    );
    assert_eq!(
        body.get("code").and_then(Value::as_str),
        Some(CODE),
        "{what} must carry {CODE} in the response body code: {body:#}"
    );
}

/// The `root` of the single `process_input_root_selected` event of a thread.
async fn recorded_root(h: &DaemonHarness, thread: &Value) -> Option<String> {
    let thread_id = thread
        .pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("thread id in {thread:#}"));
    let events = h
        .existing_thread_events(thread_id)
        .await
        .expect("replay thread events");
    let mut roots = events
        .iter()
        .filter(|(event_type, _)| event_type == "process_input_root_selected")
        .map(|(_, payload)| {
            assert_eq!(
                payload.as_object().map(|object| object.len()),
                Some(1),
                "the event carries the root kind only: {payload}"
            );
            payload["root"].as_str().expect("root kind").to_owned()
        });
    let root = roots.next();
    assert!(roots.next().is_none(), "recorded once per launch attempt");
    root
}

fn intent_of(thread: &Value) -> Option<&str> {
    thread
        .pointer("/thread/project_authority/live_access/intent")
        .and_then(Value::as_str)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_defaulted_live_request_runs_a_sourced_tool_in_its_private_root_and_records_default() {
    let (h, fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant(
        project.path(),
        "quiet",
        "py",
        QUIET_PYTHON_TOOL,
        &fixture.user,
    );

    let (status, body) = run(
        &h,
        "tool:livecheck/quiet",
        project.path(),
        ExecutionPolicy::local_live(ExecutionResponse::Wait),
    )
    .await;
    assert!(status.is_success(), "defaulted launch: {status}: {body:#}");
    assert_eq!(
        body.pointer("/thread/status"),
        Some(&json!("completed")),
        "a sourced tool that writes nothing completes: {body:#}"
    );
    assert_eq!(
        intent_of(&body),
        Some("default"),
        "the thread records that the request did not ask for the live project: {body:#}"
    );
    assert_eq!(
        recorded_root(&h, &body).await.as_deref(),
        Some("sparse_private"),
        "the thread records the root the sourced tool actually got: {body:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sourced_tool_that_writes_into_its_private_root_fails_naming_the_path() {
    let (h, fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant(project.path(), "py", "py", PYTHON_TOOL, &fixture.user);

    let (status, body) = run(
        &h,
        "tool:livecheck/py",
        project.path(),
        ExecutionPolicy::local_live(ExecutionResponse::Wait),
    )
    .await;
    let text = body.to_string();
    assert!(
        text.contains("sourced_run_discarded_writes"),
        "the run must end with the discarded-writes code ({status}): {body:#}"
    );
    assert_ne!(
        body.pointer("/thread/status"),
        Some(&json!("completed")),
        "{body:#}"
    );
    assert!(
        text.contains("written-by-tool.txt"),
        "the refusal must name the path written: {body:#}"
    );
    assert!(
        text.contains("sourced_run_discarded_writes"),
        "the refusal must carry its code: {body:#}"
    );
    assert!(
        !project.path().join("written-by-tool.txt").exists(),
        "the write never reaches the live project"
    );
}

/// Switch the fixture's local lane to enforced isolation through the signed
/// Core backend, as the other enforced e2e fixtures do. A node that cannot
/// enforce fails the test rather than skipping it.
fn enforce_isolation(state: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    let path = state.join(".ryeos/node/policies/isolation.yaml");
    let mut document: Value = serde_yaml::from_str(&lillux::signature::strip_signature_lines(
        &std::fs::read_to_string(&path)?,
    ))?;
    let document_policy: ryeos_engine::isolation::IsolationPolicyDocument =
        serde_json::from_value(document["policy"].clone())?;
    let mut isolation = document_policy
        .into_selected_policy()
        .map_err(anyhow::Error::msg)?;
    isolation.mode = ryeos_engine::isolation::IsolationMode::Enforce;
    isolation.backend = Some(ryeos_isolation_protocol::IsolationBackendSelection {
        bundle: "core".into(),
        implementation: "linux-lillux".into(),
    });
    isolation.filesystem.proc_filesystem =
        ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespace;
    ryeos_engine::isolation::IsolationRuntime::validate_policy(&isolation)?;
    document["policy"] = serde_json::to_value(
        ryeos_engine::isolation::IsolationPolicyDocument::from_selected_policy(isolation),
    )?;
    std::fs::write(
        path,
        lillux::signature::sign_content(
            &serde_yaml::to_string(&document)?,
            &fixture.node,
            "#",
            None,
        ),
    )?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sourced_tool_that_writes_into_its_private_root_fails_naming_the_path_under_enforced_isolation()
 {
    let (h, fixture) = DaemonHarness::start_fast_with(
        |state, _user, fixture| enforce_isolation(state, fixture),
        |_| {},
    )
    .await
    .expect("start a daemon with enforced isolation");
    let mode = common::fast_fixture::node_isolation_mode(&h.state_path)
        .expect("read the node's isolation mode");
    assert_eq!(
        mode, "enforce",
        "this test judges the enforced case; the node's isolation mode is {mode}"
    );
    let project = tempfile::tempdir().expect("project tempdir");
    plant(project.path(), "py", "py", PYTHON_TOOL, &fixture.user);

    let (status, body) = run(
        &h,
        "tool:livecheck/py",
        project.path(),
        ExecutionPolicy::local_live(ExecutionResponse::Wait),
    )
    .await;
    let text = body.to_string();
    assert!(
        text.contains("sourced_run_discarded_writes"),
        "the run must end with the discarded-writes code ({status}): {body:#}"
    );
    assert_ne!(
        body.pointer("/thread/status"),
        Some(&json!("completed")),
        "{body:#}"
    );
    assert!(
        text.contains("written-by-tool.txt"),
        "the refusal must name the path written: {body:#}"
    );
    assert!(
        !project.path().join("written-by-tool.txt").exists(),
        "the write never reaches the live project"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_explicit_live_policy_is_refused_for_a_sourced_runtime() {
    let (h, fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant(project.path(), "py", "py", PYTHON_TOOL, &fixture.user);

    let (status, body) = run(
        &h,
        "tool:livecheck/py",
        project.path(),
        ExecutionPolicy::local_live(ExecutionResponse::Wait)
            .demand_live_project()
            .expect("live demand"),
    )
    .await;
    assert_refused(
        status,
        &body,
        "an explicit live demand on a sourced runtime",
    );
    assert!(
        !project.path().join("written-by-tool.txt").exists(),
        "the refused tool must not have run"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cli_live_project_policy_is_refused_for_a_sourced_runtime_and_allowed_for_subprocess() {
    let (h, fixture) = DaemonHarness::start_fast().await.expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant(project.path(), "py", "py", PYTHON_TOOL, &fixture.user);
    plant(
        project.path(),
        "sub",
        "yaml",
        SUBPROCESS_TOOL,
        &fixture.user,
    );

    let (status, body) = h
        .post_json(
            "/execute",
            json!({
                "item_ref": "tool:livecheck/py",
                "ref_bindings": {},
                "project_path": project.path(),
                "parameters": {},
                "execution_policy": explicit_live_policy_json(),
            }),
        )
        .await
        .expect("post /execute");
    assert_refused(status, &body, "--live-project on a sourced runtime");
    assert!(!project.path().join("written-by-tool.txt").exists());

    let (status, body) = h
        .post_json(
            "/execute",
            json!({
                "item_ref": "tool:livecheck/sub",
                "ref_bindings": {},
                "project_path": project.path(),
                "parameters": {},
                "execution_policy": explicit_live_policy_json(),
            }),
        )
        .await
        .expect("post /execute");
    assert!(
        status.is_success(),
        "explicit live subprocess: {status}: {body:#}"
    );
    assert_eq!(
        intent_of(&body),
        Some("live"),
        "the thread records the explicit demand: {body:#}"
    );
    assert_eq!(
        recorded_root(&h, &body).await.as_deref(),
        Some("live"),
        "an @subprocess tool is recorded as running in the live project: {body:#}"
    );
    assert!(
        project.path().join("written-by-subprocess.txt").is_file(),
        "an @subprocess tool must write the live project under an explicit demand: {body:#}"
    );
}
