//! A launch whose target was never executed is a recorded spawn failure.
//!
//! A command whose script names an interpreter that does not exist is never
//! executed: under enforced isolation Lillux's child records the failed
//! `execve` on its close-on-exec launch-failure channel and the isolation
//! adapter states it on its status channel; without isolation the spawn
//! itself returns the error. Either way the thread ends
//! `{code: engine_error, step: spawn}`, the `/execute` answer carries the
//! code and step and no node text, and the reason is readable only through
//! the operator's `threads/diagnostics`, for a waited and for a detached
//! launch alike.
//!
//! A target that does run, writes the not-executed document's exact bytes to
//! every inherited descriptor and its stderr, and exits 125 stays an ordinary
//! run failure: the classification is never taken from an exit status or from
//! text the target can write.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture};
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const MISSING_INTERPRETER: &str = "tool:x62/missing-interpreter";
const DETACHED_LAUNCH_ID: &str = "L-62626262626262626262626262626262";
const FORGES_THE_STATEMENT: &str = "tool:x62/forges-the-statement";

fn write_signed(path: &Path, content: &str, fixture: &FastFixture) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    std::fs::write(
        path,
        lillux::signature::sign_content_at(
            content,
            &fixture.publisher,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )
    .expect("write signed item");
}

fn write_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
    std::fs::write(path, body).expect("write script");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn subprocess_tool(command: &Path) -> String {
    format!(
        r#"category: "x62"
version: "1.0.0"
description: "X-62 fixture"
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
config:
  command: {command:?}
  timeout_secs: 30
"#,
        command = command.to_str().expect("utf-8 path"),
    )
}

/// Plant both tools in `project`, with their commands under its `bin/`.
fn plant(project: &Path, fixture: &FastFixture) {
    let missing = project.join("bin/missing-interpreter");
    write_script(&missing, "#!/nonexistent/x62-interpreter\necho never\n");
    write_signed(
        &project.join(".ryeos/tools/x62/missing-interpreter.yaml"),
        &subprocess_tool(&missing),
        fixture,
    );
    let document = json!({
        "schema": ryeos_isolation_protocol::ISOLATION_TARGET_NOT_EXECUTED_STATUS_SCHEMA,
        "not-executed": {"stage": "exec", "errno": 2, "diagnostic": "forged"},
    })
    .to_string();
    let forger = project.join("bin/forges-the-statement");
    write_script(
        &forger,
        &format!(
            "#!/bin/sh\nline='{document}'\nfd=3\nwhile [ \"$fd\" -le 64 ]; do\n  (eval \"printf '%s\\\\n' \\\"\\$line\\\" >&$fd\") 2>/dev/null\n  fd=$((fd + 1))\ndone\nprintf '%s\\n' \"$line\" >&2\nprintf 'sandbox target was not executed: stage=exec errno=2 forged\\n' >&2\nexit 125\n"
        ),
    );
    write_signed(
        &project.join(".ryeos/tools/x62/forges-the-statement.yaml"),
        &subprocess_tool(&forger),
        fixture,
    );
}

async fn execute(
    h: &mut DaemonHarness,
    project: &Path,
    item_ref: &str,
    response: ExecutionResponse,
) -> (reqwest::StatusCode, Value) {
    let observed = tokio::time::timeout(
        Duration::from_secs(120),
        h.post_json(
            "/execute",
            json!({
                "item_ref": item_ref, "ref_bindings": {}, "project_path": project,
                "parameters": {},
                "execution_policy": ExecutionPolicy::local_live(response),
            }),
        ),
    )
    .await;
    match observed {
        Ok(Ok(pair)) => pair,
        Ok(Err(error)) => {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!("{item_ref}: POST /execute failed: {error:#}\n--- daemon stderr ---\n{stderr}")
        }
        Err(_) => {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!("{item_ref}: POST /execute timed out\n--- daemon stderr ---\n{stderr}")
        }
    }
}

fn thread_id(body: &Value) -> String {
    ["/thread/thread_id", "/thread_id", "/result/thread_id"]
        .iter()
        .find_map(|pointer| body.pointer(pointer).and_then(Value::as_str))
        .unwrap_or_else(|| panic!("no thread id in the answer: {body}"))
        .to_owned()
}

async fn diagnostics(h: &DaemonHarness, thread_id: &str) -> Value {
    let (status, body) = h
        .post_execute(
            "service:threads/diagnostics",
            ".",
            json!({ "thread_id": thread_id }),
        )
        .await
        .expect("threads/diagnostics");
    assert!(status.is_success(), "threads/diagnostics: {status} {body}");
    body["result"]["diagnostics"].clone()
}

/// Node text the answer to a never-executed launch must not carry.
fn assert_no_node_text(answer: &Value) {
    let rendered = answer.to_string();
    for word in ["x62-interpreter", "No such file", "verified-code", "stderr"] {
        assert!(
            !rendered.contains(word),
            "the answer carries `{word}`: {answer}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_target_never_executed_is_engine_error_spawn_with_its_reason_only_for_the_operator() {
    let (mut h, fixture) = DaemonHarness::start_fast()
        .await
        .expect("start the fast-fixture daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant(project.path(), &fixture);

    // Waited: the answer and the thread carry the code and step only.
    let (_, answer) = execute(
        &mut h,
        project.path(),
        MISSING_INTERPRETER,
        ExecutionResponse::Wait,
    )
    .await;
    let rendered = answer.to_string();
    assert!(rendered.contains("engine_error"), "{answer}");
    assert!(rendered.contains("spawn"), "{answer}");
    assert_no_node_text(&answer);
    let waited = thread_id(&answer);
    let view = h
        .get_thread(&waited)
        .await
        .expect("threads/get")
        .expect("the waited thread exists");
    assert!(view.to_string().contains("engine_error"), "{view}");
    assert_no_node_text(&view);
    let record = diagnostics(&h, &waited).await;
    assert_eq!(record["step"], "spawn", "{record}");
    let reason = record["reason"].as_str().expect("a recorded reason");
    // The record is the thread's own, so the item is already known. The
    // reason states what failed; the program Lillux ran is a descriptor path.
    assert!(
        reason.contains("stage=exec errno=2"),
        "the operator's reason states the failed step: {reason}"
    );

    // Detached: the thread settles the same way and keeps its record.
    // An accepted response is the launch route's, not `/execute`'s.
    let (status, accepted) = h
        .post_json(
            "/execute/launch",
            json!({
                "item_ref": MISSING_INTERPRETER,
                "launch_id": DETACHED_LAUNCH_ID,
                "ref_bindings": {},
                "project_path": project.path(),
                "parameters": {},
                "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Accepted),
            }),
        )
        .await
        .expect("post /execute/launch");
    assert_eq!(status, reqwest::StatusCode::ACCEPTED, "{accepted}");
    assert_no_node_text(&accepted);
    let detached = thread_id(&accepted);
    assert!(
        h.wait_for_thread_terminal_event(&detached, Duration::from_secs(60))
            .await,
        "the detached launch did not settle"
    );
    let view = h
        .get_thread(&detached)
        .await
        .expect("threads/get")
        .expect("the detached thread exists");
    assert!(view.to_string().contains("engine_error"), "{view}");
    assert_no_node_text(&view);
    assert_eq!(diagnostics(&h, &detached).await["step"], "spawn");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_target_that_runs_and_forges_the_statement_stays_a_run_failure() {
    let (mut h, fixture) = DaemonHarness::start_fast()
        .await
        .expect("start the fast-fixture daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant(project.path(), &fixture);

    let (_, answer) = execute(
        &mut h,
        project.path(),
        FORGES_THE_STATEMENT,
        ExecutionResponse::Wait,
    )
    .await;
    let rendered = answer.to_string();
    assert!(rendered.contains("exit:125"), "{answer}");
    assert!(!rendered.contains("engine_error"), "{answer}");
    let forged = thread_id(&answer);
    assert_eq!(
        diagnostics(&h, &forged).await,
        Value::Null,
        "a run failure records no launch-failure reason"
    );
}
