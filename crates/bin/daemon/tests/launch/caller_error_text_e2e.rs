//! A launch that fails inside the daemon answers the caller with a code and a
//! step, never node text, and the reason is readable only through the
//! diagnostics read.
//!
//! The command of a tool names a file that does not exist. The launch fails
//! when the daemon starts it. The answer a caller receives and the thread it
//! can read carry neither the missing path nor the operating-system message;
//! `threads/diagnostics`, the read that needs the diagnostics capability,
//! carries the reason.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture};
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const MISSING_COMMAND_TOOL: &str = "tool:x98/missing-command";
const MISSING_COMMAND_NAME: &str = "x98-planted-missing-command";
const LAUNCH_ID: &str = "L-98989898989898989898989898989898";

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

fn plant(project: &Path, fixture: &FastFixture) -> std::path::PathBuf {
    let missing = project.join("bin").join(MISSING_COMMAND_NAME);
    write_signed(
        &project.join(".ryeos/tools/x98/missing-command.yaml"),
        &format!(
            r#"category: "x98"
version: "1.0.0"
description: "X-98 fixture"
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
config:
  command: {command:?}
  timeout_secs: 30
"#,
            command = missing.to_str().expect("utf-8 path"),
        ),
        fixture,
    );
    missing
}

fn thread_id(body: &Value) -> String {
    ["/thread/thread_id", "/thread_id", "/result/thread_id"]
        .iter()
        .find_map(|pointer| body.pointer(pointer).and_then(Value::as_str))
        .unwrap_or_else(|| panic!("no thread id in the answer: {body}"))
        .to_owned()
}

/// Node text the caller-visible views must not carry.
fn assert_no_node_text(view: &Value) {
    let rendered = view.to_string();
    for word in [MISSING_COMMAND_NAME, "No such file", "os error"] {
        assert!(
            !rendered.contains(word),
            "the caller-visible view carries `{word}`: {view}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launch_that_fails_in_the_daemon_answers_with_a_step_and_keeps_its_reason_for_diagnostics()
 {
    let (mut h, fixture) = DaemonHarness::start_fast()
        .await
        .expect("start the fast-fixture daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant(project.path(), &fixture);

    let (status, accepted) = h
        .post_json(
            "/execute/launch",
            json!({
                "item_ref": MISSING_COMMAND_TOOL,
                "launch_id": LAUNCH_ID,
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
    let thread = thread_id(&accepted);
    assert!(
        h.wait_for_thread_terminal_event(&thread, Duration::from_secs(60))
            .await,
        "the launch did not settle"
    );

    // The thread a caller reads names a failure and no node text.
    let view = h
        .get_thread(&thread)
        .await
        .expect("threads/get")
        .expect("the thread exists");
    assert!(view.to_string().contains("failed"), "{view}");
    assert_no_node_text(&view);

    // The diagnostics read, under the capability, carries the reason.
    let (status, body) = h
        .post_execute(
            "service:threads/diagnostics",
            ".",
            json!({ "thread_id": thread }),
        )
        .await
        .expect("threads/diagnostics");
    assert!(status.is_success(), "threads/diagnostics: {status} {body}");
    let record = &body["result"]["diagnostics"];
    let reason = record["reason"].as_str().expect("a recorded reason");
    assert!(
        reason.contains(MISSING_COMMAND_NAME),
        "the diagnostics reason carries the planted path: {reason}"
    );
}
