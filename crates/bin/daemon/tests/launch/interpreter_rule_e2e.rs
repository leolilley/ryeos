//! The node's interpreter rule at launch. An interpreter outside the live
//! project and the system runtime surface (a virtual environment elsewhere,
//! or a project `.venv` link that resolves outside) is refused with the typed
//! code `interpreter_not_admitted`, naming the path and the rule, instead of
//! the generic `subprocess_run_failed`, both by a launch and by a
//! validate-only request, which judges the plan's command the way launch's
//! command capture does.

use ryeosd::test_support as common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use common::DaemonHarness;
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const CODE: &str = "interpreter_not_admitted";

const PYTHON_TOOL: &str = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "interpcheck"
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "prints one line"

print("ran")
"#;

/// An executable file outside every surface the node runs a command from.
fn outside_interpreter(dir: &Path) -> PathBuf {
    let bin = dir.join("venv/bin");
    std::fs::create_dir_all(&bin).expect("create outside venv");
    let python = bin.join("python3");
    std::fs::write(&python, "#!/bin/sh\necho outside\n").expect("write outside interpreter");
    std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o755))
        .expect("make outside interpreter executable");
    python
}

fn plant(project: &Path, name: &str, ext: &str, body: &str, signer: &Ed25519SigningKey) {
    let dir = project.join(".ryeos/tools/interpcheck");
    std::fs::create_dir_all(&dir).expect("create tools dir");
    std::fs::write(
        dir.join(format!("{name}.{ext}")),
        lillux::signature::sign_content(body, signer, "#", None),
    )
    .expect("write tool");
}

fn project(h: &DaemonHarness, name: &str) -> PathBuf {
    let project = h.user_space.path().join(name);
    std::fs::create_dir_all(project.join(".ryeos")).expect("create project");
    std::fs::write(
        project.join(".ryeos/manifest.source.yaml"),
        format!("name: {name}\nversion: \"0.1.0\"\n"),
    )
    .expect("write manifest");
    project.canonicalize().expect("canonical project")
}

async fn launch(h: &DaemonHarness, item_ref: &str, project: &Path) -> (reqwest::StatusCode, Value) {
    h.post_json(
        "/execute",
        json!({
            "item_ref": item_ref,
            "ref_bindings": {},
            "project_path": project,
            "parameters": {},
            "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
        }),
    )
    .await
    .expect("post /execute")
}

async fn validate(
    h: &DaemonHarness,
    item_ref: &str,
    project: &Path,
) -> (reqwest::StatusCode, Value) {
    h.post_json(
        "/execute",
        json!({
            "item_ref": item_ref,
            "ref_bindings": {},
            "project_path": project,
            "parameters": {},
            "validate_only": true,
            "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
        }),
    )
    .await
    .expect("post validate-only /execute")
}

fn assert_not_admitted(status: reqwest::StatusCode, body: &Value, path: &Path, what: &str) {
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "{what} must be refused as a launch policy refusal: {body:#}"
    );
    assert_eq!(
        body.get("code").and_then(Value::as_str),
        Some(CODE),
        "{what} must carry {CODE}: {body:#}"
    );
    let text = body.to_string();
    assert!(
        text.contains(&path.display().to_string()),
        "{what} must name the interpreter path: {body:#}"
    );
    assert!(
        text.contains("system runtime surface"),
        "{what} must name the rule: {body:#}"
    );
    assert!(
        !text.contains("subprocess_run_failed"),
        "{what} must not flatten to the generic failure: {body:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_python_tool_on_a_venv_interpreter_outside_the_surfaces_is_refused_typed() {
    let outside = tempfile::tempdir().expect("outside dir");
    let interpreter = outside_interpreter(outside.path());
    let rye_python = interpreter.clone();
    let (h, fixture) = DaemonHarness::start_fast_with(
        |_, _, _| Ok(()),
        move |cmd| {
            cmd.env("RYE_PYTHON", &rye_python);
        },
    )
    .await
    .expect("start daemon with RYE_PYTHON outside the surfaces");
    let project = project(&h, "interp-venv-project");
    plant(&project, "py", "py", PYTHON_TOOL, &fixture.user);

    let (status, body) = validate(&h, "tool:interpcheck/py", &project).await;
    assert_not_admitted(status, &body, &interpreter, "validating a venv interpreter");
    let (status, body) = launch(&h, "tool:interpcheck/py", &project).await;
    assert_not_admitted(status, &body, &interpreter, "a venv interpreter");
}

/// A tool on an admitted interpreter validates: validation judges the tool by
/// its own kind, and an ordinary tool is not refused as an internal error.
#[tokio::test(flavor = "multi_thread")]
async fn a_python_tool_on_the_system_interpreter_validates() {
    let (h, fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {})
        .await
        .expect("start daemon");
    let project = project(&h, "interp-system-project");
    plant(&project, "py", "py", PYTHON_TOOL, &fixture.user);

    let (status, body) = validate(&h, "tool:interpcheck/py", &project).await;
    assert!(
        status.is_success(),
        "validating a tool on an admitted interpreter must succeed: {status}: {body:#}"
    );
    assert_ne!(
        body.get("code").and_then(Value::as_str),
        Some("internal"),
        "validation must not fail as an internal error: {body:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_project_venv_link_to_an_outside_interpreter_is_refused_typed() {
    let outside = tempfile::tempdir().expect("outside dir");
    let interpreter = outside_interpreter(outside.path());
    let (h, fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {})
        .await
        .expect("start daemon");
    let project = project(&h, "interp-link-project");
    let venv_bin = project.join(".venv/bin");
    std::fs::create_dir_all(&venv_bin).expect("create project venv");
    let link = venv_bin.join("python");
    std::os::unix::fs::symlink(&interpreter, &link).expect("link project venv outside");
    let tool = format!(
        "category: interpcheck\nexecutor_id: \"@subprocess\"\nexecution_protocol: \"protocol:ryeos/core/opaque\"\nconfig:\n  command: {}\n  args: []\n",
        link.display()
    );
    plant(&project, "linked", "yaml", &tool, &fixture.user);

    let (status, body) = validate(&h, "tool:interpcheck/linked", &project).await;
    assert_not_admitted(
        status,
        &body,
        &link,
        "validating a project venv link to an outside interpreter",
    );
    let (status, body) = launch(&h, "tool:interpcheck/linked", &project).await;
    assert_not_admitted(
        status,
        &body,
        &link,
        "a project venv link to an outside interpreter",
    );
}
