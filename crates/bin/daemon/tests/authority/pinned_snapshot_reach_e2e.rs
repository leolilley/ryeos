//! End to end: a key whose execute capability is held at scope own cannot run
//! a pinned snapshot that is not its own, and is told nothing that separates
//! another owner's snapshot from one that does not exist.
//!
//! The operator publishes a project head. A member who holds the launch
//! capability at scope own names that head's hash, and then a hash no node
//! holds, on the same pinned policy. Both are refused with the one typed code
//! and the same body, before any workspace is materialised. The operator,
//! whose capability is held at scope any, is not refused for the same hash: it
//! passes by scope, not by exemption.

use ryeosd::test_support as common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FAST_FIXTURE_TIME, FastFixture, register_fixture_bundle, write_member_key,
};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::execution_policy::{
    ChildProjectPolicy, ExecutionPolicy, ExecutionResponse, PinnedRealization, PinnedSource,
    ProjectExecutionPolicy, TerminalPublication,
};
use serde_json::{Value, json};

const BUNDLE: &str = "reachfix";
const TOOL_REF: &str = "tool:reachfix/echo";
const PROJECT_NAME: &str = "reach-demo";
const NOT_REACHABLE: &str = "pinned_snapshot_not_reachable";

const ECHO_TOOL: &str = "category: reachfix
version: \"1.0.0\"
executor_id: \"@subprocess\"
execution_protocol: \"protocol:ryeos/core/opaque\"
description: \"pinned snapshot reach fixture\"
config:
  command: /bin/echo
  args: [\"reach\"]
";

/// A member of another principal than the operator.
fn member() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[0x73_u8; 32])
}

fn plant(state_path: &Path, _user: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    let root = state_path.join(".ryeos/bundles").join(BUNDLE);
    let tool = root.join(format!(".ryeos/tools/{BUNDLE}/echo.yaml"));
    std::fs::create_dir_all(tool.parent().expect("tool parent"))?;
    std::fs::write(
        &tool,
        lillux::signature::sign_content_at(
            ECHO_TOOL,
            &fixture.publisher,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    register_fixture_bundle(state_path, BUNDLE, &root, fixture)?;
    // Launching the fixture tool is held at scope own, never scope any.
    write_member_key(
        state_path,
        &member(),
        &fixture.node,
        &["ryeos.execute.tool.reachfix/echo"],
        &[],
    )
}

fn plant_project() -> anyhow::Result<tempfile::TempDir> {
    let project = common::process_scopes::tempdir()?;
    let ai = project.path().join(ryeos_engine::AI_DIR);
    std::fs::create_dir_all(&ai)?;
    std::fs::write(ai.join("manifest.yaml"), format!("name: {PROJECT_NAME}\n"))?;
    std::fs::write(project.path().join("readme.txt"), b"reach fixture\n")?;
    Ok(project)
}

/// The operator captures the project and publishes it as its head.
async fn push_head(h: &DaemonHarness, project: &Path) -> anyhow::Result<String> {
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(150),
        h.post_json(
            "/execute",
            json!({
                "item_ref": "tool:core/snapshot-create",
                "ref_bindings": {},
                "project_path": project,
                "parameters": {"project_path": project, "message": "reach base", "allow_empty": true},
                "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait)
                    .exclude_operator_vault(),
            }),
        ),
    )
    .await??;
    anyhow::ensure!(
        status.is_success() && body.pointer("/thread/status") == Some(&json!("completed")),
        "snapshot-create did not complete: {status}: {body:#}"
    );
    Ok(body
        .pointer("/result/result/snapshot_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("no snapshot hash: {body:#}"))?
        .to_owned())
}

fn pinned_on(hash: &str) -> ExecutionPolicy {
    let mut policy =
        ExecutionPolicy::local_pinned_capture(ExecutionResponse::Accepted).exclude_operator_vault();
    policy.project = ProjectExecutionPolicy::Pinned {
        source: PinnedSource::Snapshot {
            hash: hash.to_owned(),
        },
        realization: PinnedRealization::Cow {
            terminal_publication: TerminalPublication::RetainResult,
        },
        child_policy: ChildProjectPolicy::Inherit,
    };
    policy.validate().expect("valid pinned policy");
    policy
}

fn launch_body(project: &Path, hash: &str) -> Value {
    json!({
        "item_ref": TOOL_REF,
        "ref_bindings": {},
        "project_path": project.display().to_string(),
        "parameters": {},
        "execution_policy": pinned_on(hash),
    })
}

async fn post_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    body: &Value,
) -> anyhow::Result<(reqwest::StatusCode, Value)> {
    let bytes = serde_json::to_vec(body)?;
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let route = "/execute";
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{route}", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", route, &bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(60), request.send()).await??;
    let status = response.status();
    Ok((status, response.json().await.unwrap_or(Value::Null)))
}

fn workspaces(h: &DaemonHarness) -> Vec<String> {
    let dir: PathBuf = ryeos_engine::roots::RuntimeRoot::new(h.state_path.clone())
        .cache()
        .join("executions");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// A refusal's body with the fields that differ per request removed.
fn stable(mut body: Value) -> Value {
    if let Some(object) = body.as_object_mut() {
        for key in ["request_id", "trace_id", "launch_id"] {
            object.remove(key);
        }
    }
    body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_owners_snapshot_and_a_missing_one_are_refused_alike_before_any_workspace() {
    let (mut h, _fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start node");
    let project = plant_project().expect("project");
    let head = push_head(&h, project.path()).await.expect("push head");
    let before = workspaces(&h);

    let member = member();
    let other = post_as(&h, &member, &launch_body(project.path(), &head))
        .await
        .expect("launch on another owner's hash");
    let missing_hash = "a".repeat(64);
    let missing = post_as(&h, &member, &launch_body(project.path(), &missing_hash))
        .await
        .expect("launch on a hash no node holds");

    for (label, (status, body)) in [("another owner's", &other), ("a missing", &missing)] {
        assert!(
            !status.is_success() && body.to_string().contains(NOT_REACHABLE),
            "{label} hash was not refused with {NOT_REACHABLE}: {status}: {body:#}\n{}",
            h.drain_stderr_nonblocking().await
        );
    }
    assert_eq!(other.0, missing.0, "one status for both refusals");
    assert_eq!(
        stable(other.1.clone()),
        stable(missing.1.clone()),
        "one body for both refusals"
    );
    assert!(
        !other.1.to_string().contains(&head) && !missing.1.to_string().contains(&missing_hash),
        "a refusal must not echo the hash it was given"
    );
    assert_eq!(
        workspaces(&h),
        before,
        "a refused launch materialises no workspace"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_holding_the_capability_at_scope_any_passes_by_scope() {
    let (mut h, _fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start node");
    let project = plant_project().expect("project");
    let head = push_head(&h, project.path()).await.expect("push head");
    let operator = h.user_key.clone().expect("operator key");
    let (status, body) = post_as(&h, &operator, &launch_body(project.path(), &head))
        .await
        .expect("operator launch");
    assert!(
        !body.to_string().contains(NOT_REACHABLE),
        "the operator holds the capability at scope any and must not be refused as unreachable: {status}: {body:#}\n{}",
        h.drain_stderr_nonblocking().await
    );
}
