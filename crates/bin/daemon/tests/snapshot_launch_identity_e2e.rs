//! A launch pinned to a snapshot states the caller's own project identity
//! only while that snapshot is the caller's current head for the name it
//! declares, the same judgement a current-head launch makes. Once a newer
//! head is pushed, the same snapshot launches with no identity, and is not
//! refused for that.

use ryeosd::test_support as common;
#[path = "common/project_push.rs"]
mod project_push;

use std::path::Path;

use common::DaemonHarness;
use lillux::crypto::SigningKey;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use ryeos_state::project_identity::LogicalProject;
use serde_json::{Value, json};

const MANIFEST: &str = "name: identity-project\n";

fn plant_tool(source: &Path, signer: &SigningKey, marker: &str) {
    let dir = source.join(".ryeos/tools/identity");
    std::fs::create_dir_all(&dir).expect("create tools dir");
    let body = format!(
        "category: identity\nexecutor_id: \"@subprocess\"\nexecution_protocol: \"protocol:ryeos/core/opaque\"\ndescription: \"{marker}\"\nconfig:\n  command: /bin/true\n  args: []\n"
    );
    std::fs::write(
        dir.join("noop.yaml"),
        lillux::signature::sign_content(&body, signer, "#", None),
    )
    .expect("write tool");
}

async fn launch_snapshot(h: &DaemonHarness, live: &str, snapshot: &str) -> Value {
    let (status, body) = h
        .post_json(
            "/execute",
            json!({
                "item_ref": "tool:identity/noop",
                "ref_bindings": {},
                "project_path": live,
                "parameters": {},
                "execution_policy": ExecutionPolicy::local_pinned_snapshot_read_only(
                    ExecutionResponse::Wait,
                    snapshot.to_owned(),
                ),
            }),
        )
        .await
        .expect("post /execute");
    assert!(status.is_success(), "snapshot launch: {status}: {body:#}");
    assert_eq!(
        body.pointer("/thread/status"),
        Some(&json!("completed")),
        "snapshot launch did not complete: {body:#}"
    );
    body
}

fn signer_project(body: &Value) -> LogicalProject {
    let authority: ryeos_state::objects::ExecutionProjectAuthority =
        serde_json::from_value(body["thread"]["project_authority"].clone())
            .expect("thread carries its project authority");
    authority.signer_project()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_snapshot_launch_states_the_identity_only_while_it_is_the_current_head() {
    let (h, fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {})
        .await
        .expect("start daemon");

    let source = tempfile::tempdir().expect("source tempdir");
    std::fs::create_dir_all(source.path().join(".ryeos")).expect("source .ryeos");
    std::fs::write(source.path().join(".ryeos/manifest.yaml"), MANIFEST).expect("source manifest");
    plant_tool(source.path(), &fixture.publisher, "first");
    let live = tempfile::tempdir().expect("live tempdir");
    std::fs::create_dir_all(live.path().join(".ryeos")).expect("live .ryeos");
    std::fs::write(live.path().join(".ryeos/manifest.yaml"), MANIFEST).expect("live manifest");
    let live_path = live
        .path()
        .canonicalize()
        .expect("canonical live")
        .to_str()
        .expect("utf-8 live")
        .to_owned();

    let first = project_push::capture_ai_only_snapshot(source.path(), None).expect("capture first");
    let first = project_push::push_snapshot(&h, &live_path, &first)
        .await
        .expect("push first head");

    let body = launch_snapshot(&h, &live_path, &first.snapshot_hash).await;
    let LogicalProject::Stated(identity) = signer_project(&body) else {
        panic!("the current-head snapshot must state its identity: {body:#}");
    };
    assert_eq!(identity.name().as_str(), "identity-project");

    plant_tool(source.path(), &fixture.publisher, "second");
    let second = project_push::capture_ai_only_snapshot(source.path(), Some(&first.snapshot_hash))
        .expect("capture second");
    project_push::push_snapshot(&h, &live_path, &second)
        .await
        .expect("push second head");

    let body = launch_snapshot(&h, &live_path, &first.snapshot_hash).await;
    assert!(
        matches!(signer_project(&body), LogicalProject::Absent(_)),
        "a snapshot that is no longer the head states no identity: {body:#}"
    );
}
