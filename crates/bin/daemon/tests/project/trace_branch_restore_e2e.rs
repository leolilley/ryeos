//! `trace/branch` on a real daemon: a branch starts from the project snapshot
//! its anchor thread was launched from, and after the daemon restarts the
//! branch event still carries that base, read back from the signed edge.
//!
//! The anchor is a real run: a planted tool launched on the project's first
//! snapshot publishes a state-anchor milestone through the runtime callback.
//! The project head then moves on twice, so the base is an earlier version.

use crate::project_push;
use ryeosd::test_support as common;

use std::path::Path;

use anyhow::{Context, Result, ensure};
use common::DaemonHarness;
use common::callback_probe::{
    PROBE_TOOL_REF, ProbeAuthority, ProbeOutcome, parse_probe_outcome, plant_probe_tool,
};
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

const PROBE_BINARY: &str = env!("CARGO_BIN_EXE_ryeos-callback-probe");

/// The `restore` contract the milestone commits to, with its digest.
fn restore_contract() -> (Value, String) {
    let restore = json!({"contract": "domain.restore.v1"});
    let digest = format!(
        "sha256:{}",
        lillux::sha256_hex(lillux::canonical_json(&restore).unwrap().as_bytes())
    );
    (restore, digest)
}

fn anchor_params() -> Value {
    let (restore, restore_digest) = restore_contract();
    json!({
        "subject": {
            "kind": "graph",
            "graph_run_id": "G-branch",
            "definition_ref": "graph:test/solve",
            "effective_definition_digest": "d".repeat(64),
            "node": "solve",
            "step": 1
        },
        "contract": "domain.restore.v1",
        "restore": restore,
        "restore_digest": restore_digest,
        "objects": [],
        "anchor": {"label": "checkpoint", "runtime": {}, "metadata": {}}
    })
}

fn note(source: &Path, text: &str) -> Result<()> {
    let dir = source.join(".ryeos/knowledge/branch");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("notes.md"), text)?;
    Ok(())
}

async fn all_events(h: &DaemonHarness, chain_root: &str) -> Result<Vec<Value>> {
    let (status, body) = h
        .post_execute(
            "service:events/chain_replay",
            ".",
            json!({"chain_root_id": chain_root, "after_chain_seq": null, "limit": 500}),
        )
        .await?;
    ensure!(status.is_success(), "chain replay failed: {status} {body}");
    Ok(body
        .pointer("/result/events")
        .and_then(Value::as_array)
        .context("chain replay returned no events")?
        .clone())
}

fn event_ref(event: &Value) -> Value {
    json!({
        "chain_root_id": event["chain_root_id"],
        "thread_id": event["thread_id"],
        "chain_seq": event["chain_seq"],
        "thread_seq": event["thread_seq"],
        "event_hash": event["event_hash"],
        "event_type": event["event_type"],
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_branch_keeps_the_anchors_base_across_a_daemon_restart() -> Result<()> {
    let (mut h, fixture) = DaemonHarness::start_fast().await?;

    let source = tempfile::tempdir()?;
    plant_probe_tool(
        source.path(),
        &fixture.publisher,
        Path::new(PROBE_BINARY),
        &ProbeAuthority::new(),
    )?;
    let live = tempfile::tempdir()?;
    std::fs::create_dir_all(live.path().join(".ryeos"))?;
    std::fs::copy(
        source.path().join(".ryeos/manifest.yaml"),
        live.path().join(".ryeos/manifest.yaml"),
    )?;
    let live_path = live.path().canonicalize()?.to_str().unwrap().to_owned();

    // First version, and a run launched on it that publishes the anchor.
    note(source.path(), "first")?;
    let first = project_push::capture_full_project_snapshot(source.path(), None)?;
    let first = project_push::push_snapshot(&h, &live_path, &first).await?;
    let (status, body) = h
        .post_json(
            "/execute",
            json!({
                "item_ref": PROBE_TOOL_REF,
                "ref_bindings": {},
                "project_path": live_path,
                "parameters": {"callback": "publish_state_anchor", "params": anchor_params()},
                "execution_policy": ExecutionPolicy::local_pinned_snapshot_read_only(
                    ExecutionResponse::Wait,
                    first.snapshot_hash.clone(),
                ),
            }),
        )
        .await?;
    ensure!(status.is_success(), "anchor launch: {status}: {body:#}");
    let ProbeOutcome::Accepted(_) = parse_probe_outcome(&body)? else {
        panic!("the anchor was refused: {body:#}");
    };
    let thread_id = body["thread"]["thread_id"].as_str().unwrap().to_owned();
    let chain_root = body["thread"]["chain_root_id"].as_str().unwrap().to_owned();

    // The head moves on twice; the anchor's base is no longer the head.
    let mut parent = first.snapshot_hash.clone();
    for text in ["second", "third"] {
        note(source.path(), text)?;
        let captured = project_push::capture_full_project_snapshot(source.path(), Some(&parent))?;
        parent = project_push::push_snapshot(&h, &live_path, &captured)
            .await?
            .snapshot_hash;
    }
    ensure!(parent != first.snapshot_hash);

    // Branch from the run's own first event and its anchor milestone.
    let events = all_events(&h, &chain_root).await?;
    let first_event = events
        .iter()
        .find(|event| event["thread_id"] == thread_id.as_str())
        .context("the run's first event")?;
    let milestone = events
        .iter()
        .find(|event| {
            event["event_type"] == "milestone" && event["payload"]["kind"] == "state_anchor"
        })
        .context("the state-anchor milestone")?;
    let (status, branched) = h
        .post_execute(
            "service:trace/branch",
            ".",
            json!({
                "parent_event_ref": event_ref(first_event),
                "state_anchor_ref": event_ref(milestone),
                "child_thread_id": "T-branch-e2e",
            }),
        )
        .await?;
    ensure!(status.is_success(), "branch: {status}: {branched:#}");

    let link_of = |events: &[Value]| -> Option<Value> {
        events
            .iter()
            .find(|event| {
                event["event_type"] == "edge_recorded"
                    && event["payload"]["child_thread_id"] == "T-branch-e2e"
            })
            .map(|event| event["payload"]["restore_link"].clone())
    };
    let expected = json!({
        "base_project_snapshot_hash": first.snapshot_hash,
        "anchor_thread_id": thread_id,
    });
    assert_eq!(
        link_of(&all_events(&h, &chain_root).await?),
        Some(expected.clone())
    );

    // After a restart, the edge still names the anchor's base and the branch
    // thread is recorded on it.
    h.restart_with(|_| {}).await?;
    assert_eq!(link_of(&all_events(&h, &chain_root).await?), Some(expected));
    let (status, thread) = h
        .post_execute(
            "service:threads/get",
            ".",
            json!({"thread_id": "T-branch-e2e"}),
        )
        .await?;
    ensure!(
        status.is_success(),
        "branch thread read: {status}: {thread:#}"
    );
    Ok(())
}
