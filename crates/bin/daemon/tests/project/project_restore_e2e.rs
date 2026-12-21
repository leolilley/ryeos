//! `project/restore`: the owner restores an earlier snapshot of the project as
//! a new version.
//!
//! The head advances to a new snapshot whose tree and policy are the target's
//! and whose only parent is the head the caller observed, so history only
//! grows. A snapshot outside the observed head's history, and an observed head
//! that has moved, are refused with their typed codes and leave the head where
//! it was.

use crate::project_push;
use ryeosd::test_support as common;

use anyhow::{Context, Result, ensure};
use common::DaemonHarness;
use serde_json::{Value, json};

const PROJECT: &str = "restore-project";

fn checkout(notes: &str) -> Result<tempfile::TempDir> {
    let source = tempfile::tempdir()?;
    let directory = source.path().join(".ryeos/knowledge/restore");
    std::fs::create_dir_all(&directory)?;
    std::fs::write(directory.join("notes.md"), notes)?;
    std::fs::write(
        source.path().join(".ryeos/manifest.yaml"),
        format!("name: {PROJECT}\n"),
    )?;
    Ok(source)
}

fn live_project() -> Result<(tempfile::TempDir, String)> {
    let live = tempfile::tempdir()?;
    std::fs::create_dir_all(live.path().join(".ryeos"))?;
    std::fs::write(
        live.path().join(".ryeos/manifest.yaml"),
        format!("name: {PROJECT}\n"),
    )?;
    let path = live
        .path()
        .canonicalize()?
        .to_str()
        .context("live project path is not UTF-8")?
        .to_owned();
    Ok((live, path))
}

/// Push three generations of the project, oldest first, and return their
/// snapshot hashes.
async fn push_three(h: &DaemonHarness, live: &str) -> Result<[String; 3]> {
    let mut hashes = Vec::new();
    let mut parent: Option<String> = None;
    for notes in ["first", "second", "third"] {
        let source = checkout(notes)?;
        let captured = project_push::capture_ai_only_snapshot(source.path(), parent.as_deref())?;
        let pushed = project_push::push_snapshot(h, live, &captured).await?;
        parent = Some(pushed.snapshot_hash.clone());
        hashes.push(pushed.snapshot_hash);
    }
    let [a, b, c]: [String; 3] = hashes.try_into().map_err(|_| anyhow::anyhow!("three"))?;
    Ok([a, b, c])
}

async fn restore(h: &DaemonHarness, snapshot: &str, expected_head: &str) -> Result<(u16, Value)> {
    let (status, body) = h
        .post_execute(
            "service:project/restore",
            ".",
            json!({
                "project": {"kind": "named", "name": PROJECT},
                "snapshot_hash": snapshot,
                "expected_head": expected_head,
            }),
        )
        .await?;
    Ok((status.as_u16(), body))
}

async fn snapshot_value(h: &DaemonHarness, hash: &str) -> Result<Value> {
    let (status, body) = h
        .post_json(
            "/objects/get-any",
            json!({"object_hashes": [hash], "blob_hashes": []}),
        )
        .await?;
    ensure!(status.is_success(), "get-any of {hash}: {status} {body}");
    Ok(body["entries"][0]["value"].clone())
}

/// The head the node reports for the next push: what `objects/put` observes.
async fn observed_head(h: &DaemonHarness) -> Result<Option<String>> {
    let session = project_push::post_ok(
        h,
        "/objects/put",
        json!({
            "staging_id": null,
            "project": {"kind": "named", "name": PROJECT},
            "blobs": [],
            "blob_chunks": [],
            "objects": [],
        }),
    )
    .await?;
    Ok(session["expected_previous_hash"]
        .as_str()
        .map(str::to_owned))
}

#[tokio::test(flavor = "multi_thread")]
async fn restoring_an_earlier_snapshot_adds_a_version_with_its_tree() -> Result<()> {
    let (mut h, _fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {}).await?;
    let (_live, live) = live_project()?;
    let [a, _b, c] = push_three(&h, &live).await?;

    let (status, body) = restore(&h, &a, &c).await?;
    ensure!((200..300).contains(&status), "restore: {status} {body}");
    let result = &body["result"];
    let d = result["snapshot_hash"]
        .as_str()
        .context("restore returned no snapshot_hash")?
        .to_owned();
    assert_eq!(result["restored_from"], json!(a));
    assert_eq!(result["previous_head"], json!(c));
    assert_ne!(d, a, "a restore is a new snapshot, not the old one");

    let restored = snapshot_value(&h, &d).await?;
    let target = snapshot_value(&h, &a).await?;
    assert_eq!(restored["project_tree_hash"], target["project_tree_hash"]);
    assert_eq!(
        restored["effective_policy_hash"],
        target["effective_policy_hash"]
    );
    assert_eq!(restored["parent_hashes"], json!([c]));
    assert_eq!(restored["source"], json!("restore"));
    assert_eq!(restored["restored_from"], json!(a));

    assert_eq!(
        observed_head(&h).await?.as_deref(),
        Some(d.as_str()),
        "the restored snapshot is the head"
    );

    // After a restart the head and the restore link read back from signed
    // history and the object store alone.
    h.restart().await?;
    assert_eq!(
        observed_head(&h).await?.as_deref(),
        Some(d.as_str()),
        "the restored head survives a restart"
    );
    let after = snapshot_value(&h, &d).await?;
    assert_eq!(after["restored_from"], json!(a));
    assert_eq!(after["parent_hashes"], json!([c]));
    assert_eq!(after["source"], json!("restore"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_restore_leaves_the_head_where_it_was() -> Result<()> {
    let (h, _fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {}).await?;
    let (_live, live) = live_project()?;
    let [a, b, c] = push_three(&h, &live).await?;

    // A snapshot outside the head's history.
    let stranger = "f".repeat(64);
    let (status, body) = restore(&h, &stranger, &c).await?;
    ensure!(status >= 400, "restore of a stranger: {status} {body}");
    ensure!(
        body.to_string().contains("restore_snapshot_not_in_history"),
        "expected restore_snapshot_not_in_history: {body}"
    );

    // An observed head that has moved on.
    let (status, body) = restore(&h, &a, &b).await?;
    ensure!(status >= 400, "restore from a stale head: {status} {body}");
    ensure!(
        body.to_string().contains("project_head_conflict"),
        "expected project_head_conflict: {body}"
    );

    assert_eq!(observed_head(&h).await?.as_deref(), Some(c.as_str()));
    Ok(())
}
