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
use common::fast_fixture::{FastFixture, write_authorized_key_with_scopes};
use lillux::crypto::Ed25519SigningKey;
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
    observed_head_as(h, None).await
}

/// The same, for the project `key` pushes to: a head belongs to the principal
/// that pushed it.
async fn observed_head_as(
    h: &DaemonHarness,
    key: Option<&Ed25519SigningKey>,
) -> Result<Option<String>> {
    let session = project_push::post_ok_as(
        h,
        key,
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

/// Scopes of a key that is no operator but may push and restore its own
/// projects.
const OWNER_SCOPES: &[&str] = &[
    "ryeos.execute.service.objects/put",
    "ryeos.execute.service.system/push-head",
    "ryeos.execute.service.project/restore",
];

fn owner_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[71_u8; 32])
}

/// A key that may push but holds no grant for `project/restore`.
fn pusher_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[73_u8; 32])
}

const PUSH_ONLY_SCOPES: &[&str] = &[
    "ryeos.execute.service.objects/put",
    "ryeos.execute.service.system/push-head",
];

fn other_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[72_u8; 32])
}

fn plant_keys(
    state_path: &std::path::Path,
    _user: &std::path::Path,
    fixture: &FastFixture,
) -> Result<()> {
    write_authorized_key_with_scopes(state_path, &owner_key(), &fixture.node, OWNER_SCOPES)?;
    write_authorized_key_with_scopes(state_path, &pusher_key(), &fixture.node, PUSH_ONLY_SCOPES)?;
    write_authorized_key_with_scopes(state_path, &other_key(), &fixture.node, OWNER_SCOPES)
}

async fn restore_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    snapshot: &str,
    expected_head: &str,
) -> Result<(u16, Value)> {
    let (status, body) = project_push::post_json_as(
        h,
        Some(key),
        "/execute",
        json!({
            "item_ref": "service:project/restore",
            "ref_bindings": {},
            "project_path": null,
            "parameters": {
                "project": {"kind": "named", "name": PROJECT},
                "snapshot_hash": snapshot,
                "expected_head": expected_head,
            },
            "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
                ryeos_app::execution_policy::ExecutionResponse::Wait,
            ),
        }),
    )
    .await?;
    Ok((status.as_u16(), body))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_is_no_operator_restores_its_own_project_and_no_other() -> Result<()> {
    let (h, _fixture) = DaemonHarness::start_fast_with(plant_keys, |_| {}).await?;
    let (_live, live) = live_project()?;
    let key = owner_key();

    let mut parent: Option<String> = None;
    let mut hashes = Vec::new();
    for notes in ["first", "second", "third"] {
        let source = checkout(notes)?;
        let captured = project_push::capture_ai_only_snapshot(source.path(), parent.as_deref())?;
        let pushed = project_push::push_snapshot_as(&h, Some(&key), &live, &captured).await?;
        parent = Some(pushed.snapshot_hash.clone());
        hashes.push(pushed.snapshot_hash);
    }
    let (a, c) = (hashes[0].clone(), hashes[2].clone());

    // Another identity's key has no head under this project's name, so the
    // owner's history is not reachable for it. The restore declares that
    // refusal, so a caller that is no operator is answered its own code,
    // status and fixed text, and never the cause.
    let (status, body) = restore_as(&h, &other_key(), &a, &c).await?;
    ensure!(
        status == 409,
        "a second identity must be refused 409: {status} {body}"
    );
    let text = body.to_string();
    ensure!(
        text.contains(ryeos_state::caller_refusal::PROJECT_HEAD_CONFLICT.code),
        "expected project_head_conflict for a second identity: {body}"
    );
    ensure!(
        text.contains(ryeos_state::caller_refusal::PROJECT_HEAD_CONFLICT.message),
        "expected the declared fixed text for a second identity: {body}"
    );
    // The answer is the same whether or not anyone else holds a project
    // by that name: it names neither the owner's head nor the owner.
    let owner = key.fingerprint().to_hex();
    for secret in [a.as_str(), c.as_str(), owner.as_str()] {
        ensure!(
            !text.contains(secret),
            "the second identity's refusal named the owner's {secret}: {body}"
        );
    }

    let (status, body) = restore_as(&h, &key, &a, &c).await?;
    ensure!(
        (200..300).contains(&status),
        "the owner's restore: {status} {body}"
    );
    let restored = body["result"]["snapshot_hash"]
        .as_str()
        .context("the owner's restore returned no snapshot_hash")?;
    let value = snapshot_value(&h, restored).await?;
    assert_eq!(value["restored_from"], json!(a));
    assert_eq!(value["parent_hashes"], json!([c]));
    Ok(())
}

/// A key that can push but holds no `project/restore` grant is refused, and
/// the head it pushed stays where it was.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_can_push_but_lacks_the_restore_grant_is_refused_and_the_head_stays()
-> Result<()> {
    let (h, _fixture) = DaemonHarness::start_fast_with(plant_keys, |_| {}).await?;
    let (_live, live) = live_project()?;
    let key = pusher_key();

    let mut parent: Option<String> = None;
    let mut hashes = Vec::new();
    for notes in ["first", "second", "third"] {
        let source = checkout(notes)?;
        let captured = project_push::capture_ai_only_snapshot(source.path(), parent.as_deref())?;
        let pushed = project_push::push_snapshot_as(&h, Some(&key), &live, &captured).await?;
        parent = Some(pushed.snapshot_hash.clone());
        hashes.push(pushed.snapshot_hash);
    }
    let (a, c) = (hashes[0].clone(), hashes[2].clone());

    let (status, body) = restore_as(&h, &key, &a, &c).await?;
    ensure!(
        status == 403,
        "a key without the restore grant must be refused 403: {status} {body}"
    );
    ensure!(
        body["error_code"] == "missing_required_capability",
        "expected missing_required_capability: {body}"
    );
    ensure!(
        body["required_capability"] == "ryeos.execute.service.project/restore",
        "the refusal must name the project/restore grant: {body}"
    );
    ensure!(
        body["result"]["snapshot_hash"].is_null(),
        "a refused restore returned a snapshot: {body}"
    );

    // The head is still the third push: a push-only key reads it back.
    let session = project_push::post_json_as(
        &h,
        Some(&key),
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
    ensure!(
        session.0.is_success(),
        "head read: {} {}",
        session.0,
        session.1
    );
    assert_eq!(
        session.1["expected_previous_hash"].as_str(),
        Some(c.as_str()),
        "the refused restore left the head where it was: {}",
        session.1
    );
    Ok(())
}

/// A stale head is answered to a key that is no operator with the refusal's
/// own code, its class status and its fixed text: no hash, no path.
#[tokio::test(flavor = "multi_thread")]
async fn a_non_operator_is_answered_a_stale_head_with_its_declared_code_and_fixed_text()
-> Result<()> {
    let (h, _fixture) = DaemonHarness::start_fast_with(plant_keys, |_| {}).await?;
    let (_live, live) = live_project()?;
    let key = owner_key();

    let mut parent: Option<String> = None;
    let mut hashes = Vec::new();
    for notes in ["first", "second", "third"] {
        let source = checkout(notes)?;
        let captured = project_push::capture_ai_only_snapshot(source.path(), parent.as_deref())?;
        let pushed = project_push::push_snapshot_as(&h, Some(&key), &live, &captured).await?;
        parent = Some(pushed.snapshot_hash.clone());
        hashes.push(pushed.snapshot_hash);
    }
    let (a, b, c) = (hashes[0].clone(), hashes[1].clone(), hashes[2].clone());

    // project/restore: the observed head is not the head.
    let (status, body) = restore_as(&h, &key, &a, &b).await?;
    assert_eq!(status, 409, "{body}");
    let text = body.to_string();
    assert!(text.contains("project_head_conflict"), "{text}");
    assert!(
        text.contains(ryeos_state::caller_refusal::PROJECT_HEAD_CONFLICT.message),
        "{text}"
    );
    for hash in [&a, &b, &c] {
        assert!(
            !text.contains(hash.as_str()),
            "a hash reached the caller: {text}"
        );
    }
    assert!(
        !text.contains(live.as_str()),
        "the project path reached the caller: {text}"
    );

    // project/push-head: the upload was opened against head c, and another
    // push moved the head on before it finished.
    let stale_source = checkout("fourth")?;
    let stale = project_push::capture_ai_only_snapshot(stale_source.path(), Some(&c))?;
    let mover_source = checkout("fifth")?;
    let mover = project_push::capture_ai_only_snapshot(mover_source.path(), Some(&c))?;
    let (status, body) =
        project_push::push_snapshot_as_after_head_moved(&h, Some(&key), &live, &stale, &mover)
            .await?;
    assert_eq!(status.as_u16(), 409, "{body}");
    let text = body.to_string();
    assert!(text.contains("push_head_conflict"), "{text}");
    // The typed refusal's own text names both heads; a non-operator is told
    // the fixed sentence.
    assert!(text.contains("the service refused the request"), "{text}");
    for hash in [&a, &b, &c, &mover.snapshot_hash, &stale.snapshot_hash] {
        assert!(
            !text.contains(hash.as_str()),
            "a hash reached the caller: {text}"
        );
    }
    assert!(
        !text.contains(live.as_str()),
        "the project path reached the caller: {text}"
    );
    assert_eq!(
        observed_head_as(&h, Some(&key)).await?.as_deref(),
        Some(mover.snapshot_hash.as_str())
    );
    Ok(())
}
