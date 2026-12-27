//! A push reads the receiving node's sync table first.
//!
//! ORIGIN installs a bundle whose manifest declares a sync root that HOSTED,
//! the receiver, has no bundle for. A push from ORIGIN drops that root and
//! reports it, a strict push is refused before anything is uploaded, and a
//! `sync_include` block inside the project tree changes nothing.

use ryeosd::test_support as common;

use std::path::Path;

use anyhow::{Context, Result, ensure};
use common::fast_fixture::user_signing_key;
use lillux::crypto::Ed25519SigningKey;
use ryeos_node::offline_operation::BareHost;
use ryeos_node::offline_operation::apply::{LocalDraft, apply_local};
use serde_json::{Value, json};

use crate::remote_pair::{
    HOSTED_REMOTE, Pair, start_pair_for_push, start_pair_for_push_with_receiver_ui,
};

const PROJECT_NAME: &str = "sync-table-project";
const ORIGIN_ROOT: &str = ".ryeos/origin-demo";

/// A checkout that declares its name, holds a file under the root only ORIGIN
/// has, and carries a `sync_include` block of its own that must change nothing.
fn checkout() -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    let ai = dir.path().join(".ryeos");
    std::fs::create_dir_all(ai.join("origin-demo"))?;
    std::fs::write(
        ai.join("manifest.yaml"),
        format!(
            "name: {PROJECT_NAME}\nsync_include:\n  - root: .ryeos/project-claimed\n    shape: directory\n"
        ),
    )?;
    std::fs::write(
        ai.join("origin-demo/note.md"),
        "only the origin takes this\n",
    )?;
    std::fs::create_dir_all(ai.join("project-claimed"))?;
    std::fs::write(
        ai.join("project-claimed/note.md"),
        "a project cannot add roots\n",
    )?;
    Ok(dir)
}

/// Register `project` as the operator's live checkout on ORIGIN, which stops
/// and restarts the daemon.
async fn register(pair: &mut Pair, operator: &Ed25519SigningKey, project: &Path) -> Result<()> {
    pair.origin.kill_daemon().await?;
    apply_local(
        &pair.origin.state_path,
        &BareHost,
        operator,
        LocalDraft {
            operation: "node.project.register".to_owned(),
            arguments: json!({ "path": project.canonicalize()?.to_str().context("utf-8 path")? }),
            inputs: std::collections::BTreeMap::new(),
            expected_result: std::collections::BTreeMap::new(),
        },
    )
    .map_err(|error| anyhow::anyhow!("register the project: {error:#}"))?;
    pair.origin.respawn_with(|_| {}).await
}

async fn push(
    pair: &Pair,
    operator: &Ed25519SigningKey,
    project: &Path,
    strict: bool,
) -> Result<(u16, Value)> {
    let (status, body) = pair
        .origin_service(
            operator,
            "service:remote/push",
            json!({
                "remote": HOSTED_REMOTE,
                "project": project.canonicalize()?,
                "strict": strict,
            }),
        )
        .await?;
    Ok((status.as_u16(), body))
}

fn left_out(body: &Value) -> Vec<(String, String)> {
    body["result"]["left_out"]
        .as_array()
        .map(|list| {
            list.iter()
                .map(|entry| {
                    (
                        entry["path"].as_str().unwrap_or_default().to_owned(),
                        entry["reason"].as_str().unwrap_or_default().to_owned(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_drops_the_roots_the_receiver_lacks_and_reports_them() -> Result<()> {
    let mut pair = start_pair_for_push(&[ORIGIN_ROOT]).await?;
    let operator = user_signing_key();
    let project = checkout()?;
    register(&mut pair, &operator, project.path()).await?;
    pair.delegate(
        &operator,
        &[
            "ryeos.execute.service.objects/put",
            "ryeos.execute.service.objects/has",
            "ryeos.execute.service.system/push-head",
            "ryeos.execute.service.system/sync-table",
        ],
    )
    .await?;

    // Strict first: refused, naming the root, with nothing uploaded.
    let (status, body) = push(&pair, &operator, project.path(), true).await?;
    ensure!(status >= 400, "a strict push was accepted: {status} {body}");
    ensure!(
        body.to_string().contains("remote_sync_root_missing")
            && body.to_string().contains(ORIGIN_ROOT),
        "the strict refusal names the code and the root: {body}"
    );

    // The same push, not strict: the root is dropped and reported, and the
    // receiver held none of the push's blobs before it, so the strict push
    // uploaded nothing.
    let (status, body) = push(&pair, &operator, project.path(), false).await?;
    ensure!(
        (200..300).contains(&status),
        "the push the receiver can take: {status} {body}"
    );
    assert!(
        left_out(&body).contains(&(ORIGIN_ROOT.to_owned(), "receiver_lacks_root".to_owned())),
        "the dropped root is reported: {body}"
    );
    assert_eq!(
        body["result"]["blobs_skipped"],
        json!(0),
        "nothing was uploaded by the strict push: {body}"
    );
    // Each count is under its own name: a file is one blob, so the blobs the
    // push sent are the files of its tree, and the typed objects (snapshot,
    // tree, manifests) are counted apart.
    let result = &body["result"];
    assert_eq!(
        result["blobs_uploaded"], result["tree_entries"],
        "one uploaded blob per file: {body}"
    );
    assert!(
        result["objects_uploaded"].as_u64().is_some_and(|n| n >= 1),
        "the typed objects are counted in their own field: {body}"
    );
    assert_eq!(result["objects_skipped"], json!(0), "{body}");

    // The project's own sync_include block adds no root: what it names is
    // reported as outside the table.
    assert!(
        left_out(&body).iter().any(|(path, reason)| {
            path.starts_with(".ryeos/project-claimed") && reason == "not_in_sync_include"
        }),
        "a root the project claims is not in the table: {body}"
    );
    Ok(())
}

/// A sender that read the receiver's table before a bundle was uninstalled
/// still sends the root the table has since lost. The receiver judges the push
/// against its table as it stands, refuses it at `push-head` with the typed
/// code, names the path, and publishes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_root_the_table_has_since_lost_is_refused_at_push_head_naming_it() -> Result<()> {
    let pair = start_pair_for_push(&[ORIGIN_ROOT]).await?;
    let project = checkout()?;
    let live = project.path().canonicalize()?;
    let live = live.to_str().context("utf-8 path")?;

    // The captured tree holds the root the receiver's table lacks.
    let stale = crate::project_push::capture_ai_only_snapshot(project.path(), None)?;
    let Err(error) = crate::project_push::push_snapshot(&pair.hosted, live, &stale).await else {
        anyhow::bail!("a root outside the receiver's table was accepted");
    };
    let text = format!("{error:#}");
    ensure!(
        text.contains("project_root_not_in_sync_table"),
        "the refusal carries the typed code: {text}"
    );
    ensure!(
        text.contains(".ryeos/origin-demo/note.md"),
        "the refusal names the path: {text}"
    );

    // Nothing was published: the receiver still has no head for the project,
    // so a snapshot without the lost root is accepted as the first push.
    std::fs::remove_dir_all(project.path().join(".ryeos/origin-demo"))?;
    std::fs::remove_dir_all(project.path().join(".ryeos/project-claimed"))?;
    let kept = crate::project_push::capture_ai_only_snapshot(project.path(), None)?;
    crate::project_push::push_snapshot(&pair.hosted, live, &kept).await?;
    Ok(())
}

const UI_ROOTS: [&str; 3] = [".ryeos/views", ".ryeos/view_sets", ".ryeos/surfaces"];
const NEVER_DECLARED: [&str; 2] = [".ryeos/services", ".ryeos/config/ryeos/ui"];

/// A checkout holding a view, a view set and a Surface of its own, plus a
/// service and a UI config file that no node's table declares.
fn ui_checkout() -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    let ai = dir.path().join(".ryeos");
    std::fs::create_dir_all(&ai)?;
    std::fs::write(ai.join("manifest.yaml"), format!("name: {PROJECT_NAME}\n"))?;
    for (relative, text) in [
        ("views/own.yaml", "a view of the project\n"),
        ("view_sets/own.yaml", "a view set of the project\n"),
        ("surfaces/own.yaml", "a surface of the project\n"),
        ("services/own.yaml", "a service of the project\n"),
        ("config/ryeos/ui/own.yaml", "a UI config of the project\n"),
    ] {
        let path = ai.join(relative);
        std::fs::create_dir_all(path.parent().context("a parent")?)?;
        std::fs::write(path, text)?;
    }
    Ok(dir)
}

/// The answers of a strict and a non-strict push of the UI project from
/// ORIGIN to HOSTED, which has the UI bundle unless `hosted_has_ui` is false.
async fn push_ui_project(hosted_has_ui: bool) -> Result<((u16, Value), (u16, Value))> {
    let mut pair = start_pair_for_push_with_receiver_ui(hosted_has_ui).await?;
    let operator = user_signing_key();
    let project = ui_checkout()?;
    register(&mut pair, &operator, project.path()).await?;
    pair.delegate(
        &operator,
        &[
            "ryeos.execute.service.objects/put",
            "ryeos.execute.service.objects/has",
            "ryeos.execute.service.system/push-head",
            "ryeos.execute.service.system/sync-table",
        ],
    )
    .await?;
    let strict = push(&pair, &operator, project.path(), true).await?;
    let loose = push(&pair, &operator, project.path(), false).await?;
    Ok((strict, loose))
}

/// A project's own views, view sets and Surfaces go to a receiver that has the
/// UI bundle and are left out, each reported, by one that has not. Services and
/// UI config are carried by neither.
#[tokio::test(flavor = "multi_thread")]
async fn a_projects_own_views_travel_to_a_receiver_that_has_the_ui_bundle() -> Result<()> {
    // Both nodes have the UI bundle: a strict push, which refuses any root the
    // receiver lacks, is taken, and nothing of the three UI roots is left out.
    let ((strict_status, strict), (status, body)) = push_ui_project(true).await?;
    ensure!(
        (200..300).contains(&strict_status) && (200..300).contains(&status),
        "a receiver with the UI bundle takes the project: {strict_status} {strict}; {status} {body}"
    );
    let with_ui = left_out(&body);
    for root in UI_ROOTS {
        ensure!(
            !with_ui.iter().any(|(path, _)| path.starts_with(root)),
            "{root} should travel to a receiver with the UI bundle: {body}"
        );
    }
    for root in NEVER_DECLARED {
        ensure!(
            with_ui.iter().any(|(path, reason)| {
                (path.starts_with(root) || root.starts_with(path.as_str()))
                    && reason == "not_in_sync_include"
            }),
            "{root} is outside every table: {body}"
        );
    }

    // HOSTED has no UI bundle: a strict push is refused naming each UI root,
    // and the other push leaves each out, reported.
    let ((strict_status, strict), (status, body)) = push_ui_project(false).await?;
    ensure!(
        strict_status >= 400 && strict.to_string().contains("remote_sync_root_missing"),
        "a strict push to a receiver without the UI bundle is refused: {strict_status} {strict}"
    );
    ensure!(
        (200..300).contains(&status),
        "the push it can take: {status} {body}"
    );
    let without_ui = left_out(&body);
    for root in UI_ROOTS {
        ensure!(
            without_ui.contains(&(root.to_owned(), "receiver_lacks_root".to_owned())),
            "{root} is reported against a receiver without the UI bundle: {body}"
        );
    }
    Ok(())
}
