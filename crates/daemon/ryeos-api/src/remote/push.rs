//! CAS push pipeline for remote nodes.
//!
//! Handles the ingest-locally → upload-blobs → push-head pipeline
//! for pushing project content to a remote node.

use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use base64::Engine as _;

use lillux::cas::CasStore;
use ryeos_state::ignore::IgnoreMatcher;
use ryeos_state::objects::{ProjectSnapshot, ProjectTree};
use ryeos_state::project_sync::ProjectSyncScope;
use ryeos_state::{PinnedStateAuthority, StagedCasRootLease};

use crate::remote::client::{
    BlobChunkUpload, BlobUpload, ObjectsPutResponse, RawObjectUpload, RemoteClient,
};
use ryeos_app::state::AppState;

const OBJECTS_PUT_BODY_BUDGET_BYTES: usize = 900 * 1024;

/// Result of pushing a project to a remote.
#[derive(Debug)]
pub struct PushResult {
    pub snapshot_hash: String,
    pub tree_hash: String,
    /// The exact pushed tree — needed by pull_results() for
    /// conflict detection (can't recompute later; workspace may drift).
    pub tree: ProjectTree,
    pub tree_entries: usize,
    /// File blobs the push sent, and file blobs the receiver already had.
    pub blobs_uploaded: usize,
    pub blobs_skipped: usize,
    /// Typed objects (snapshot, tree, manifest) the push sent, and ones the
    /// receiver already had. Blobs are counted only in the fields above.
    pub objects_uploaded: usize,
    pub objects_skipped: usize,
    /// `.ryeos` paths an AI-only capture did not ship, by path and reason;
    /// empty for pushes that capture no sync table.
    pub left_out: Vec<ryeos_project_capture::LeftOutPath>,
}

impl PushResult {
    /// The left-out list as it appears in every handler's result: one object
    /// per path with its path and the reason's stable name.
    pub fn left_out_json(&self) -> Vec<serde_json::Value> {
        self.left_out
            .iter()
            .map(|left| serde_json::json!({"path": left.path, "reason": left.reason.as_str()}))
            .collect()
    }
}

/// Upload one already-admitted project generation without reopening or
/// recapturing a live project. The destination HEAD boundary must be an exact
/// parent of the selected snapshot; otherwise forwarding fails rather than
/// manufacturing a replacement snapshot with different authority.
pub async fn push_snapshot_generation(
    client: &RemoteClient,
    authority: &PinnedStateAuthority,
    snapshot_hash: &str,
    project_path_for_ref: &str,
    project_name: &ryeos_state::project_identity::ProjectName,
    expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
) -> Result<PushResult> {
    let project = ryeos_state::project_identity::PushedProject::Named {
        name: project_name.clone(),
    };
    let local_cas = authority.cas_store()?;
    let snapshot_value = local_cas
        .get_object(snapshot_hash)?
        .ok_or_else(|| anyhow::anyhow!("project snapshot {snapshot_hash} is absent"))?;
    let snapshot = ProjectSnapshot::from_value(&snapshot_value)?;
    let tree_value = local_cas
        .get_object(&snapshot.project_tree_hash)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "project tree {} for snapshot {snapshot_hash} is absent",
                snapshot.project_tree_hash
            )
        })?;
    let tree = ProjectTree::from_value(&tree_value)?;
    require_declared_name(
        ryeos_state::project_identity::ProjectDeclaration::declared_name_in_tree(
            &local_cas, &tree,
        )?,
        project_name,
    )?;
    let recovery = authority.require_recovery()?;
    let mut staged_roots = {
        let guard = authority.acquire_shared_guard()?;
        recovery.begin_staged_cas_roots_admitted(&guard, "remote-push-pinned-generation")?
    };

    let operation = async {
        // A lost acknowledgement may leave the exact generation already
        // published. Check the owner-bound HEAD before opening a staging
        // session so idempotent recovery cannot leak upload reservations.
        let status = client.project_status_bounded(project_path_for_ref).await?;
        if status.get("deployed").and_then(serde_json::Value::as_bool) == Some(true)
            && status
                .get("deployed_snapshot_hash")
                .and_then(serde_json::Value::as_str)
                == Some(snapshot_hash)
        {
            return Ok(PushResult {
                snapshot_hash: snapshot_hash.to_string(),
                tree_hash: snapshot.project_tree_hash,
                tree_entries: tree.files.len(),
                tree,
                blobs_uploaded: 0,
                blobs_skipped: 0,
                objects_uploaded: 0,
                objects_skipped: 0,
                left_out: Vec::new(),
            });
        }
        let upload_session = client
            .objects_put(None, &project, &[], &[], expected_owner)
            .await?;
        let upload_closure = collect_snapshot_upload_hashes(
            &local_cas,
            snapshot_hash,
            upload_session.expected_previous_hash.as_deref(),
        )?;
        {
            let guard = authority.acquire_shared_guard()?;
            staged_roots.protect_cas_closure_admitted(
                &guard,
                upload_closure.object_hashes.iter().map(String::as_str),
                upload_closure.blob_hashes.iter().map(String::as_str),
            )?;
        }
        let upload = upload_missing(
            client,
            &local_cas,
            &upload_closure,
            snapshot_hash,
            &project,
            upload_session,
            expected_owner,
        )
        .await?;
        client
            .push_head(
                &project,
                snapshot_hash,
                &upload.staging_id,
                upload.expected_previous_hash.as_deref(),
                expected_owner,
            )
            .await?;

        Ok(PushResult {
            snapshot_hash: snapshot_hash.to_string(),
            tree_hash: snapshot.project_tree_hash,
            tree_entries: tree.files.len(),
            tree,
            blobs_uploaded: upload.uploaded_blobs,
            blobs_skipped: upload.skipped_blobs,
            objects_uploaded: upload.uploaded_objects,
            objects_skipped: upload.skipped_objects,
            left_out: Vec::new(),
        })
    }
    .await;

    finish_staged_roots(authority, &mut staged_roots, operation)
}

/// Upload and publish one already-admitted descendant generation through an
/// upload session that was opened by the caller.
///
/// Unlike [`push_snapshot_generation`], this accepts a project DAG merge with
/// more than one direct parent. The destination-issued previous HEAD must
/// still occur in the candidate's verified history. The complete candidate
/// closure is collected locally, so every additional parent and its reachable
/// content is transferred rather than being treated as destination state.
pub async fn push_descendant_snapshot_with_session(
    client: &RemoteClient,
    authority: &PinnedStateAuthority,
    snapshot_hash: &str,
    project_name: &ryeos_state::project_identity::ProjectName,
    upload_session: ObjectsPutResponse,
    expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
) -> Result<PushResult> {
    let project = ryeos_state::project_identity::PushedProject::Named {
        name: project_name.clone(),
    };
    let expected_previous_hash = upload_session
        .expected_previous_hash
        .as_deref()
        .ok_or_else(|| {
            anyhow::anyhow!("descendant publication requires an existing remote HEAD")
        })?;
    let local_cas = authority.cas_store()?;
    if !crate::handlers::project_apply_snapshot::snapshot_history_contains(
        &local_cas,
        snapshot_hash,
        expected_previous_hash,
    )? {
        anyhow::bail!(
            "snapshot {snapshot_hash} does not descend from the server-issued previous HEAD {expected_previous_hash}"
        );
    }
    let snapshot_value = local_cas
        .get_object(snapshot_hash)?
        .ok_or_else(|| anyhow::anyhow!("project snapshot {snapshot_hash} is absent"))?;
    let snapshot = ProjectSnapshot::from_value(&snapshot_value)?;
    let tree_value = local_cas
        .get_object(&snapshot.project_tree_hash)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "project tree {} for snapshot {snapshot_hash} is absent",
                snapshot.project_tree_hash
            )
        })?;
    let tree = ProjectTree::from_value(&tree_value)?;
    require_declared_name(
        ryeos_state::project_identity::ProjectDeclaration::declared_name_in_tree(
            &local_cas, &tree,
        )?,
        project_name,
    )?;
    let limits = ryeos_state::object_closure::ObjectClosureLimits::for_project_snapshot_transport();
    let report = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
        &local_cas,
        [snapshot_hash.to_owned()],
        limits,
    )?;
    if !report.is_complete() || !report.large_object_hashes.is_empty() {
        anyhow::bail!("descendant project snapshot upload closure is incomplete: {report:?}");
    }
    let upload_closure = SnapshotCasClosure {
        object_hashes: report.object_hashes.into_iter().collect(),
        blob_hashes: report.blob_hashes.into_iter().collect(),
    };
    let recovery = authority.require_recovery()?;
    let mut staged_roots = {
        let guard = authority.acquire_shared_guard()?;
        let mut roots =
            recovery.begin_staged_cas_roots_admitted(&guard, "remote-push-descendant")?;
        roots.protect_cas_closure_admitted(
            &guard,
            upload_closure.object_hashes.iter().map(String::as_str),
            upload_closure.blob_hashes.iter().map(String::as_str),
        )?;
        roots
    };

    let operation = async {
        let upload = upload_missing(
            client,
            &local_cas,
            &upload_closure,
            snapshot_hash,
            &project,
            upload_session,
            expected_owner,
        )
        .await?;
        client
            .push_head(
                &project,
                snapshot_hash,
                &upload.staging_id,
                upload.expected_previous_hash.as_deref(),
                expected_owner,
            )
            .await?;
        Ok(PushResult {
            snapshot_hash: snapshot_hash.to_owned(),
            tree_hash: snapshot.project_tree_hash,
            tree_entries: tree.files.len(),
            tree,
            blobs_uploaded: upload.uploaded_blobs,
            blobs_skipped: upload.skipped_blobs,
            objects_uploaded: upload.uploaded_objects,
            objects_skipped: upload.skipped_objects,
            left_out: Vec::new(),
        })
    }
    .await;

    finish_staged_roots(authority, &mut staged_roots, operation)
}

/// Build, upload, and stage an AI-only project snapshot.
///
/// Unlike [`push_project`], this captures the curated `.ryeos` allow-list rather
/// than a full-project tree. It still emits the current typed project snapshot
/// closure; excluded ordinary project paths are absent from that tree.
///
/// The union of the source node's current policy and `remote_ignore` is
/// applied to every candidate path
/// under the allow-list so files the remote would later reject (e.g.
/// `__pycache__/`, `*.pyc`) are dropped client-side instead of
/// blowing up at `/push-head`.
pub async fn push_project_ai_only(
    client: &RemoteClient,
    state: &Arc<AppState>,
    authority: &PinnedStateAuthority,
    local_project_path: &Path,
    project_name: &ryeos_state::project_identity::ProjectName,
    remote_ignore: &IgnoreMatcher,
    expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
    strict: bool,
) -> Result<PushResult> {
    let project = ryeos_state::project_identity::PushedProject::Named {
        name: project_name.clone(),
    };
    let app_root = &state.config.app_root;
    refuse_walking_root(local_project_path, app_root)?;
    require_declared_name(
        ryeos_state::project_identity::ProjectDeclaration::declared_name(local_project_path)?,
        project_name,
    )?;

    let transfer_ignore = state.ignore_matcher.union(remote_ignore)?;
    // The receiver decides what it admits: read its table, send only the roots
    // of ours it has, and report the rest. Nothing is uploaded when the table
    // cannot be read or when `strict` finds a root to drop.
    let max_entries = crate::handlers::service_bounds::item_max_items(
        state,
        crate::handlers::sync_table::DESCRIPTOR.service_ref,
    )?;
    let receiver_table = client.get_sync_table(max_entries).await?;
    let (send_table, dropped_roots) = ryeos_state::project_sync_receiver::narrow_to_receiver(
        &state.sync_include,
        &receiver_table,
    )?;
    if strict && !dropped_roots.is_empty() {
        let roots = dropped_roots
            .iter()
            .map(|dropped| format!("{} ({})", dropped.root, dropped.reason.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(ryeos_app::handler_error::typed_refusal(
            "remote_sync_root_missing",
            422,
            format!("the remote cannot take these roots of the project's table: {roots}"),
        )
        .into());
    }
    let local_cas = authority.cas_store()?;
    let recovery = authority.require_recovery()?;
    let project_root = lillux::PinnedDirectory::open(local_project_path)?.ok_or_else(|| {
        anyhow::anyhow!(
            "project root does not exist: {}",
            local_project_path.display()
        )
    })?;
    let mut staged_roots = {
        let guard = authority.acquire_shared_guard()?;
        recovery.begin_staged_cas_roots_admitted(&guard, "remote-push-ai")?
    };

    let operation = async {
        let policy = ryeos_state::project_sync::capture_snapshot_policy_from_pinned(
            &project_root,
            &transfer_ignore,
            ProjectSyncScope::AiOnly,
        )?;
        let ryeos_project_capture::AiOnlyCapture {
            tree,
            left_out: capture_left_out,
        } = {
            let guard = authority.acquire_shared_guard()?;
            ryeos_project_capture::ingest_project_tree_ai_only_reporting(
                authority,
                &guard,
                &project_root,
                &policy,
                &send_table,
            )?
        };
        ryeos_state::project_sync::validate_captured_policy_source(&local_cas, &tree, &policy)?;
        if ryeos_state::project_sync::capture_snapshot_policy_from_pinned(
            &project_root,
            &transfer_ignore,
            ProjectSyncScope::AiOnly,
        )? != policy
        {
            anyhow::bail!("project snapshot policy changed during remote capture");
        }
        project_root.ensure_path_binding()?;

        let upload_session = client
            .objects_put(None, &project, &[], &[], expected_owner)
            .await?;

        let tree_hash = {
            let guard = authority.acquire_shared_guard()?;
            staged_roots.store_object_admitted(&guard, &local_cas, &tree.to_value())?
        };
        let snapshot = ryeos_state::objects::ProjectSnapshot {
            project_tree_hash: tree_hash.clone(),
            effective_policy_hash: {
                let guard = authority.acquire_shared_guard()?;
                staged_roots.store_object_admitted(&guard, &local_cas, &policy.to_value())?
            },
            message: None,
            parent_hashes: upload_session
                .expected_previous_hash
                .iter()
                .cloned()
                .collect(),
            created_at: lillux::time::iso8601_now(),
            source: "remote_ai_sync".to_string(),
            restored_from: None,
        };
        let (snapshot_hash, upload_closure) = {
            let guard = authority.acquire_shared_guard()?;
            let snapshot_hash =
                staged_roots.store_object_admitted(&guard, &local_cas, &snapshot.to_value())?;
            let upload_closure = collect_snapshot_upload_hashes(
                &local_cas,
                &snapshot_hash,
                upload_session.expected_previous_hash.as_deref(),
            )?;
            staged_roots.protect_cas_closure_admitted(
                &guard,
                upload_closure.object_hashes.iter().map(String::as_str),
                upload_closure.blob_hashes.iter().map(String::as_str),
            )?;
            (snapshot_hash, upload_closure)
        };

        let upload = upload_missing(
            client,
            &local_cas,
            &upload_closure,
            &snapshot_hash,
            &project,
            upload_session,
            expected_owner,
        )
        .await?;

        client
            .push_head(
                &project,
                &snapshot_hash,
                &upload.staging_id,
                upload.expected_previous_hash.as_deref(),
                expected_owner,
            )
            .await?;

        let tree_entries = tree.files.len();
        Ok(PushResult {
            snapshot_hash,
            tree_hash,
            tree,
            tree_entries,
            blobs_uploaded: upload.uploaded_blobs,
            blobs_skipped: upload.skipped_blobs,
            objects_uploaded: upload.uploaded_objects,
            objects_skipped: upload.skipped_objects,
            left_out: dropped_roots
                .iter()
                .map(|dropped| ryeos_project_capture::LeftOutPath {
                    path: dropped.root.clone(),
                    reason: match dropped.reason {
                        ryeos_state::project_sync_receiver::DroppedRootReason::ReceiverLacksRoot => {
                            ryeos_project_capture::LeftOutReason::ReceiverLacksRoot
                        }
                        ryeos_state::project_sync_receiver::DroppedRootReason::ReceiverRootShapeDiffers => {
                            ryeos_project_capture::LeftOutReason::ReceiverRootShapeDiffers
                        }
                    },
                })
                .chain(capture_left_out)
                .collect(),
        })
    }
    .await;

    finish_staged_roots(authority, &mut staged_roots, operation)
}

/// Push a project directory to a remote node.
///
/// 1. Apply the union of source and remote ingest-ignore rules
/// 2. Ingest locally into CAS
/// 3. Build manifest + snapshot
/// 4. Check which typed objects and blobs the remote already has
/// 5. Upload missing blobs and objects, including manifest + snapshot
/// 6. Call push-head to write the HEAD ref
///
/// Both policies are independently authoritative. Their exclusion union keeps
/// source-forbidden content out of local CAS/upload and target-forbidden
/// content out of the transferred generation. The target still rechecks its
/// current policy at admission. Callers must resolve the target rules before
/// calling this function.
pub async fn push_project(
    client: &RemoteClient,
    state: &Arc<AppState>,
    authority: &PinnedStateAuthority,
    project_path: &Path,
    project_name: &ryeos_state::project_identity::ProjectName,
    remote_ignore: &IgnoreMatcher,
    expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
) -> Result<PushResult> {
    let project = ryeos_state::project_identity::PushedProject::Named {
        name: project_name.clone(),
    };
    let app_root = &state.config.app_root;

    // Fail-fast guards: prevent the common footgun of running
    // `ryeos remote execute` from $HOME or some other catch-all
    // directory and silently ingest-walking thousands of unrelated
    // files. The push step recursively walks `project_path`; if
    // that's `$HOME` or contains the daemon's app root, the
    // walk takes minutes-to-hours and never produces a meaningful
    // snapshot. Detect both cases up front.
    refuse_walking_root(project_path, app_root)?;
    require_declared_name(
        ryeos_state::project_identity::ProjectDeclaration::declared_name(project_path)?,
        project_name,
    )?;

    // 1. Ingest project directory into local CAS using remote's ignore rules.
    let transfer_ignore = state.ignore_matcher.union(remote_ignore)?;
    let local_cas = authority.cas_store()?;
    let recovery = authority.require_recovery()?;
    let project_root = lillux::PinnedDirectory::open(project_path)?.ok_or_else(|| {
        anyhow::anyhow!("project root does not exist: {}", project_path.display())
    })?;
    let mut staged_roots = {
        let guard = authority.acquire_shared_guard()?;
        recovery.begin_staged_cas_roots_admitted(&guard, "remote-push-project")?
    };

    let operation = async {
        let policy = ryeos_state::project_sync::capture_snapshot_policy_from_pinned(
            &project_root,
            &transfer_ignore,
            ProjectSyncScope::FullProject,
        )?;
        let tree = {
            let guard = authority.acquire_shared_guard()?;
            ryeos_project_capture::ingest_project_tree(authority, &guard, &project_root, &policy)?
        };
        ryeos_state::project_sync::validate_captured_policy_source(&local_cas, &tree, &policy)?;
        if ryeos_state::project_sync::capture_snapshot_policy_from_pinned(
            &project_root,
            &transfer_ignore,
            ProjectSyncScope::FullProject,
        )? != policy
        {
            anyhow::bail!("project snapshot policy changed during remote capture");
        }
        project_root.ensure_path_binding()?;

        let upload_session = client
            .objects_put(None, &project, &[], &[], expected_owner)
            .await?;

        let tree_hash = {
            let guard = authority.acquire_shared_guard()?;
            staged_roots.store_object_admitted(&guard, &local_cas, &tree.to_value())?
        };
        let snapshot = ryeos_state::objects::ProjectSnapshot {
            project_tree_hash: tree_hash.clone(),
            effective_policy_hash: {
                let guard = authority.acquire_shared_guard()?;
                staged_roots.store_object_admitted(&guard, &local_cas, &policy.to_value())?
            },
            message: None,
            parent_hashes: upload_session
                .expected_previous_hash
                .iter()
                .cloned()
                .collect(),
            created_at: lillux::time::iso8601_now(),
            source: ProjectSnapshot::SOURCE_PUSH.to_string(),
            restored_from: None,
        };
        let (snapshot_hash, upload_closure) = {
            let guard = authority.acquire_shared_guard()?;
            let snapshot_hash =
                staged_roots.store_object_admitted(&guard, &local_cas, &snapshot.to_value())?;
            let upload_closure = collect_snapshot_upload_hashes(
                &local_cas,
                &snapshot_hash,
                upload_session.expected_previous_hash.as_deref(),
            )?;
            staged_roots.protect_cas_closure_admitted(
                &guard,
                upload_closure.object_hashes.iter().map(String::as_str),
                upload_closure.blob_hashes.iter().map(String::as_str),
            )?;
            (snapshot_hash, upload_closure)
        };
        let upload = upload_missing(
            client,
            &local_cas,
            &upload_closure,
            &snapshot_hash,
            &project,
            upload_session,
            expected_owner,
        )
        .await?;

        client
            .push_head(
                &project,
                &snapshot_hash,
                &upload.staging_id,
                upload.expected_previous_hash.as_deref(),
                expected_owner,
            )
            .await?;

        let tree_entries = tree.files.len();
        Ok(PushResult {
            snapshot_hash,
            tree_hash,
            tree,
            tree_entries,
            blobs_uploaded: upload.uploaded_blobs,
            blobs_skipped: upload.skipped_blobs,
            objects_uploaded: upload.uploaded_objects,
            objects_skipped: upload.skipped_objects,
            left_out: Vec::new(),
        })
    }
    .await;

    finish_staged_roots(authority, &mut staged_roots, operation)
}

pub(crate) fn finish_staged_roots<T>(
    authority: &PinnedStateAuthority,
    staged_roots: &mut StagedCasRootLease,
    operation: Result<T>,
) -> Result<T> {
    let guard = authority.acquire_shared_guard()?;
    let finish = staged_roots.finish_admitted(&guard);
    let outcomes = (operation, finish);
    match outcomes {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error),
    }
}

#[derive(Debug)]
pub(crate) struct SnapshotCasClosure {
    pub object_hashes: Vec<String>,
    pub blob_hashes: Vec<String>,
}

pub(crate) fn collect_snapshot_upload_hashes(
    cas: &CasStore,
    snapshot_hash: &str,
    remote_known_parent: Option<&str>,
) -> Result<SnapshotCasClosure> {
    let snapshot_value = cas
        .get_object(snapshot_hash)?
        .ok_or_else(|| anyhow::anyhow!("project snapshot {snapshot_hash} is absent"))?;
    let snapshot = ProjectSnapshot::from_value(&snapshot_value)?;
    let expected_parents = remote_known_parent
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    // Re-publishing the exact current remote HEAD is idempotent. Its parent is
    // necessarily the boundary that preceded it, not the snapshot itself.
    if remote_known_parent != Some(snapshot_hash) && snapshot.parent_hashes != expected_parents {
        anyhow::bail!(
            "snapshot parent lineage does not match the server-issued previous HEAD boundary"
        );
    }
    let limits = ryeos_state::object_closure::ObjectClosureLimits::for_project_snapshot_transport();
    let mut report = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
        cas,
        [snapshot.project_tree_hash, snapshot.effective_policy_hash],
        limits,
    )?;
    if !report.is_complete() {
        anyhow::bail!("project snapshot upload closure is incomplete: {report:?}");
    }
    report.object_hashes.insert(snapshot_hash.to_owned());
    Ok(SnapshotCasClosure {
        object_hashes: report.object_hashes.into_iter().collect(),
        blob_hashes: report.blob_hashes.into_iter().collect(),
    })
}

pub(crate) struct StagedUploadResult {
    pub staging_id: String,
    pub expected_previous_hash: Option<String>,
    pub uploaded_blobs: usize,
    pub uploaded_objects: usize,
    pub skipped_blobs: usize,
    pub skipped_objects: usize,
}

pub(crate) async fn upload_missing(
    client: &RemoteClient,
    local_cas: &CasStore,
    upload_closure: &SnapshotCasClosure,
    publication_root_hash: &str,
    project: &ryeos_state::project_identity::PushedProject,
    upload_session: ObjectsPutResponse,
    expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
) -> Result<StagedUploadResult> {
    if !upload_closure
        .object_hashes
        .iter()
        .any(|hash| hash == publication_root_hash)
    {
        anyhow::bail!(
            "publication root {publication_root_hash} is absent from the typed object closure"
        );
    }
    // Presence is asked under the project head being pushed to. Objects for
    // the head that does not exist yet are not reachable from the current
    // head, so the receiver answers them absent and they are uploaded; the
    // write deduplicates. Nothing outside the pusher's own head is revealed.
    let read_root = crate::objects_read_scope::ReadRoot::ProjectHead {
        project: project.clone(),
        expected_owner: expected_owner.cloned(),
    };
    let has_resp = client
        .objects_has(
            &read_root,
            &upload_closure.object_hashes,
            &upload_closure.blob_hashes,
        )
        .await?;
    let skipped_objects = has_resp.found_object_hashes.len();
    let skipped_blobs = has_resp.found_blob_hashes.len();
    let missing_objects = has_resp.missing_object_hashes;
    let missing_blobs = has_resp.missing_blob_hashes;
    let uploaded_objects = missing_objects.len();
    let uploaded_blobs = missing_blobs.len();

    let limits = ryeos_state::object_closure::ObjectClosureLimits::for_project_snapshot_transport();
    // The final publication root must itself be bound to the server-issued
    // capability even when the remote already had a deduplicated copy.
    let mut object_hashes = missing_objects;
    if !object_hashes
        .iter()
        .any(|hash| hash == publication_root_hash)
    {
        object_hashes.push(publication_root_hash.to_owned());
    }
    object_hashes.sort();
    object_hashes.dedup();

    let staging_id = upload_session.staging_id;
    let expected_previous_hash = upload_session.expected_previous_hash;
    validate_upload_response(&upload_session.blob_hashes, &[], "initial blob")?;
    validate_upload_response(&upload_session.object_hashes, &[], "initial object")?;

    // Pack adjacent small immutable blobs into bounded requests. Sending every
    // source file through an individual signed request makes ordinary project
    // pushes scale with network round trips rather than bytes. Large blobs
    // remain bounded, sequential and retry-idempotent chunks. Blob payload
    // buffers stay within their request/chunk limits; the admitted closure
    // separately caps total transfer work, and the remote verifies every
    // complete digest before admitting it to this publication capability.
    const INLINE_BLOB_BATCH_MAX_ENTRIES: usize = 128;

    let mut blob_index = 0;
    while blob_index < missing_blobs.len() {
        let hash = &missing_blobs[blob_index];
        let (mut source, total_size) = local_cas
            .open_blob(hash)?
            .ok_or_else(|| anyhow::anyhow!("local CAS blob {hash} disappeared before upload"))?;
        if total_size > limits.max_blob_bytes {
            anyhow::bail!(
                "project blob {hash} exceeds transport limit: {total_size} > {}",
                limits.max_blob_bytes
            );
        }

        if inline_blob_request_size(total_size)? <= OBJECTS_PUT_BODY_BUDGET_BYTES {
            let mut batch = Vec::new();
            let mut expected = Vec::new();
            let mut request_size = 256_usize;
            while blob_index < missing_blobs.len() {
                if batch.len() == INLINE_BLOB_BATCH_MAX_ENTRIES {
                    break;
                }
                let candidate_hash = &missing_blobs[blob_index];
                let (mut candidate, candidate_size) =
                    local_cas.open_blob(candidate_hash)?.ok_or_else(|| {
                        anyhow::anyhow!("local CAS blob {candidate_hash} disappeared before upload")
                    })?;
                if candidate_size > limits.max_blob_bytes {
                    anyhow::bail!(
                        "project blob {candidate_hash} exceeds transport limit: {candidate_size} > {}",
                        limits.max_blob_bytes
                    );
                }
                let encoded_size = inline_blob_request_size(candidate_size)?;
                if encoded_size > OBJECTS_PUT_BODY_BUDGET_BYTES
                    || (!batch.is_empty()
                        && request_size.saturating_add(encoded_size)
                            > OBJECTS_PUT_BODY_BUDGET_BYTES)
                {
                    break;
                }
                let candidate_size = usize::try_from(candidate_size)?;
                let mut bytes = vec![0_u8; candidate_size];
                candidate.read_exact(&mut bytes)?;
                let mut trailing = [0_u8; 1];
                if candidate.read(&mut trailing)? != 0 {
                    anyhow::bail!("local CAS blob {candidate_hash} exceeds its declared size");
                }
                batch.push(BlobUpload {
                    data: base64::engine::general_purpose::STANDARD.encode(bytes),
                });
                expected.push(candidate_hash.clone());
                request_size = request_size.saturating_add(encoded_size);
                blob_index += 1;
            }
            let response = client
                .objects_put(Some(&staging_id), project, &batch, &[], expected_owner)
                .await?;
            validate_upload_session(&response, &staging_id, expected_previous_hash.as_deref())?;
            validate_upload_response(&response.blob_hashes, &expected, "blob")?;
            validate_upload_response(&response.object_hashes, &[], "object")?;
            continue;
        }

        let mut offset = 0_u64;
        let mut buffer = vec![0_u8; crate::handlers::objects_put::MAX_BLOB_CHUNK_BYTES];
        while offset < total_size {
            let read = source.read(&mut buffer)?;
            if read == 0 {
                anyhow::bail!("local CAS blob {hash} ended before its declared size");
            }
            let next = offset
                .checked_add(u64::try_from(read)?)
                .ok_or_else(|| anyhow::anyhow!("blob upload offset overflow"))?;
            let chunk = BlobChunkUpload {
                hash: hash.clone(),
                total_size,
                offset,
                data: base64::engine::general_purpose::STANDARD.encode(&buffer[..read]),
            };
            let response = client
                .objects_put_blob_chunk(&staging_id, project, &chunk, expected_owner)
                .await?;
            validate_upload_session(&response, &staging_id, expected_previous_hash.as_deref())?;
            validate_upload_response(&response.object_hashes, &[], "object")?;
            if validate_blob_chunk_response(&response.blob_hashes, hash, next == total_size)? {
                // A durable retry can begin again at offset zero after the
                // target already completed and verified this blob. In that
                // case the target returns the exact completed hash on the
                // first replayed chunk. Treat that acknowledgement as
                // authoritative and do not retransmit the remaining bytes.
                break;
            }
            offset = next;
        }
        blob_index += 1;
    }
    // Keep only one bounded request of raw object bodies resident at a time.
    // The empty request serialization accounts for the exact staging/path and
    // array envelope, including JSON escaping in caller-controlled paths.
    let envelope_bytes = object_put_envelope_bytes(&staging_id, project)?;
    if envelope_bytes.saturating_add(10) > OBJECTS_PUT_BODY_BUDGET_BYTES {
        anyhow::bail!("objects/put request envelope exceeds its body budget");
    }
    let single_object_limit = u64::try_from(
        OBJECTS_PUT_BODY_BUDGET_BYTES.saturating_sub(envelope_bytes.saturating_add(10)),
    )?;
    let object_byte_limit = limits.max_object_bytes.min(single_object_limit);
    let mut object_batch = Vec::<RawObjectUpload>::new();
    let mut request_bytes = envelope_bytes;
    for hash in &object_hashes {
        let object = load_canonical_object_for_upload(local_cas, hash, object_byte_limit)?;
        let entry_bytes = raw_object_entry_bytes(&object);
        let comma_bytes = if object_batch.is_empty() { 0 } else { 1 };
        if !object_batch.is_empty()
            && request_bytes
                .saturating_add(comma_bytes)
                .saturating_add(entry_bytes)
                > OBJECTS_PUT_BODY_BUDGET_BYTES
        {
            send_raw_object_batch(
                client,
                &staging_id,
                project,
                &object_batch,
                expected_previous_hash.as_deref(),
                expected_owner,
            )
            .await?;
            object_batch.clear();
            request_bytes = envelope_bytes;
        }
        let next_request_bytes = request_bytes
            .saturating_add(if object_batch.is_empty() { 0 } else { 1 })
            .saturating_add(entry_bytes);
        if next_request_bytes > OBJECTS_PUT_BODY_BUDGET_BYTES {
            anyhow::bail!("canonical object {hash} exceeds the bounded objects/put request body");
        }
        request_bytes = next_request_bytes;
        object_batch.push(object);
    }
    if !object_batch.is_empty() {
        send_raw_object_batch(
            client,
            &staging_id,
            project,
            &object_batch,
            expected_previous_hash.as_deref(),
            expected_owner,
        )
        .await?;
    }

    Ok(StagedUploadResult {
        staging_id,
        expected_previous_hash,
        uploaded_blobs,
        uploaded_objects,
        skipped_blobs,
        skipped_objects,
    })
}

/// Refuse unless the project tree declares `project`. The name a caller
/// stored (a binding) is never used without re-reading the declaration.
fn require_declared_name(
    declared: Option<ryeos_state::project_identity::ProjectName>,
    project_name: &ryeos_state::project_identity::ProjectName,
) -> Result<()> {
    if declared.as_ref() != Some(project_name) {
        anyhow::bail!(
            "project_name_mismatch: the push names project {project_name} but the tree declares {}",
            declared.map_or_else(|| "no name".to_owned(), |name| name.to_string())
        );
    }
    Ok(())
}

fn inline_blob_request_size(blob_size: u64) -> Result<usize> {
    let blob_size = usize::try_from(blob_size)?;
    Ok(blob_size
        .saturating_add(2)
        .checked_div(3)
        .unwrap_or(usize::MAX)
        .saturating_mul(4)
        .saturating_add(64))
}

fn load_canonical_object_for_upload(
    cas: &CasStore,
    hash: &str,
    maximum_bytes: u64,
) -> Result<RawObjectUpload> {
    let bytes = cas
        .get_object_raw_bytes_bounded_with_capsule_ceiling(
            hash,
            maximum_bytes,
            ryeos_state::objects::MAX_ADMITTED_LAUNCH_CAPSULE_BYTES as u64,
        )?
        .ok_or_else(|| anyhow::anyhow!("local CAS object {hash} disappeared before upload"))?;
    let maximum = usize::try_from(maximum_bytes)?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).context("local CAS upload object is not JSON")?;
    if lillux::canonical_json_bounded(&value, maximum)?.as_slice() != bytes.as_slice() {
        anyhow::bail!("local CAS upload object {hash} is not canonical JSON");
    }
    RawObjectUpload::from_canonical_bytes(hash.to_owned(), bytes)
}

fn object_put_envelope_bytes(
    staging_id: &str,
    project: &ryeos_state::project_identity::PushedProject,
) -> Result<usize> {
    Ok(serde_json::to_vec(&serde_json::json!({
        "staging_id": staging_id,
        "project": project,
        "blobs": [],
        "blob_chunks": [],
        "objects": [],
    }))?
    .len())
}

fn raw_object_entry_bytes(entry: &RawObjectUpload) -> usize {
    // objects_put_raw wraps each untouched value in {"value": ...}.
    entry.value.get().len().saturating_add(10)
}

async fn send_raw_object_batch(
    client: &RemoteClient,
    staging_id: &str,
    project: &ryeos_state::project_identity::PushedProject,
    batch: &[RawObjectUpload],
    expected_previous_hash: Option<&str>,
    expected_owner: Option<&ryeos_state::principal_id::PrincipalId>,
) -> Result<()> {
    let expected = batch
        .iter()
        .map(|entry| entry.hash.clone())
        .collect::<Vec<_>>();
    let response = client
        .objects_put_raw(Some(staging_id), project, &[], batch, expected_owner)
        .await?;
    validate_upload_session(&response, staging_id, expected_previous_hash)?;
    validate_upload_response(&response.blob_hashes, &[], "blob")?;
    validate_upload_response(&response.object_hashes, &expected, "object")?;
    Ok(())
}

fn validate_upload_session(
    response: &ObjectsPutResponse,
    staging_id: &str,
    expected_previous_hash: Option<&str>,
) -> Result<()> {
    if response.staging_id != staging_id
        || response.expected_previous_hash.as_deref() != expected_previous_hash
    {
        anyhow::bail!("objects/put response changed the durable upload session contract");
    }
    Ok(())
}

fn validate_upload_response(actual: &[String], expected: &[String], kind: &str) -> Result<()> {
    if actual != expected {
        anyhow::bail!(
            "objects/put {kind} hash response mismatch: expected {:?}, got {:?}",
            expected,
            actual
        );
    }
    Ok(())
}

fn validate_blob_chunk_response(
    actual: &[String],
    expected_hash: &str,
    request_reached_end: bool,
) -> Result<bool> {
    match actual {
        [] if !request_reached_end => Ok(false),
        [hash] if hash == expected_hash => Ok(true),
        [] => anyhow::bail!(
            "objects/put blob hash response mismatch: expected completed hash {expected_hash}, got []"
        ),
        _ => anyhow::bail!(
            "objects/put blob hash response mismatch: expected [] or [{expected_hash:?}], got {:?}",
            actual
        ),
    }
}

/// Reject project paths that would walk the entire home directory
/// or contain the daemon's own app root.
///
/// Returns an error describing why and how to fix it. The error
/// message names the offending path so the operator can copy-paste a
/// corrected `-p` flag.
fn refuse_walking_root(project_path: &Path, app_root: &Path) -> Result<()> {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    refuse_walking_root_with_home(project_path, app_root, home.as_deref())
}

fn refuse_walking_root_with_home(
    project_path: &Path,
    app_root: &Path,
    home: Option<&Path>,
) -> Result<()> {
    // Canonicalise both so symlinks and `.` cannot bypass the protected-root
    // checks. This gate fails closed; a path we cannot identify exactly is not
    // safe to walk recursively.
    let proj = project_path
        .canonicalize()
        .with_context(|| format!("canonicalize project path {}", project_path.display()))?;
    let app_root_canon = app_root
        .canonicalize()
        .with_context(|| format!("canonicalize app root {}", app_root.display()))?;

    // Reject filebundle root
    if proj.parent().is_none() {
        anyhow::bail!(
            "refusing to push filebundle root '/'. \
             `remote execute` recursively ingests the project; \
             walking '/' would ingest the entire filesystem. \
             Re-run from inside a project directory, or pass \
             `-p <project-dir>` explicitly.",
        );
    }

    // $HOME comparison via env var to avoid a new dependency. The
    // env var is stable on every platform ryeos targets (Linux,
    // macOS). If $HOME is unset we just skip this check.
    if let Some(home) = home {
        let home = home
            .canonicalize()
            .with_context(|| format!("canonicalize HOME {}", home.display()))?;
        if proj == home {
            anyhow::bail!(
                "refusing to push {} — that's your home directory. \
                 `remote execute` recursively ingests the project; \
                 running it from $HOME would walk every file you own. \
                 Re-run from inside a project directory, or pass \
                 `-p <project-dir>` explicitly.",
                proj.display(),
            );
        }
    }

    if proj == app_root_canon
        || proj.starts_with(&app_root_canon)
        || app_root_canon.starts_with(&proj)
    {
        anyhow::bail!(
            "refusing to push {} — that path overlaps the daemon's \
             app root ({}). Pushing the daemon's own state to a \
             remote would corrupt both nodes. Re-run from a project \
             directory outside the daemon state tree.",
            proj.display(),
            app_root_canon.display(),
        );
    }

    Ok(())
}

#[cfg(test)]
mod refuse_walking_root_tests {
    use super::{refuse_walking_root, refuse_walking_root_with_home};
    use tempfile::TempDir;

    #[test]
    fn ordinary_project_dir_outside_home_passes() {
        // A tempdir under /tmp is neither $HOME nor inside the daemon
        // app root — must pass.
        let proj = TempDir::new().unwrap();
        let sys = TempDir::new().unwrap();
        refuse_walking_root(proj.path(), sys.path()).expect("ordinary dir must pass");
    }

    #[test]
    fn project_path_equal_to_home_is_refused() {
        let proj = TempDir::new().unwrap();
        let sys = TempDir::new().unwrap();
        let result = refuse_walking_root_with_home(proj.path(), sys.path(), Some(proj.path()));
        let err = result.expect_err("home dir must be refused");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("home directory"),
            "error must mention 'home directory', got: {msg}"
        );
    }

    #[test]
    fn project_path_inside_app_root_is_refused() {
        let sys = TempDir::new().unwrap();
        let inside = sys.path().join("inner");
        std::fs::create_dir_all(&inside).unwrap();
        let err = refuse_walking_root(&inside, sys.path())
            .expect_err("paths inside app root must be refused");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("app root"),
            "error must mention app root, got: {msg}"
        );
    }

    #[test]
    fn project_path_containing_app_root_is_refused() {
        // The inverse: project is the parent that contains the
        // app_root. Walking it would still hit the daemon
        // state.
        let proj = TempDir::new().unwrap();
        let sys = proj.path().join("daemon-state");
        std::fs::create_dir_all(&sys).unwrap();
        let err = refuse_walking_root(proj.path(), &sys)
            .expect_err("paths containing app root must be refused");
        let msg = format!("{err:#}");
        assert!(msg.contains("app root"), "got: {msg}");
    }

    #[test]
    fn nonexistent_path_fails_closed_before_walk() {
        // Recursive ingestion needs an exact path identity before any walk.
        // A path that cannot be canonicalised must fail at this authority
        // boundary instead of bypassing the protected-root checks.
        let sys = TempDir::new().unwrap();
        let project_parent = TempDir::new().unwrap();
        let missing = project_parent.path().join("missing-project");
        let err = refuse_walking_root(&missing, sys.path())
            .expect_err("unidentifiable project paths must fail closed");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("canonicalize project path")
                && msg.contains(&missing.display().to_string()),
            "error must identify the failed project-path canonicalisation, got: {msg}"
        );
    }

    // ── Item 9: missing refuse_walking_root coverage ──

    #[test]
    fn filesystem_root_is_refused() {
        // Walking '/' would ingest the entire filesystem. Must hard error.
        let sys = TempDir::new().unwrap();
        let err = refuse_walking_root(std::path::Path::new("/"), sys.path())
            .expect_err("filebundle root must be refused");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("filebundle root") || msg.contains("'/'"),
            "error must mention filebundle root, got: {msg}"
        );
    }
}

#[cfg(test)]
mod upload_batch_tests {
    use super::{
        OBJECTS_PUT_BODY_BUDGET_BYTES, RawObjectUpload, inline_blob_request_size,
        object_put_envelope_bytes, raw_object_entry_bytes, validate_blob_chunk_response,
    };

    #[test]
    fn inline_blob_request_size_accounts_for_base64_and_entry_overhead() {
        assert_eq!(inline_blob_request_size(0).unwrap(), 64);
        assert_eq!(inline_blob_request_size(1).unwrap(), 68);
        assert_eq!(inline_blob_request_size(3).unwrap(), 68);
        assert_eq!(inline_blob_request_size(4).unwrap(), 72);
    }

    #[test]
    fn inline_blob_batch_boundary_stays_below_route_budget() {
        let largest_raw = (0..=OBJECTS_PUT_BODY_BUDGET_BYTES)
            .rev()
            .find(|size| {
                inline_blob_request_size(*size as u64).unwrap() <= OBJECTS_PUT_BODY_BUDGET_BYTES
            })
            .unwrap();
        assert!(
            inline_blob_request_size(largest_raw as u64).unwrap() <= OBJECTS_PUT_BODY_BUDGET_BYTES
        );
        assert!(
            inline_blob_request_size((largest_raw + 1) as u64).unwrap()
                > OBJECTS_PUT_BODY_BUDGET_BYTES
        );
    }

    #[test]
    fn raw_object_entry_and_envelope_sizes_match_request_shape() {
        let value = RawObjectUpload::from_canonical_bytes(
            "a".repeat(64),
            br#"{"kind":"example"}"#.to_vec(),
        )
        .unwrap();
        let project = ryeos_state::project_identity::PushedProject::Named {
            name: ryeos_state::project_identity::ProjectName::new("project").unwrap(),
        };
        let envelope = object_put_envelope_bytes("stage", &project).unwrap();
        let actual = serde_json::to_vec(&serde_json::json!({
            "staging_id": "stage",
            "project": {"kind": "named", "name": "project"},
            "blobs": [],
            "blob_chunks": [],
            "objects": [{"value": serde_json::from_str::<serde_json::Value>(value.value.get()).unwrap()}],
        }))
        .unwrap();
        assert_eq!(actual.len(), envelope + raw_object_entry_bytes(&value));
        assert!(actual.len() < OBJECTS_PUT_BODY_BUDGET_BYTES);
        let largest_value = OBJECTS_PUT_BODY_BUDGET_BYTES - envelope - 10;
        assert!(envelope + largest_value + 10 <= OBJECTS_PUT_BODY_BUDGET_BYTES);
        assert!(envelope + largest_value + 1 + 10 > OBJECTS_PUT_BODY_BUDGET_BYTES);
    }

    #[test]
    fn blob_chunk_response_accepts_in_progress_and_terminal_acknowledgements() {
        let hash = "a".repeat(64);
        assert!(!validate_blob_chunk_response(&[], &hash, false).unwrap());
        assert!(validate_blob_chunk_response(std::slice::from_ref(&hash), &hash, true).unwrap());
    }

    #[test]
    fn blob_chunk_response_accepts_exact_early_completion_on_durable_retry() {
        let hash = "b".repeat(64);
        assert!(validate_blob_chunk_response(std::slice::from_ref(&hash), &hash, false).unwrap());
    }

    #[test]
    fn blob_chunk_response_requires_terminal_acknowledgement() {
        let hash = "c".repeat(64);
        let error = validate_blob_chunk_response(&[], &hash, true).unwrap_err();
        assert!(error.to_string().contains("expected completed hash"));
    }

    #[test]
    fn blob_chunk_response_rejects_wrong_or_ambiguous_hashes() {
        let hash = "d".repeat(64);
        let wrong = "e".repeat(64);
        assert!(validate_blob_chunk_response(std::slice::from_ref(&wrong), &hash, false).is_err());
        assert!(validate_blob_chunk_response(&[hash.clone(), hash.clone()], &hash, false).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A push refuses to send a project snapshot head of the superseded
    /// layout, typed.
    #[test]
    fn a_push_refuses_a_superseded_layout_head() {
        let mut superseded = ProjectSnapshot {
            project_tree_hash: "a".repeat(64),
            effective_policy_hash: "b".repeat(64),
            message: None,
            parent_hashes: Vec::new(),
            created_at: "2026-11-30T00:00:00Z".to_owned(),
            source: "test".to_owned(),
            restored_from: None,
        }
        .to_value();
        superseded["schema"] = serde_json::Value::from(ProjectSnapshot::SUPERSEDED_LAYOUT_SCHEMA);
        let root = tempfile::tempdir().unwrap();
        let cas = CasStore::new(root.path().join("cas"));
        let hash = cas.store_object(&superseded).unwrap();
        let error = collect_snapshot_upload_hashes(&cas, &hash, None).unwrap_err();
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<ryeos_state::objects::ProjectSnapshotLayoutSuperseded>()
                .is_some()),
            "{error:#}"
        );
    }
}
