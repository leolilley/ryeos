//! `project/restore`: the owner restores an earlier project snapshot as a
//! new version.
//!
//! The target snapshot must be in the history of the head the caller observed.
//! A new snapshot is built with the target's tree and policy and the current
//! head as its only parent, so history only grows. The head then advances to
//! it by compare-and-set under the project lock. Restore never revives
//! authority: the target's tree and policy are validated against this node's
//! current policy exactly as a push is.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use anyhow::{Result, anyhow};
use ryeos_state::objects::{ProjectSnapshot, ProjectSnapshotLayoutSuperseded};
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The caller's project head to restore within.
    pub project: ryeos_state::project_identity::PushedProject,
    /// The snapshot to restore. It must be in the history of `expected_head`.
    pub snapshot_hash: String,
    /// The head the caller observed. The restore is refused when the head has
    /// moved.
    pub expected_head: String,
}

/// Why a history walk did not find the snapshot.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WalkRefusal {
    /// The walk visited every snapshot and the target is not among them.
    NotInHistory,
    /// A parent link names a snapshot this node no longer holds.
    Incomplete { missing: String },
    /// The history is longer than the node's walk limit.
    LimitExceeded { limit: u64 },
    /// A snapshot in the history is in a layout that is no longer read.
    LayoutSuperseded { schema: u32 },
}

/// Walks the history from `head` and answers whether `wanted` is in it.
///
/// Every snapshot is read through `load`, which returns `None` for a snapshot
/// the node does not hold. A snapshot is visited once. The walk stops with
/// `LimitExceeded` when it would visit more than `limit` snapshots.
pub(crate) fn walk_to_target<F>(
    head: &str,
    wanted: &str,
    limit: u64,
    mut load: F,
) -> Result<std::result::Result<(), WalkRefusal>>
where
    F: FnMut(&str) -> Result<Option<ProjectSnapshot>>,
{
    let mut visited = HashSet::<String>::new();
    let mut pending = VecDeque::from([head.to_string()]);
    while let Some(hash) = pending.pop_front() {
        if !visited.insert(hash.clone()) {
            continue;
        }
        if visited.len() as u64 > limit {
            return Ok(Err(WalkRefusal::LimitExceeded { limit }));
        }
        let snapshot = match load(&hash) {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return Ok(Err(WalkRefusal::Incomplete { missing: hash })),
            Err(error) => match error.downcast_ref::<ProjectSnapshotLayoutSuperseded>() {
                Some(superseded) => {
                    return Ok(Err(WalkRefusal::LayoutSuperseded {
                        schema: superseded.schema,
                    }));
                }
                None => return Err(error),
            },
        };
        if hash == wanted {
            return Ok(Ok(()));
        }
        let mut parents = snapshot.parent_hashes;
        parents.sort();
        pending.extend(parents);
    }
    Ok(Err(WalkRefusal::NotInHistory))
}

pub(crate) fn refusal_for(walk: WalkRefusal, snapshot_hash: &str) -> anyhow::Error {
    use ryeos_state::caller_refusal as refusal;
    match walk {
        WalkRefusal::NotInHistory => {
            tracing::info!(
                snapshot_hash,
                "restore target is not in the observed history"
            );
            refusal::RESTORE_SNAPSHOT_NOT_IN_HISTORY.into_error()
        }
        WalkRefusal::Incomplete { missing } => {
            tracing::warn!(
                snapshot_hash,
                missing,
                "restore history is missing a snapshot"
            );
            refusal::RESTORE_HISTORY_INCOMPLETE.into_error()
        }
        WalkRefusal::LimitExceeded { limit } => {
            tracing::warn!(
                snapshot_hash,
                limit,
                "restore history exceeds the walk limit"
            );
            refusal::RESTORE_HISTORY_LIMIT_EXCEEDED.into_error()
        }
        WalkRefusal::LayoutSuperseded { schema } => {
            tracing::info!(
                snapshot_hash,
                schema,
                "restore history has a superseded layout"
            );
            refusal::PROJECT_SNAPSHOT_LAYOUT_SUPERSEDED.into_error()
        }
    }
}

pub async fn handle(req: Request, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    ctx.require_verified().map_err(|e| anyhow!(e))?;
    let owner = ryeos_app::project_owner::owner_principal(&state, &ctx.fingerprint)?;
    let head_key = req.project.head_key(&owner);
    let advancer =
        ryeos_app::project_owner::head_advancer(&state, &ctx.fingerprint, head_key.owner())
            .map_err(|error| {
                tracing::info!(error = %format!("{error:#}"), "restore by a key that does not act for the owner");
                ryeos_state::caller_refusal::RESTORE_NOT_OWNER.into_error()
            })?;
    let limit = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy>()?
        .restore_history_walk_limit;

    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    let project_lock =
        crate::handlers::project_apply_snapshot::project_apply_lock(&head_key.ref_path());
    let _project_guard = project_lock.lock_owned().await;
    let authority = state
        .state_store
        .with_state_db(|db| db.pinned_authority())?;
    let cas_guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|e| anyhow!("cannot acquire restore write permit: {e:#}"))?;

    let current = state
        .state_store
        .with_state_db(|db| db.read_project_head(&head_key))?;
    if current.as_deref() != Some(req.expected_head.as_str()) {
        tracing::info!(expected = %req.expected_head, current = ?current, "restore observed a stale head");
        return Err(ryeos_state::caller_refusal::PROJECT_HEAD_CONFLICT.into_error());
    }

    let walked = walk_to_target(
        &req.expected_head,
        &req.snapshot_hash,
        limit,
        |hash| match cas.get_object(hash)? {
            Some(value) => Ok(Some(ProjectSnapshot::from_value(&value)?)),
            None => Ok(None),
        },
    )?;
    if let Err(refusal) = walked {
        return Err(refusal_for(refusal, &req.snapshot_hash));
    }

    let target_value = cas
        .get_object(&req.snapshot_hash)?
        .ok_or_else(|| anyhow!("project snapshot {} is missing", req.snapshot_hash))?;
    let target = ProjectSnapshot::from_value(&target_value)?;
    let tree_obj = cas
        .get_object(&target.project_tree_hash)?
        .ok_or_else(|| anyhow!("project tree {} is missing", target.project_tree_hash))?;
    let tree = ryeos_state::objects::ProjectTree::from_value(&tree_obj)?;
    let declared =
        ryeos_state::project_identity::ProjectDeclaration::declared_name_in_tree(&cas, &tree)?;
    req.project
        .require_content(declared.as_ref(), tree.files.len())?;
    let policy_obj = cas
        .get_object(&target.effective_policy_hash)?
        .ok_or_else(|| {
            anyhow!(
                "project snapshot policy {} is missing",
                target.effective_policy_hash
            )
        })?;
    let policy = ryeos_state::objects::ProjectSnapshotPolicy::from_value(&policy_obj)?;
    let target_ignore = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::ingest_ignore::CompiledIngestIgnorePolicy>()?;
    ryeos_state::project_sync::validate_project_tree_paths(&tree, &policy, &state.sync_include)?;
    ryeos_state::project_sync::validate_project_tree_against_target_ignore(
        &tree,
        &target_ignore.matcher,
    )?;
    ryeos_state::project_sync::validate_captured_policy_source(&cas, &tree, &policy)?;

    let restored = ProjectSnapshot {
        project_tree_hash: target.project_tree_hash.clone(),
        effective_policy_hash: target.effective_policy_hash.clone(),
        message: None,
        parent_hashes: vec![req.expected_head.clone()],
        created_at: lillux::time::iso8601_now(),
        source: ProjectSnapshot::SOURCE_RESTORE.to_string(),
        restored_from: Some(req.snapshot_hash.clone()),
    };
    let restored_hash = cas.store_object(&restored.to_value())?;
    state.state_store.advance_project_head_ref(
        &head_key,
        &restored_hash,
        &req.expected_head,
        &advancer,
        &signer,
        &cas_guard,
    )?;

    tracing::info!(
        snapshot_hash = %restored_hash,
        restored_from = %req.snapshot_hash,
        "project/restore: advanced project head"
    );
    Ok(serde_json::json!({
        "project": req.project,
        "snapshot_hash": restored_hash,
        "restored_from": req.snapshot_hash,
        "previous_head": req.expected_head,
        "tree_entries": tree.files.len(),
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:project/restore",
    endpoint: "project.restore",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};

#[cfg(test)]
#[path = "project_restore_tests.rs"]
mod tests;
