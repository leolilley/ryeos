//! `project/status` — report the deployed snapshot for a live project.

use std::sync::Arc;

use anyhow::{Result, anyhow};
use ryeos_app::handler_error::typed_refusal;
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_state::objects::{ProjectSnapshot, ProjectSnapshotPolicy, ProjectTree};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub project_path: String,
}

pub async fn handle(req: Request, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    ctx.require_verified().map_err(|e| anyhow!(e))?;

    // The path names a live directory on the host, so it is admitted like any
    // other live project path.
    let canonical = ryeos_app::live_project_path::admit_handler_live_path(
        &state,
        &ctx,
        std::path::Path::new(&req.project_path),
    )?
    .into_parts()
    .0;
    let canonical_project_path = canonical
        .to_str()
        .ok_or_else(|| {
            typed_refusal(
                "project_path_not_utf8",
                400,
                "canonical project_path is not valid UTF-8",
            )
        })?
        .to_owned();
    let project_hash = ryeos_state::refs::deployed_project_key(&canonical_project_path);
    let cas_read = state.acquire_cas_read()?;

    let deployed = state
        .state_store
        .with_state_db(|db| db.read_deployed_project_ref(&project_hash))?;

    let Some(deployed) = deployed else {
        return Ok(serde_json::json!({
            "project_path": canonical_project_path,
            "project_hash": project_hash,
            "deployed": false,
            "deployed_snapshot_hash": null,
        }));
    };

    let cas = cas_read.cas();
    let snapshot_obj = cas.get_object(&deployed.target_hash)?.ok_or_else(|| {
        anyhow!(
            "deployed snapshot {} not found in CAS",
            deployed.target_hash
        )
    })?;
    let snapshot = ProjectSnapshot::from_value(&snapshot_obj)?;
    let tree_obj = cas
        .get_object(&snapshot.project_tree_hash)?
        .ok_or_else(|| {
            anyhow!(
                "project tree {} not found in CAS",
                snapshot.project_tree_hash
            )
        })?;
    let tree = ProjectTree::from_value(&tree_obj)?;
    let policy_obj = cas
        .get_object(&snapshot.effective_policy_hash)?
        .ok_or_else(|| {
            anyhow!(
                "project snapshot policy {} not found in CAS",
                snapshot.effective_policy_hash
            )
        })?;
    let policy = ProjectSnapshotPolicy::from_value(&policy_obj)?;
    ryeos_state::project_sync::validate_stored_project_tree_paths(&tree, &policy)?;
    ryeos_state::project_sync::validate_captured_policy_source(cas, &tree, &policy)?;

    // The stored head is read as evidence, so a root the node's table has
    // since lost does not refuse it; the answer names each one so the person
    // is told here, before a push or an apply refuses.
    let lost_roots = if policy.sync_scope == ryeos_state::project_sync::ProjectSyncScope::AiOnly {
        ryeos_state::project_sync_receiver::roots_the_table_lost(
            tree.files.keys().map(String::as_str),
            Some(&policy.matcher()?),
            &state.sync_include,
        )
    } else {
        Vec::new()
    };

    Ok(serde_json::json!({
        "project_path": canonical_project_path,
        "project_hash": project_hash,
        "deployed": true,
        "lost_roots": lost_roots,
        "deployed_snapshot_hash": deployed.target_hash,
        "deployed_at": deployed.updated_at,
        "project_sync_scope": policy.sync_scope,
        "project_tree_hash": snapshot.project_tree_hash,
        "effective_policy_hash": snapshot.effective_policy_hash,
        "tree_entries": tree.files.len(),
        "snapshot_created_at": snapshot.created_at,
        "snapshot_source": snapshot.source,
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:project/status",
    endpoint: "project.status",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};
