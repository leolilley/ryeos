//! `push-head` — write a principal-scoped project HEAD ref.
//!
//! Called after the client has uploaded all blobs + manifest + snapshot
//! via the CAS routes. Validates the snapshot chain and writes the
//! HEAD ref scoped to the caller's fingerprint.

use std::sync::Arc;

use anyhow::{Result, anyhow};
use ryeos_app::handler_error::typed_refusal;
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(serde::Deserialize)]
#[serde(transparent)]
pub struct ExplicitExpectedHash(Option<String>);

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Principal-bound durable upload capability returned by `objects/put`.
    pub staging_id: String,
    /// The caller's head this publishes: a project, keyed by (the caller,
    /// its name) and whose snapshot must declare that name, or the caller's
    /// `--no-project` head of an empty tree.
    pub project: ryeos_state::project_identity::PushedProject,
    /// CAS hash of the `ProjectSnapshot` to point HEAD at.
    pub snapshot_hash: String,
    /// The project owner the caller recorded when it bound this project. It
    /// is compared with the owner this node resolves for the caller's key and
    /// refused as `remote_owner_changed` on a difference; it is never used as
    /// the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_owner: Option<ryeos_state::principal_id::PrincipalId>,
    /// Exact principal HEAD observed when the server minted `staging_id`.
    /// The field is mandatory and nullable for a first publication.
    pub expected_previous_hash: ExplicitExpectedHash,
    /// Signed assertion made by a forwarding ryeos node. It cannot create an
    /// origin: the target requires an exact match with its verified
    /// source-node co-signature and target-signed grant constraints.
    #[serde(default)]
    pub required_origin_site_id: Option<String>,
}

pub async fn handle(req: Request, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    // Caller identity used for principal-scoped storage — must be verified.
    ctx.require_verified().map_err(|e| anyhow::anyhow!(e))?;
    ryeos_app::project_owner::require_expected_owner(
        &state,
        &ctx.fingerprint,
        req.expected_owner.as_ref(),
    )?;
    ryeos_node_runtime::identity::validate_forwarding_origin_assertion(
        req.required_origin_site_id.as_deref(),
        ctx.authorized_key_class,
        ctx.authenticated_origin_site_id.as_deref(),
    )?;

    // The head is the caller's own under the requested name: the owner is
    // the authenticated principal, never request input.
    let owner = ryeos_app::project_owner::owner_principal(&state, &ctx.fingerprint)?;
    let head_key = req.project.head_key(&owner);
    let principal_key = head_key.owner_component();
    let project_hash = head_key.name_hash();
    let publication_key = ryeos_state::DurableCasPublicationKey::project_head(&head_key)?;
    let expected_previous_hash = req.expected_previous_hash.0.as_deref();

    // One publication critical section: serialize this project and staging
    // capability, then hold the shared CAS guard from closure verification
    // through signed HEAD publication and lease consumption.
    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    let project_lock =
        crate::handlers::project_apply_snapshot::project_apply_lock(&head_key.ref_path());
    let _project_guard = project_lock.lock_owned().await;
    let authority = state
        .state_store
        .with_state_db(|db| db.pinned_authority())?;
    let cas_guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    let mut stage = authority
        .require_recovery()?
        .open_durable_cas_upload_admitted(&cas_guard, &req.staging_id, &ctx.fingerprint)?;
    stage.ensure_publication_contract(&publication_key, expected_previous_hash)?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|e| anyhow!("cannot acquire CAS write permit: {e:#}"))?;

    if let Some(admitted_target) = stage.admitted_target_hash() {
        if admitted_target != req.snapshot_hash {
            return Err(typed_refusal(
                "push_head_receipt_target_mismatch",
                409,
                format!(
                    "upload receipt is bound to publication target {admitted_target}, not {}",
                    req.snapshot_hash
                ),
            )
            .into());
        }
        let current = state
            .state_store
            .with_state_db(|db| db.read_project_head(&head_key))?;
        if current.as_deref() != Some(req.snapshot_hash.as_str()) {
            return Err(typed_refusal(
                "push_head_receipt_stale",
                409,
                format!(
                    "upload receipt target {} is no longer the current project HEAD",
                    req.snapshot_hash
                ),
            )
            .into());
        }
        return Ok(serde_json::json!({
            "principal_key": principal_key,
            "project_hash": project_hash,
            "snapshot_hash": req.snapshot_hash,
            "idempotent": true,
        }));
    }

    stage.ensure_protects_object(&req.snapshot_hash)?;
    let closure = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
        &cas,
        [req.snapshot_hash.clone()],
        ryeos_state::object_closure::ObjectClosureLimits::for_project_snapshot_transport(),
    )?;
    if !closure.is_complete() {
        return Err(typed_refusal(
            "push_head_closure_incomplete",
            422,
            format!(
                "push-head closure is incomplete: missing_objects={}, missing_blobs={}, malformed_objects={}, unsupported_objects={}",
                closure.missing_objects.len(),
                closure.missing_blobs.len(),
                closure.malformed_objects.len(),
                closure.unsupported_objects.len(),
            ),
        )
        .into());
    }
    stage.protect_cas_closure(
        &cas_guard,
        closure.object_hashes.iter().map(String::as_str),
        closure.blob_hashes.iter().map(String::as_str),
    )?;

    let snap_obj = cas.get_object(&req.snapshot_hash)?.ok_or_else(|| {
        typed_refusal(
            "push_head_snapshot_missing",
            404,
            format!("project snapshot {} is missing", req.snapshot_hash),
        )
    })?;
    let snapshot = ryeos_state::objects::ProjectSnapshot::from_value(&snap_obj)?;
    match expected_previous_hash {
        None if !snapshot.parent_hashes.is_empty() => {
            return Err(typed_refusal(
                "push_head_initial_snapshot_has_parents",
                422,
                "initial push-head snapshot must not carry parent history",
            )
            .into());
        }
        Some(expected)
            if !crate::handlers::project_apply_snapshot::snapshot_history_contains(
                &cas,
                &req.snapshot_hash,
                expected,
            )? =>
        {
            return Err(typed_refusal(
                "push_head_not_descendant",
                409,
                format!(
                    "push-head snapshot {} does not descend from expected HEAD {expected}",
                    req.snapshot_hash
                ),
            )
            .into());
        }
        Some(_) => {}
        None => {}
    }
    let tree_obj = cas
        .get_object(&snapshot.project_tree_hash)?
        .ok_or_else(|| anyhow!("project tree {} is missing", snapshot.project_tree_hash))?;
    let tree = ryeos_state::objects::ProjectTree::from_value(&tree_obj)?;
    let declared =
        ryeos_state::project_identity::ProjectDeclaration::declared_name_in_tree(&cas, &tree)?;
    req.project
        .require_content(declared.as_ref(), tree.files.len())?;
    let policy_obj = cas
        .get_object(&snapshot.effective_policy_hash)?
        .ok_or_else(|| {
            anyhow!(
                "project snapshot policy {} is missing",
                snapshot.effective_policy_hash
            )
        })?;
    let policy = ryeos_state::objects::ProjectSnapshotPolicy::from_value(&policy_obj)?;
    let target_ignore = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::ingest_ignore::CompiledIngestIgnorePolicy>()?;
    ryeos_state::project_sync::validate_project_tree_paths(&tree, &policy, &state.sync_include)
        .map_err(crate::handlers::sync_table::typed_sync_table_refusal)?;
    ryeos_state::project_sync::validate_project_tree_against_target_ignore(
        &tree,
        &target_ignore.matcher,
    )?;
    ryeos_state::project_sync::validate_captured_policy_source(&cas, &tree, &policy)?;

    // If a HEAD already exists for this principal+project, advance it with CAS.
    // Otherwise, write a new ref.
    let current = state
        .state_store
        .with_state_db(|db| db.read_project_head(&head_key))?;
    if current.as_deref() != Some(req.snapshot_hash.as_str()) {
        if current.as_deref() != expected_previous_hash {
            return Err(typed_refusal(
                "push_head_conflict",
                409,
                format!(
                    "push-head conflict: upload expected {:?}, current HEAD is {:?}",
                    expected_previous_hash, current
                ),
            )
            .into());
        }
        let advancer =
            ryeos_app::project_owner::head_advancer(&state, &ctx.fingerprint, head_key.owner())?;
        match expected_previous_hash {
            Some(expected) => state.state_store.advance_project_head_ref(
                &head_key,
                &req.snapshot_hash,
                expected,
                &advancer,
                &signer,
                &cas_guard,
            ),
            None => state.state_store.write_project_head_ref(
                &head_key,
                &req.snapshot_hash,
                &advancer,
                &signer,
                &cas_guard,
            ),
        }?;
    }
    if let Err(error) = stage.finish_admitted(&cas_guard, &req.snapshot_hash) {
        tracing::warn!(error = %format!("{error:#}"), staging_id = %req.staging_id, "HEAD published but the durable upload receipt was not persisted; the active stage remains retryable");
    }

    tracing::info!(
        principal_key = %principal_key,
        project_hash = %project_hash,
        snapshot_hash = %req.snapshot_hash,
        tree_entries = tree.files.len(),
        "push-head: wrote project HEAD ref"
    );

    Ok(serde_json::json!({
        "principal_key": principal_key,
        "project_hash": project_hash,
        "project": req.project,
        "snapshot_hash": req.snapshot_hash,
        "tree_entries": tree.files.len(),
    }))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:system/push-head",
    endpoint: "system.push-head",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};
