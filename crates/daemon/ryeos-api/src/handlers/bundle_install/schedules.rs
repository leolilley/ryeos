//! The schedules a bundle install registers under its installer.
//!
//! Each entry of the install request's `schedules` is a `scheduler/register`
//! request, judged offline by the same checks a registration runs: its
//! fields, every capability it fires with against the installer's grant, the
//! item's declarations, and whether the authority can hold at fire. Every
//! schedule is judged before the install starts, so one refusal registers
//! nothing. The signed sources go to the install's own admission act, which
//! writes them with the bundle's record, all or none. A fire is judged under
//! the installer's grant as it stands at fire time, like any registration.

use anyhow::{Context, Result, bail};

use super::super::scheduler_register::{
    Request, build_source_record, is_project_managed_schedule, validate_request_fields,
    validate_schedule_id,
};
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_node_runtime::bundle_admission::{ScheduleSource, schedule_source_relative_path};

/// Code of the refusal of an install schedule that runs in a project path.
pub const INSTALL_SCHEDULE_PROJECT_PATH_REFUSED: &str = "install_schedule_project_path_refused";
/// Code of the refusal of an install schedule whose id holds another schedule.
pub const INSTALL_SCHEDULE_CONFLICT: &str = "install_schedule_conflict";

/// Judge every schedule of an install request by the caller `ctx`, the
/// installer, and render each one the node has not registered yet as its
/// signed source. A schedule already registered with the same record is left
/// as it is, so a retried install writes only the missing ones; an id that
/// holds any other schedule is refused.
pub(crate) fn admit_install_schedules(
    requests: &[serde_json::Value],
    ctx: &HandlerContext,
    state: &AppState,
) -> Result<Vec<ScheduleSource>> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    ctx.require_verified()?;
    let with_evidence = with_stored_grant_evidence(ctx, state)?;
    let ctx = &with_evidence;
    let owner = crate::schedule_admission::registering_owner(ctx, &state.engine.trust_store)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut sources = Vec::new();
    for (index, raw) in requests.iter().enumerate() {
        let req: Request = serde_json::from_value(raw.clone()).map_err(|error| {
            typed_refusal(
                "schedule_request_invalid",
                400,
                format!("install schedule {index} is not a scheduler/register request: {error}"),
            )
        })?;
        validate_request_fields(&req)?;
        if !seen.insert(req.schedule_id.clone()) {
            bail!(typed_refusal(
                INSTALL_SCHEDULE_CONFLICT,
                409,
                format!("install schedule id '{}' is listed twice", req.schedule_id),
            ));
        }
        refuse_project_path(&req)?;
        let existing = existing_source(state, &req.schedule_id)?;
        if existing.is_none() {
            refuse_reused_id(state, &req.schedule_id)?;
        }
        let existing_record = existing.as_ref().map(|source| &source.record);
        if let Some(record) = existing_record
            && (record.execution.owner != owner || is_project_managed_schedule(record))
        {
            bail!(conflict(&req.schedule_id));
        }
        let record = build_source_record(&req, ctx, state, existing_record, None, owner.clone())?;
        // A schedule pinned to a snapshot the installer cannot reach is refused
        // like one the scheduler's register refuses.
        crate::schedule_admission::refuse_unreachable_pinned_snapshot_blocking(
            state,
            &record.execution,
            &record.item_ref,
        )?;
        let body = serde_json::to_value(&record)?;
        if let Some(existing) = existing_record {
            if serde_json::to_value(existing)? == body {
                continue;
            }
            bail!(conflict(&req.schedule_id));
        }
        let bytes = ryeos_node_runtime::node_document::render_signed_item(
            "schedules",
            &req.schedule_id,
            &body,
            &state.identity,
        )?;
        sources.push(ScheduleSource {
            id: req.schedule_id,
            bytes,
        });
    }
    Ok(sources)
}

/// The caller with the evidence a schedule's authority pins: its key's class
/// and the digest of the node-signed grant it holds now. A signed request
/// brings both from its verification. A stopped-node call arrives unsigned,
/// as the node's configured operator, so the evidence is read from that
/// operator's stored grant, the same file a signed request is judged by; a
/// key with no stored grant registers nothing.
fn with_stored_grant_evidence(ctx: &HandlerContext, state: &AppState) -> Result<HandlerContext> {
    let mut ctx = ctx.clone();
    if ctx.authenticated_grant_authority.is_some() {
        return Ok(ctx);
    }
    let fingerprint = ctx
        .fingerprint
        .strip_prefix("fp:")
        .unwrap_or(&ctx.fingerprint)
        .to_owned();
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        &fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    )?
    .with_context(|| format!("the installer {fingerprint} holds no grant on this node"))?;
    ctx.authorized_key_class = Some(grant.principal_class);
    ctx.authenticated_grant_authority = Some(
        ryeos_engine::principal_contract::AuthenticatedGrantAuthority {
            principal_grant_hash: grant.source_file_hash,
            forwarding: None,
        },
    );
    Ok(ctx)
}

fn conflict(id: &str) -> ryeos_app::handler_error::HandlerError {
    typed_refusal(
        INSTALL_SCHEDULE_CONFLICT,
        409,
        format!(
            "install schedule id '{id}' holds another schedule; deregister it or use a different id"
        ),
    )
}

/// An install schedule runs in the node's own space: a stored project path
/// or a live project is refused.
fn refuse_project_path(req: &Request) -> Result<()> {
    let live = matches!(
        req.execution_policy.project,
        ryeos_engine::execution_contract::ProjectExecutionPolicy::LiveDirect { .. }
    );
    if req.project_root.is_some() || live {
        bail!(typed_refusal(
            INSTALL_SCHEDULE_PROJECT_PATH_REFUSED,
            400,
            format!(
                "install schedule '{}' names a project path; a schedule an install registers runs without one",
                req.schedule_id
            ),
        ));
    }
    Ok(())
}

/// The node's signed source for schedule `id`, when it has one.
fn existing_source(
    state: &AppState,
    id: &str,
) -> Result<Option<ryeos_scheduler::projection::VerifiedScheduleSource>> {
    validate_schedule_id(id)?;
    let path = state
        .config
        .app_root
        .join(schedule_source_relative_path(id));
    match std::fs::symlink_metadata(&path) {
        Ok(_) => ryeos_scheduler::projection::load_verified_schedule_source(
            &path,
            &state.engine.trust_store,
            state.identity.fingerprint(),
        )
        .map(Some)
        .with_context(|| format!("read the signed source of schedule '{id}'")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("read schedule source {}", path.display()))
        }
    }
}

/// A new schedule may not take an id whose fire history is still kept. A
/// history that cannot be read is a fault, not a refusal.
fn refuse_reused_id(state: &AppState, id: &str) -> Result<()> {
    let fires_dir = state
        .config
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("state")
        .join("schedules")
        .join(id);
    match std::fs::symlink_metadata(&fires_dir) {
        Ok(metadata) if metadata.file_type().is_dir() && !metadata.file_type().is_symlink() => {
            bail!(typed_refusal(
                "schedule_id_reuse_refused",
                409,
                format!(
                    "schedule_id '{id}' reuse not allowed: fire history exists for it — \
                     deregister with purge_history=true to clear it, or use a different ID"
                ),
            ))
        }
        Ok(_) => bail!(
            "schedule history path must be a real directory: {}",
            fires_dir.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("read the fire history of schedule '{id}'"))
        }
    }
}
