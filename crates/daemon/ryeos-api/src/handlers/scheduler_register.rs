//! `scheduler.register` — create or update a schedule spec.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_engine::scheduled_fire_context::ScheduleFireLimits;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::node_document;
use ryeos_scheduler::projection;
use ryeos_scheduler::types::{ScheduleManagedBy, ScheduleSourceRecord};
use ryeos_scheduler_contract::{
    ScheduleAutoPauseReason, ScheduleExecution, ScheduleExecutionAuthority, parse_iso_ts,
    parse_misfire_policy, parse_overlap_policy, validate_expression, validate_schedule_bounds,
    validate_timezone,
};

/// A refusal of a request field the caller sent: 400 with the field's code and
/// the validator's own message.
fn invalid_request(code: &str, error: anyhow::Error) -> anyhow::Error {
    anyhow::Error::new(typed_refusal(code, 400, format!("{error:#}")))
}

pub(crate) fn validate_schedule_id(id: &str) -> Result<()> {
    ryeos_scheduler_contract::validate_schedule_id(id)
        .map_err(|e| invalid_request("schedule_id_invalid", e))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schedule_id: String,
    pub item_ref: String,
    pub ref_bindings: BTreeMap<String, String>,
    pub schedule_type: String,
    pub expression: String,
    pub params: Value,
    pub timezone: String,
    pub misfire_policy: String,
    pub overlap_policy: String,
    pub lateness_grace_secs: i64,
    pub enabled: bool,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub project_root: Option<String>,
    pub execution_policy: ryeos_engine::execution_contract::ExecutionPolicy,
    /// Per-fire ceiling, clamped into each fire under the item and node caps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<ScheduleFireLimits>,
    /// Lifetime bound: at most this many boundaries from registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fires: Option<u32>,
    /// Lifetime bound: no boundary at or after this RFC 3339 instant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

pub async fn handle(
    req: Request,
    ctx: crate::handler_context::HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    // Caller identity is used for execution authority — must be verified.
    ctx.require_verified()?;
    let scheduler = crate::api_state::selected_scheduler(state.as_ref())?;
    let _mutation_guard = scheduler.acquire_mutation().await?;
    let scheduler_db = scheduler.scheduler_db();

    validate_request_fields(&req)?;

    // A live schedule stores the path it will run in. The registering key must
    // be allowed to run a live project there now, and is judged again at every
    // fire, so a stored path never outlives the right to use it.
    let admitted_project_root = match (&req.execution_policy.project, req.project_root.as_deref()) {
        (
            ryeos_engine::execution_contract::ProjectExecutionPolicy::LiveDirect { .. },
            Some(root),
        ) => {
            let admitted = ryeos_app::live_project_path::admit_handler_live_path(
                &state,
                &ctx,
                std::path::Path::new(root),
            )?;
            Some(admitted.canonical().display().to_string())
        }
        _ => None,
    };

    // Check if schedule already exists (for preserving registered_at on update)
    let existing_spec = scheduler_db.get_spec(&req.schedule_id)?;

    // The schedule is owned by the identity the registering key acts for,
    // and registration seals that identity as its owner. So an update is made
    // only by a key acting for the existing owner, whatever its scope: a
    // wider scope never moves another identity's schedule to the caller. On
    // create the caller's identity becomes the owner. A key that acts for no
    // identity registers nothing.
    let owner = crate::schedule_admission::registering_owner(&ctx, &state.engine.trust_store)?;
    if let Some(ref existing) = existing_spec
        && existing.execution.owner != owner
    {
        return Err(crate::handler_error::HandlerError::NotFound.into());
    }

    // Disallow schedule_id reuse if fire history exists from a previous schedule.
    // Prevents old JSONL from corrupting new schedule on rebuild.
    // existing_spec.is_none() means this is a new registration, not an update.
    let fires_dir = state
        .config
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("state")
        .join("schedules")
        .join(&req.schedule_id);
    if existing_spec.is_none() {
        match std::fs::symlink_metadata(&fires_dir) {
            Ok(metadata) if metadata.file_type().is_dir() && !metadata.file_type().is_symlink() => {
                return Err(typed_refusal(
                    "schedule_id_reuse_refused",
                    409,
                    format!(
                        "schedule_id '{}' reuse not allowed: fire history exists for it — \
                         deregister with purge_history=true to clear it (scheduler/deregister), \
                         or use a different ID",
                        req.schedule_id,
                    ),
                )
                .into());
            }
            Ok(_) => bail!(
                "schedule history path must be a real directory: {}",
                fires_dir.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }

    let source_mutation = ScheduleSourceMutation::acquire(
        scheduler.as_ref(),
        &req.schedule_id,
        existing_spec.as_ref().map(|spec| spec.spec_hash.as_str()),
    )?;
    let existing_source = source_mutation.verified.as_ref();
    // The source directory's lock serializes creates: a rival that created
    // this id between the projection read and the lock left its signed
    // source, read here under the lock. Another identity's is answered as a
    // schedule the caller cannot see, so a create never overwrites it.
    if existing_spec.is_none()
        && existing_source.is_some_and(|source| source.record.execution.owner != owner)
    {
        return Err(crate::handler_error::HandlerError::NotFound.into());
    }
    if existing_spec.is_none() && existing_source.is_some() {
        return Err(typed_refusal(
            "schedule_projection_missing",
            409,
            format!(
                "schedule_id '{}' has signed node YAML but no scheduler projection; rebuild the projection or remove the node item before registering",
                req.schedule_id
            ),
        )
        .into());
    }
    let existing_record = existing_source.map(|source| &source.record);
    if existing_record.is_some_and(is_project_managed_schedule) {
        return Err(typed_refusal(
            "schedule_project_managed",
            409,
            format!(
                "schedule_id '{}' is project-managed; update it through project sync or deregister first",
                req.schedule_id
            ),
        )
        .into());
    }

    if existing_spec.is_some() && existing_record.is_none() {
        bail!("existing schedule projection has no signed source file");
    }
    let source_record = build_source_record(
        &req,
        &ctx,
        state.as_ref(),
        existing_record,
        admitted_project_root,
        owner,
    )?;
    crate::schedule_admission::refuse_unreachable_pinned_snapshot(
        state.as_ref(),
        &source_record.execution,
        &source_record.item_ref,
    )
    .await?;
    let body = serde_json::to_value(&source_record)?;

    // Write signed YAML through the same pinned source transaction used for
    // the verified existing-source read.
    let (_spec_path, verified) = source_mutation.publish(&body, scheduler.identity())?;
    let rec = verified.to_spec_record()?;
    let was_existing = existing_spec.is_some();
    scheduler_db.upsert_spec(&rec)?;

    // Ping timer loop
    scheduler.notify_reload(Some(req.schedule_id.clone()));

    Ok(serde_json::json!({
        "schedule_id": req.schedule_id,
        "item_ref": req.item_ref,
        "ref_bindings": req.ref_bindings,
        "schedule_type": req.schedule_type,
        "expression": req.expression,
        "timezone": req.timezone,
        "misfire_policy": req.misfire_policy,
        "overlap_policy": req.overlap_policy,
        "lateness_grace_secs": req.lateness_grace_secs,
        "enabled": req.enabled,
        "limits": req.limits,
        "max_fires": req.max_fires,
        "expires_at": req.expires_at,
        "created": !was_existing,
    }))
}

/// The checks of a registration request's own fields, which read nothing
/// but the request: each field's form, the schedule's bounds, and an `at`
/// time or end that has already passed.
pub(crate) fn validate_request_fields(req: &Request) -> Result<()> {
    validate_schedule_id(&req.schedule_id)?;
    ryeos_engine::canonical_ref::CanonicalRef::parse(&req.item_ref).map_err(|e| {
        typed_refusal(
            "item_ref_invalid",
            400,
            format!("invalid item_ref: {}: {e:#}", req.item_ref),
        )
    })?;
    ryeos_executor::execution::launch_preparation::validate_ref_bindings(&req.ref_bindings)?;
    validate_expression(&req.schedule_type, &req.expression)
        .map_err(|e| invalid_request("schedule_expression_invalid", e))?;

    validate_timezone(&req.timezone).map_err(|e| invalid_request("timezone_invalid", e))?;

    // All overlap policies ship day 1: allow, skip, cancel_previous.
    parse_overlap_policy(&req.overlap_policy)
        .map_err(|e| invalid_request("overlap_policy_invalid", e))?;
    // All misfire policies ship day 1: skip, fire_once_now, catch_up_bounded:N, catch_up_within_secs:S.
    parse_misfire_policy(&req.misfire_policy)
        .map_err(|e| invalid_request("misfire_policy_invalid", e))?;
    if req.lateness_grace_secs <= 0 {
        return Err(typed_refusal(
            "lateness_grace_invalid",
            400,
            format!(
                "lateness_grace_secs must be positive, got: {}",
                req.lateness_grace_secs
            ),
        )
        .into());
    }
    if !req.params.is_object() {
        return Err(typed_refusal("params_invalid", 400, "params must be a JSON object").into());
    }
    if req
        .project_root
        .as_deref()
        .is_some_and(|project_root| project_root.trim().is_empty())
    {
        return Err(typed_refusal(
            "project_root_invalid",
            400,
            "project_root must be non-empty when present",
        )
        .into());
    }
    if req.schedule_type == "at"
        && ryeos_scheduler::crontab::is_at_past(&req.expression, lillux::time::timestamp_millis())
    {
        return Err(typed_refusal(
            "schedule_timestamp_past",
            400,
            "at schedule timestamp is in the past",
        )
        .into());
    }
    validate_schedule_bounds(
        req.limits.as_ref(),
        req.max_fires,
        req.expires_at.as_deref(),
    )
    .map_err(|e| invalid_request("schedule_bounds_invalid", e))?;
    if req
        .expires_at
        .as_deref()
        .and_then(parse_iso_ts)
        .is_some_and(|expires_at| expires_at <= lillux::time::timestamp_millis())
    {
        return Err(typed_refusal("expires_at_past", 400, "expires_at is in the past").into());
    }

    Ok(())
}

/// The signed source record a registration by the caller `ctx` writes for
/// `req`, with `owner` (the identity the caller acts for) as its owner:
/// each capability the schedule fires with is judged by the one check against
/// the caller's grant, and the authority is sealed as the caller's. An
/// update keeps `existing`'s registration time. Reads no running scheduler.
pub(crate) fn build_source_record(
    req: &Request,
    ctx: &crate::handler_context::HandlerContext,
    state: &AppState,
    existing: Option<&ScheduleSourceRecord>,
    admitted_project_root: Option<String>,
    owner: ryeos_node_runtime::grant_body::PrincipalId,
) -> Result<ScheduleSourceRecord> {
    // Build YAML body — preserve registered_at on updates for deterministic first-fire.
    // The YAML body is the canonical source of truth for registered_at.
    // We read it from the existing file (not DB) so repeated updates don't drift the anchor.
    let registered_at = if let Some(existing) = existing {
        existing.registered_at
    } else {
        lillux::time::timestamp_millis()
    };
    // Determine execution authority from caller context.
    // The service executor injects _ctx from ExecutionContext before
    // dispatching the handler. Fail-closed: if injection didn't happen,
    // error out rather than silently degrading to node identity.
    if ctx.fingerprint.is_empty() {
        bail!("scheduler.register requires verified caller context (executor must inject _ctx)");
    }
    // The caller's authority is its grant, judged below for every capability
    // the schedule fires with. A key whose entries are all at scope own holds
    // no scope-any names, so the names list is not a test of a verified
    // caller.
    let requested_capabilities = req.capabilities.clone();
    let mut capabilities = requested_capabilities.clone();
    capabilities.sort();
    capabilities.dedup();
    if capabilities.is_empty() || capabilities != requested_capabilities {
        return Err(structured_refusal(
            400,
            SCHEDULER_CAPABILITIES_NOT_CANONICAL,
            "scheduler capabilities must be a non-empty list that is sorted and has no \
             duplicates; send the capabilities the schedule needs, sorted and unique"
                .to_owned(),
            serde_json::json!({ "capabilities": requested_capabilities }),
        ));
    }
    // Each capability the schedule will fire with is judged by the one check,
    // at the schedule's owner: the caller's own identity.
    let authorizer = ryeos_runtime::authorizer::Authorizer::new();
    let grant = ctx.grant_at_gate();
    let target = ryeos_runtime::grant_check::Target::caller_owned(Some(&grant));
    for capability in &capabilities {
        authorizer
            .check(
                &grant,
                &ryeos_runtime::authorizer::AuthorizationPolicy::require(capability),
                &target,
            )
            .map_err(|_| {
                typed_refusal(
                    "scheduler_capability_not_covered",
                    403,
                    format!(
                        "scheduler capability {capability:?} is not covered by the authenticated caller grant"
                    ),
                )
            })?;
    }

    refuse_uncovered_item_declarations(state, req, &ctx.fingerprint, &capabilities)?;

    // On update the authenticated owner explicitly replaces the policy,
    // capability ceiling, and stable grant generation. Nothing is inherited
    // from ambient transport state or silently broadened.
    let registration_request_hash = ryeos_state::objects::canonical_value_digest(
        &serde_json::to_value(req).context("encode canonical schedule registration request")?,
    )?;
    let authority = authenticated_schedule_authority(ctx, state, registration_request_hash)?;
    let sealed_project = ryeos_executor::execution::project_source::sealed_schedule_project(
        state,
        authority.principal_id(),
        &req.execution_policy,
    );

    let source_record = ScheduleSourceRecord {
        spec_version: ryeos_scheduler_contract::SCHEDULE_SPEC_VERSION,
        schedule_id: req.schedule_id.clone(),
        item_ref: req.item_ref.clone(),
        ref_bindings: req.ref_bindings.clone(),
        schedule_type: req.schedule_type.clone(),
        expression: req.expression.clone(),
        params: req.params.clone(),
        timezone: req.timezone.clone(),
        misfire_policy: req.misfire_policy.clone(),
        overlap_policy: req.overlap_policy.clone(),
        lateness_grace_secs: req.lateness_grace_secs,
        enabled: req.enabled,
        project_root: admitted_project_root.or_else(|| req.project_root.clone()),
        registered_at,
        execution: ScheduleExecution {
            authority,
            owner,
            capabilities,
            policy: req.execution_policy.clone(),
            limits: req.limits.clone(),
            max_fires: req.max_fires,
            expires_at: req.expires_at.clone(),
            sealed_project,
        },
        managed_by: None,
        paused_reason: None,
    };
    source_record
        .validate(Some(&req.schedule_id))
        .map_err(|e| invalid_request("schedule_invalid", e))?;
    refuse_authority_that_cannot_hold_at_fire(
        &ryeos_app::scheduled_execution_authority::ScheduleAuthorityParts::from_state(state),
        &source_record.execution,
    )?;
    Ok(source_record)
}

/// Code of the 400 for a capability list the scheduler cannot accept as is.
pub const SCHEDULER_CAPABILITIES_NOT_CANONICAL: &str = "scheduler_capabilities_not_canonical";
use crate::schedule_admission::{refuse_authority_that_cannot_hold_at_fire, structured_refusal};

/// Refuse at registration a schedule whose capabilities do not cover what its
/// item declares. A fire runs with exactly the schedule's registered
/// capabilities as its caller, so a schedule that cannot cover the item would
/// register and then be refused on every fire; this reports it once, now, with
/// the same typed `caller_capability_not_covered` code.
///
/// The item is read from the node's engine under the schedule's project
/// policy: projectless, or live-direct with the registered `project_root`. A
/// pinned-project schedule resolves its item from a snapshot that exists only
/// at fire time, and an item that does not resolve yet (a project item synced
/// later) has no declaration to judge; both stay judged at fire time.
fn refuse_uncovered_item_declarations(
    state: &AppState,
    req: &Request,
    principal: &str,
    capabilities: &[String],
) -> Result<()> {
    use ryeos_engine::contracts::{
        EffectivePrincipal, ExecutionHints, PlanContext, Principal, ProjectContext,
        SubjectResolutionAuthority,
    };
    use ryeos_engine::execution_contract::ProjectExecutionPolicy;

    let (project_context, authority, project_root) = match &req.execution_policy.project {
        ProjectExecutionPolicy::Projectless => (
            ProjectContext::None,
            SubjectResolutionAuthority::Projectless,
            None,
        ),
        ProjectExecutionPolicy::LiveDirect { .. } => {
            let Some(root) = req.project_root.as_deref() else {
                return Ok(());
            };
            let root = PathBuf::from(root);
            (
                ProjectContext::LocalPath { path: root.clone() },
                SubjectResolutionAuthority::LiveFs,
                Some(root),
            )
        }
        ProjectExecutionPolicy::Pinned { .. } => return Ok(()),
    };
    let site_id = state.threads.site_id().to_owned();
    let plan_context = PlanContext {
        // Live and projectless: the live project is its own logical root.
        logical_project: ryeos_engine::contracts::unestablished_project(&authority),
        requested_by: EffectivePrincipal::Local(Principal {
            fingerprint: principal.to_owned(),
            scopes: capabilities.to_vec(),
        }),
        project_context,
        subject_resolution_authority: authority,
        current_site_id: site_id.clone(),
        origin_site_id: site_id,
        execution_hints: ExecutionHints::default(),
        scheduled_fire: None,
        validate_only: true,
    };
    let item_ref =
        ryeos_engine::canonical_ref::CanonicalRef::parse(&req.item_ref).map_err(|e| {
            typed_refusal(
                "item_ref_invalid",
                400,
                format!("invalid item_ref: {}: {e:#}", req.item_ref),
            )
        })?;
    let declared = match ryeos_executor::execution::launch::composed_declared_caps(
        &state.engine,
        &plan_context,
        &item_ref,
        project_root,
    ) {
        Ok(declared) => declared,
        Err(error) => {
            tracing::debug!(
                schedule_id = %req.schedule_id,
                item_ref = %req.item_ref,
                error = %error,
                "schedule item does not resolve at registration; its declarations are judged at fire time"
            );
            return Ok(());
        }
    };
    ryeos_executor::execution::launch::require_declared_caps_covered(
        declared,
        capabilities,
        principal,
        &req.item_ref,
    )
    .map_err(|error| {
        anyhow::Error::new(ryeos_app::handler_error::HandlerError::Structured {
            code: error.code().to_string(),
            status: error.http_status().as_u16(),
            body: ryeos_executor::structured_error::dispatch_error_value(&error),
        })
    })
}

pub(crate) fn authenticated_schedule_authority(
    ctx: &crate::handler_context::HandlerContext,
    state: &AppState,
    registration_request_hash: String,
) -> Result<ScheduleExecutionAuthority> {
    crate::project_deploy::authenticated_schedule_authority_for_site(
        ctx,
        state.threads.site_id(),
        registration_request_hash,
    )
}

pub(super) fn canonical_schedule_source_path(
    app_root: &Path,
    schedule_id: &str,
) -> Result<PathBuf> {
    validate_schedule_id(schedule_id)?;
    let schedules_dir = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("schedules");
    let _ = projection::canonical_schedule_source_paths(&schedules_dir)?;
    Ok(schedules_dir.join(format!("{schedule_id}.yaml")))
}

pub(super) fn load_existing_schedule_source(
    scheduler: &ryeos_scheduler_service::SchedulerService,
    schedule_id: &str,
    expected_spec_hash: Option<&str>,
) -> Result<Option<projection::VerifiedScheduleSource>> {
    let source = canonical_schedule_source_path(scheduler.app_root(), schedule_id)?;
    match std::fs::symlink_metadata(&source) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspect schedule source {}", source.display()));
        }
    }
    let verified = projection::load_verified_schedule_source(
        &source,
        scheduler.trust_store(),
        scheduler.identity().fingerprint(),
    )?;
    if let Some(expected) = expected_spec_hash
        && verified.spec_hash != expected
    {
        return Err(typed_refusal(
            "schedule_source_diverged",
            409,
            format!(
                "schedule_id '{}' node source changed outside its scheduler projection; rebuild before updating (expected {}, got {})",
                schedule_id, expected, verified.spec_hash,
            ),
        )
        .into());
    }
    Ok(Some(verified))
}

/// One directory-locked, inode-pinned schedule mutation. The verified source
/// and conditional replacement are bound to the same directory descriptor and
/// exact file handle, so a path swap cannot redirect an authorized update.
struct ScheduleSourceMutation<'a> {
    directory: lillux::PinnedDirectory,
    _directory_lock: lillux::PinnedDirectoryLock,
    path: PathBuf,
    name: std::ffi::OsString,
    current_file: Option<std::fs::File>,
    verified: Option<projection::VerifiedScheduleSource>,
    trust_store: &'a ryeos_engine::trust::TrustStore,
}

impl<'a> ScheduleSourceMutation<'a> {
    fn acquire(
        scheduler: &'a ryeos_scheduler_service::SchedulerService,
        schedule_id: &str,
        expected_spec_hash: Option<&str>,
    ) -> Result<Self> {
        validate_schedule_id(schedule_id)?;
        let node_path = scheduler.app_root().join(ryeos_engine::AI_DIR).join("node");
        let node_directory = lillux::PinnedDirectory::open_or_create(&node_path)?;
        let directory =
            node_directory.open_or_create_child(std::ffi::OsStr::new("schedules"), 0o777)?;
        let directory_lock = directory.lock_exclusive()?;
        let name = std::ffi::OsString::from(format!("{schedule_id}.yaml"));
        let path = directory.path().join(&name);
        let current_file = directory.open_regular(&name, false)?;
        let verified = if let Some(file) = current_file.as_ref() {
            let mut content = String::new();
            file.try_clone()?.read_to_string(&mut content)?;
            Some(projection::verify_schedule_source_content(
                &path,
                &content,
                scheduler.trust_store(),
                scheduler.identity().fingerprint(),
            )?)
        } else {
            None
        };
        if let (Some(expected), Some(verified)) = (expected_spec_hash, verified.as_ref()) {
            if verified.spec_hash != expected {
                return Err(typed_refusal(
                    "schedule_source_diverged",
                    409,
                    format!(
                        "schedule_id '{}' node source changed outside its scheduler projection; rebuild before updating (expected {}, got {})",
                        schedule_id, expected, verified.spec_hash,
                    ),
                )
                .into());
            }
        } else if expected_spec_hash.is_some() && verified.is_none() {
            bail!("existing schedule projection has no signed source file");
        }
        Ok(Self {
            directory,
            _directory_lock: directory_lock,
            path,
            name,
            current_file,
            verified,
            trust_store: scheduler.trust_store(),
        })
    }

    fn publish(
        &self,
        body: &Value,
        identity: &ryeos_node_runtime::identity::NodeIdentity,
    ) -> Result<(PathBuf, projection::VerifiedScheduleSource)> {
        let schedule_id = self
            .path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .context("schedule source filename must be UTF-8")?;
        let bytes = node_document::render_signed_item("schedules", schedule_id, body, identity)?;
        self.directory.atomic_write_if_same(
            &self.name,
            self.current_file.as_ref(),
            &bytes,
            0o600,
            crate::API_TEMP_PURPOSE,
        )?;
        let content = String::from_utf8(bytes).context("signed schedule source is not UTF-8")?;
        let verified = projection::verify_schedule_source_content(
            &self.path,
            &content,
            self.trust_store,
            identity.fingerprint(),
        )?;
        Ok((self.path.clone(), verified))
    }
}

pub(crate) fn is_project_managed_schedule(record: &ScheduleSourceRecord) -> bool {
    matches!(
        &record.managed_by,
        Some(ScheduleManagedBy::ProjectAiSync { .. })
    )
}

pub(super) fn verify_schedule_enabled(
    scheduler: &ryeos_scheduler_service::SchedulerService,
    current: &ryeos_scheduler::types::ScheduleSpecRecord,
    enabled: bool,
) -> Result<()> {
    let source =
        load_existing_schedule_source(scheduler, &current.schedule_id, Some(&current.spec_hash))?
            .with_context(|| {
            format!(
                "schedule projection {} has no trusted source",
                current.schedule_id
            )
        })?;
    if source.record.enabled != enabled {
        bail!(
            "schedule {} source enabled state diverges from its projection",
            current.schedule_id
        );
    }
    Ok(())
}

/// The one signed pause/resume write. `paused_reason` names why the scheduler
/// paused the schedule by itself; an operator pause passes `None`, and enabling
/// always clears it.
pub(super) fn rewrite_schedule_enabled(
    scheduler: &ryeos_scheduler_service::SchedulerService,
    current: &ryeos_scheduler::types::ScheduleSpecRecord,
    enabled: bool,
    paused_reason: Option<ScheduleAutoPauseReason>,
) -> Result<ryeos_scheduler::types::ScheduleSpecRecord> {
    let mutation =
        ScheduleSourceMutation::acquire(scheduler, &current.schedule_id, Some(&current.spec_hash))?;
    let source = mutation.verified.as_ref().with_context(|| {
        format!(
            "schedule projection {} has no trusted source",
            current.schedule_id
        )
    })?;
    let mut record = source.record.clone();
    record.enabled = enabled;
    record.paused_reason = if enabled { None } else { paused_reason };
    record.validate(Some(&current.schedule_id))?;

    let body = serde_json::to_value(&record)?;
    let (_path, verified) = mutation.publish(&body, scheduler.identity())?;
    if verified.record.enabled != enabled {
        bail!(
            "rewritten schedule {} did not retain requested enabled state",
            current.schedule_id
        );
    }
    verified.to_spec_record()
}

/// Re-pin a schedule's signed source to `authority`, keeping every other
/// field, including `registered_at`, the enabled state and any
/// `paused_reason`. The caller has proven `authority` is the owner's current
/// grant and still covers the schedule; this write only seals it.
pub(super) fn rewrite_schedule_authority(
    scheduler: &ryeos_scheduler_service::SchedulerService,
    current: &ryeos_scheduler::types::ScheduleSpecRecord,
    authority: ScheduleExecutionAuthority,
) -> Result<ryeos_scheduler::types::ScheduleSpecRecord> {
    let mutation =
        ScheduleSourceMutation::acquire(scheduler, &current.schedule_id, Some(&current.spec_hash))?;
    let source = mutation.verified.as_ref().with_context(|| {
        format!(
            "schedule projection {} has no trusted source",
            current.schedule_id
        )
    })?;
    let mut record = source.record.clone();
    if record.execution.principal_id() != authority.principal_id() {
        return Err(typed_refusal(
            "schedule_principal_change_refused",
            409,
            format!(
                "schedule {} authority cannot change principal on reauthorization",
                current.schedule_id
            ),
        )
        .into());
    }
    record.execution.authority = authority;
    record.validate(Some(&current.schedule_id))?;

    let body = serde_json::to_value(&record)?;
    let (_path, verified) = mutation.publish(&body, scheduler.identity())?;
    verified.to_spec_record()
}

/// Pause a schedule on the scheduler's own judgement, through the same
/// signed write `scheduler.pause` uses, under the scheduler mutation gate.
///
/// Returns `false` without writing when the schedule is gone, already paused,
/// or no longer the exact generation `expected_spec_hash` names.
pub async fn auto_pause_schedule(
    scheduler: &ryeos_scheduler_service::SchedulerService,
    schedule_id: &str,
    expected_spec_hash: &str,
    reason: ScheduleAutoPauseReason,
) -> Result<bool> {
    let _mutation_guard = scheduler.acquire_mutation().await?;
    let scheduler_db = scheduler.scheduler_db();
    let Some(spec) = scheduler_db.get_spec(schedule_id)? else {
        return Ok(false);
    };
    if spec.spec_hash != expected_spec_hash || !spec.enabled {
        return Ok(false);
    }
    let rec = rewrite_schedule_enabled(scheduler, &spec, false, Some(reason))?;
    scheduler_db.upsert_spec(&rec)?;
    scheduler.notify_reload(Some(schedule_id.to_owned()));
    Ok(true)
}

/// The signed reason the scheduler recorded when it paused this schedule by
/// itself, read from the trusted source of the exact projected generation.
pub(super) fn schedule_paused_reason(
    scheduler: &ryeos_scheduler_service::SchedulerService,
    current: &ryeos_scheduler::types::ScheduleSpecRecord,
) -> Result<Option<ScheduleAutoPauseReason>> {
    let source =
        load_existing_schedule_source(scheduler, &current.schedule_id, Some(&current.spec_hash))?
            .with_context(|| {
            format!(
                "schedule projection {} has no trusted source",
                current.schedule_id
            )
        })?;
    Ok(source.record.paused_reason)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:scheduler/register",
    endpoint: "scheduler.register",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};
