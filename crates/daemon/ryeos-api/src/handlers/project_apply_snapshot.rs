//! `project/apply-snapshot` — apply an AI-only snapshot to a live project.

use std::collections::{BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
#[cfg(test)]
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use anyhow::{Context, Result, anyhow};
use hmac::{Hmac, Mac};
use lillux::cas::CasStore;
use ryeos_app::handler_error::typed_refusal;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

use crate::handler_context::HandlerContext;
use crate::project_deploy::{self, ProjectDeployContext};
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_state::objects::{ProjectFile, ProjectSnapshot, ProjectSnapshotPolicy, ProjectTree};
use ryeos_state::project_sync::{ProjectSyncScope, SyncIncludeEntry, SyncIncludeShape};
use ryeos_state::{
    FinishSyncJobAttempt, NewSyncJob, NewSyncJobAttempt, SyncJobAttemptState, SyncJobRecord,
    SyncJobState, SyncJobUpdate,
};

#[derive(serde::Deserialize)]
#[serde(transparent)]
pub struct ExplicitExpectedDeployedHash(Option<String>);

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The checkout the snapshot is applied to: a locator, never identity.
    pub project_path: String,
    /// The caller's head whose snapshot is applied, keyed by (the caller,
    /// this name). The snapshot must declare the same name.
    pub project_name: ryeos_state::project_identity::ProjectName,
    pub snapshot_hash: String,
    /// The project owner the caller recorded when it bound this project. It
    /// is compared with the owner this node resolves for the caller's key and
    /// refused as `remote_owner_changed` on a difference; it is never used as
    /// the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_owner: Option<ryeos_state::principal_id::PrincipalId>,
    /// Exact deployed HEAD observed before the request. Mandatory and nullable.
    pub expected_deployed_hash: ExplicitExpectedDeployedHash,
}

const APPLY_OPERATION_TYPE: &str = "project_snapshot_apply";
const APPLY_OPERATION_SCHEMA: &str = "ryeos.project-snapshot-apply-operation.v1";
const APPLY_JOURNAL_KIND: &str = "ryeos.project-snapshot-apply-journal";
/// Journal v2 records, for every managed root, the root and its shape as they
/// were when the apply was prepared. Recovery uses the journal's own list, so a
/// change to the node's `sync_include` table between a crash and recovery
/// cannot strand an apply. v1 journals named only the root and relied on the
/// current table matching in count and order; there is no v1 reader.
const APPLY_JOURNAL_SCHEMA: u32 = 2;
const APPLY_JOURNAL_MAX_BYTES: u64 = 8 * 1024 * 1024;
const SURFACE_CONTENT_SCHEMA: u32 = 1;

fn deserialize_required_nullable<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyOperation {
    operation_type: String,
    schema: String,
    job_id: String,
    attempt_id: String,
    transaction_id: String,
    project_path: String,
    project_hash: String,
    project_identity: lillux::PinnedDirectoryIdentity,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    previous_deployed_hash: Option<String>,
    target_snapshot_hash: String,
    caller_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalSurface {
    relative: String,
    shape: JournalShape,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    prior_content: Option<SurfaceContentIdentity>,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    target_content: Option<SurfaceContentIdentity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum JournalShape {
    File,
    Directory,
}

impl From<SyncIncludeShape> for JournalShape {
    fn from(shape: SyncIncludeShape) -> Self {
        match shape {
            SyncIncludeShape::File => Self::File,
            SyncIncludeShape::Directory => Self::Directory,
        }
    }
}

impl From<JournalShape> for SyncIncludeShape {
    fn from(shape: JournalShape) -> Self {
        match shape {
            JournalShape::File => Self::File,
            JournalShape::Directory => Self::Directory,
        }
    }
}

/// The managed roots a journal was written against, in journal order. Every
/// recovery step iterates these, never the node's current table.
fn journal_entries(surfaces: &[JournalSurface]) -> Vec<SyncIncludeEntry> {
    surfaces
        .iter()
        .map(|surface| SyncIncludeEntry {
            root: surface.relative.clone(),
            shape: surface.shape.into(),
            materialize_to_project: true,
        })
        .collect()
}

/// One managed root as recorded in a settled job result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedRoot {
    root: String,
    shape: JournalShape,
}

/// The durable result a settled apply job carries. A committed or rolled-back
/// apply records the `sync_include` table it ran under, so journal-less
/// recovery (the transaction was already retired) verifies the live project
/// against that table and never against the node's current one. A job that
/// never started swapped nothing and records no table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
enum SettledResult {
    Committed { sync_include: Vec<RecordedRoot> },
    RolledBack { sync_include: Vec<RecordedRoot> },
    NotStarted {},
}

fn recorded_roots(entries: &[SyncIncludeEntry]) -> Vec<RecordedRoot> {
    entries
        .iter()
        .map(|entry| RecordedRoot {
            root: entry.root.clone(),
            shape: entry.shape.into(),
        })
        .collect()
}

fn settled_result_value(result: SettledResult) -> Value {
    serde_json::to_value(result).expect("settled result serializes")
}

fn committed_result(entries: &[SyncIncludeEntry]) -> Value {
    settled_result_value(SettledResult::Committed {
        sync_include: recorded_roots(entries),
    })
}

fn rolled_back_result(entries: &[SyncIncludeEntry]) -> Value {
    settled_result_value(SettledResult::RolledBack {
        sync_include: recorded_roots(entries),
    })
}

fn refused(code: &'static str, message: impl std::fmt::Display) -> anyhow::Error {
    anyhow!("{message}").context(ApplyRecoveryRefusal::new(code))
}

fn surface_identity_mismatch(message: impl std::fmt::Display) -> anyhow::Error {
    refused("surface_identity_mismatch", message)
}

/// The refusal code carried by a job-intrinsic recovery failure, if any.
fn recovery_refusal_code(error: &anyhow::Error) -> Option<&'static str> {
    // `downcast_ref` looks through every `.context()` layer, which `chain()`
    // does not: a context value is not an element of the source chain.
    error
        .downcast_ref::<ApplyRecoveryRefusal>()
        .map(|refusal| refusal.code)
}

fn recovery_result(outcome: &str, entries: &[SyncIncludeEntry]) -> Value {
    match outcome {
        "committed" => committed_result(entries),
        "rolled_back" => rolled_back_result(entries),
        other => unreachable!("recovery settles only committed or rolled_back, not {other}"),
    }
}

/// A job-intrinsic recovery failure: the job itself is unrecoverable and no
/// retry can change that. Infrastructure failures never carry this type.
#[derive(Debug)]
struct ApplyRecoveryRefusal {
    code: &'static str,
}

impl ApplyRecoveryRefusal {
    fn new(code: &'static str) -> Self {
        Self { code }
    }
}

impl std::fmt::Display for ApplyRecoveryRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "project apply recovery refused ({})", self.code)
    }
}

impl std::error::Error for ApplyRecoveryRefusal {}

fn recorded_entries(roots: &[RecordedRoot]) -> Vec<SyncIncludeEntry> {
    roots
        .iter()
        .map(|root| SyncIncludeEntry {
            root: root.root.clone(),
            shape: root.shape.into(),
            materialize_to_project: true,
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SurfaceContentIdentity {
    schema: u32,
    digest: String,
    regular_files: u64,
    directories: u64,
    total_bytes: u64,
}

#[derive(Debug, Serialize)]
struct SurfaceContentFile {
    path: String,
    blob_hash: String,
    size: u64,
    normalized_mode: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyJournal {
    kind: String,
    schema: u32,
    operation: ApplyOperation,
    surfaces: Vec<JournalSurface>,
    schedule_before_images: Vec<ryeos_scheduler_contract::ScheduleRecoveryBeforeImage>,
    auth_tag: String,
}

impl ApplyJournal {
    fn authenticated_value(&self) -> Result<Value> {
        let mut value = serde_json::to_value(self)?;
        value
            .as_object_mut()
            .context("project apply journal is not an object")?
            .insert("auth_tag".to_owned(), Value::String(String::new()));
        Ok(value)
    }
}

pub async fn handle(req: Request, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    ctx.require_verified().map_err(|e| anyhow!(e))?;
    ryeos_app::project_owner::require_expected_owner(
        &state,
        &ctx.fingerprint,
        req.expected_owner.as_ref(),
    )?;

    // Entry log: proves the request reached this handler (vs. being absorbed
    // by a dispatcher 404 / wrong route) and records who is applying what.
    tracing::info!(
        project_path = %req.project_path,
        snapshot_hash = %req.snapshot_hash,
        caller = %ctx.fingerprint,
        "project.apply-snapshot handler entered"
    );

    // The caller-named directory is written into, so it is admitted before
    // anything else touches it. Admission also refuses node-internal roots.
    let admitted = ryeos_app::live_project_path::admit_handler_live_path(
        &state,
        &ctx,
        Path::new(&req.project_path),
    )?;
    let (project_path, project_directory) = admitted.into_parts();
    let canonical_project_path = project_path
        .to_str()
        .ok_or_else(|| {
            typed_refusal(
                "project_path_not_utf8",
                400,
                "canonical project_path is not valid UTF-8",
            )
        })?
        .to_owned();
    project_directory.ensure_path_binding()?;
    let project_hash = ryeos_state::refs::deployed_project_key(&canonical_project_path);
    let apply_lock = project_apply_lock(&project_hash);
    let _apply_guard = apply_lock.lock_owned().await;
    let _project_mutation_guard =
        crate::project_namespace::acquire_project_mutation_lock(&project_directory).await?;
    ensure_no_active_apply_job_for_project(&state, &project_hash)?;
    let authority = state
        .state_store
        .with_state_db(|db| db.pinned_authority())?;
    let cas_read_guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;

    let caller_owner = ryeos_app::project_owner::owner_principal(&state, &ctx.fingerprint)?;
    let head_key =
        ryeos_state::project_identity::ProjectHeadKey::owned_by(&caller_owner, &req.project_name);
    let pushed_head = state
        .state_store
        .with_state_db(|db| db.read_project_head(&head_key))?;
    if pushed_head.as_deref() != Some(req.snapshot_hash.as_str()) {
        return Err(typed_refusal("project_apply_head_mismatch", 409, format!("project.apply-snapshot refused: caller's staged HEAD for project '{}' is {:?}, not requested snapshot {}",
            canonical_project_path,
            pushed_head,
            req.snapshot_hash)).into());
    }

    let snapshot_obj = ryeos_state::object_closure::load_exact_cas_object_with_cas(
        &cas,
        &req.snapshot_hash,
        ryeos_state::object_closure::ObjectClosureLimits::default().max_object_bytes,
    )?;
    let snapshot = ProjectSnapshot::from_value(&snapshot_obj)?;
    let policy_obj = ryeos_state::object_closure::load_exact_cas_object_with_cas(
        &cas,
        &snapshot.effective_policy_hash,
        ryeos_state::object_closure::ObjectClosureLimits::default().max_object_bytes,
    )?;
    let policy = ProjectSnapshotPolicy::from_value(&policy_obj)?;
    let target_ignore = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::ingest_ignore::CompiledIngestIgnorePolicy>()?;
    if policy.sync_scope != ProjectSyncScope::AiOnly {
        return Err(typed_refusal(
            "project_apply_scope_unsupported",
            422,
            format!(
                "project.apply-snapshot only accepts ai_only snapshots in v1 (got {:?})",
                policy.sync_scope
            ),
        )
        .into());
    }
    let tree_obj = ryeos_state::object_closure::load_exact_cas_object_with_cas(
        &cas,
        &snapshot.project_tree_hash,
        ryeos_state::object_closure::ObjectClosureLimits::default().max_object_bytes,
    )?;
    let tree = ProjectTree::from_value(&tree_obj)?;
    let declared =
        ryeos_state::project_identity::ProjectDeclaration::declared_name_in_tree(&cas, &tree)?;
    if declared.as_ref() != Some(&req.project_name) {
        return Err(typed_refusal("project_name_mismatch", 422, format!("project_name_mismatch: apply-snapshot names project {} but the snapshot declares {}",
            req.project_name,
            declared.map_or_else(|| "no name".to_owned(), |name| name.to_string()))).into());
    }
    ryeos_state::project_sync::validate_project_tree_paths(&tree, &policy, &state.sync_include)
        .map_err(crate::handlers::sync_table::typed_sync_table_refusal)?;
    ryeos_state::project_sync::validate_project_tree_against_target_ignore(
        &tree,
        &target_ignore.matcher,
    )?;
    ryeos_state::project_sync::validate_captured_policy_source(&cas, &tree, &policy)?;

    let current_ref = state
        .state_store
        .with_state_db(|db| db.read_deployed_project_ref(&project_hash))?;
    let previous_deployed_hash = current_ref.as_ref().map(|r| r.target_hash.clone());
    let expected_deployed_hash = req.expected_deployed_hash.0.as_deref();
    if previous_deployed_hash.as_deref() != Some(req.snapshot_hash.as_str())
        && previous_deployed_hash.as_deref() != expected_deployed_hash
    {
        return Err(typed_refusal(
            "deployed_project_conflict",
            409,
            format!(
                "deployed project conflict for '{}': expected {:?}, got {:?}",
                canonical_project_path, expected_deployed_hash, previous_deployed_hash
            ),
        )
        .into());
    }
    // Validate the complete typed snapshot DAG on every apply, including a
    // first deployment. Using the head itself as the search target preserves
    // the traversal while making the ancestry predicate trivially true.
    let ancestry_target = expected_deployed_hash.unwrap_or(&req.snapshot_hash);
    let contains_expected = snapshot_history_contains(&cas, &req.snapshot_hash, ancestry_target)?;
    if let Some(expected) = expected_deployed_hash
        && !contains_expected
    {
        return Err(typed_refusal("project_apply_ancestry_conflict", 409, format!("project.apply-snapshot ancestry conflict: target {} does not descend from expected deployed snapshot {}",
            req.snapshot_hash,
            expected)).into());
    }
    if previous_deployed_hash.as_deref() == Some(req.snapshot_hash.as_str()) {
        return Ok(serde_json::json!({
            "project_path": canonical_project_path,
            "project_hash": project_hash,
            "snapshot_hash": req.snapshot_hash,
            "previous_deployed_hash": previous_deployed_hash,
            "project_sync_scope": policy.sync_scope,
            "tree_entries": tree.files.len(),
            "idempotent": true,
        }));
    }

    let entries: Vec<SyncIncludeEntry> = state.sync_include.materialized().cloned().collect();
    let transaction_id = uuid::Uuid::new_v4().to_string();
    let operation = ApplyOperation {
        operation_type: APPLY_OPERATION_TYPE.to_owned(),
        schema: APPLY_OPERATION_SCHEMA.to_owned(),
        job_id: format!("project-snapshot-apply:{transaction_id}"),
        attempt_id: format!("project-snapshot-apply-attempt:{transaction_id}"),
        transaction_id: transaction_id.clone(),
        project_path: canonical_project_path.clone(),
        project_hash: project_hash.clone(),
        project_identity: project_directory.identity()?,
        previous_deployed_hash: previous_deployed_hash.clone(),
        target_snapshot_hash: req.snapshot_hash.clone(),
        caller_fingerprint: ctx.fingerprint.clone(),
    };
    let recovery_owners = project_deploy::recovery_owners(&state)?;
    let mut schedule_owner = Some(ProjectScheduleSessionCustody::reserve_before_acquisition(
        Arc::clone(&recovery_owners),
        operation.job_id.clone(),
    ));
    create_apply_job(&state, &operation)?;
    let staging = match StagingDirectory::create(&project_directory, &transaction_id) {
        Ok(staging) => staging,
        Err(error) => {
            if open_transaction_root(&project_directory, &transaction_id)?.is_some() {
                return Err(
                    error.context("project apply workspace creation requires startup recovery")
                );
            }
            let diagnostic = format!("{error:#}");
            settle_apply_job(
                &state,
                &operation,
                SyncJobState::Failed,
                "workspace_create_failed",
                Some(diagnostic.clone()),
                serde_json::json!({"outcome": "not_started"}),
                true,
            )?;
            if let Some(owner) = schedule_owner.take() {
                owner.resolve();
            }
            return Err(error);
        }
    };
    let staging_root = staging.descriptor_path()?;

    if let Err(error) = materialize_tree_to_staging(&cas, &tree, staging.directory()) {
        drop(cas_read_guard);
        if let Err(cleanup) = staging.cleanup() {
            return Err(error.context(format!(
                "materialization cleanup requires startup recovery: {cleanup:#}"
            )));
        }
        let diagnostic = format!("{error:#}");
        settle_apply_job(
            &state,
            &operation,
            SyncJobState::Failed,
            "materialization_failed",
            Some(diagnostic),
            serde_json::json!({"outcome": "not_started"}),
            true,
        )?;
        if let Some(owner) = schedule_owner.take() {
            owner.resolve();
        }
        return Err(error);
    }
    // The caller-scoped pushed HEAD remains a GC root while we wait for the
    // scheduler-visible commit window. Reacquire the hierarchy in canonical
    // order immediately before deployed-head publication.
    drop(cas_read_guard);

    let mut journal_prepared = false;
    let mut durable_resolution_complete = false;
    let apply_result: Result<ApplyReport> = async {
        let deploy_ctx = ProjectDeployContext {
            project_path: &project_path,
            staging_root: &staging_root,
            tree: &tree,
            snapshot_hash: &req.snapshot_hash,
            project_key: &project_hash,
            caller: &ctx,
            state: &state,
        };

        // The selected service session acquires the shared gate and retains
        // the pinned schedule lock/partial transaction through finalization,
        // rollback or recovery. It is acquired before plan so no second DB or
        // gate can drift between these phases.
        let session = project_deploy::acquire_session(&state).await?;
        schedule_owner
            .as_mut()
            .expect("project schedule custody is reserved")
            .attach(session)?;
        let deploy_plan = project_deploy::plan(
            &deploy_ctx,
            schedule_owner
                .as_mut()
                .expect("schedule session custody is present")
                .session_mut(),
        )?;
        project_deploy::prepare_recovery(
            schedule_owner
                .as_mut()
                .expect("schedule session custody is present")
                .session_mut(),
        )
        .await?;
        let schedule_before_images = project_deploy::schedule_before_images(
            schedule_owner
                .as_ref()
                .expect("schedule session custody is present")
                .session_ref(),
        )?;
        let mut schedule_restore_required = false;
        // CAS mutation guards are deliberately thread-local. Keep the whole
        // surface/ref transaction synchronous under its guard; schedule
        // preparation and restoration may await only outside that lifetime.
        let result = (|| -> Result<ApplyReport> {
            let _cas_publish_guard = authority.acquire_shared_guard()?;
            let _permit = state
                .write_barrier
                .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
                .map_err(|e| anyhow!("cannot acquire CAS write permit: {e}"))?;
            project_directory.ensure_path_binding()?;
            let journal_surfaces = capture_journal_surfaces(
                &cas,
                &tree,
                &project_directory,
                staging.directory(),
                &entries,
            )?;
            let journal_key = authority
                .require_recovery()?
                .workspace_journal_auth_key()?;
            write_apply_journal(
                &staging,
                &journal_key,
                ApplyJournal {
                    kind: APPLY_JOURNAL_KIND.to_owned(),
                    schema: APPLY_JOURNAL_SCHEMA,
                    operation: operation.clone(),
                    surfaces: journal_surfaces.clone(),
                    schedule_before_images: schedule_before_images.clone(),
                    auth_tag: String::new(),
                },
            )?;
            journal_prepared = true;
            #[cfg(feature = "crash-qualification-test-support")]
            reach_apply_crash_cut(ApplyCrashCut::JournalPublished);
            let mut surface_swap = match replace_managed_surfaces(
                &project_directory,
                &staging,
                &journal_surfaces,
                tree.files.len(),
            ) {
                Ok(surface_swap) => surface_swap,
                Err(error) => {
                    rollback_journal_surfaces(
                        &project_directory,
                        &staging,
                        &journal_surfaces,
                    )?;
                    durable_resolution_complete = true;
                    return Err(error);
                }
            };
            let mut deploy_tx = match project_deploy::prepare_commit_with_recovery(
                &deploy_plan,
                schedule_owner
                    .as_mut()
                    .expect("schedule session custody is present")
                    .session_mut(),
            ) {
                Ok(tx) => tx,
                Err(err) => {
                    surface_swap.retain_for_recovery();
                    rollback_journal_surfaces(
                        &project_directory,
                        &staging,
                        &journal_surfaces,
                    )?;
                    schedule_restore_required = true;
                    return Err(err);
                }
            };
            #[cfg(feature = "crash-qualification-test-support")]
            reach_apply_crash_cut(ApplyCrashCut::SchedulesPrepared);

            let commit_surface_validation = (|| -> Result<()> {
                project_directory.ensure_path_binding()?;
                verify_live_journal_surfaces(&project_directory, &journal_surfaces, true)?;
                // Recheck after the potentially large content walk. The pinned
                // descriptor remains exact, but the pathname is the subject the
                // deployed ref names and must still resolve to this inode at the
                // publication boundary.
                project_directory.ensure_path_binding()
        })();
        if let Err(error) = commit_surface_validation {
            deploy_tx.rollback().context("rollback schedule projection after commit fence failure")?;
            surface_swap.retain_for_recovery();
            rollback_journal_surfaces(
                &project_directory,
                &staging,
                &journal_surfaces,
            )
            .context("project apply commit-fence failure also failed surface rollback")?;
            return Err(error);
        }

        let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
        let ref_result = state.state_store.with_state_db(|db| {
            let current = db
                .read_deployed_project_ref(&project_hash)?
                .map(|head| head.target_hash);
            if current.as_deref() == Some(req.snapshot_hash.as_str()) {
                return Ok(());
            }
            if current.as_deref() != expected_deployed_hash {
                return Err(anyhow::Error::new(ryeos_app::handler_error::HandlerError::Conflict(format!("deployed project changed during apply: expected {:?}, got {:?}",
                    expected_deployed_hash,
                    current))));
            }
            match expected_deployed_hash {
                Some(expected) => db.advance_deployed_project_ref(
                    &project_hash,
                    &req.snapshot_hash,
                    expected,
                    &signer,
                    &_cas_publish_guard,
                ),
                None => db.write_deployed_project_ref(
                    &project_hash,
                    &req.snapshot_hash,
                    &signer,
                    &_cas_publish_guard,
                ),
            }
        });
        if let Err(err) = ref_result {
            let visible = match state
                .state_store
                .with_state_db(|db| db.read_deployed_project_ref(&project_hash))
            {
                Ok(head) => head.map(|head| head.target_hash),
                Err(visibility_error) => {
                    deploy_tx.retain_for_recovery().context("retain schedule recovery after ambiguous ref read")?;
                    surface_swap.retain_for_recovery();
                    return Err(err.context(format!(
                        "deployed-ref publication failed and its durable visibility could not be read: {visibility_error:#}; startup recovery is required"
                    )));
                }
            };
            if visible.as_deref() == Some(req.snapshot_hash.as_str()) {
                deploy_tx.retain_for_recovery().context("retain schedule recovery after visible target ref")?;
                surface_swap.retain_for_recovery();
                return Err(err.context(
                    "target project ref is visible but publication durability was not proven; startup recovery is required",
                ));
            }
            if visible == previous_deployed_hash {
                deploy_tx.rollback().context("rollback schedule projection after ref failure")?;
                surface_swap.retain_for_recovery();
                rollback_journal_surfaces(
                    &project_directory,
                    &staging,
                    &journal_surfaces,
                )?;
                return Err(err);
            }
            deploy_tx.retain_for_recovery().context("retain schedule recovery after ambiguous deployed ref")?;
            surface_swap.retain_for_recovery();
            return Err(err.context(format!(
                "deployed project ref has an ambiguous value after publication failure: {visible:?}"
            )));
        }

        if let Err(error) = project_directory
            .ensure_path_binding()
            .and_then(|()| {
                verify_live_journal_surfaces(
                    &project_directory,
                    &journal_surfaces,
                    true,
                )
            })
        {
            // The deployed ref is the durable commit marker. Do not guess at
            // rollback after it succeeded; retain the authenticated journal
            // and active job so startup recovery can verify the target under
            // the exact project identity before settlement.
            deploy_tx.retain_for_recovery().context("retain schedule recovery after post-publication path change")?;
            surface_swap.retain_for_recovery();
            return Err(error.context(
                "project path or managed surfaces changed after deployed-ref publication; startup recovery is required",
            ));
        }

        #[cfg(feature = "crash-qualification-test-support")]
        reach_apply_crash_cut(ApplyCrashCut::RefPublished);
        let deploy_report = deploy_tx.report.clone();
        deploy_tx.finalize().context("finalize project schedule session")?;
        surface_swap.finalize();
        durable_resolution_complete = true;
        let mut report = surface_swap.report.clone();
        report.deploy = deploy_report;
        Ok(report)
        })();
        if schedule_restore_required {
            if let Err(rollback_error) = async {
                let session = schedule_owner
                    .as_mut()
                    .expect("schedule session custody is present")
                    .session_mut();
                session
                    .prepare_restoration(&schedule_before_images)
                    .await?;
                session.restore()
            }
            .await
            {
                let failure = rollback_error.context(format!(
                    "project apply failed ({:#}); schedule restoration requires startup recovery",
                    result.as_ref().expect_err("schedule restoration only follows a failed apply"),
                ));
                return Err(failure);
            }
            durable_resolution_complete = true;
        }
        result
    }
    .await;
    let retain_for_recovery =
        apply_result.is_err() && journal_prepared && !durable_resolution_complete;
    if retain_for_recovery {
        let owner = schedule_owner
            .as_mut()
            .expect("unresolved schedule session is retained");
        owner
            .session_mut()
            .retain_for_recovery()
            .context("retain project schedule recovery session")?;
    }
    let report = match apply_result {
        Ok(report) => {
            settle_then_retire(
                || {
                    settle_apply_job(
                        &state,
                        &operation,
                        SyncJobState::Completed,
                        "completed",
                        None,
                        committed_result(&entries),
                        true,
                    )
                },
                || {
                    if let Some(owner) = schedule_owner.take() {
                        owner.resolve();
                    }
                },
                || {
                    staging.cleanup().with_context(|| {
                        format!(
                            "failed to durably retire settled project apply transaction {}",
                            staging_root.display()
                        )
                    })
                },
            )?;
            report
        }
        Err(error) if retain_for_recovery => return Err(error),
        Err(error) => {
            let diagnostic = format!("{error:#}");
            settle_then_retire(
                || {
                    settle_apply_job(
                        &state,
                        &operation,
                        SyncJobState::Failed,
                        "rolled_back",
                        Some(diagnostic),
                        rolled_back_result(&entries),
                        true,
                    )
                },
                || {
                    if let Some(owner) = schedule_owner.take() {
                        owner.resolve();
                    }
                },
                || {
                    staging.cleanup().with_context(|| {
                        format!(
                            "failed to durably retire settled project apply transaction {}",
                            staging_root.display()
                        )
                    })
                },
            )?;
            return Err(error);
        }
    };

    Ok(serde_json::json!({
        "project_path": canonical_project_path,
        "project_hash": project_hash,
        "snapshot_hash": req.snapshot_hash,
        "previous_deployed_hash": previous_deployed_hash,
        "project_sync_scope": policy.sync_scope,
        "tree_entries": tree.files.len(),
        "files_materialized": report.files_materialized,
        "surfaces_replaced": report.surfaces_replaced,
        "surfaces_deleted": report.surfaces_deleted,
        "schedules": {
            "declared": report.deploy.schedules.declared,
            "created": report.deploy.schedules.created,
            "updated": report.deploy.schedules.updated,
            "deleted": report.deploy.schedules.deleted,
        },
    }))
}

/// Test-only durable boundaries between apply-journal publication and
/// schedule-session finalization. Each names the last durable effect that has
/// happened when the process stops there.
#[cfg(feature = "crash-qualification-test-support")]
#[derive(Clone, Copy)]
enum ApplyCrashCut {
    /// The authenticated apply journal is durable; no live surface or
    /// schedule has changed.
    JournalPublished,
    /// Live surfaces are swapped and the schedule transaction is prepared;
    /// the deployed ref still names the previous snapshot.
    SchedulesPrepared,
    /// The deployed ref names the target snapshot and the live surfaces are
    /// verified; the schedule session is not yet finalized.
    RefPublished,
}

#[cfg(feature = "crash-qualification-test-support")]
impl ApplyCrashCut {
    fn name(self) -> &'static str {
        match self {
            Self::JournalPublished => "journal_published",
            Self::SchedulesPrepared => "schedules_prepared",
            Self::RefPublished => "ref_published",
        }
    }
}

/// Park the applying thread forever at the boundary selected by the
/// qualification environment, after announcing it on stderr. The harness
/// SIGKILLs the process there, so no unwinding, rollback or settlement can
/// run after the boundary's durable effects.
#[cfg(feature = "crash-qualification-test-support")]
fn reach_apply_crash_cut(cut: ApplyCrashCut) {
    let selected = std::env::var_os(ryeos_app::env_contract::PROJECT_APPLY_TEST_CUT_ENV);
    if selected.as_deref() != Some(OsStr::new(cut.name())) {
        return;
    }
    eprintln!(
        "{}project_apply:{}",
        ryeos_app::env_contract::TEST_CRASH_CUT_REACHED_PREFIX,
        cut.name()
    );
    loop {
        std::thread::park();
    }
}

/// Per-project logical-ref serialization. This remains separate from the
/// exact Lillux workspace lock because HEAD publication also occurs for
/// projects with no locally opened workspace. A tokio mutex keeps waits off
/// runtime workers; weak registry entries prevent project names from becoming
/// process-lifetime state. Workspace-mutating paths take this lock before the
/// Lillux lock, then the scheduler gate; no path acquires them in reverse.
pub(crate) fn project_apply_lock(project_hash: &str) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let locks = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut locks = locks.lock().unwrap_or_else(|e| e.into_inner());
    locks.retain(|_, lock| lock.strong_count() != 0);
    if let Some(lock) = locks.get(project_hash).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(project_hash.to_owned(), Arc::downgrade(&lock));
    lock
}

pub(crate) fn snapshot_history_contains(cas: &CasStore, head: &str, wanted: &str) -> Result<bool> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum VisitState {
        Visiting,
        Complete,
    }

    let limits = ryeos_state::object_closure::ObjectClosureLimits::for_project_snapshot_transport();
    let mut pending = vec![(head.to_string(), false)];
    let mut states = HashMap::<String, VisitState>::new();
    let mut contains = false;
    while let Some((hash, exiting)) = pending.pop() {
        if exiting {
            states.insert(hash, VisitState::Complete);
            continue;
        }
        match states.get(&hash) {
            Some(VisitState::Visiting) => {
                anyhow::bail!("project snapshot history contains a cycle at {hash}")
            }
            Some(VisitState::Complete) => continue,
            None => {}
        }
        if hash == wanted {
            contains = true;
        }
        states.insert(hash.clone(), VisitState::Visiting);
        if states.len() > limits.max_objects {
            return Err(typed_refusal(
                "project_snapshot_history_too_large",
                422,
                "project snapshot ancestry exceeds the object traversal limit",
            )
            .into());
        }
        let value = ryeos_state::object_closure::load_exact_cas_object_with_cas(
            cas,
            &hash,
            limits.max_object_bytes,
        )?;
        let snapshot = ProjectSnapshot::from_value(&value)?;
        let mut parents = snapshot.parent_hashes;
        if parents.len() > limits.max_links_per_object {
            return Err(typed_refusal(
                "project_snapshot_history_too_large",
                422,
                "project snapshot has too many parent links",
            )
            .into());
        }
        parents.sort();
        pending.push((hash, true));
        for parent in parents.into_iter().rev() {
            pending.push((parent, false));
        }
    }
    Ok(contains)
}

type PinnedDirectory = lillux::PinnedDirectory;

const APPLY_TRANSACTION_DIRECTORY: &str = "project-apply-transactions";
const QUARANTINED_PHASE: &str = "quarantined";
const APPLY_TRANSACTION_ENTRY_LIMIT: usize = 1_000_000;
const APPLY_TRANSACTION_DEPTH_LIMIT: usize = 128;

#[derive(Debug)]
struct StagingDirectory {
    parent: PinnedDirectory,
    transaction: PinnedDirectory,
    directory: PinnedDirectory,
    backup: PinnedDirectory,
    discard: PinnedDirectory,
    name: OsString,
}

impl StagingDirectory {
    fn create(project: &PinnedDirectory, transaction_id: &str) -> Result<Self> {
        let project_ai = project.open_or_create_child(OsStr::new(ryeos_engine::AI_DIR), 0o755)?;
        let project_state = project_ai.open_or_create_child(OsStr::new("state"), 0o700)?;
        let parent =
            project_state.open_or_create_child(OsStr::new(APPLY_TRANSACTION_DIRECTORY), 0o700)?;
        let name = OsString::from(transaction_id);
        let transaction = parent
            .create_child(&name, 0o700)
            .context("create project apply transaction")?;
        let directory = transaction.create_child(OsStr::new("staging"), 0o700)?;
        let backup = transaction.create_child(OsStr::new("backup"), 0o700)?;
        let discard = transaction.create_child(OsStr::new("discard"), 0o700)?;
        Ok(Self {
            parent: parent.try_clone()?,
            transaction,
            directory,
            backup,
            discard,
            name,
        })
    }

    fn open(project: &PinnedDirectory, transaction_id: &str) -> Result<Option<Self>> {
        let Some((parent, transaction, name)) = open_transaction_root(project, transaction_id)?
        else {
            return Ok(None);
        };
        let directory = transaction
            .open_child_directory(OsStr::new("staging"))?
            .context("project apply transaction has no staging directory")?;
        let backup = transaction
            .open_child_directory(OsStr::new("backup"))?
            .context("project apply transaction has no backup directory")?;
        let discard = transaction
            .open_child_directory(OsStr::new("discard"))?
            .context("project apply transaction has no discard directory")?;
        Ok(Some(Self {
            parent,
            transaction,
            directory,
            backup,
            discard,
            name,
        }))
    }

    fn directory(&self) -> &PinnedDirectory {
        &self.directory
    }

    fn descriptor_path(&self) -> Result<PathBuf> {
        self.directory.descriptor_path()
    }

    fn cleanup(&self) -> Result<()> {
        cleanup_transaction_root(&self.parent, &self.transaction, &self.name)
    }
}

fn open_transaction_root(
    project: &PinnedDirectory,
    transaction_id: &str,
) -> Result<Option<(PinnedDirectory, PinnedDirectory, OsString)>> {
    let Some(project_ai) = project.open_child_directory(OsStr::new(ryeos_engine::AI_DIR))? else {
        return Ok(None);
    };
    let Some(project_state) = project_ai.open_child_directory(OsStr::new("state"))? else {
        return Ok(None);
    };
    let Some(parent) =
        project_state.open_child_directory(OsStr::new(APPLY_TRANSACTION_DIRECTORY))?
    else {
        return Ok(None);
    };
    let name = OsString::from(transaction_id);
    let Some(transaction) = parent.open_child_directory(&name)? else {
        return Ok(None);
    };
    Ok(Some((parent, transaction, name)))
}

fn cleanup_transaction_root(
    parent: &PinnedDirectory,
    transaction: &PinnedDirectory,
    name: &OsStr,
) -> Result<()> {
    transaction.remove_contents_recursive_bounded(lillux::DirectoryTraversalBudget::new(
        APPLY_TRANSACTION_ENTRY_LIMIT,
        APPLY_TRANSACTION_DEPTH_LIMIT,
    ))?;
    if !parent
        .remove_empty_child_if_same(name, transaction)
        .map(|receipt| receipt.is_some())?
    {
        anyhow::bail!("project apply transaction remained non-empty during cleanup");
    }
    Ok(())
}

fn capture_journal_surfaces(
    cas: &CasStore,
    tree: &ProjectTree,
    project: &PinnedDirectory,
    staging: &PinnedDirectory,
    entries: &[SyncIncludeEntry],
) -> Result<Vec<JournalSurface>> {
    let expected_targets = expected_target_surface_identities(cas, tree, entries)?;
    let surfaces = observe_journal_surfaces(project, staging, entries)?;
    verify_journal_target_identities(&surfaces, &expected_targets)?;
    Ok(surfaces)
}

fn observe_journal_surfaces(
    project: &PinnedDirectory,
    staging: &PinnedDirectory,
    entries: &[SyncIncludeEntry],
) -> Result<Vec<JournalSurface>> {
    entries
        .iter()
        .map(|surface| {
            let prior_content = observe_surface_content(project, surface)?;
            let target_content = observe_surface_content(staging, surface)?;
            Ok(JournalSurface {
                relative: surface.root.clone(),
                shape: surface.shape.into(),
                prior_content,
                target_content,
            })
        })
        .collect()
}

fn expected_target_surface_identities_for_snapshot(
    cas: &CasStore,
    snapshot_hash: &str,
    entries: &[SyncIncludeEntry],
) -> Result<HashMap<String, Option<SurfaceContentIdentity>>> {
    let limits = ryeos_state::object_closure::ObjectClosureLimits::for_project_snapshot_transport();
    let snapshot_value = ryeos_state::object_closure::load_exact_cas_object_with_cas(
        cas,
        snapshot_hash,
        limits.max_object_bytes,
    )?;
    let snapshot = ProjectSnapshot::from_value(&snapshot_value)?;
    let tree_value = ryeos_state::object_closure::load_exact_cas_object_with_cas(
        cas,
        &snapshot.project_tree_hash,
        limits.max_object_bytes,
    )?;
    let tree = ProjectTree::from_value(&tree_value)?;
    expected_target_surface_identities(cas, &tree, entries)
}

fn validate_surface_content_identity(identity: &SurfaceContentIdentity) -> Result<()> {
    let limits = ryeos_state::object_closure::ObjectClosureLimits::for_project_snapshot_transport();
    if identity.schema != SURFACE_CONTENT_SCHEMA
        || !lillux::valid_hash(&identity.digest)
        || identity
            .digest
            .bytes()
            .any(|byte| byte.is_ascii_uppercase())
        || identity.regular_files
            > u64::try_from(ryeos_state::project_sync::MAX_PROJECT_TREE_FILES)
                .expect("project file limit fits u64")
        || identity.directories
            > u64::try_from(ryeos_state::project_sync::MAX_PROJECT_TREE_ENTRIES)
                .expect("project entry limit fits u64")
        || identity
            .regular_files
            .checked_add(identity.directories)
            .is_none_or(|entries| {
                entries
                    > u64::try_from(ryeos_state::project_sync::MAX_PROJECT_TREE_ENTRIES)
                        .expect("project entry limit fits u64")
            })
        || identity.total_bytes > limits.max_total_blob_bytes
    {
        anyhow::bail!("project managed-surface content identity is invalid");
    }
    Ok(())
}

fn surface_content_identity(
    surface: &SyncIncludeEntry,
    directories: &BTreeSet<String>,
    files: &[SurfaceContentFile],
) -> Result<SurfaceContentIdentity> {
    let total_bytes = files.iter().try_fold(0_u64, |total, file| {
        total
            .checked_add(file.size)
            .ok_or_else(|| anyhow!("managed-surface byte count overflow"))
    })?;
    let shape = match surface.shape {
        SyncIncludeShape::File => "file",
        SyncIncludeShape::Directory => "directory",
    };
    let body = serde_json::json!({
        "schema": SURFACE_CONTENT_SCHEMA,
        "surface": surface.root.as_str(),
        "shape": shape,
        "directories": directories,
        "files": files,
    });
    let identity = SurfaceContentIdentity {
        schema: SURFACE_CONTENT_SCHEMA,
        digest: lillux::sha256_hex(lillux::canonical_json(&body)?.as_bytes()),
        regular_files: u64::try_from(files.len()).context("surface file count exceeds u64")?,
        directories: u64::try_from(directories.len())
            .context("surface directory count exceeds u64")?,
        total_bytes,
    };
    validate_surface_content_identity(&identity)?;
    Ok(identity)
}

fn expected_target_surface_identities(
    cas: &CasStore,
    tree: &ProjectTree,
    entries: &[SyncIncludeEntry],
) -> Result<HashMap<String, Option<SurfaceContentIdentity>>> {
    let limits = ryeos_state::object_closure::ObjectClosureLimits::for_project_snapshot_transport();
    let mut identities = HashMap::new();
    for surface in entries {
        let mut directories = BTreeSet::new();
        let mut files = Vec::new();
        for (project_relative, file_hash) in &tree.files {
            let surface_relative = match surface.shape {
                SyncIncludeShape::File => (project_relative == surface.root.as_str()).then_some(""),
                SyncIncludeShape::Directory => project_relative
                    .strip_prefix(surface.root.as_str())
                    .and_then(|suffix| suffix.strip_prefix('/')),
            };
            let Some(surface_relative) = surface_relative else {
                continue;
            };
            let value = ryeos_state::object_closure::load_exact_cas_object_with_cas(
                cas,
                file_hash,
                limits.max_object_bytes,
            )?;
            let file = ProjectFile::from_value(&value)?;
            let mut ancestor = Path::new(surface_relative).parent();
            while let Some(directory_path) = ancestor {
                if directory_path.as_os_str().is_empty() {
                    break;
                }
                let directory = directory_path
                    .to_str()
                    .context("project surface directory path is not UTF-8")?
                    .to_owned();
                ryeos_state::project_sync::validate_safe_relative_path(&directory)?;
                directories.insert(directory);
                ancestor = directory_path.parent();
            }
            files.push(SurfaceContentFile {
                path: surface_relative.to_owned(),
                blob_hash: file.blob_hash,
                size: file.size,
                normalized_mode: file.normalized_mode,
            });
        }
        files.sort_by(|left, right| left.path.cmp(&right.path));
        let present = !files.is_empty();
        let identity = present
            .then(|| surface_content_identity(surface, &directories, &files))
            .transpose()?;
        identities.insert(surface.root.clone(), identity);
    }
    Ok(identities)
}

fn observe_surface_content(
    root: &PinnedDirectory,
    surface: &SyncIncludeEntry,
) -> Result<Option<SurfaceContentIdentity>> {
    let Some((parent, name)) =
        crate::project_namespace::relative_parent(root, surface.root.as_str(), false)?
    else {
        return Ok(None);
    };
    let Some(entry) = parent.entry_no_follow(&name)? else {
        return Ok(None);
    };
    let limits = ryeos_state::object_closure::ObjectClosureLimits::for_project_snapshot_transport();
    let mut directories = BTreeSet::new();
    let mut files = Vec::new();
    match surface.shape {
        SyncIncludeShape::File => {
            if entry.entry_type != lillux::PinnedEntryType::Regular {
                anyhow::bail!(
                    "managed surface '{}' is not a regular file",
                    surface.root.as_str()
                );
            }
            let file = parent
                .open_pinned_regular(&name, false)?
                .context("managed surface regular file disappeared")?;
            let observation = file.observation()?;
            if !observation.matches_directory_entry(&entry) {
                anyhow::bail!("managed surface changed during content observation");
            }
            if observation.size() > limits.max_blob_bytes {
                anyhow::bail!(
                    "managed surface '{}' exceeds its byte bound",
                    surface.root.as_str()
                );
            }
            files.push(SurfaceContentFile {
                path: String::new(),
                blob_hash: file.digest_stable_exact(&observation)?,
                size: observation.size(),
                normalized_mode: observation.portable_mode()?,
            });
            parent.ensure_entry_observation(&entry)?;
        }
        SyncIncludeShape::Directory => {
            if entry.entry_type != lillux::PinnedEntryType::Directory {
                anyhow::bail!(
                    "managed surface '{}' is not a directory",
                    surface.root.as_str()
                );
            }
            let directory = parent
                .open_child_directory(&name)?
                .context("managed surface directory disappeared")?;
            if !directory.matches_entry_metadata(&entry)? {
                anyhow::bail!("managed surface directory changed during content observation");
            }
            let mut total_bytes = 0_u64;
            directory.visit_regular_files_bounded(
                lillux::DirectoryTraversalBudget::new(
                    ryeos_state::project_sync::MAX_PROJECT_TREE_ENTRIES,
                    ryeos_state::project_sync::MAX_PROJECT_TREE_DEPTH,
                ),
                |relative, is_directory| {
                    let relative = relative
                        .to_str()
                        .context("managed surface contains a non-UTF-8 path")?;
                    ryeos_state::project_sync::validate_safe_relative_path(relative)?;
                    if is_directory {
                        directories.insert(relative.to_owned());
                    }
                    Ok(false)
                },
                |relative, file| {
                    if files.len() >= ryeos_state::project_sync::MAX_PROJECT_TREE_FILES {
                        anyhow::bail!("managed surface exceeds its regular-file bound");
                    }
                    let relative = relative
                        .to_str()
                        .context("managed surface contains a non-UTF-8 file path")?
                        .to_owned();
                    let observation = lillux::observe_open_regular_file(&file)?;
                    if observation.size() > limits.max_blob_bytes {
                        anyhow::bail!("managed surface file exceeds its byte bound");
                    }
                    total_bytes = total_bytes
                        .checked_add(observation.size())
                        .context("managed surface byte count overflow")?;
                    if total_bytes > limits.max_total_blob_bytes {
                        anyhow::bail!("managed surface exceeds its total-byte bound");
                    }
                    let file = file;
                    let (blob_hash, metadata) =
                        lillux::digest_open_regular_file_stable_exact(&file, observation.size())?;
                    files.push(SurfaceContentFile {
                        path: relative,
                        blob_hash,
                        size: observation.size(),
                        normalized_mode: lillux::normalized_portable_regular_mode(&metadata)?,
                    });
                    Ok(())
                },
            )?;
            parent.ensure_entry_observation(&entry)?;
        }
    }
    files.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(Some(surface_content_identity(
        surface,
        &directories,
        &files,
    )?))
}

fn authenticate_apply_journal(key: &[u8; 32], journal: &ApplyJournal) -> Result<String> {
    let authenticated = lillux::canonical_json(&journal.authenticated_value()?)?;
    let mut mac = <Hmac<Sha256>>::new_from_slice(key)
        .map_err(|_| anyhow!("invalid workspace journal authentication key"))?;
    mac.update(authenticated.as_bytes());
    Ok(mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn write_apply_journal(
    workspace: &StagingDirectory,
    key: &[u8; 32],
    mut journal: ApplyJournal,
) -> Result<()> {
    journal.auth_tag = authenticate_apply_journal(key, &journal)?;
    let bytes = lillux::canonical_json(&serde_json::to_value(&journal)?)?.into_bytes();
    if bytes.len() as u64 > APPLY_JOURNAL_MAX_BYTES {
        anyhow::bail!("project apply journal exceeds its byte limit");
    }
    if workspace
        .transaction
        .atomic_create_regular(
            OsStr::new("journal.json"),
            &bytes,
            0o600,
            crate::API_TEMP_PURPOSE,
        )?
        .is_none()
    {
        anyhow::bail!("project apply journal already exists");
    }
    workspace.transaction.sync()?;
    Ok(())
}

#[cfg(test)]
fn read_apply_journal(workspace: &StagingDirectory, key: &[u8; 32]) -> Result<ApplyJournal> {
    read_apply_journal_from_transaction(&workspace.transaction, key)
}

fn read_apply_journal_from_transaction(
    transaction: &PinnedDirectory,
    key: &[u8; 32],
) -> Result<ApplyJournal> {
    let file = transaction
        .open_pinned_regular(OsStr::new("journal.json"), false)?
        .context("project apply transaction has no authenticated journal")?;
    let bytes = file.read_bounded(APPLY_JOURNAL_MAX_BYTES)?;
    decode_apply_journal(&bytes, key)
        .map_err(|error| error.context(ApplyRecoveryRefusal::new("journal_unreadable")))
}

fn decode_apply_journal(bytes: &[u8], key: &[u8; 32]) -> Result<ApplyJournal> {
    // Check the contract before the struct shape: a v1 journal lacks fields v2
    // requires, and the operator must see why, not a missing-field error.
    let raw: Value = serde_json::from_slice(bytes)?;
    if raw.get("kind").and_then(Value::as_str) != Some(APPLY_JOURNAL_KIND) {
        anyhow::bail!("unsupported project apply journal contract");
    }
    match raw.get("schema").and_then(Value::as_u64) {
        Some(schema) if schema == u64::from(APPLY_JOURNAL_SCHEMA) => {}
        Some(1) => anyhow::bail!(
            "project apply journal is schema 1, written by an older node before the sync_include table; this node reads only schema {APPLY_JOURNAL_SCHEMA} and has no schema 1 reader. Roll back or discard the interrupted apply with the node version that wrote it, then re-run project.apply-snapshot"
        ),
        other => anyhow::bail!(
            "unsupported project apply journal schema {other:?}; this node reads only schema {APPLY_JOURNAL_SCHEMA}"
        ),
    }
    let journal: ApplyJournal = serde_json::from_slice(bytes)?;
    if lillux::canonical_json(&serde_json::to_value(&journal)?)?.as_bytes() != bytes {
        anyhow::bail!("project apply journal is not canonical JSON");
    }
    if journal.kind != APPLY_JOURNAL_KIND || journal.schema != APPLY_JOURNAL_SCHEMA {
        anyhow::bail!("unsupported project apply journal contract");
    }
    let supplied = decode_auth_tag(&journal.auth_tag)?;
    let authenticated = lillux::canonical_json(&journal.authenticated_value()?)?;
    let mut mac = <Hmac<Sha256>>::new_from_slice(key)
        .map_err(|_| anyhow!("invalid workspace journal authentication key"))?;
    mac.update(authenticated.as_bytes());
    mac.verify_slice(&supplied)
        .map_err(|_| anyhow!("project apply journal is not authenticated by this node"))?;
    validate_apply_operation(&journal.operation)?;
    validate_journal_surfaces(&journal.surfaces)?;
    Ok(journal)
}

fn decode_auth_tag(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        anyhow::bail!("project apply journal auth_tag is not a SHA-256 hex digest");
    }
    let mut bytes = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let pair = std::str::from_utf8(pair)?;
        bytes[index] = u8::from_str_radix(pair, 16)?;
    }
    Ok(bytes)
}

fn validate_apply_operation(operation: &ApplyOperation) -> Result<()> {
    if operation.operation_type != APPLY_OPERATION_TYPE
        || operation.schema != APPLY_OPERATION_SCHEMA
    {
        anyhow::bail!("unsupported project apply operation contract");
    }
    if operation.job_id.is_empty()
        || operation.attempt_id.is_empty()
        || operation.transaction_id.is_empty()
    {
        anyhow::bail!("project apply operation has an empty durable coordinate");
    }
    let transaction = uuid::Uuid::parse_str(&operation.transaction_id)
        .context("project apply transaction_id is not a UUID")?;
    if transaction.to_string() != operation.transaction_id
        || operation.job_id != format!("project-snapshot-apply:{}", operation.transaction_id)
        || operation.attempt_id
            != format!(
                "project-snapshot-apply-attempt:{}",
                operation.transaction_id
            )
    {
        anyhow::bail!("project apply operation has non-canonical durable coordinates");
    }
    let path = Path::new(&operation.project_path);
    let canonical_components = path.components().collect::<PathBuf>();
    if path.components().count() < 2
        || !path.is_absolute()
        || path.components().any(|component| {
            !matches!(
                component,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
        || canonical_components.to_str() != Some(operation.project_path.as_str())
        || operation.project_hash
            != ryeos_state::refs::deployed_project_key(&operation.project_path)
    {
        anyhow::bail!("project apply operation has invalid project identity");
    }
    validate_canonical_object_hash(
        "project apply target_snapshot_hash",
        &operation.target_snapshot_hash,
    )?;
    if let Some(previous) = &operation.previous_deployed_hash {
        validate_canonical_object_hash("project apply previous_deployed_hash", previous)?;
    }
    ryeos_state::refs::principal_storage_key(&operation.caller_fingerprint)
        .context("project apply caller fingerprint is invalid")?;
    Ok(())
}

fn validate_canonical_object_hash(label: &str, value: &str) -> Result<()> {
    if !lillux::valid_hash(value) || value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        anyhow::bail!("{label} is not a canonical lowercase SHA-256 digest");
    }
    Ok(())
}

fn create_apply_job(state: &AppState, operation: &ApplyOperation) -> Result<SyncJobRecord> {
    validate_apply_operation(operation)?;
    let mut roots = vec![operation.target_snapshot_hash.clone()];
    if let Some(previous) = &operation.previous_deployed_hash {
        roots.push(previous.clone());
    }
    let job = state.state_store.with_state_db(|db| {
        db.create_sync_job(&NewSyncJob {
            project_identity: None,
            job_id: operation.job_id.clone(),
            operation_type: APPLY_OPERATION_TYPE.to_owned(),
            operation: serde_json::to_value(operation)?,
            peer: None,
            roots,
            heads: Vec::new(),
            max_attempts: 1,
        })
    })?;
    if let Err(error) = state.state_store.with_state_db(|db| {
        db.create_sync_job_attempt(&NewSyncJobAttempt {
            attempt_id: operation.attempt_id.clone(),
            job_id: operation.job_id.clone(),
            worker_id: Some("project.apply-snapshot".to_owned()),
            phase: "preparing_workspace".to_owned(),
        })
    }) {
        let diagnostic = format!("{error:#}");
        settle_apply_job(
            state,
            operation,
            SyncJobState::Failed,
            "attempt_reservation_failed",
            Some(diagnostic),
            serde_json::json!({"outcome": "not_started"}),
            false,
        )?;
        return Err(error);
    }
    Ok(job)
}

fn settle_then_retire(
    settle: impl FnOnce() -> Result<()>,
    release_owner: impl FnOnce(),
    retire_transaction: impl FnOnce() -> Result<()>,
) -> Result<()> {
    settle()?;
    release_owner();
    retire_transaction()
}

fn settle_apply_job(
    state: &AppState,
    operation: &ApplyOperation,
    job_state: SyncJobState,
    phase: &str,
    error: Option<String>,
    result: Value,
    finish_running_attempt: bool,
) -> Result<()> {
    let job = state
        .state_store
        .with_state_db(|db| db.get_sync_job(&operation.job_id))?
        .context("project apply sync job disappeared")?;
    let update = SyncJobUpdate {
        state: job_state,
        phase: phase.to_owned(),
        roots: None,
        heads: Some(if job_state == SyncJobState::Completed {
            vec![operation.target_snapshot_hash.clone()]
        } else {
            Default::default()
        }),
        uploaded_hashes: job.uploaded_hashes,
        fetched_hashes: job.fetched_hashes,
        last_error: error.clone(),
        result: Some(result.clone()),
    };
    state.state_store.with_state_db(|db| {
        if finish_running_attempt {
            db.finish_sync_job_attempt_and_update_job(
                &operation.attempt_id,
                &FinishSyncJobAttempt {
                    state: if job_state == SyncJobState::Completed {
                        SyncJobAttemptState::Completed
                    } else {
                        SyncJobAttemptState::Failed
                    },
                    phase: phase.to_owned(),
                    error,
                    result: Some(result),
                },
                &operation.job_id,
                &update,
            )
        } else {
            db.update_sync_job(&operation.job_id, &update)
        }
    })
}

fn materialize_tree_to_staging(
    cas: &CasStore,
    tree: &ProjectTree,
    staging_root: &PinnedDirectory,
) -> Result<usize> {
    let mut count = 0usize;
    for (rel_path, file_hash) in &tree.files {
        // Floors (secrets/node-owned) are enforced regardless; ignore was
        // already validated against the live matcher by the caller.
        ryeos_state::project_sync::validate_stored_project_manifest_path(
            rel_path,
            ProjectSyncScope::AiOnly,
            None,
        )?;
        let limits =
            ryeos_state::object_closure::ObjectClosureLimits::for_project_snapshot_transport();
        let file_obj = ryeos_state::object_closure::load_exact_cas_object_with_cas(
            cas,
            file_hash,
            limits.max_object_bytes,
        )?;
        let file = ProjectFile::from_value(&file_obj)?;
        write_staged_regular_file(
            staging_root,
            Path::new(rel_path),
            cas,
            &file.blob_hash,
            file.size,
            Some(file.normalized_mode),
        )?;
        count += 1;
    }
    Ok(count)
}

fn write_staged_regular_file(
    staging_root: &PinnedDirectory,
    relative: &Path,
    cas: &CasStore,
    blob_hash: &str,
    expected_size: u64,
    mode: Option<u32>,
) -> Result<()> {
    let relative = relative
        .to_str()
        .ok_or_else(|| anyhow!("project path is not valid UTF-8"))?;
    let (parent, name) =
        crate::project_namespace::relative_parent_with_mode(staging_root, relative, true, 0o755)?
            .ok_or_else(|| anyhow!("staging path has no filename"))?;
    let copied = cas.materialize_blob_to_new_regular(
        blob_hash,
        &parent,
        &name,
        mode.unwrap_or(ProjectFile::REGULAR_MODE),
    )?;
    if copied != expected_size {
        anyhow::bail!("project blob {blob_hash} has {copied} bytes, expected {expected_size}");
    }
    Ok(())
}

#[cfg(test)]
fn apply_mode(path: &Path, mode: Option<u32>) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = mode.unwrap_or(0o644) & 0o777;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
struct ApplyReport {
    files_materialized: usize,
    surfaces_replaced: usize,
    surfaces_deleted: usize,
    deploy: project_deploy::ProjectDeployReport,
}

#[derive(Debug)]
struct SurfaceSwap {
    relative: String,
    prior_present: bool,
    installed: bool,
}

#[derive(Debug)]
struct PreparedSurfaceSwap {
    project: PinnedDirectory,
    staging: PinnedDirectory,
    backup: PinnedDirectory,
    discard: PinnedDirectory,
    swaps: Vec<SurfaceSwap>,
    report: ApplyReport,
    finalized: bool,
}

impl PreparedSurfaceSwap {
    fn rollback(&mut self) -> Result<()> {
        let result = rollback_swaps(
            &self.project,
            &self.staging,
            &self.backup,
            &self.discard,
            &self.swaps,
        );
        self.finalized = true;
        result
    }

    fn finalize(&mut self) {
        self.finalized = true;
    }

    fn retain_for_recovery(&mut self) {
        self.finalized = true;
    }
}

impl Drop for PreparedSurfaceSwap {
    fn drop(&mut self) {
        debug_assert!(self.finalized, "project surface swap dropped unresolved");
    }
}

fn replace_managed_surfaces(
    project_root: &PinnedDirectory,
    workspace: &StagingDirectory,
    journal_surfaces: &[JournalSurface],
    files_materialized: usize,
) -> Result<PreparedSurfaceSwap> {
    let mut prepared = PreparedSurfaceSwap {
        project: project_root.try_clone()?,
        staging: workspace.directory.try_clone()?,
        backup: workspace.backup.try_clone()?,
        discard: workspace.discard.try_clone()?,
        swaps: Vec::new(),
        report: ApplyReport {
            files_materialized,
            ..ApplyReport::default()
        },
        finalized: false,
    };
    let result = (|| -> Result<()> {
        let entries = journal_entries(journal_surfaces);
        for (surface, frozen) in entries.iter().zip(journal_surfaces) {
            let live = crate::project_namespace::relative_parent(
                &prepared.project,
                surface.root.as_str(),
                false,
            )?;
            let staged = crate::project_namespace::relative_parent(
                &prepared.staging,
                surface.root.as_str(),
                false,
            )?;
            let prior_content = observe_surface_content(&prepared.project, surface)?;
            let target_content = observe_surface_content(&prepared.staging, surface)?;
            if prior_content != frozen.prior_content || target_content != frozen.target_content {
                anyhow::bail!("project managed surface changed after durable preparation");
            }
            let prior_present = prior_content.is_some();
            let target_present = target_content.is_some();
            prepared.swaps.push(SurfaceSwap {
                relative: surface.root.to_owned(),
                prior_present,
                installed: false,
            });
            let swap = prepared
                .swaps
                .last_mut()
                .expect("surface swap was just appended");
            if prior_present {
                let (live_parent, name) = live.as_ref().expect("present live surface has a parent");
                let (backup_parent, _) = crate::project_namespace::relative_parent(
                    &prepared.backup,
                    surface.root.as_str(),
                    true,
                )?
                .ok_or_else(|| anyhow!("backup surface path has no filename"))?;
                move_exact_child(live_parent, &backup_parent, name)?;
            }
            if target_present {
                let (staged_parent, name) = staged
                    .as_ref()
                    .expect("present staged surface has a parent");
                let (live_parent, _) = crate::project_namespace::relative_parent_with_mode(
                    &prepared.project,
                    surface.root.as_str(),
                    true,
                    0o755,
                )?
                .ok_or_else(|| anyhow!("live surface path has no filename"))?;
                move_exact_child(staged_parent, &live_parent, name)?;
                swap.installed = true;
                prepared.report.surfaces_replaced += 1;
            } else {
                prepared.report.surfaces_deleted += usize::from(prior_present);
            }
        }
        Ok(())
    })();
    if let Err(error) = result {
        let rollback = prepared.rollback();
        return match rollback {
            Ok(()) => Err(error),
            Err(rollback) => {
                prepared.retain_for_recovery();
                Err(error.context(format!(
                    "project surface rollback also failed: {rollback:#}"
                )))
            }
        };
    }
    Ok(prepared)
}

fn rollback_swaps(
    project: &PinnedDirectory,
    _staging: &PinnedDirectory,
    backup: &PinnedDirectory,
    discard: &PinnedDirectory,
    swaps: &[SurfaceSwap],
) -> Result<()> {
    for swap in swaps.iter().rev() {
        let live = crate::project_namespace::relative_parent(project, &swap.relative, false)?;
        if swap.installed
            && let Some((live_parent, name)) = live.as_ref()
            && live_parent.entry_no_follow(name)?.is_some()
        {
            let (discard_parent, _) =
                crate::project_namespace::relative_parent(discard, &swap.relative, true)?
                    .ok_or_else(|| anyhow!("discard surface path has no filename"))?;
            move_exact_child(live_parent, &discard_parent, name)?;
        }
        if swap.prior_present {
            let backup_entry =
                crate::project_namespace::relative_parent(backup, &swap.relative, false)?;
            if let Some((backup_parent, name)) = backup_entry
                && backup_parent.entry_no_follow(&name)?.is_some()
            {
                let (live_parent, _) = crate::project_namespace::relative_parent_with_mode(
                    project,
                    &swap.relative,
                    true,
                    0o755,
                )?
                .ok_or_else(|| anyhow!("live surface path has no filename"))?;
                move_exact_child(&backup_parent, &live_parent, &name)?;
            }
        }
    }
    Ok(())
}

fn move_exact_child(
    source: &PinnedDirectory,
    destination: &PinnedDirectory,
    name: &OsStr,
) -> Result<()> {
    let entry = source
        .entry_no_follow(name)?
        .ok_or_else(|| anyhow!("project surface disappeared before move"))?;
    if !source
        .move_child_if_same_noreplace_to(&entry, destination)
        .map_err(anyhow::Error::from)?
    {
        anyhow::bail!(
            "project surface destination already exists: {}",
            destination.path().join(name).display()
        );
    }
    Ok(())
}

/// Validate a journal's own root list: each root must be a legal sync_include
/// root and no two may overlap (the same rules a table is built under), and
/// every recorded content identity must be well formed.
fn validate_journal_surfaces(surfaces: &[JournalSurface]) -> Result<()> {
    ryeos_state::project_sync::SyncInclude::new(journal_entries(surfaces))
        .context("project apply journal records an invalid managed-root list")?;
    for frozen in surfaces {
        if let Some(identity) = &frozen.prior_content {
            validate_surface_content_identity(identity)?;
        }
        if let Some(identity) = &frozen.target_content {
            validate_surface_content_identity(identity)?;
        }
    }
    Ok(())
}

fn verify_journal_target_identities(
    surfaces: &[JournalSurface],
    expected_targets: &HashMap<String, Option<SurfaceContentIdentity>>,
) -> Result<()> {
    validate_journal_surfaces(surfaces)?;
    if expected_targets.len() != surfaces.len() {
        return Err(surface_identity_mismatch(
            "project snapshot has the wrong managed-surface identity count",
        ));
    }
    for frozen in surfaces {
        let expected = expected_targets
            .get(&frozen.relative)
            .context("target surface identity was not derived from the project snapshot")?;
        if &frozen.target_content != expected {
            return Err(surface_identity_mismatch(format!(
                "authenticated target for managed surface '{}' differs from the exact project snapshot",
                frozen.relative
            )));
        }
    }
    Ok(())
}

fn live_journal_surfaces_match(
    project: &PinnedDirectory,
    surfaces: &[JournalSurface],
    target: bool,
) -> Result<bool> {
    validate_journal_surfaces(surfaces)?;
    for (surface, frozen) in journal_entries(surfaces).iter().zip(surfaces) {
        let expected = if target {
            &frozen.target_content
        } else {
            &frozen.prior_content
        };
        if &observe_surface_content(project, surface)? != expected {
            return Ok(false);
        }
    }
    Ok(true)
}

fn verify_live_journal_surfaces(
    project: &PinnedDirectory,
    surfaces: &[JournalSurface],
    target: bool,
) -> Result<()> {
    if !live_journal_surfaces_match(project, surfaces, target)? {
        return Err(surface_identity_mismatch(format!(
            "live managed surfaces do not match the authenticated {} content",
            if target { "target" } else { "prior" }
        )));
    }
    Ok(())
}

fn verify_live_target_identities(
    project: &PinnedDirectory,
    expected_targets: &HashMap<String, Option<SurfaceContentIdentity>>,
    entries: &[SyncIncludeEntry],
) -> Result<()> {
    if expected_targets.len() != entries.len() {
        return Err(surface_identity_mismatch(
            "project snapshot has the wrong managed-surface identity count",
        ));
    }
    for surface in entries {
        let expected = expected_targets
            .get(surface.root.as_str())
            .context("target surface identity was not derived from the project snapshot")?;
        if &observe_surface_content(project, surface)? != expected {
            return Err(surface_identity_mismatch(format!(
                "live managed surface '{}' differs from the exact deployed project snapshot",
                surface.root.as_str()
            )));
        }
    }
    Ok(())
}

fn rollback_journal_surfaces(
    project: &PinnedDirectory,
    workspace: &StagingDirectory,
    surfaces: &[JournalSurface],
) -> Result<()> {
    validate_journal_surfaces(surfaces)?;
    let entries = journal_entries(surfaces);
    for (surface, frozen) in entries.iter().zip(surfaces).rev() {
        let live =
            crate::project_namespace::relative_parent(project, surface.root.as_str(), false)?;
        let backup = crate::project_namespace::relative_parent(
            &workspace.backup,
            surface.root.as_str(),
            false,
        )?;
        let live_content = observe_surface_content(project, surface)?;
        let backup_content = observe_surface_content(&workspace.backup, surface)?;
        if let Some(backup_content) = backup_content {
            if frozen.prior_content.as_ref() != Some(&backup_content) {
                anyhow::bail!("project apply backup contradicts its authenticated journal");
            }
            if let Some(live_content) = &live_content {
                if frozen.target_content.as_ref() != Some(live_content) {
                    anyhow::bail!(
                        "live project surface '{}' is neither its authenticated target nor an absent swap position",
                        surface.root.as_str()
                    );
                }
                let (live_parent, name) = live.as_ref().expect("present live surface has a parent");
                let (discard_parent, _) = crate::project_namespace::relative_parent(
                    &workspace.discard,
                    surface.root.as_str(),
                    true,
                )?
                .context("discard surface path has no filename")?;
                move_exact_child(live_parent, &discard_parent, name)?;
            }
            let (backup_parent, name) = backup
                .as_ref()
                .expect("present backup surface has a parent");
            let (live_parent, _) = crate::project_namespace::relative_parent_with_mode(
                project,
                surface.root.as_str(),
                true,
                0o755,
            )?
            .context("live surface path has no filename")?;
            move_exact_child(backup_parent, &live_parent, name)?;
        } else if live_content == frozen.prior_content {
            // The surface was never moved or a prior recovery pass already
            // restored it. Exact content, rather than presence, proves this.
        } else if frozen.prior_content.is_some() {
            anyhow::bail!(
                "project apply lost or changed the authenticated prior content of '{}'",
                surface.root.as_str()
            );
        } else if let Some(live_content) = &live_content {
            if frozen.target_content.as_ref() != Some(live_content) {
                anyhow::bail!(
                    "live project surface '{}' has content outside the authenticated transaction",
                    surface.root.as_str()
                );
            }
            let (live_parent, name) = live.as_ref().expect("present live surface has a parent");
            let (discard_parent, _) = crate::project_namespace::relative_parent(
                &workspace.discard,
                surface.root.as_str(),
                true,
            )?
            .context("discard surface path has no filename")?;
            move_exact_child(live_parent, &discard_parent, name)?;
        }
    }
    verify_live_journal_surfaces(project, surfaces, false)
}

fn validate_job_operation(job: &SyncJobRecord) -> Result<ApplyOperation> {
    if job.operation_type != APPLY_OPERATION_TYPE {
        anyhow::bail!("project apply sync job has the wrong operation type");
    }
    let operation: ApplyOperation = serde_json::from_value(job.operation.clone())?;
    validate_apply_operation(&operation)?;
    if operation.job_id != job.job_id {
        anyhow::bail!("project apply sync job identity does not match its operation");
    }
    if job
        .roots
        .iter()
        .all(|hash| hash != &operation.target_snapshot_hash)
    {
        anyhow::bail!("project apply sync job does not root its target snapshot");
    }
    if operation
        .previous_deployed_hash
        .as_ref()
        .is_some_and(|previous| job.roots.iter().all(|hash| hash != previous))
    {
        anyhow::bail!("project apply sync job does not root its predecessor snapshot");
    }
    Ok(operation)
}

fn ensure_no_active_apply_job_for_project(state: &AppState, project_hash: &str) -> Result<()> {
    let mut after: Option<(String, String)> = None;
    loop {
        let jobs = state.state_store.with_state_db(|db| {
            db.list_active_sync_jobs_by_operation_type_after(
                APPLY_OPERATION_TYPE,
                after
                    .as_ref()
                    .map(|(created_at, job_id)| (created_at.as_str(), job_id.as_str())),
                64,
            )
        })?;
        let Some(last) = jobs.last() else {
            return Ok(());
        };
        let next = (last.created_at.clone(), last.job_id.clone());
        for job in jobs {
            let operation = validate_job_operation(&job)
                .with_context(|| format!("active project apply job {} is invalid", job.job_id))?;
            if operation.project_hash == project_hash {
                anyhow::bail!(
                    "project apply {} requires recovery before another apply may begin",
                    operation.job_id
                );
            }
        }
        after = Some(next);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApplyRecoveryDecision {
    Commit,
    Rollback,
}

fn decide_apply_recovery(
    visible: Option<&str>,
    previous: Option<&str>,
    target: &str,
) -> Result<ApplyRecoveryDecision> {
    if visible == Some(target) {
        return Ok(ApplyRecoveryDecision::Commit);
    }
    if visible == previous {
        return Ok(ApplyRecoveryDecision::Rollback);
    }
    Err(refused(
        "deployed_ref_unrelated",
        format!(
            "project apply recovery found unrelated deployed ref {visible:?}; expected {previous:?} or {target}"
        ),
    ))
}

async fn recover_apply_job(
    state: &AppState,
    job: &SyncJobRecord,
    try_pending_acquisition: bool,
) -> Result<bool> {
    let operation = validate_job_operation(job)
        .map_err(|error| error.context(ApplyRecoveryRefusal::new("invalid_operation")))?;
    let project_path = PathBuf::from(&operation.project_path);
    let project = PinnedDirectory::open(&project_path)?.ok_or_else(|| {
        refused(
            "project_unavailable",
            "project apply recovery cannot open its project root",
        )
    })?;
    project
        .ensure_path_binding()
        .map_err(|error| error.context(ApplyRecoveryRefusal::new("project_unavailable")))?;
    if project.identity()? != operation.project_identity {
        return Err(refused(
            "project_unavailable",
            "project apply recovery project root identity changed",
        ));
    }
    let apply_lock = project_apply_lock(&operation.project_hash);
    let _apply_guard = apply_lock.lock_owned().await;
    let _project_guard = crate::project_namespace::acquire_project_mutation_lock(&project).await?;
    project.ensure_path_binding()?;
    let job = state
        .state_store
        .with_state_db(|db| db.get_sync_job(&operation.job_id))?
        .context("project apply recovery job disappeared while acquiring its locks")?;
    let current_operation = validate_job_operation(&job)
        .map_err(|error| error.context(ApplyRecoveryRefusal::new("invalid_operation")))?;
    if current_operation != operation {
        anyhow::bail!("project apply operation changed while acquiring recovery locks");
    }
    let authority = state
        .state_store
        .with_state_db(|db| db.pinned_authority())?;
    let transaction = open_transaction_root(&project, &operation.transaction_id)?;
    let journal = match transaction.as_ref() {
        Some((_, transaction, _))
            if transaction
                .entry_no_follow(OsStr::new("journal.json"))?
                .is_some() =>
        {
            let key = authority.require_recovery()?.workspace_journal_auth_key()?;
            let journal = read_apply_journal_from_transaction(transaction, &key)?;
            if journal.operation != operation {
                return Err(refused(
                    "journal_operation_mismatch",
                    "project apply journal is bound to another operation",
                ));
            }
            Some(journal)
        }
        _ => None,
    };
    let settled_result: Option<SettledResult> = match job.state {
        SyncJobState::Completed | SyncJobState::Failed => Some(
            job.result
                .as_ref()
                .and_then(|result| serde_json::from_value::<SettledResult>(result.clone()).ok())
                .ok_or_else(|| {
                    anyhow!("terminal project apply job has no recognized durable resolution")
                        .context(ApplyRecoveryRefusal::new("settled_result_unrecognized"))
                })?,
        ),
        _ => None,
    };
    let settled_resolution = match (job.state, settled_result.as_ref()) {
        (SyncJobState::Completed, Some(SettledResult::Committed { .. })) => {
            Some(ApplyRecoveryDecision::Commit)
        }
        (SyncJobState::Failed, Some(SettledResult::RolledBack { .. })) => {
            Some(ApplyRecoveryDecision::Rollback)
        }
        (SyncJobState::Failed, Some(SettledResult::NotStarted {})) if journal.is_none() => {
            Some(ApplyRecoveryDecision::Rollback)
        }
        (SyncJobState::Completed | SyncJobState::Failed, _) => {
            return Err(
                anyhow!("terminal project apply job has no recognized durable resolution")
                    .context(ApplyRecoveryRefusal::new("settled_result_unrecognized")),
            );
        }
        _ => None,
    };
    let recorded_table: Option<Vec<SyncIncludeEntry>> = match settled_result.as_ref() {
        Some(
            SettledResult::Committed { sync_include } | SettledResult::RolledBack { sync_include },
        ) => Some(recorded_entries(sync_include)),
        _ => None,
    };
    let recovery_owners = project_deploy::recovery_owners(state)?;
    let retained_session = recovery_owners.take(&operation.job_id);
    let was_retained = retained_session.is_some();
    let mut schedule_owner = match retained_session {
        Some(project_deploy::ProjectScheduleRecoveryOwner::Session(session)) => {
            ProjectScheduleSessionCustody::with_session(
                Arc::clone(&recovery_owners),
                operation.job_id.clone(),
                session,
            )
        }
        Some(
            project_deploy::ProjectScheduleRecoveryOwner::AcquiringSession
            | project_deploy::ProjectScheduleRecoveryOwner::PendingSessionAcquisition,
        )
        | None => {
            let mut owner = ProjectScheduleSessionCustody::reserve_before_acquisition(
                Arc::clone(&recovery_owners),
                operation.job_id.clone(),
            );
            let session = if try_pending_acquisition {
                let Some(session) = project_deploy::try_acquire_session(state)? else {
                    drop(owner);
                    return Ok(false);
                };
                session
            } else {
                project_deploy::acquire_session(state).await?
            };
            owner.attach(session)?;
            owner
        }
    };
    if job.state == SyncJobState::Running && !was_retained {
        anyhow::bail!(
            "project apply recovery observed a running attempt without its retained schedule owner"
        );
    }
    if matches!(job.state, SyncJobState::Completed | SyncJobState::Failed) && transaction.is_none()
    {
        schedule_owner.resolve();
        return Ok(true);
    }
    if settled_resolution.is_none()
        && let Some(journal) = journal.as_ref()
    {
        schedule_owner
            .session_mut()
            .prepare_restoration(&journal.schedule_before_images)
            .await
            .context("prepare project schedule restoration before CAS recovery guard")?;
    }
    // The roots to verify are the journal's own list when a journal
    // exists: the apply was prepared against that table, and recovery must
    // not depend on the node's table today. With no journal (a settled
    // apply whose transaction was already retired) the settled result
    // records the table the apply ran under. Only a job that never
    // swapped anything (not started, or unsettled with no journal) has no
    // recorded table, and the node's current table stands in.
    let recovery_entries = match (journal.as_ref(), recorded_table.as_ref()) {
        (Some(journal), _) => journal_entries(&journal.surfaces),
        (None, Some(table)) => table.clone(),
        (None, None) => state.sync_include.materialized().cloned().collect(),
    };
    let outcome = {
        let _cas_guard = authority.acquire_shared_guard()?;
        let cas = authority.cas_store()?;
        let expected_targets = expected_target_surface_identities_for_snapshot(
            &cas,
            &operation.target_snapshot_hash,
            &recovery_entries,
        )?;
        if let Some(journal) = journal.as_ref() {
            verify_journal_target_identities(&journal.surfaces, &expected_targets)?;
        }
        let visible = state
            .state_store
            .with_state_db(|db| db.read_deployed_project_ref(&operation.project_hash))?
            .map(|head| head.target_hash);
        let decision = decide_apply_recovery(
            visible.as_deref(),
            operation.previous_deployed_hash.as_deref(),
            &operation.target_snapshot_hash,
        )?;
        if settled_resolution.is_some_and(|settled| settled != decision) {
            return Err(refused(
                "settled_outcome_conflict",
                "settled project apply outcome conflicts with the deployed project ref",
            ));
        }
        match decision {
            ApplyRecoveryDecision::Commit => {
                if journal.is_none() && settled_resolution.is_none() {
                    return Err(refused(
                        "journal_missing",
                        "committed project apply has no authenticated journal",
                    ));
                }
                verify_live_target_identities(&project, &expected_targets, &recovery_entries)?;
                if journal.is_some() && settled_resolution.is_none() {
                    schedule_owner
                        .session_mut()
                        .finalize()
                        .context("finalize committed project schedule recovery")?;
                }
                project.ensure_path_binding()?;
                (SyncJobState::Completed, "recovered_committed", "committed")
            }
            ApplyRecoveryDecision::Rollback => {
                if let Some((_parent, _transaction, _name)) = transaction.as_ref() {
                    if let Some(journal) = journal.as_ref() {
                        if !live_journal_surfaces_match(&project, &journal.surfaces, false)? {
                            let workspace =
                                StagingDirectory::open(&project, &operation.transaction_id)?
                                    .context(
                                        "prepared project apply has an incomplete transaction",
                                    )?;
                            rollback_journal_surfaces(&project, &workspace, &journal.surfaces)?;
                        }
                        // Schedule restoration is independently idempotent and
                        // remains required when a predecessor crashed after
                        // restoring the filesystem but before retiring the
                        // transaction.
                        if settled_resolution.is_none() {
                            schedule_owner
                                .session_mut()
                                .restore()
                                .context("restore project schedules inside CAS recovery section")?;
                        }
                        verify_live_journal_surfaces(&project, &journal.surfaces, false)?;
                        project.ensure_path_binding()?;
                    } else if settled_resolution.is_none() {
                        // Before journal publication no live surface or schedule
                        // may have changed. The transaction contains only
                        // disposable materialization bytes.
                        project.ensure_path_binding()?;
                    }
                }
                project.ensure_path_binding()?;
                (SyncJobState::Failed, "recovered_rolled_back", "rolled_back")
            }
        }
    };
    let already_settled = settled_resolution.is_some();
    if settled_resolution.is_some_and(|settled| {
        (settled == ApplyRecoveryDecision::Commit) != (outcome.0 == SyncJobState::Completed)
    }) {
        return Err(refused(
            "settled_outcome_conflict",
            "project apply recovery outcome conflicts with its settled job state",
        ));
    }
    // Preserve the authenticated transaction journal until job settlement is
    // durable. On settlement failure the moved owner is dropped back into the
    // operation registry; cleanup runs only after settlement and owner release.
    settle_then_retire(
        || {
            if already_settled {
                return Ok(());
            }
            settle_apply_job(
                state,
                &operation,
                outcome.0,
                outcome.1,
                (outcome.0 == SyncJobState::Failed)
                    .then(|| "interrupted project apply was rolled back before startup".to_owned()),
                recovery_result(outcome.2, &recovery_entries),
                was_retained && job.state == SyncJobState::Running,
            )
        },
        move || schedule_owner.resolve(),
        || {
            if let Some((parent, transaction, name)) = transaction.as_ref() {
                let _cas_guard = authority.acquire_shared_guard()?;
                project.ensure_path_binding()?;
                cleanup_transaction_root(parent, transaction, name.as_os_str())?;
                project.ensure_path_binding()?;
            }
            Ok(())
        },
    )?;
    Ok(true)
}

/// Keeps the exact session under RAII custody from acquisition through durable
/// job settlement. Cancellation transfers the same session to the registry, or
/// changes an in-flight acquisition marker to pending after the handler drops.
struct ProjectScheduleSessionCustody {
    registry: Arc<project_deploy::ProjectScheduleRecoveryOwners>,
    job_id: String,
    owner: Option<project_deploy::ProjectScheduleRecoveryOwner>,
}

impl ProjectScheduleSessionCustody {
    fn reserve_before_acquisition(
        registry: Arc<project_deploy::ProjectScheduleRecoveryOwners>,
        job_id: String,
    ) -> Self {
        registry.reserve_before_acquisition(job_id.clone());
        Self {
            registry,
            job_id,
            owner: Some(project_deploy::ProjectScheduleRecoveryOwner::AcquiringSession),
        }
    }

    fn with_session(
        registry: Arc<project_deploy::ProjectScheduleRecoveryOwners>,
        job_id: String,
        session: Box<dyn ryeos_scheduler_contract::ProjectScheduleSession>,
    ) -> Self {
        Self {
            registry,
            job_id,
            owner: Some(project_deploy::ProjectScheduleRecoveryOwner::Session(
                session,
            )),
        }
    }

    fn attach(
        &mut self,
        session: Box<dyn ryeos_scheduler_contract::ProjectScheduleSession>,
    ) -> Result<()> {
        match self.owner.take() {
            Some(project_deploy::ProjectScheduleRecoveryOwner::AcquiringSession) => {
                match self.registry.take(&self.job_id) {
                    Some(project_deploy::ProjectScheduleRecoveryOwner::AcquiringSession) => {}
                    other => {
                        self.owner = other;
                        anyhow::bail!("project schedule acquisition reservation changed");
                    }
                }
                self.owner = Some(project_deploy::ProjectScheduleRecoveryOwner::Session(
                    session,
                ));
                Ok(())
            }
            other => {
                self.owner = other;
                anyhow::bail!("project schedule custody was not awaiting session acquisition")
            }
        }
    }

    fn session_mut(&mut self) -> &mut dyn ryeos_scheduler_contract::ProjectScheduleSession {
        match self.owner.as_mut() {
            Some(project_deploy::ProjectScheduleRecoveryOwner::Session(session)) => {
                session.as_mut()
            }
            _ => panic!("project schedule session is not attached"),
        }
    }

    fn session_ref(&self) -> &dyn ryeos_scheduler_contract::ProjectScheduleSession {
        match self.owner.as_ref() {
            Some(project_deploy::ProjectScheduleRecoveryOwner::Session(session)) => {
                session.as_ref()
            }
            _ => panic!("project schedule session is not attached"),
        }
    }

    fn resolve(mut self) {
        if matches!(
            &self.owner,
            Some(
                project_deploy::ProjectScheduleRecoveryOwner::PendingSessionAcquisition
                    | project_deploy::ProjectScheduleRecoveryOwner::AcquiringSession
            )
        ) {
            let _ = self.registry.take(&self.job_id);
        }
        drop(self.owner.take());
    }
}

impl Drop for ProjectScheduleSessionCustody {
    fn drop(&mut self) {
        match self.owner.take() {
            Some(project_deploy::ProjectScheduleRecoveryOwner::Session(mut session)) => {
                if let Err(error) = session.retain_for_recovery() {
                    tracing::error!(
                        job_id = %self.job_id,
                        %error,
                        "project schedule session could not mark its pending recovery phase"
                    );
                }
                self.registry.retain(self.job_id.clone(), session);
            }
            Some(project_deploy::ProjectScheduleRecoveryOwner::AcquiringSession) => {
                self.registry.mark_acquisition_pending(&self.job_id);
            }
            Some(project_deploy::ProjectScheduleRecoveryOwner::PendingSessionAcquisition)
            | None => {}
        }
    }
}

/// Take one unrecoverable apply job out of the active set. The job record is
/// all this reads: the operation may be undecodable. The project's
/// transaction directory and journal stay exactly as they are for
/// inspection. The write is terminal, so the startup scan cannot see the job
/// again; a failed write is a broken database and stops startup.
fn quarantine_apply_job(
    state: &AppState,
    job: &SyncJobRecord,
    code: &'static str,
    error: &anyhow::Error,
) -> Result<()> {
    let detail = format!("{error:#}");
    let update = SyncJobUpdate {
        state: SyncJobState::Failed,
        phase: QUARANTINED_PHASE.to_owned(),
        roots: None,
        heads: Some(Default::default()),
        uploaded_hashes: job.uploaded_hashes.clone(),
        fetched_hashes: job.fetched_hashes.clone(),
        last_error: Some(format!("{code}: {detail}")),
        result: Some(serde_json::json!({"outcome": "quarantined", "code": code})),
    };
    state
        .state_store
        .with_state_db(|db| db.update_sync_job(&job.job_id, &update))
        .with_context(|| format!("quarantine project apply job {}", job.job_id))?;
    // Recovery custody for this job is over: drop any retained session or
    // acquisition marker so the retry loop cannot resurrect it.
    let owners = project_deploy::recovery_owners(state)?;
    while owners.take(&job.job_id).is_some() {}
    tracing::warn!(
        job_id = %job.job_id,
        code,
        detail = %detail,
        "quarantined an unrecoverable project apply; its transaction directory is kept for inspection"
    );
    Ok(())
}

/// Mirror the quarantined apply jobs into the report `ryeos node doctor`
/// reads offline, and return how many are listed. An entry stays listed while
/// its transaction directory still exists, or while its operation is
/// undecodable (so no directory can be named). The job rows stay the
/// authority.
pub fn refresh_apply_quarantine_report(state: &AppState) -> Result<usize> {
    let mut entries = Vec::new();
    let mut before: Option<(String, String)> = None;
    loop {
        let jobs = state.state_store.with_state_db(|db| {
            db.list_sync_jobs_by_operation_type_before(
                APPLY_OPERATION_TYPE,
                before
                    .as_ref()
                    .map(|(created_at, job_id)| (created_at.as_str(), job_id.as_str())),
                500,
            )
        })?;
        let Some(last) = jobs.last() else {
            break;
        };
        let next = (last.created_at.clone(), last.job_id.clone());
        for job in jobs {
            if job.state != SyncJobState::Failed || job.phase != QUARANTINED_PHASE {
                continue;
            }
            let code = job
                .result
                .as_ref()
                .and_then(|result| result.get("code"))
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let decoded = validate_job_operation(&job).ok();
            let (project_path, transaction_id, transaction_path) = match decoded {
                Some(operation) => {
                    let path = Path::new(&operation.project_path)
                        .join(ryeos_engine::AI_DIR)
                        .join("state")
                        .join(APPLY_TRANSACTION_DIRECTORY)
                        .join(&operation.transaction_id);
                    if std::fs::symlink_metadata(&path).is_err() {
                        continue;
                    }
                    (
                        Some(operation.project_path.clone()),
                        Some(operation.transaction_id.clone()),
                        Some(path.to_string_lossy().into_owned()),
                    )
                }
                None => (None, None, None),
            };
            entries.push(
                ryeos_app::sync_apply_quarantine_report::SyncApplyQuarantineEntry {
                    job_id: job.job_id.clone(),
                    code,
                    detail: job.last_error.clone().unwrap_or_default(),
                    quarantined_at: job
                        .finished_at
                        .clone()
                        .unwrap_or_else(|| job.updated_at.clone()),
                    project_path,
                    transaction_id,
                    transaction_path,
                },
            );
        }
        before = Some(next);
    }
    entries.sort_by(|a, b| a.job_id.cmp(&b.job_id));
    let listed = entries.len();
    ryeos_app::sync_apply_quarantine_report::write_report(
        &state.config.runtime_root().state(),
        entries,
    )?;
    Ok(listed)
}

/// Recover every interrupted project materialization before scheduler or
/// thread dispatch becomes observable. The deployed ref selects commit versus
/// rollback; the pinned project identity, authenticated journal, and exact
/// snapshot-derived surface identities independently prove that the selected
/// resolution is safe. A job whose own record, journal, project or identities
/// make it unrecoverable is quarantined (terminal, transaction kept) so one bad
/// job cannot block startup; any other failure, and any third ref value that
/// is not job-intrinsic, still stops startup without guessing.
pub async fn recover_durable_project_snapshot_applies(state: &AppState) -> Result<usize> {
    let mut recovered = 0usize;
    loop {
        let jobs = state.state_store.with_state_db(|db| {
            db.list_active_sync_jobs_by_operation_type(APPLY_OPERATION_TYPE, 64)
        })?;
        if jobs.is_empty() {
            return Ok(recovered);
        }
        for job in jobs {
            match recover_apply_job(state, &job, false).await {
                Ok(true) => recovered += 1,
                Ok(false) => {}
                // Only a failure intrinsic to this one job quarantines it;
                // anything else (database, CAS, locks, schedule sessions)
                // still stops startup.
                Err(error) => match recovery_refusal_code(&error) {
                    Some(code) => quarantine_apply_job(state, &job, code, &error)?,
                    None => return Err(error),
                },
            }
        }
    }
}

/// Retry only operation IDs whose exact schedule session is already retained
/// in this process. This cannot discover or infer authority from unrelated
/// project jobs; restart recovery continues through the authenticated journal
/// scan above.
pub async fn retry_retained_project_snapshot_applies(state: &AppState) -> Result<usize> {
    let owners = project_deploy::recovery_owners(state)?;
    let job_ids = owners.job_ids();
    let mut recovered = 0usize;
    for job_id in job_ids {
        // The original handler still owns this per-project apply lock and may
        // be waiting for the global scheduler gate. Never queue its recovery
        // behind that handler; cancellation changes this marker to Pending.
        if owners.is_acquiring_session(&job_id) {
            continue;
        }
        let job = state
            .state_store
            .with_state_db(|db| db.get_sync_job(&job_id))?;
        let Some(job) = job else {
            owners.release_pending(&job_id);
            continue;
        };
        match recover_apply_job(state, &job, true).await {
            Ok(true) => recovered += 1,
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(%job_id, %error, "retained project schedule recovery remains pending")
            }
        }
    }
    Ok(recovered)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:project/apply-snapshot",
    endpoint: "project.apply-snapshot",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};

#[cfg(test)]
mod tests {
    /// The test table with the two manifest files first, the order the apply
    /// tests' phase prefixes were written against.
    fn test_entries() -> Vec<SyncIncludeEntry> {
        let (mut files, directories): (Vec<_>, Vec<_>) =
            ryeos_state::project_sync::SyncInclude::for_tests()
                .materialized()
                .cloned()
                .partition(|entry| entry.shape == SyncIncludeShape::File);
        files.extend(directories);
        files
    }

    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;

    struct CustodySessionProbe {
        retained: Arc<AtomicUsize>,
        recovered: Arc<AtomicUsize>,
    }

    impl ryeos_scheduler_contract::ProjectScheduleSession for CustodySessionProbe {
        fn plan(
            &mut self,
            _: ryeos_scheduler_contract::ProjectScheduleDeployRequest,
        ) -> Result<ryeos_scheduler_contract::ScheduleDeployReport> {
            Ok(ryeos_scheduler_contract::ScheduleDeployReport::default())
        }

        fn has_actions(&self) -> Result<bool> {
            Ok(false)
        }

        fn prepare_recovery(&mut self) -> ryeos_scheduler_contract::ProjectScheduleFuture<'_, ()> {
            Box::pin(async { Ok(()) })
        }

        fn before_images(
            &self,
        ) -> Result<&[ryeos_scheduler_contract::ScheduleRecoveryBeforeImage]> {
            Ok(&[])
        }

        fn prepare(&mut self) -> Result<ryeos_scheduler_contract::ScheduleDeployReport> {
            Ok(ryeos_scheduler_contract::ScheduleDeployReport::default())
        }

        fn finalize(&mut self) -> Result<()> {
            Ok(())
        }

        fn rollback(&mut self) -> Result<()> {
            Ok(())
        }

        fn retain_for_recovery(&mut self) -> Result<()> {
            self.retained.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn prepare_restoration<'a>(
            &'a mut self,
            _: &'a [ryeos_scheduler_contract::ScheduleRecoveryBeforeImage],
        ) -> ryeos_scheduler_contract::ProjectScheduleFuture<'a, ()> {
            self.recovered.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }

        fn restore(&mut self) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn cancellation_while_acquiring_session_leaves_an_operation_marker() {
        let registry = Arc::new(project_deploy::ProjectScheduleRecoveryOwners::default());
        let job_id = "project-snapshot-apply:cancelled-acquisition".to_owned();
        let custody = ProjectScheduleSessionCustody::reserve_before_acquisition(
            Arc::clone(&registry),
            job_id.clone(),
        );
        assert!(registry.is_acquiring_session(&job_id));
        drop(custody);

        assert_eq!(registry.job_ids(), vec![job_id.clone()]);
        assert!(!registry.is_acquiring_session(&job_id));
        assert!(matches!(
            registry.take(&job_id),
            Some(project_deploy::ProjectScheduleRecoveryOwner::PendingSessionAcquisition)
        ));
        assert!(registry.job_ids().is_empty());
    }

    #[tokio::test]
    async fn settlement_fault_keeps_same_session_and_skips_journal_retirement() {
        let registry = Arc::new(project_deploy::ProjectScheduleRecoveryOwners::default());
        let job_id = "project-snapshot-apply:settlement-fault".to_owned();
        let retained = Arc::new(AtomicUsize::new(0));
        let recovered = Arc::new(AtomicUsize::new(0));
        let mut custody = ProjectScheduleSessionCustody::reserve_before_acquisition(
            Arc::clone(&registry),
            job_id.clone(),
        );
        custody
            .attach(Box::new(CustodySessionProbe {
                retained: Arc::clone(&retained),
                recovered: Arc::clone(&recovered),
            }))
            .unwrap();
        let mut released = false;
        let mut journal_retired = false;
        let result = settle_then_retire(
            || anyhow::bail!("injected durable settlement failure"),
            || released = true,
            || {
                journal_retired = true;
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(!released);
        assert!(!journal_retired);

        drop(custody);
        let Some(project_deploy::ProjectScheduleRecoveryOwner::Session(mut session)) =
            registry.take(&job_id)
        else {
            panic!("settlement fault must retain the exact session")
        };
        assert_eq!(retained.load(Ordering::SeqCst), 1);
        session.prepare_restoration(&[]).await.unwrap();
        assert_eq!(recovered.load(Ordering::SeqCst), 1);
        assert!(registry.job_ids().is_empty());
    }

    #[cfg(feature = "scheduling")]
    #[tokio::test]
    async fn retry_loop_skips_active_and_pending_acquisition_before_later_real_sessions() {
        let (_state_root, store_owner, mut state) = crate::test_support::build_test_state();
        let registry = Arc::new(project_deploy::ProjectScheduleRecoveryOwners::default());
        Arc::get_mut(&mut state.extensions)
            .expect("test state extension owner is unique")
            .insert(Arc::clone(&registry));

        let runtime_directory = Arc::new(
            PinnedDirectory::open(&state.config.runtime_state_dir())
                .unwrap()
                .expect("test runtime directory exists"),
        );
        // The scheduler store opens natively on the host under the test's
        // node Store, in the node's runtime directory, and settles into that
        // host's census once the service has closed it.
        let db = ryeos_app::test_support::with_store_host(|host| {
            match ryeos_scheduler::test_native::open_at_on(host, &state.config.runtime_state_dir())
            {
                Ok(db) => Arc::new(db),
                Err(failure) => {
                    let error = failure.to_string();
                    ryeos_scheduler::test_native::settle_refusal_on(host, failure);
                    panic!("open test scheduler store: {error}");
                }
            }
        });
        db.finish_fire_projection_rebuild()
            .expect("publish the fresh test fire projection");
        let scheduler = Arc::new(
            ryeos_scheduler_service::SchedulerService::new(
                state.config.app_root.clone(),
                runtime_directory,
                Arc::clone(&db),
                Arc::new(tokio::sync::RwLock::new(())),
                Arc::clone(&state.identity),
                Arc::new(ryeos_engine::trust::TrustStore::empty()),
            )
            .unwrap(),
        );
        let scheduler_participant: Arc<dyn ryeos_app::scheduler_boundary::SchedulerParticipant> =
            scheduler.clone();
        state
            .install_scheduler_participant(scheduler_participant)
            .unwrap();

        let first_project = TempDir::new().unwrap();
        let second_project = TempDir::new().unwrap();
        let third_project = TempDir::new().unwrap();
        let first_operation = test_operation(
            &first_project.path().canonicalize().unwrap(),
            "00000000-0000-4000-8000-000000000001",
        );
        let second_operation = test_operation(
            &second_project.path().canonicalize().unwrap(),
            "00000000-0000-4000-8000-000000000002",
        );
        let third_operation = test_operation(
            &third_project.path().canonicalize().unwrap(),
            "00000000-0000-4000-8000-000000000003",
        );
        let first_job_id = first_operation.job_id.clone();
        let second_job_id = second_operation.job_id.clone();
        let third_job_id = third_operation.job_id.clone();
        let insert_running_job = |operation: &ApplyOperation| {
            let job = ryeos_state::NewSyncJob {
                project_identity: None,
                job_id: operation.job_id.clone(),
                operation_type: APPLY_OPERATION_TYPE.to_owned(),
                operation: serde_json::to_value(operation).unwrap(),
                peer: None,
                // Recovery refuses a job that does not root its target.
                roots: vec![operation.target_snapshot_hash.clone()],
                heads: Vec::new(),
                max_attempts: 3,
            };
            state
                .state_store
                .with_state_db(|db| {
                    db.create_sync_job_with_initial_progress(
                        &job,
                        SyncJobState::Running,
                        "applying",
                        None,
                    )?;
                    Ok(())
                })
                .unwrap();
        };
        insert_running_job(&first_operation);
        insert_running_job(&second_operation);
        insert_running_job(&third_operation);

        // First prove that an operation whose original producer is still
        // acquiring is skipped while a later real session settles.
        let first_acquisition = ProjectScheduleSessionCustody::reserve_before_acquisition(
            Arc::clone(&registry),
            first_job_id.clone(),
        );
        assert!(registry.is_acquiring_session(&first_job_id));
        let session = project_deploy::acquire_session(&state).await.unwrap();
        registry.retain(second_job_id.clone(), session);
        state
            .state_store
            .with_state_db(|db| {
                db.update_sync_job(
                    &second_job_id,
                    &SyncJobUpdate {
                        state: SyncJobState::Completed,
                        phase: "committed".to_owned(),
                        roots: None,
                        heads: None,
                        uploaded_hashes: Vec::new(),
                        fetched_hashes: Vec::new(),
                        last_error: None,
                        result: Some(committed_result(&test_entries())),
                    },
                )?;
                Ok(())
            })
            .unwrap();

        let retry = retry_retained_project_snapshot_applies(&state);
        let recovered = tokio::time::timeout(std::time::Duration::from_secs(2), retry)
            .await
            .expect("active acquisition must not block a later retained session")
            .unwrap();
        assert_eq!(recovered, 1);
        assert!(registry.is_acquiring_session(&first_job_id));
        assert_eq!(registry.job_ids(), vec![first_job_id.clone()]);

        // Now settle the producer as cancelled, changing its marker to
        // PendingSessionAcquisition. A third real session holds the same write
        // gate while retry probes the pending job and continues to job three.
        drop(first_acquisition);
        assert!(!registry.is_acquiring_session(&first_job_id));
        let session = project_deploy::acquire_session(&state).await.unwrap();
        registry.retain(third_job_id.clone(), session);
        state
            .state_store
            .with_state_db(|db| {
                db.update_sync_job(
                    &third_job_id,
                    &SyncJobUpdate {
                        state: SyncJobState::Completed,
                        phase: "committed".to_owned(),
                        roots: None,
                        heads: None,
                        uploaded_hashes: Vec::new(),
                        fetched_hashes: Vec::new(),
                        last_error: None,
                        result: Some(committed_result(&test_entries())),
                    },
                )?;
                Ok(())
            })
            .unwrap();

        let retry = retry_retained_project_snapshot_applies(&state);
        let recovered = tokio::time::timeout(std::time::Duration::from_secs(2), retry)
            .await
            .expect("pending acquisition must not wait for the held scheduler gate")
            .unwrap();
        assert_eq!(recovered, 1);
        assert_eq!(registry.job_ids(), vec![first_job_id.clone()]);
        assert!(matches!(
            registry.take(&first_job_id),
            Some(project_deploy::ProjectScheduleRecoveryOwner::PendingSessionAcquisition)
        ));
        scheduler.close_after_shutdown_drain().unwrap();

        // Settle in drop order: the application and every scheduler alias go
        // first, then the closed scheduler store files its terminals with the
        // host, and only then does the Store owner close.
        drop(state);
        drop(scheduler);
        ryeos_app::test_support::with_store_host(|host| {
            ryeos_scheduler::test_native::settle_on(host, db);
        });
        store_owner.close().unwrap();
    }

    fn test_operation(project: &Path, transaction_id: &str) -> ApplyOperation {
        let project_path = project.to_str().unwrap().to_owned();
        let project_identity = PinnedDirectory::open(project)
            .unwrap()
            .unwrap()
            .identity()
            .unwrap();
        ApplyOperation {
            operation_type: APPLY_OPERATION_TYPE.to_owned(),
            schema: APPLY_OPERATION_SCHEMA.to_owned(),
            job_id: format!("project-snapshot-apply:{transaction_id}"),
            attempt_id: format!("project-snapshot-apply-attempt:{transaction_id}"),
            transaction_id: transaction_id.to_owned(),
            project_hash: ryeos_state::refs::deployed_project_key(&project_path),
            project_identity,
            project_path,
            previous_deployed_hash: None,
            target_snapshot_hash: "a".repeat(64),
            caller_fingerprint: format!("fp:{}", "7".repeat(64)),
        }
    }

    #[test]
    fn recovery_decision_uses_only_the_exact_deployed_ref() {
        let target = "b".repeat(64);
        let previous = "a".repeat(64);
        assert_eq!(
            decide_apply_recovery(None, None, &target).unwrap(),
            ApplyRecoveryDecision::Rollback
        );
        assert_eq!(
            decide_apply_recovery(Some(&previous), Some(&previous), &target).unwrap(),
            ApplyRecoveryDecision::Rollback
        );
        assert_eq!(
            decide_apply_recovery(Some(&target), Some(&previous), &target).unwrap(),
            ApplyRecoveryDecision::Commit
        );
        assert!(decide_apply_recovery(Some(&"c".repeat(64)), Some(&previous), &target).is_err());
    }

    #[test]
    fn operation_coordinates_and_project_path_must_be_canonical() {
        let project = TempDir::new().unwrap();
        let project_path = project.path().canonicalize().unwrap();
        let mut operation = test_operation(&project_path, "ad49cb84-a1b7-49b8-aab1-a66f27b4eb68");
        assert!(validate_apply_operation(&operation).is_ok());
        operation.transaction_id = "../../outside".to_owned();
        operation.job_id = "project-snapshot-apply:../../outside".to_owned();
        operation.attempt_id = "project-snapshot-apply-attempt:../../outside".to_owned();
        assert!(validate_apply_operation(&operation).is_err());

        for invalid in [
            "/tmp/../etc",
            "/tmp/./project",
            "/tmp//project",
            "/tmp/project/",
            "/",
        ] {
            let mut operation =
                test_operation(&project_path, "6d180259-f3e0-4551-b13b-d95a8b384080");
            operation.project_path = invalid.to_owned();
            operation.project_hash =
                ryeos_state::refs::deployed_project_key(&operation.project_path);
            assert!(validate_apply_operation(&operation).is_err(), "{invalid}");
        }

        let operation = test_operation(&project_path, "b0e32f74-a8e3-4b13-89da-fc97469e9a40");
        let mut value = serde_json::to_value(&operation).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("previous_deployed_hash");
        assert!(serde_json::from_value::<ApplyOperation>(value).is_err());

        let mut operation = operation;
        operation.target_snapshot_hash = "A".repeat(64);
        assert!(validate_apply_operation(&operation).is_err());
    }

    #[test]
    fn authenticated_journal_rejects_modified_schedule_before_image() {
        let project = TempDir::new().unwrap();
        let project_path = project.path().canonicalize().unwrap();
        let project_directory = PinnedDirectory::open(&project_path).unwrap().unwrap();
        let transaction_id = "3e5e31a4-5955-41cc-8c9d-32777ed87622";
        let workspace = StagingDirectory::create(&project_directory, transaction_id).unwrap();
        let key = [7_u8; 32];
        write_apply_journal(
            &workspace,
            &key,
            ApplyJournal {
                kind: APPLY_JOURNAL_KIND.to_owned(),
                schema: APPLY_JOURNAL_SCHEMA,
                operation: test_operation(&project_path, transaction_id),
                surfaces: test_entries()
                    .iter()
                    .map(|surface| JournalSurface {
                        relative: surface.root.clone(),
                        shape: surface.shape.into(),
                        prior_content: None,
                        target_content: None,
                    })
                    .collect(),
                schedule_before_images: vec![
                    ryeos_scheduler_contract::ScheduleRecoveryBeforeImage {
                        schedule_id: "test-schedule".to_owned(),
                        signed_yaml: Some("signed: before\n".to_owned()),
                    },
                ],
                auth_tag: String::new(),
            },
        )
        .unwrap();
        assert_eq!(
            read_apply_journal(&workspace, &key)
                .unwrap()
                .schedule_before_images[0]
                .signed_yaml
                .as_deref(),
            Some("signed: before\n")
        );
        let path = workspace.transaction.path().join("journal.json");
        let bytes = std::fs::read(&path).unwrap();
        let mut value: Value = serde_json::from_slice(&bytes).unwrap();
        value["auth_tag"] = Value::String(value["auth_tag"].as_str().unwrap().to_ascii_uppercase());
        std::fs::write(&path, lillux::canonical_json(&value).unwrap()).unwrap();
        assert!(read_apply_journal(&workspace, &key).is_err());

        let mut value: Value = serde_json::from_slice(&bytes).unwrap();
        value["schedule_before_images"][0]["signed_yaml"] =
            Value::String("signed: changed\n".to_owned());
        std::fs::write(&path, lillux::canonical_json(&value).unwrap()).unwrap();
        assert!(read_apply_journal(&workspace, &key).is_err());
    }

    fn apply_surface_prefix(
        project: &PinnedDirectory,
        workspace: &StagingDirectory,
        surfaces: &[JournalSurface],
        count: usize,
    ) {
        let declared = test_entries();
        for (surface, frozen) in declared.iter().zip(surfaces).take(count) {
            if frozen.prior_content.is_some() {
                let (live_parent, name) = crate::project_namespace::relative_parent(
                    project,
                    surface.root.as_str(),
                    false,
                )
                .unwrap()
                .unwrap();
                let (backup_parent, _) = crate::project_namespace::relative_parent(
                    &workspace.backup,
                    surface.root.as_str(),
                    true,
                )
                .unwrap()
                .unwrap();
                move_exact_child(&live_parent, &backup_parent, &name).unwrap();
            }
            if frozen.target_content.is_some() {
                let (staged_parent, name) = crate::project_namespace::relative_parent(
                    staging_directory(workspace),
                    surface.root.as_str(),
                    false,
                )
                .unwrap()
                .unwrap();
                let (live_parent, _) = crate::project_namespace::relative_parent_with_mode(
                    project,
                    surface.root.as_str(),
                    true,
                    0o755,
                )
                .unwrap()
                .unwrap();
                move_exact_child(&staged_parent, &live_parent, &name).unwrap();
            }
        }
    }

    fn staging_directory(workspace: &StagingDirectory) -> &PinnedDirectory {
        workspace.directory()
    }

    #[test]
    fn rollback_rejects_modified_authenticated_prior_content() {
        let project = TempDir::new().unwrap();
        std::fs::create_dir_all(project.path().join(".ryeos")).unwrap();
        std::fs::write(project.path().join(".ryeos/manifest.yaml"), "old-file").unwrap();
        let project_path = project.path().canonicalize().unwrap();
        let project_directory = PinnedDirectory::open(&project_path).unwrap().unwrap();
        let workspace =
            StagingDirectory::create(&project_directory, "d386534f-16ed-45ca-9a42-214b62c7466f")
                .unwrap();
        std::fs::create_dir_all(workspace.directory.path().join(".ryeos")).unwrap();
        std::fs::write(
            workspace.directory.path().join(".ryeos/manifest.yaml"),
            "new-file",
        )
        .unwrap();
        let surfaces =
            observe_journal_surfaces(&project_directory, workspace.directory(), &test_entries())
                .unwrap();
        apply_surface_prefix(&project_directory, &workspace, &surfaces, 2);
        std::fs::write(
            workspace.backup.path().join(".ryeos/manifest.yaml"),
            "changed-old-file",
        )
        .unwrap();
        assert!(rollback_journal_surfaces(&project_directory, &workspace, &surfaces).is_err());
    }

    #[test]
    fn every_surface_phase_prefix_rolls_back_files_and_directories_and_allows_retry() {
        let surface_count = test_entries().len();
        for prefix in 0..=surface_count {
            let project = TempDir::new().unwrap();
            std::fs::create_dir_all(project.path().join(".ryeos/directives")).unwrap();
            std::fs::write(project.path().join(".ryeos/manifest.yaml"), "old-file").unwrap();
            std::fs::write(project.path().join(".ryeos/directives/old.md"), "old-dir").unwrap();
            let project_path = project.path().canonicalize().unwrap();
            let project_directory = PinnedDirectory::open(&project_path).unwrap().unwrap();
            let transaction_id = format!("00000000-0000-4000-8000-{prefix:012x}");
            let workspace = StagingDirectory::create(&project_directory, &transaction_id).unwrap();
            std::fs::create_dir_all(workspace.directory.path().join(".ryeos/directives")).unwrap();
            std::fs::write(
                workspace.directory.path().join(".ryeos/manifest.yaml"),
                "new-file",
            )
            .unwrap();
            std::fs::write(
                workspace.directory.path().join(".ryeos/directives/new.md"),
                "new-dir",
            )
            .unwrap();
            let surfaces = observe_journal_surfaces(
                &project_directory,
                workspace.directory(),
                &test_entries(),
            )
            .unwrap();
            apply_surface_prefix(&project_directory, &workspace, &surfaces, prefix);
            rollback_journal_surfaces(&project_directory, &workspace, &surfaces).unwrap();
            assert_eq!(
                std::fs::read_to_string(project.path().join(".ryeos/manifest.yaml")).unwrap(),
                "old-file"
            );
            assert!(project.path().join(".ryeos/directives/old.md").exists());
            assert!(!project.path().join(".ryeos/directives/new.md").exists());
            workspace.cleanup().unwrap();
            let retry_id = format!("10000000-0000-4000-8000-{prefix:012x}");
            let retry = StagingDirectory::create(&project_directory, &retry_id).unwrap();
            retry.cleanup().unwrap();
        }
    }

    #[test]
    fn replace_managed_surfaces_handles_files_and_directories() {
        let project = TempDir::new().unwrap();
        std::fs::create_dir_all(project.path().join(".ryeos/directives")).unwrap();
        std::fs::create_dir_all(project.path().join(".ryeos/tools")).unwrap();
        std::fs::create_dir_all(project.path().join(".ryeos/config/schedules")).unwrap();
        std::fs::create_dir_all(project.path().join(".ryeos/node/schedules")).unwrap();
        std::fs::create_dir_all(project.path().join("src")).unwrap();
        std::fs::write(
            project.path().join(".ryeos/manifest.source.yaml"),
            "old source",
        )
        .unwrap();
        std::fs::write(project.path().join(".ryeos/manifest.yaml"), "old generated").unwrap();
        std::fs::write(project.path().join(".ryeos/directives/old.md"), "old").unwrap();
        std::fs::write(project.path().join(".ryeos/tools/old.sh"), "old").unwrap();
        std::fs::write(
            project.path().join(".ryeos/config/schedules/old.yaml"),
            "old",
        )
        .unwrap();
        std::fs::write(
            project.path().join(".ryeos/node/schedules/runtime.yaml"),
            "runtime",
        )
        .unwrap();
        std::fs::write(project.path().join("src/index.ts"), "app").unwrap();

        let project_root = project.path().canonicalize().unwrap();
        let project_directory = PinnedDirectory::open(&project_root).unwrap().unwrap();
        let staging = StagingDirectory::create(&project_directory, "test-apply-one").unwrap();
        std::fs::create_dir_all(staging.directory.path().join(".ryeos/directives")).unwrap();
        std::fs::create_dir_all(staging.directory.path().join(".ryeos/config/schedules")).unwrap();
        std::fs::create_dir_all(staging.directory.path().join(".ryeos")).unwrap();
        std::fs::write(
            staging.directory.path().join(".ryeos/manifest.source.yaml"),
            "new source",
        )
        .unwrap();
        std::fs::write(
            staging.directory.path().join(".ryeos/directives/new.md"),
            "new",
        )
        .unwrap();
        std::fs::write(
            staging
                .directory
                .path()
                .join(".ryeos/config/schedules/new.yaml"),
            "new",
        )
        .unwrap();

        let surfaces =
            observe_journal_surfaces(&project_directory, staging.directory(), &test_entries())
                .unwrap();
        let mut prepared =
            replace_managed_surfaces(&project_directory, &staging, &surfaces, 3).unwrap();
        prepared.finalize();
        let report = prepared.report.clone();
        assert!(report.surfaces_replaced >= 1);
        assert!(report.surfaces_deleted >= 1);
        assert_eq!(
            std::fs::read_to_string(project.path().join(".ryeos/manifest.source.yaml")).unwrap(),
            "new source"
        );
        assert!(!project.path().join(".ryeos/manifest.yaml").exists());
        assert!(project.path().join(".ryeos/directives/new.md").exists());
        assert!(!project.path().join(".ryeos/directives/old.md").exists());
        assert!(!project.path().join(".ryeos/tools").exists());
        assert!(
            project
                .path()
                .join(".ryeos/config/schedules/new.yaml")
                .exists()
        );
        assert!(
            !project
                .path()
                .join(".ryeos/config/schedules/old.yaml")
                .exists()
        );
        assert_eq!(
            std::fs::read_to_string(project.path().join(".ryeos/node/schedules/runtime.yaml"))
                .unwrap(),
            "runtime"
        );
        assert_eq!(
            std::fs::read_to_string(project.path().join("src/index.ts")).unwrap(),
            "app"
        );
    }

    #[test]
    fn replace_managed_surfaces_rejects_symlinked_live_directory() {
        #[cfg(not(unix))]
        {
            return;
        }

        let project = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        std::fs::create_dir_all(project.path().join(".ryeos")).unwrap();
        std::os::unix::fs::symlink(outside.path(), project.path().join(".ryeos/directives"))
            .unwrap();

        let project_root = project.path().canonicalize().unwrap();
        let project_directory = PinnedDirectory::open(&project_root).unwrap().unwrap();
        let staging = StagingDirectory::create(&project_directory, "test-apply-two").unwrap();
        std::fs::create_dir_all(staging.directory.path().join(".ryeos/directives")).unwrap();
        std::fs::write(
            staging.directory.path().join(".ryeos/directives/new.md"),
            "new",
        )
        .unwrap();
        let err =
            observe_journal_surfaces(&project_directory, staging.directory(), &test_entries())
                .expect_err("symlink surface must be rejected");
        assert!(format!("{err:#}").contains("not a directory"), "{err:#}");
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
        assert!(
            std::fs::symlink_metadata(project.path().join(".ryeos/directives"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn replace_managed_surfaces_rejects_symlinked_live_file() {
        #[cfg(not(unix))]
        {
            return;
        }

        let project = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        std::fs::create_dir_all(project.path().join(".ryeos")).unwrap();
        std::fs::write(outside.path().join("manifest.yaml"), "outside").unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("manifest.yaml"),
            project.path().join(".ryeos/manifest.yaml"),
        )
        .unwrap();

        let project_root = project.path().canonicalize().unwrap();
        let project_directory = PinnedDirectory::open(&project_root).unwrap().unwrap();
        let staging = StagingDirectory::create(&project_directory, "test-apply-three").unwrap();
        std::fs::create_dir_all(staging.directory.path().join(".ryeos")).unwrap();
        std::fs::write(staging.directory.path().join(".ryeos/manifest.yaml"), "new").unwrap();
        let err =
            observe_journal_surfaces(&project_directory, staging.directory(), &test_entries())
                .expect_err("symlinked file surface must be rejected");
        assert!(format!("{err:#}").contains("not a regular file"), "{err:#}");
        assert_eq!(
            std::fs::read_to_string(outside.path().join("manifest.yaml")).unwrap(),
            "outside"
        );
        assert!(
            std::fs::symlink_metadata(project.path().join(".ryeos/manifest.yaml"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn materialize_tree_restores_executable_mode() {
        #[cfg(not(unix))]
        {
            return;
        }

        use std::os::unix::fs::PermissionsExt;

        let cas_dir = TempDir::new().unwrap();
        let cas = CasStore::new(cas_dir.path().to_path_buf());
        let bytes = b"#!/bin/sh\n";
        let blob_hash = cas.store_blob(bytes).unwrap();
        let file = ProjectFile {
            blob_hash,
            size: bytes.len() as u64,
            normalized_mode: 0o755,
        };
        let file_hash = cas.store_object(&file.to_value()).unwrap();
        let mut map = std::collections::BTreeMap::new();
        map.insert(".ryeos/tools/run.sh".to_string(), file_hash);
        let tree = ProjectTree { files: map };
        let staging = TempDir::new().unwrap();

        let staging_root = staging.path().canonicalize().unwrap();
        let staging_directory = PinnedDirectory::open(&staging_root).unwrap().unwrap();
        materialize_tree_to_staging(&cas, &tree, &staging_directory).unwrap();
        let mode = std::fs::metadata(staging.path().join(".ryeos/tools/run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }

    #[test]
    fn apply_mode_clamps_special_bits() {
        #[cfg(not(unix))]
        {
            return;
        }

        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, "content").unwrap();

        apply_mode(&path, Some(0o4755)).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755);
    }

    #[cfg(feature = "scheduling")]
    #[test]
    fn preflight_schedule_declarations_accepts_valid_project_intent() {
        let project = TempDir::new().unwrap();
        let staging = TempDir::new().unwrap();
        let schedules = staging.path().join(".ryeos/config/schedules");
        std::fs::create_dir_all(&schedules).unwrap();
        std::fs::write(
            schedules.join("snap-track.yaml"),
            format!(
                r#"category: schedules
version: 1.0.0
schema_version: 1.0.0
schedules:
  - schedule_id: snap-track-discover-feed-scrape
    item_ref: graph:snap-track/discover_feed_scrape
    ref_bindings: {{}}
    schedule_type: cron
    expression: "0 */15 * * * *"
    timezone: UTC
    misfire_policy: skip
    overlap_policy: skip
    lateness_grace_secs: 60
    enabled: true
    capabilities:
      - ryeos.execute.graph.snap-track/discover_feed_scrape
    execution_policy:
      schema_version: 2
      ownership: daemon_owned
      recovery: restart_recoverable
      response: accepted
      target:
        kind: here
      environment:
        kind: project_overlay
        include_operator_vault: false
        name_policy:
          kind: declared_required
      project:
        kind: live_direct
        access: read_write
        child_policy:
          kind: inherit
    project_root: {}
    params:
      country: US
"#,
                project.path().display()
            ),
        )
        .unwrap();

        let count = crate::project_deploy::schedules::validate_declarations_for_test(
            staging.path(),
            project.path(),
        )
        .unwrap();
        assert_eq!(count, 1);
    }

    #[cfg(feature = "scheduling")]
    #[test]
    fn preflight_schedule_declarations_rejects_duplicate_ids() {
        let project = TempDir::new().unwrap();
        let staging = TempDir::new().unwrap();
        let schedules = staging.path().join(".ryeos/config/schedules");
        std::fs::create_dir_all(&schedules).unwrap();
        for file in ["a.yaml", "b.yaml"] {
            std::fs::write(
                schedules.join(file),
                r#"category: schedules
version: 1.0.0
schema_version: 1.0.0
schedules:
  - schedule_id: duplicate-schedule
    item_ref: graph:snap-track/discover_feed_scrape
    ref_bindings: {}
    schedule_type: cron
    expression: "0 */15 * * * *"
    timezone: UTC
    misfire_policy: skip
    overlap_policy: skip
    lateness_grace_secs: 60
    enabled: true
    capabilities:
      - ryeos.execute.graph.snap-track/discover_feed_scrape
    execution_policy:
      schema_version: 2
      ownership: daemon_owned
      recovery: restart_recoverable
      response: accepted
      target:
        kind: here
      environment:
        kind: project_overlay
        include_operator_vault: false
        name_policy:
          kind: declared_required
      project:
        kind: live_direct
        access: read_write
        child_policy:
          kind: inherit
    params: {}
"#,
            )
            .unwrap();
        }

        let err = crate::project_deploy::schedules::validate_declarations_for_test(
            staging.path(),
            project.path(),
        )
        .expect_err("duplicate schedule ids must fail preflight");
        assert!(format!("{err:#}").contains("duplicate schedule_id"));
    }

    #[cfg(feature = "scheduling")]
    #[test]
    fn preflight_schedule_declarations_rejects_node_owned_fields() {
        let project = TempDir::new().unwrap();
        let staging = TempDir::new().unwrap();
        let schedules = staging.path().join(".ryeos/config/schedules");
        std::fs::create_dir_all(&schedules).unwrap();
        std::fs::write(
            schedules.join("bad.yaml"),
            r#"category: schedules
version: 1.0.0
schema_version: 1.0.0
schedules:
  - schedule_id: bad-schedule
    item_ref: graph:snap-track/discover_feed_scrape
    ref_bindings: {}
    schedule_type: cron
    expression: "0 */15 * * * *"
    execution:
      requester_fingerprint: fp:test
"#,
        )
        .unwrap();

        let err = crate::project_deploy::schedules::validate_declarations_for_test(
            staging.path(),
            project.path(),
        )
        .expect_err("node-owned execution field must fail preflight");
        assert!(format!("{err:#}").contains("unknown field `execution`"));
    }

    #[cfg(feature = "scheduling")]
    #[test]
    fn preflight_schedule_declarations_rejects_other_project_root() {
        let project = TempDir::new().unwrap();
        let other_project = TempDir::new().unwrap();
        let staging = TempDir::new().unwrap();
        let schedules = staging.path().join(".ryeos/config/schedules");
        std::fs::create_dir_all(&schedules).unwrap();
        std::fs::write(
            schedules.join("bad-root.yaml"),
            format!(
                r#"category: schedules
version: 1.0.0
schema_version: 1.0.0
schedules:
  - schedule_id: wrong-root
    item_ref: graph:snap-track/discover_feed_scrape
    ref_bindings: {{}}
    schedule_type: cron
    expression: "0 */15 * * * *"
    timezone: UTC
    misfire_policy: skip
    overlap_policy: skip
    lateness_grace_secs: 60
    enabled: true
    capabilities:
      - ryeos.execute.graph.snap-track/discover_feed_scrape
    execution_policy:
      schema_version: 2
      ownership: daemon_owned
      recovery: restart_recoverable
      response: accepted
      target:
        kind: here
      environment:
        kind: project_overlay
        include_operator_vault: false
        name_policy:
          kind: declared_required
      project:
        kind: live_direct
        access: read_write
        child_policy:
          kind: inherit
    params: {{}}
    project_root: {}
"#,
                other_project.path().display()
            ),
        )
        .unwrap();

        let err = crate::project_deploy::schedules::validate_declarations_for_test(
            staging.path(),
            project.path(),
        )
        .expect_err("foreign project root must fail preflight");
        assert!(format!("{err:#}").contains("cannot target another project"));
    }

    #[cfg(feature = "scheduling")]
    #[test]
    fn preflight_schedule_declarations_rejects_projectless_execution() {
        let project = TempDir::new().unwrap();
        let staging = TempDir::new().unwrap();
        let schedules = staging.path().join(".ryeos/config/schedules");
        std::fs::create_dir_all(&schedules).unwrap();
        std::fs::write(
            schedules.join("projectless.yaml"),
            r#"category: schedules
version: 1.0.0
schema_version: 1.0.0
schedules:
  - schedule_id: projectless-from-project
    item_ref: service:operator/task
    ref_bindings: {}
    schedule_type: cron
    expression: "0 */15 * * * *"
    timezone: UTC
    misfire_policy: skip
    overlap_policy: skip
    lateness_grace_secs: 60
    enabled: true
    capabilities:
      - ryeos.execute.service.operator/task
    execution_policy:
      schema_version: 2
      ownership: daemon_owned
      recovery: restart_recoverable
      response: accepted
      target:
        kind: here
      environment:
        kind: none
      project:
        kind: projectless
    params: {}
"#,
        )
        .unwrap();

        let err = crate::project_deploy::schedules::validate_declarations_for_test(
            staging.path(),
            project.path(),
        )
        .expect_err("project-managed schedules must retain project authority");
        assert!(format!("{err:#}").contains("must use a project-backed execution policy"));
    }

    /// Grants every deployment question and signs under the node's own
    /// execution authority, so the fixture needs no authorized key.
    #[cfg(feature = "scheduling")]
    struct GrantedScheduleCaller {
        identity: Arc<ryeos_node_runtime::identity::NodeIdentity>,
    }

    #[cfg(feature = "scheduling")]
    impl ryeos_scheduler_contract::ProjectScheduleCaller for GrantedScheduleCaller {
        fn require_registration(&self) -> Result<()> {
            Ok(())
        }

        fn require_owner(&self, _: &str, _: &ryeos_state::principal_id::PrincipalId) -> Result<()> {
            Ok(())
        }

        fn owner_identity(&self) -> Result<ryeos_state::principal_id::PrincipalId> {
            "pid:v1:0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e".parse()
        }

        fn require_capability(&self, _: &str) -> Result<()> {
            Ok(())
        }

        fn authenticated_execution_authority(
            &self,
            _: String,
        ) -> Result<ryeos_scheduler_contract::ScheduleExecutionAuthority> {
            Ok(ryeos_scheduler_contract::ScheduleExecutionAuthority::Node {
                principal_id: self.identity.principal_id(),
                effective_origin_site_id: self.identity.site_id(),
            })
        }

        fn require_execution_admissible(
            &self,
            _: &ryeos_scheduler_contract::ScheduleExecution,
        ) -> Result<()> {
            Ok(())
        }

        fn require_snapshot_reachable(
            &self,
            _: &ryeos_scheduler_contract::ScheduleExecution,
            _: &str,
        ) -> Result<()> {
            Ok(())
        }
    }

    /// A scheduler store, service and project directory over one temporary
    /// node, reopenable to model a restart.
    #[cfg(feature = "scheduling")]
    struct ScheduleRig {
        root: TempDir,
        app_root: PathBuf,
        runtime: PathBuf,
        schedules_dir: PathBuf,
        project: PathBuf,
        project_directory: PinnedDirectory,
        identity: Arc<ryeos_node_runtime::identity::NodeIdentity>,
        trust: Arc<ryeos_engine::trust::TrustStore>,
        host: ryeos_scheduler::test_native::TestSchedulerHost,
    }

    #[cfg(feature = "scheduling")]
    impl ScheduleRig {
        fn new(signer_label: &str) -> Self {
            let root = TempDir::new().unwrap();
            let app_root = root.path().join("app");
            let runtime = app_root.join(ryeos_engine::AI_DIR).join("state");
            let schedules_dir = app_root.join(ryeos_engine::AI_DIR).join("node/schedules");
            std::fs::create_dir_all(&runtime).unwrap();
            std::fs::create_dir_all(&schedules_dir).unwrap();
            let project = root.path().join("project");
            std::fs::create_dir_all(&project).unwrap();
            let project = project.canonicalize().unwrap();
            let project_directory = PinnedDirectory::open(&project).unwrap().unwrap();
            let identity = Arc::new(
                ryeos_node_runtime::identity::NodeIdentity::create(
                    &root.path().join("identity.key"),
                )
                .unwrap(),
            );
            let trust = Arc::new(ryeos_engine::trust::TrustStore::from_signers(vec![
                ryeos_engine::trust::TrustedSigner {
                    fingerprint: identity.fingerprint().to_owned(),
                    verifying_key: identity.verifying_key().clone(),
                    label: Some(signer_label.to_owned()),
                },
            ]));
            Self {
                root,
                app_root,
                runtime,
                schedules_dir,
                project,
                project_directory,
                identity,
                trust,
                host: ryeos_scheduler::test_native::TestSchedulerHost::acquire(),
            }
        }

        fn open(
            &self,
            fresh: bool,
        ) -> (
            Arc<ryeos_scheduler::SchedulerDb>,
            Arc<ryeos_scheduler_service::SchedulerService>,
        ) {
            let db = match self.host.open_at(&self.runtime) {
                Ok(db) => Arc::new(db),
                Err(failure) => {
                    let error = failure.to_string();
                    self.host.settle_refusal(failure);
                    panic!("open test scheduler store: {error}");
                }
            };
            // Only a newly created store has a fire projection to publish.
            if fresh {
                db.finish_fire_projection_rebuild().unwrap();
            }
            let service = Arc::new(
                ryeos_scheduler_service::SchedulerService::new(
                    self.app_root.clone(),
                    Arc::new(PinnedDirectory::open(&self.runtime).unwrap().unwrap()),
                    Arc::clone(&db),
                    Arc::new(tokio::sync::RwLock::new(())),
                    Arc::clone(&self.identity),
                    Arc::clone(&self.trust),
                )
                .unwrap(),
            );
            (db, service)
        }

        fn request(
            &self,
            label: &str,
            schedule_id: &str,
        ) -> ryeos_scheduler_contract::ProjectScheduleDeployRequest {
            let staging = self.root.path().join(format!("staging-{label}"));
            stage_project_schedule(&staging, &self.project, schedule_id);
            ryeos_scheduler_contract::ProjectScheduleDeployRequest {
                staging_root: staging,
                project_path: self.project.clone(),
                project_key: ryeos_state::refs::deployed_project_key(
                    self.project.to_str().unwrap(),
                ),
                snapshot_hash: lillux::cas::sha256_hex(label.as_bytes()),
                caller: Arc::new(GrantedScheduleCaller {
                    identity: Arc::clone(&self.identity),
                }),
            }
        }

        /// The schedule's signed source bytes and projected record, if any.
        fn observe(
            &self,
            db: &ryeos_scheduler::SchedulerDb,
            schedule_id: &str,
        ) -> (Option<Vec<u8>>, Option<serde_json::Value>) {
            let bytes = match std::fs::read(self.schedules_dir.join(format!("{schedule_id}.yaml")))
            {
                Ok(bytes) => Some(bytes),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => panic!("read schedule source: {error}"),
            };
            let record = db
                .get_spec(schedule_id)
                .unwrap()
                .map(|record| serde_json::to_value(record).unwrap());
            (bytes, record)
        }
    }

    #[cfg(feature = "scheduling")]
    fn stage_project_schedule(staging: &Path, project: &Path, schedule_id: &str) {
        let declarations = staging.join(".ryeos/config/schedules");
        std::fs::create_dir_all(&declarations).unwrap();
        std::fs::write(
            declarations.join("project.yaml"),
            format!(
                r#"category: schedules
version: 1.0.0
schema_version: 1.0.0
schedules:
  - schedule_id: {schedule_id}
    item_ref: graph:project/{schedule_id}
    ref_bindings: {{}}
    schedule_type: interval
    expression: "60"
    timezone: UTC
    misfire_policy: skip
    overlap_policy: skip
    lateness_grace_secs: 60
    enabled: true
    capabilities:
      - ryeos.execute.graph.project/{schedule_id}
    execution_policy:
      schema_version: 2
      ownership: daemon_owned
      recovery: restart_recoverable
      response: accepted
      target:
        kind: here
      environment:
        kind: none
      project:
        kind: live_direct
        access: read_write
        child_policy:
          kind: inherit
    project_root: {project}
    params: {{}}
"#,
                project = project.display(),
            ),
        )
        .unwrap();
    }

    /// A crash between journal publication and finalization leaves only the
    /// authenticated journal as recovery authority. After the scheduler store
    /// is reopened by a new service, the journal's images restore the exact
    /// pre-apply sources and projection: the deleted schedule returns
    /// byte-for-byte and the created one is removed.
    #[cfg(feature = "scheduling")]
    #[tokio::test]
    async fn authenticated_journal_restores_real_schedule_images_after_reopen() {
        use ryeos_scheduler_contract::ProjectScheduleDeployParticipant as _;

        let rig = ScheduleRig::new("project-apply-journal-test-node");
        let host = &rig.host;
        let project_directory = &rig.project_directory;
        let open = |fresh| rig.open(fresh);
        let request = |label: &str, id: &str| rig.request(label, id);
        let observe = |db: &ryeos_scheduler::SchedulerDb, id: &str| rig.observe(db, id);
        let (db, service) = open(true);
        let mut session = service.acquire_project_schedules().await.unwrap();
        session.plan(request("deployed", "project-alpha")).unwrap();
        session.prepare_recovery().await.unwrap();
        session.prepare().unwrap();
        session.finalize().unwrap();
        drop(session);
        let alpha_before = observe(&db, "project-alpha");
        assert!(alpha_before.0.is_some() && alpha_before.1.is_some());
        assert_eq!(observe(&db, "project-bravo"), (None, None));

        // The interrupted apply: images captured, journal published, the
        // schedule effects applied, and the process gone before finalization.
        let transaction_id = "9b0d3f2a-6c41-4e57-8a1e-2f3c4d5e6f70";
        let workspace = StagingDirectory::create(project_directory, transaction_id).unwrap();
        let key = [11_u8; 32];
        let mut session = service.acquire_project_schedules().await.unwrap();
        session
            .plan(request("interrupted", "project-bravo"))
            .unwrap();
        session.prepare_recovery().await.unwrap();
        write_apply_journal(
            &workspace,
            &key,
            ApplyJournal {
                kind: APPLY_JOURNAL_KIND.to_owned(),
                schema: APPLY_JOURNAL_SCHEMA,
                operation: test_operation(&rig.project, transaction_id),
                surfaces: test_entries()
                    .iter()
                    .map(|surface| JournalSurface {
                        relative: surface.root.clone(),
                        shape: surface.shape.into(),
                        prior_content: None,
                        target_content: None,
                    })
                    .collect(),
                schedule_before_images: session.before_images().unwrap().to_vec(),
                auth_tag: String::new(),
            },
        )
        .unwrap();
        session.prepare().unwrap();
        drop(session);
        assert_eq!(observe(&db, "project-alpha"), (None, None));
        assert!(observe(&db, "project-bravo").0.is_some());
        service.close_after_shutdown_drain().unwrap();
        drop(service);
        host.settle_shared(db);

        // Restart: only an authenticated journal may name recovery images.
        assert!(read_apply_journal(&workspace, &[12_u8; 32]).is_err());
        let journal = read_apply_journal(&workspace, &key).unwrap();
        assert_eq!(
            journal.schedule_before_images[0]
                .signed_yaml
                .as_deref()
                .map(str::as_bytes),
            alpha_before.0.as_deref(),
            "the journal carries the exact signed source bytes"
        );
        let (db, service) = open(false);
        let mut session = service.acquire_project_schedules().await.unwrap();
        session
            .prepare_restoration(&journal.schedule_before_images)
            .await
            .unwrap();
        session.restore().unwrap();
        drop(session);
        assert_eq!(observe(&db, "project-alpha"), alpha_before);
        assert_eq!(observe(&db, "project-bravo"), (None, None));
        assert!(service.try_acquire_project_schedules().unwrap().is_some());
        service.close_after_shutdown_drain().unwrap();
        drop(service);
        host.settle_shared(db);
        workspace.cleanup().unwrap();
    }

    /// A failure after the schedule transaction is prepared but before the
    /// deployed ref publishes (the commit fence or the ref write) is
    /// resolved in-process by rolling the same session back, with no journal
    /// restore. The prepared effects vanish and the before-image state
    /// returns byte-for-byte: the deployed schedule is back and the created
    /// one is gone.
    #[cfg(feature = "scheduling")]
    #[tokio::test]
    async fn failure_after_schedule_prepare_rolls_back_to_the_before_image() {
        use ryeos_scheduler_contract::ProjectScheduleDeployParticipant as _;

        let rig = ScheduleRig::new("project-apply-rollback-test-node");
        let host = &rig.host;
        let (db, service) = rig.open(true);
        let request = |label: &str, id: &str| rig.request(label, id);
        let observe = |id: &str| rig.observe(&db, id);

        let mut session = service.acquire_project_schedules().await.unwrap();
        session.plan(request("deployed", "project-alpha")).unwrap();
        session.prepare_recovery().await.unwrap();
        session.prepare().unwrap();
        session.finalize().unwrap();
        drop(session);
        let alpha_before = observe("project-alpha");
        assert!(alpha_before.0.is_some() && alpha_before.1.is_some());

        let mut session = service.acquire_project_schedules().await.unwrap();
        session.plan(request("failed", "project-bravo")).unwrap();
        session.prepare_recovery().await.unwrap();
        session.prepare().unwrap();
        assert_eq!(observe("project-alpha"), (None, None));
        assert!(observe("project-bravo").0.is_some());

        let alpha_image = session
            .before_images()
            .unwrap()
            .iter()
            .find(|image| image.signed_yaml.is_some())
            .expect("the deployed schedule has a before-image");
        assert_eq!(
            alpha_image.signed_yaml.as_deref().map(str::as_bytes),
            alpha_before.0.as_deref(),
            "the before-image is the deployed schedule's exact signed bytes"
        );

        session.rollback().unwrap();
        drop(session);
        assert_eq!(observe("project-alpha"), alpha_before);
        assert_eq!(observe("project-bravo"), (None, None));
        assert!(service.try_acquire_project_schedules().unwrap().is_some());
        service.close_after_shutdown_drain().unwrap();
        drop(service);
        host.settle_shared(db);
    }

    #[test]
    fn recovery_uses_the_journals_own_roots_after_the_table_changes() {
        // The table at preparation time carries `.ryeos/views`, which the
        // built-in table does not. Nothing below consults any table: every
        // recovery step iterates the journal's roots.
        let written_against = vec![
            SyncIncludeEntry::file(".ryeos/manifest.yaml"),
            SyncIncludeEntry::directory(".ryeos/views"),
            SyncIncludeEntry::directory(".ryeos/tools"),
        ];
        let project = TempDir::new().unwrap();
        std::fs::create_dir_all(project.path().join(".ryeos/views")).unwrap();
        std::fs::create_dir_all(project.path().join(".ryeos/tools")).unwrap();
        std::fs::write(project.path().join(".ryeos/manifest.yaml"), "old-file").unwrap();
        std::fs::write(project.path().join(".ryeos/views/old.yaml"), "old-view").unwrap();
        std::fs::write(project.path().join(".ryeos/tools/old.sh"), "old-tool").unwrap();

        let project_root = project.path().canonicalize().unwrap();
        let project_directory = PinnedDirectory::open(&project_root).unwrap().unwrap();
        let staging =
            StagingDirectory::create(&project_directory, "test-journal-own-roots").unwrap();
        std::fs::create_dir_all(staging.directory.path().join(".ryeos/views")).unwrap();
        std::fs::write(
            staging.directory.path().join(".ryeos/views/new.yaml"),
            "new-view",
        )
        .unwrap();

        let surfaces =
            observe_journal_surfaces(&project_directory, staging.directory(), &written_against)
                .unwrap();
        assert_eq!(
            surfaces.iter().map(|s| s.shape).collect::<Vec<_>>(),
            vec![
                JournalShape::File,
                JournalShape::Directory,
                JournalShape::Directory
            ],
            "the journal records each root's shape"
        );
        assert!(
            !test_entries().iter().any(|e| e.root == ".ryeos/views"),
            "the node's current table no longer matches the journal's list"
        );
        assert_eq!(journal_entries(&surfaces), written_against);

        // "Crash" after the swap, then recover with no table in hand.
        let mut prepared =
            replace_managed_surfaces(&project_directory, &staging, &surfaces, 1).unwrap();
        prepared.retain_for_recovery();
        assert!(!project.path().join(".ryeos/views/old.yaml").exists());
        assert!(
            live_journal_surfaces_match(&project_directory, &surfaces, true).unwrap(),
            "live content is the journal's target"
        );
        rollback_journal_surfaces(&project_directory, &staging, &surfaces).unwrap();
        assert_eq!(
            std::fs::read_to_string(project.path().join(".ryeos/views/old.yaml")).unwrap(),
            "old-view"
        );
        assert_eq!(
            std::fs::read_to_string(project.path().join(".ryeos/tools/old.sh")).unwrap(),
            "old-tool"
        );
        assert!(live_journal_surfaces_match(&project_directory, &surfaces, false).unwrap());
    }

    #[test]
    fn journal_with_overlapping_or_floor_roots_is_refused_on_read() {
        let project = TempDir::new().unwrap();
        let project_path = project.path().canonicalize().unwrap();
        let project_directory = PinnedDirectory::open(&project_path).unwrap().unwrap();
        for (label, roots) in [
            (
                "overlap",
                vec![
                    SyncIncludeEntry::directory(".ryeos/views"),
                    SyncIncludeEntry::directory(".ryeos/views/sub"),
                ],
            ),
            (
                "floor",
                vec![SyncIncludeEntry::directory(".ryeos/node/vault")],
            ),
        ] {
            let transaction_id = uuid::Uuid::new_v4().to_string();
            let workspace = StagingDirectory::create(&project_directory, &transaction_id).unwrap();
            let key = [9_u8; 32];
            write_apply_journal(
                &workspace,
                &key,
                ApplyJournal {
                    kind: APPLY_JOURNAL_KIND.to_owned(),
                    schema: APPLY_JOURNAL_SCHEMA,
                    operation: test_operation(&project_path, &transaction_id),
                    surfaces: roots
                        .iter()
                        .map(|root| JournalSurface {
                            relative: root.root.clone(),
                            shape: root.shape.into(),
                            prior_content: None,
                            target_content: None,
                        })
                        .collect(),
                    schedule_before_images: Vec::new(),
                    auth_tag: String::new(),
                },
            )
            .unwrap();
            read_apply_journal(&workspace, &key).expect_err(label);
        }
    }

    #[test]
    fn a_v1_journal_is_refused_with_a_clear_message() {
        let project = TempDir::new().unwrap();
        let project_path = project.path().canonicalize().unwrap();
        let project_directory = PinnedDirectory::open(&project_path).unwrap().unwrap();
        let transaction_id = "5b0f3f43-7f3c-4a0c-9d57-1f6e3c6f2a11";
        let workspace = StagingDirectory::create(&project_directory, transaction_id).unwrap();
        let key = [7_u8; 32];
        write_apply_journal(
            &workspace,
            &key,
            ApplyJournal {
                kind: APPLY_JOURNAL_KIND.to_owned(),
                schema: APPLY_JOURNAL_SCHEMA,
                operation: test_operation(&project_path, transaction_id),
                surfaces: test_entries()
                    .iter()
                    .map(|surface| JournalSurface {
                        relative: surface.root.clone(),
                        shape: surface.shape.into(),
                        prior_content: None,
                        target_content: None,
                    })
                    .collect(),
                schedule_before_images: Vec::new(),
                auth_tag: String::new(),
            },
        )
        .unwrap();
        assert_eq!(
            read_apply_journal(&workspace, &key).unwrap().schema,
            2,
            "the current journal is schema 2"
        );
        // Rewrite it as the v1 shape: schema 1, no per-root shape.
        let path = workspace.transaction.path().join("journal.json");
        let mut value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value["schema"] = Value::from(1);
        for surface in value["surfaces"].as_array_mut().unwrap() {
            surface.as_object_mut().unwrap().remove("shape");
        }
        std::fs::write(&path, lillux::canonical_json(&value).unwrap()).unwrap();
        let error = format!("{:#}", read_apply_journal(&workspace, &key).unwrap_err());
        assert!(
            error.contains("schema 1") && error.contains("no schema 1 reader"),
            "{error}"
        );
    }
    #[test]
    fn settled_results_record_the_table_and_the_old_shape_is_unrecognized() {
        let table = vec![
            SyncIncludeEntry::file(".ryeos/manifest.yaml"),
            SyncIncludeEntry::directory(".ryeos/views"),
        ];
        let committed = committed_result(&table);
        assert_eq!(
            committed,
            serde_json::json!({
                "outcome": "committed",
                "sync_include": [
                    {"root": ".ryeos/manifest.yaml", "shape": "file"},
                    {"root": ".ryeos/views", "shape": "directory"},
                ],
            })
        );
        let SettledResult::Committed { sync_include } = serde_json::from_value(committed).unwrap()
        else {
            panic!("committed result decodes as committed");
        };
        assert_eq!(recorded_entries(&sync_include), table);
        let rolled_back: SettledResult =
            serde_json::from_value(rolled_back_result(&table)).unwrap();
        assert!(matches!(rolled_back, SettledResult::RolledBack { .. }));
        let not_started: SettledResult =
            serde_json::from_value(serde_json::json!({"outcome": "not_started"})).unwrap();
        assert_eq!(not_started, SettledResult::NotStarted {});
        for old in [
            serde_json::json!({"outcome": "committed"}),
            serde_json::json!({"outcome": "rolled_back"}),
            serde_json::json!({"outcome": "not_started", "sync_include": []}),
            serde_json::json!({"outcome": "quarantined", "code": "x"}),
        ] {
            assert!(
                serde_json::from_value::<SettledResult>(old.clone()).is_err(),
                "{old}"
            );
        }
    }

    #[test]
    fn journal_less_verification_uses_the_recorded_table_not_the_current_one() {
        // The apply ran under a table with `.ryeos/views`; the node's table has
        // since lost it. Journal-less recovery of the settled job must still
        // see a change under `.ryeos/views`.
        let recorded = vec![
            SyncIncludeEntry::file(".ryeos/manifest.yaml"),
            SyncIncludeEntry::directory(".ryeos/views"),
        ];
        let current = vec![SyncIncludeEntry::file(".ryeos/manifest.yaml")];
        let project = TempDir::new().unwrap();
        std::fs::create_dir_all(project.path().join(".ryeos/views")).unwrap();
        std::fs::write(project.path().join(".ryeos/manifest.yaml"), "m").unwrap();
        std::fs::write(project.path().join(".ryeos/views/a.yaml"), "a").unwrap();
        let project_root = project.path().canonicalize().unwrap();
        let directory = PinnedDirectory::open(&project_root).unwrap().unwrap();
        let expect = |entries: &[SyncIncludeEntry]| {
            entries
                .iter()
                .map(|entry| {
                    (
                        entry.root.clone(),
                        observe_surface_content(&directory, entry).unwrap(),
                    )
                })
                .collect::<HashMap<_, _>>()
        };
        let settled = SettledResult::Committed {
            sync_include: recorded_roots(&recorded),
        };
        let table = match &settled {
            SettledResult::Committed { sync_include } => recorded_entries(sync_include),
            _ => unreachable!(),
        };
        assert_eq!(table, recorded);
        let expected = expect(&table);
        verify_live_target_identities(&directory, &expected, &table).unwrap();
        std::fs::write(project.path().join(".ryeos/views/a.yaml"), "drifted").unwrap();
        verify_live_target_identities(&directory, &expected, &table)
            .expect_err("drift under the recorded table is detected");
        let expected_current = expect(&current);
        verify_live_target_identities(&directory, &expected_current, &current)
            .expect("the current table cannot see drift under a dropped root");
    }

    #[test]
    fn old_settled_results_stay_readable_outside_recovery() {
        let (_state_root, store_owner, state) = crate::test_support::build_test_state();
        let project = TempDir::new().unwrap();
        let operation = test_operation(
            &project.path().canonicalize().unwrap(),
            "00000000-0000-4000-8000-0000000000aa",
        );
        let job = ryeos_state::NewSyncJob {
            project_identity: None,
            job_id: operation.job_id.clone(),
            operation_type: APPLY_OPERATION_TYPE.to_owned(),
            operation: serde_json::to_value(&operation).unwrap(),
            peer: None,
            roots: vec![operation.target_snapshot_hash.clone()],
            heads: Vec::new(),
            max_attempts: 3,
        };
        state
            .state_store
            .with_state_db(|db| {
                db.create_sync_job_with_initial_progress(
                    &job,
                    SyncJobState::Running,
                    "applying",
                    None,
                )?;
                db.update_sync_job(
                    &operation.job_id,
                    &SyncJobUpdate {
                        state: SyncJobState::Completed,
                        phase: "completed".to_owned(),
                        roots: None,
                        heads: None,
                        uploaded_hashes: Vec::new(),
                        fetched_hashes: Vec::new(),
                        last_error: None,
                        result: Some(serde_json::json!({"outcome": "committed"})),
                    },
                )?;
                Ok(())
            })
            .unwrap();
        let fetched = state
            .state_store
            .with_state_db(|db| db.get_sync_job(&operation.job_id))
            .unwrap()
            .expect("job exists");
        assert_eq!(
            fetched.result,
            Some(serde_json::json!({"outcome": "committed"}))
        );
        let listed = state
            .state_store
            .with_state_db(|db| db.list_sync_jobs_by_state(Some(SyncJobState::Completed), 10))
            .unwrap();
        assert_eq!(listed.len(), 1);
        let by_operation = state
            .state_store
            .with_state_db(|db| {
                db.list_sync_jobs_by_operation_type_before(APPLY_OPERATION_TYPE, None, 10)
            })
            .unwrap();
        assert_eq!(by_operation.len(), 1);
        drop(state);
        store_owner.close().unwrap();
    }
    #[test]
    fn job_intrinsic_failures_carry_a_typed_refusal_and_others_do_not() {
        let target = "b".repeat(64);
        let error = decide_apply_recovery(Some(&"c".repeat(64)), None, &target).unwrap_err();
        assert_eq!(
            recovery_refusal_code(&error),
            Some("deployed_ref_unrelated")
        );
        assert_eq!(
            recovery_refusal_code(&surface_identity_mismatch("x").context("outer")),
            Some("surface_identity_mismatch"),
            "the code is found through added context"
        );
        assert_eq!(
            recovery_refusal_code(&anyhow!("database is locked")),
            None,
            "an infrastructure error is untyped"
        );
        let project = TempDir::new().unwrap();
        let project_path = project.path().canonicalize().unwrap();
        let directory = PinnedDirectory::open(&project_path).unwrap().unwrap();
        let expected = HashMap::new();
        let error = verify_live_target_identities(
            &directory,
            &expected,
            &[SyncIncludeEntry::directory(".ryeos/views")],
        )
        .unwrap_err();
        assert_eq!(
            recovery_refusal_code(&error),
            Some("surface_identity_mismatch")
        );
    }

    fn store_empty_snapshot(state: &AppState) -> String {
        let authority = state
            .state_store
            .with_state_db(|db| db.pinned_authority())
            .unwrap();
        let cas = authority.cas_store().unwrap();
        let tree = ProjectTree {
            files: std::collections::BTreeMap::new(),
        };
        let snapshot = ProjectSnapshot {
            project_tree_hash: cas.store_object(&tree.to_value()).unwrap(),
            effective_policy_hash: "0".repeat(64),
            parent_hashes: Vec::new(),
            message: None,
            created_at: lillux::time::iso8601_now(),
            source: "test".to_owned(),
            restored_from: None,
        };
        cas.store_object(&snapshot.to_value()).unwrap()
    }

    fn insert_planned_job(state: &AppState, operation: &Value, job_id: &str, roots: Vec<String>) {
        let job = ryeos_state::NewSyncJob {
            project_identity: None,
            job_id: job_id.to_owned(),
            operation_type: APPLY_OPERATION_TYPE.to_owned(),
            operation: operation.clone(),
            peer: None,
            roots,
            heads: Vec::new(),
            max_attempts: 3,
        };
        state
            .state_store
            .with_state_db(|db| {
                db.create_sync_job_with_initial_progress(
                    &job,
                    SyncJobState::Planned,
                    "planned",
                    None,
                )?;
                Ok(())
            })
            .unwrap();
    }

    fn with_recovery_registry(state: &mut AppState) {
        Arc::get_mut(&mut state.extensions)
            .expect("test state extension owner is unique")
            .insert(Arc::new(
                project_deploy::ProjectScheduleRecoveryOwners::default(),
            ));
    }

    fn job_row(state: &AppState, job_id: &str) -> SyncJobRecord {
        state
            .state_store
            .with_state_db(|db| db.get_sync_job(job_id))
            .unwrap()
            .expect("job exists")
    }

    /// A crash-cut apply whose journal is rewritten as the retired schema 1:
    /// the job is active and its transaction holds an unreadable journal.
    fn insert_schema_1_journal_job(
        state: &AppState,
        project: &Path,
        transaction_id: &str,
    ) -> (ApplyOperation, PathBuf) {
        let mut operation = test_operation(project, transaction_id);
        operation.target_snapshot_hash = "d".repeat(64);
        let directory = PinnedDirectory::open(project).unwrap().unwrap();
        let workspace = StagingDirectory::create(&directory, transaction_id).unwrap();
        let authority = state
            .state_store
            .with_state_db(|db| db.pinned_authority())
            .unwrap();
        let key = authority
            .require_recovery()
            .unwrap()
            .workspace_journal_auth_key()
            .unwrap();
        write_apply_journal(
            &workspace,
            &key,
            ApplyJournal {
                kind: APPLY_JOURNAL_KIND.to_owned(),
                schema: APPLY_JOURNAL_SCHEMA,
                operation: operation.clone(),
                surfaces: test_entries()
                    .iter()
                    .map(|surface| JournalSurface {
                        relative: surface.root.clone(),
                        shape: surface.shape.into(),
                        prior_content: None,
                        target_content: None,
                    })
                    .collect(),
                schedule_before_images: Vec::new(),
                auth_tag: String::new(),
            },
        )
        .unwrap();
        let transaction = workspace.transaction.path().to_path_buf();
        let journal_path = transaction.join("journal.json");
        let mut value: Value =
            serde_json::from_slice(&std::fs::read(&journal_path).unwrap()).unwrap();
        value["schema"] = Value::from(1);
        for surface in value["surfaces"].as_array_mut().unwrap() {
            surface.as_object_mut().unwrap().remove("shape");
        }
        std::fs::write(&journal_path, lillux::canonical_json(&value).unwrap()).unwrap();
        insert_planned_job(
            state,
            &serde_json::to_value(&operation).unwrap(),
            &operation.job_id,
            vec![operation.target_snapshot_hash.clone()],
        );
        (operation, transaction)
    }

    #[tokio::test]
    async fn a_schema_1_journal_job_is_quarantined_and_a_healthy_job_still_recovers() {
        let (_state_root, store_owner, mut state) = crate::test_support::build_test_state();
        with_recovery_registry(&mut state);
        let bad_project = TempDir::new().unwrap();
        let good_project = TempDir::new().unwrap();
        let (bad, transaction) = insert_schema_1_journal_job(
            &state,
            &bad_project.path().canonicalize().unwrap(),
            "00000000-0000-4000-8000-000000000001",
        );
        let journal_before = std::fs::read(transaction.join("journal.json")).unwrap();

        // A healthy interrupted apply that never published a journal: it
        // rolls back with nothing to restore.
        let snapshot = store_empty_snapshot(&state);
        let mut good = test_operation(
            &good_project.path().canonicalize().unwrap(),
            "00000000-0000-4000-8000-000000000002",
        );
        good.target_snapshot_hash = snapshot.clone();
        insert_planned_job(
            &state,
            &serde_json::to_value(&good).unwrap(),
            &good.job_id,
            vec![snapshot],
        );

        let recovered = recover_durable_project_snapshot_applies(&state)
            .await
            .expect("one bad job must not block the pass");
        assert_eq!(
            recovered, 1,
            "the healthy job was recovered in the same pass"
        );

        let bad_row = job_row(&state, &bad.job_id);
        assert_eq!(bad_row.state, SyncJobState::Failed);
        assert_eq!(bad_row.phase, "quarantined");
        assert_eq!(
            bad_row.result,
            Some(serde_json::json!({"outcome": "quarantined", "code": "journal_unreadable"}))
        );
        assert!(
            bad_row
                .last_error
                .as_deref()
                .is_some_and(|error| error.starts_with("journal_unreadable: ")
                    && error.contains("no schema 1 reader")),
            "{:?}",
            bad_row.last_error
        );
        let good_row = job_row(&state, &good.job_id);
        assert_eq!(good_row.state, SyncJobState::Failed);
        assert_eq!(good_row.phase, "recovered_rolled_back");

        // The quarantined job left the active set, so the pass terminated,
        // and its transaction is exactly as the crash left it.
        let active = state
            .state_store
            .with_state_db(|db| {
                db.list_active_sync_jobs_by_operation_type(APPLY_OPERATION_TYPE, 64)
            })
            .unwrap();
        assert!(active.is_empty(), "{active:?}");
        assert_eq!(
            std::fs::read(transaction.join("journal.json")).unwrap(),
            journal_before
        );
        let registry = project_deploy::recovery_owners(&state).unwrap();
        assert!(registry.job_ids().is_empty(), "no recovery owner is left");

        // The advisory report lists it while the directory exists and drops
        // it once the directory is gone.
        assert_eq!(refresh_apply_quarantine_report(&state).unwrap(), 1);
        let state_dir = state.config.runtime_root().state();
        let report = ryeos_app::sync_apply_quarantine_report::read_report(&state_dir)
            .unwrap()
            .expect("report written");
        assert_eq!(report.jobs.len(), 1);
        assert_eq!(report.jobs[0].job_id, bad.job_id);
        assert_eq!(report.jobs[0].code, "journal_unreadable");
        assert_eq!(
            report.jobs[0].transaction_path.as_deref(),
            transaction.to_str()
        );
        assert_eq!(
            report.jobs[0].project_path.as_deref(),
            Some(bad.project_path.as_str())
        );
        std::fs::remove_dir_all(&transaction).unwrap();
        assert_eq!(refresh_apply_quarantine_report(&state).unwrap(), 0);
        assert!(
            ryeos_app::sync_apply_quarantine_report::read_report(&state_dir)
                .unwrap()
                .is_none()
        );
        drop(state);
        store_owner.close().unwrap();
    }

    #[tokio::test]
    async fn an_undecodable_operation_is_quarantined_and_named_without_a_path() {
        let (_state_root, store_owner, mut state) = crate::test_support::build_test_state();
        with_recovery_registry(&mut state);
        let job_id = "project-snapshot-apply:00000000-0000-4000-8000-0000000000ff";
        insert_planned_job(
            &state,
            &serde_json::json!({"operation_type": APPLY_OPERATION_TYPE, "bogus": true}),
            job_id,
            Vec::new(),
        );
        let error = ensure_no_active_apply_job_for_project(&state, &"e".repeat(64))
            .expect_err("an active bad job refuses an apply-time scan");
        assert!(format!("{error:#}").contains(job_id), "{error:#}");

        assert_eq!(
            recover_durable_project_snapshot_applies(&state)
                .await
                .unwrap(),
            0
        );
        let row = job_row(&state, job_id);
        assert_eq!(row.state, SyncJobState::Failed);
        assert_eq!(row.phase, "quarantined");
        assert_eq!(
            row.result,
            Some(serde_json::json!({"outcome": "quarantined", "code": "invalid_operation"}))
        );
        ensure_no_active_apply_job_for_project(&state, &"e".repeat(64))
            .expect("the quarantined job no longer blocks an apply-time scan");
        assert_eq!(refresh_apply_quarantine_report(&state).unwrap(), 1);
        let report = ryeos_app::sync_apply_quarantine_report::read_report(
            &state.config.runtime_root().state(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(report.jobs[0].transaction_path, None);
        assert_eq!(report.jobs[0].project_path, None);
        drop(state);
        store_owner.close().unwrap();
    }

    #[tokio::test]
    async fn an_infrastructure_failure_is_not_quarantined_and_still_fails_the_pass() {
        let (_state_root, store_owner, mut state) = crate::test_support::build_test_state();
        with_recovery_registry(&mut state);
        let project = TempDir::new().unwrap();
        // The target snapshot is absent from the CAS: a storage failure, not
        // a property of the job record.
        let mut operation = test_operation(
            &project.path().canonicalize().unwrap(),
            "00000000-0000-4000-8000-000000000003",
        );
        operation.target_snapshot_hash = "f".repeat(64);
        insert_planned_job(
            &state,
            &serde_json::to_value(&operation).unwrap(),
            &operation.job_id,
            vec![operation.target_snapshot_hash.clone()],
        );
        let error = recover_durable_project_snapshot_applies(&state)
            .await
            .expect_err("an untyped failure still stops startup");
        assert_eq!(recovery_refusal_code(&error), None, "{error:#}");
        assert_eq!(
            job_row(&state, &operation.job_id).state,
            SyncJobState::Planned,
            "the job was not touched"
        );
        drop(state);
        store_owner.close().unwrap();
    }

    /// The apply reader refuses a project snapshot head of the superseded
    /// layout typed.
    #[test]
    fn apply_refuses_a_superseded_layout_head() {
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
        let error = expected_target_surface_identities_for_snapshot(&cas, &hash, &test_entries())
            .unwrap_err();
        assert!(
            error.chain().any(|cause| cause
                .downcast_ref::<ryeos_state::objects::ProjectSnapshotLayoutSuperseded>()
                .is_some()),
            "{error:#}"
        );
    }
}
