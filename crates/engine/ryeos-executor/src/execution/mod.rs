//! Execution lifecycle: checkout, execute, fold-back.
//!
//! Manages the CAS-backed execution flow:
//! 1. Checkout project from CAS to working directory
//! 2. After execution, diff working dir and fold back changes

mod admitted_callback_authority;
pub(crate) mod admitted_trust;
pub mod arch_check;
pub mod cache;
mod detached_workspace_input;
mod direct_output;
pub mod effective_program_projection;
pub(crate) mod execution_realization;
pub mod external_consumer_delivery;
pub(crate) mod external_content;
mod external_direct_inputs;
pub(crate) mod external_guest_inputs;
pub mod external_guest_runtime_product;
pub mod external_qualification_inputs;
pub(crate) mod external_qualification_local_materials;
pub(crate) mod external_qualification_local_worker;
pub(crate) mod external_qualification_relay;
pub mod external_qualification_start;
pub(crate) mod external_structured_session_relay;
#[cfg(feature = "test-support")]
pub mod fault_injection;
pub(crate) mod host_access_gate;
pub mod launch;
pub(crate) mod launch_claim;
pub mod launch_envelope;
pub mod launch_preparation;
pub mod launch_rebind;
pub mod launch_refusal;
pub(crate) mod launch_trust_gate;
pub mod lillux_bridge;
pub mod limits;
pub mod persistent_session;
pub(crate) mod prepared_content_identity;
pub(crate) mod prepared_launch_cache;
pub(crate) mod process_attachment;
pub(crate) mod product_build_subject;
pub mod project_source;
pub mod runner;
pub mod runtime_dispatch;
mod selected_invocation_root;
pub use selected_invocation_root::{
    SelectedInstallationRefusal, SelectedInvocationAttachment,
    SelectedInvocationCompositionBarrier, SelectedRootAdmissionFence,
    abandoned_selected_compositions,
};
pub mod snapshot_reach;
pub(crate) mod source_closure;
pub mod spawn_detached_child;
pub mod spawn_follow_child;
pub mod thread_meta;
pub mod workspace;
pub(crate) mod workspace_outputs;

/// Arm node-owned mechanics for fallback copies into private admitted-input
/// roots. The signed policy is loaded by the daemon composition root.
pub fn arm_private_materialization_copy_limit(limit: u64) -> anyhow::Result<()> {
    external_content::arm_private_materialization_copy_limit(limit)
}

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use anyhow::{Context as _, Result};
use ryeos_app::runtime_db::WorkspaceState;

use ryeos_state::objects::ProjectTree;

use self::cache::MaterializationCache;

/// Project capture/materialization is both filesystem- and CAS-heavy. Keep a
/// small daemon-wide admission window so independent async callbacks cannot
/// amplify one large project into unbounded concurrent copies.
const MAX_CONCURRENT_PROJECT_CAPTURE_WORK: usize = 2;
static PROJECT_CAPTURE_PERMITS: LazyLock<tokio::sync::Semaphore> =
    LazyLock::new(|| tokio::sync::Semaphore::new(MAX_CONCURRENT_PROJECT_CAPTURE_WORK));

pub async fn run_bounded_project_capture<T, E>(
    operation: impl FnOnce() -> std::result::Result<T, E> + Send + 'static,
) -> std::result::Result<T, E>
where
    T: Send + 'static,
    E: Send + 'static,
{
    run_bounded_project_capture_observed(operation, None).await
}

pub async fn run_bounded_project_capture_observed<T, E>(
    operation: impl FnOnce() -> std::result::Result<T, E> + Send + 'static,
    launch_timings: Option<ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> std::result::Result<T, E>
where
    T: Send + 'static,
    E: Send + 'static,
{
    let semaphore_timer = launch_timings.as_ref().map(|timings| {
        timings.nested(
            "project_context_resolution",
            "project_capture_semaphore_wait",
        )
    });
    let permit = PROJECT_CAPTURE_PERMITS
        .acquire()
        .await
        .expect("static project-capture semaphore is never closed");
    drop(semaphore_timer);
    let result = run_project_capture_off_thread(operation, launch_timings).await;
    drop(permit);
    result
}

/// Run lightweight live-project filesystem resolution off the async worker
/// without consuming one of the scarce CAS capture/materialization permits.
pub async fn run_unbounded_project_capture<T, E>(
    operation: impl FnOnce() -> std::result::Result<T, E> + Send + 'static,
) -> std::result::Result<T, E>
where
    T: Send + 'static,
    E: Send + 'static,
{
    run_unbounded_project_capture_observed(operation, None).await
}

pub async fn run_unbounded_project_capture_observed<T, E>(
    operation: impl FnOnce() -> std::result::Result<T, E> + Send + 'static,
    launch_timings: Option<ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> std::result::Result<T, E>
where
    T: Send + 'static,
    E: Send + 'static,
{
    run_project_capture_off_thread(operation, launch_timings).await
}

async fn run_project_capture_off_thread<T, E>(
    operation: impl FnOnce() -> std::result::Result<T, E> + Send + 'static,
    launch_timings: Option<ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> std::result::Result<T, E>
where
    T: Send + 'static,
    E: Send + 'static,
{
    let queue_timer = launch_timings.as_ref().map(|timings| {
        timings.nested(
            "project_context_resolution",
            "project_capture_blocking_queue_wait",
        )
    });
    let result = tokio::task::spawn_blocking(move || {
        drop(queue_timer);
        let _work_timer = launch_timings.as_ref().map(|timings| {
            timings.nested(
                "project_context_resolution",
                "project_capture_blocking_work",
            )
        });
        operation()
    });
    match result.await {
        Ok(result) => result,
        Err(join_error) if join_error.is_panic() => {
            std::panic::resume_unwind(join_error.into_panic())
        }
        Err(join_error) => {
            panic!("project capture blocking task was cancelled: {join_error}")
        }
    }
}

/// A descriptor-pinned CAS publication whose immutable objects are protected
/// by durable recovery roots until a daemon-authoritative consumer is visible.
/// The recovery lease remains live across asynchronous launch; each synchronous
/// mutation phase acquires the shared guard before its write permit and holds
/// both through durable staged-root publication.
pub(crate) type PendingCasPublication = ryeos_state::PendingCasPublication;

/// A source/output generation protected by one temporary publication lease.
/// The caller roots the complete pair before releasing the lease. Dropping an
/// uncommitted result does not constitute successful publication.
pub(crate) struct PendingProjectResult {
    pub(crate) generation: ryeos_state::objects::WorkspaceGenerationPair,
    pub(crate) publication: Option<PendingCasPublication>,
    pub(crate) quiesced: Option<QuiescedExecutionGroup>,
}

impl PendingProjectResult {
    pub(crate) fn snapshot_hash(&self) -> &str {
        &self.generation.snapshot_hash
    }

    pub(crate) fn generation(&self) -> &ryeos_state::objects::WorkspaceGenerationPair {
        &self.generation
    }

    pub(crate) fn publish(mut self) -> Result<()> {
        if let Some(publication) = self.publication.take() {
            publication.publish()?;
        }
        self.quiesced.take();
        Ok(())
    }

    pub(crate) fn into_unpublished_generation_and_quiesced(
        mut self,
    ) -> Result<(
        ryeos_state::objects::WorkspaceGenerationPair,
        Option<PendingCasPublication>,
        QuiescedExecutionGroup,
    )> {
        // The caller must publish while it still owns the quiesced process
        // group. Returning both move-only authorities together prevents a
        // failed publication from implicitly resuming the root while the
        // durable operation remains `quiesced`.
        let publication = self.publication.take();
        let quiesced = self
            .quiesced
            .take()
            .ok_or_else(|| anyhow::anyhow!("captured workspace input lost its quiesced group"))?;
        Ok((self.generation, publication, quiesced))
    }
}

/// A managed runtime's result generation captured while its terminal callback
/// is still a synchronous execution barrier. The inner staged publication is
/// intentionally opaque outside the executor: the daemon may read the exact
/// snapshot identity and may release its recovery roots only after that same
/// identity is present in authoritative terminal state.
pub struct PreparedManagedRuntimeProjectResult {
    pending: PendingProjectResult,
}

impl PreparedManagedRuntimeProjectResult {
    pub fn snapshot_hash(&self) -> &str {
        self.pending.snapshot_hash()
    }

    pub fn generation(&self) -> &ryeos_state::objects::WorkspaceGenerationPair {
        self.pending.generation()
    }

    pub fn publish(self) -> Result<()> {
        self.pending.publish()
    }
}

/// Internal one-traversal tree capture. It is never launch authority by itself;
/// only promotion to [`CapturedProjectGeneration`] may cross thread birth.
pub(crate) struct StagedProjectTree {
    pub hash: String,
    pub policy_hash: String,
    publication: PendingCasPublication,
}

/// Move-only immutable execution authority shared by admission, birth,
/// materialization, continuation and recovery.
pub struct CapturedProjectGeneration {
    pub(crate) snapshot_hash: String,
    pub(crate) stable_project_identity: ryeos_app::launch_metadata::StableProjectIdentity,
    publication: PendingCasPublication,
}

impl CapturedProjectGeneration {
    pub fn snapshot_hash(&self) -> &str {
        &self.snapshot_hash
    }

    pub fn publish(self) -> Result<()> {
        self.publication.publish()
    }
}

pub(crate) fn pinned_state_authority(
    state: &ryeos_app::state::AppState,
) -> Result<ryeos_state::PinnedStateAuthority> {
    state.state_store.pinned_state_authority()
}

/// Capture a live project tree as an immutable CAS snapshot for durable
/// runtime reconstruction. The caller decides whether snapshot pinning is
/// required; once requested, any ingest/store failure is fail-closed.
pub(crate) fn capture_live_project_snapshot(
    state: &ryeos_app::state::AppState,
    project_path: &Path,
    origin_site: &str,
    source: &str,
) -> Result<CapturedProjectGeneration> {
    let pending = capture_live_project_tree(state, project_path, source)?;
    capture_tree_project_snapshot(
        state,
        pending.hash,
        pending.policy_hash,
        ryeos_app::launch_metadata::StableProjectIdentity::from_path(project_path, origin_site)?,
        source,
        pending.publication,
    )
}

pub(crate) fn derive_pinned_child_authority(
    parent: &ryeos_state::objects::ExecutionProjectAuthority,
    snapshot_hash: String,
    realization: ryeos_state::objects::PinnedChildProjectRealization,
) -> Result<ryeos_state::objects::ExecutionProjectAuthority> {
    let (stable_identity, display_path, environment, capability_ceiling) = match parent {
        ryeos_state::objects::ExecutionProjectAuthority::LiveProject {
            authored_project_identity,
            canonical_root,
            environment,
            capability_ceiling,
            ..
        } => (
            authored_project_identity.clone(),
            Some(canonical_root.clone()),
            environment.clone(),
            capability_ceiling.clone(),
        ),
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            stable_project_identity,
            display_path,
            environment,
            capability_ceiling,
            ..
        } => (
            stable_project_identity.clone(),
            display_path.clone(),
            environment.clone(),
            capability_ceiling.clone(),
        ),
        ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. } => {
            anyhow::bail!("pin-at-spawn requires project-backed parent authority")
        }
    };
    ryeos_state::objects::ExecutionProjectAuthority::pinned(
        stable_identity,
        display_path,
        snapshot_hash,
        match realization {
            ryeos_state::objects::PinnedChildProjectRealization::ReadOnly => {
                ryeos_state::objects::PinnedProjectRealization::ReadOnly
            }
            ryeos_state::objects::PinnedChildProjectRealization::CowDiscard => {
                ryeos_state::objects::PinnedProjectRealization::Cow {
                    terminal_publication: ryeos_state::objects::PinnedTerminalPublication::Discard,
                }
            }
            ryeos_state::objects::PinnedChildProjectRealization::CowRetainResult => {
                ryeos_state::objects::PinnedProjectRealization::Cow {
                    terminal_publication:
                        ryeos_state::objects::PinnedTerminalPublication::RetainResult,
                }
            }
        },
        environment,
        capability_ceiling,
    )?
    .with_child_policy(ryeos_state::objects::ChildProjectAuthorityPolicy::Inherit)?
    // A child pinned from its parent's project carries the identity the
    // parent sealed at admission.
    .with_signer_project(parent.signer_project())
}

/// Capture a live project tree under a durable recovery root. The
/// shared guard is acquired from the same descriptor-pinned authority before
/// the first blob write and remains held until the staged root is durable.
pub(crate) fn capture_live_project_tree(
    state: &ryeos_app::state::AppState,
    project_path: &Path,
    source: &str,
) -> Result<StagedProjectTree> {
    if !project_path.is_dir() {
        anyhow::bail!(
            "cannot snapshot missing project directory {}",
            project_path.display()
        );
    }
    let authority = pinned_state_authority(state)?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| anyhow::anyhow!("cannot acquire CAS write permit: {error}"))?;
    let cas = authority.cas_store()?;
    let mut staged_roots = authority
        .require_recovery()?
        .begin_staged_cas_roots_admitted(&guard, source)?;
    let project_root = lillux::PinnedDirectory::open(project_path)?.ok_or_else(|| {
        anyhow::anyhow!(
            "cannot snapshot missing project directory {}",
            project_path.display()
        )
    })?;
    let policy = ryeos_state::project_sync::capture_snapshot_policy_from_pinned(
        &project_root,
        &state.ignore_matcher,
        ryeos_state::project_sync::ProjectSyncScope::FullProject,
    )?;
    let policy_hash = staged_roots.store_object_admitted(&guard, &cas, &policy.to_value())?;
    let tree =
        ryeos_project_capture::ingest_project_tree(&authority, &guard, &project_root, &policy)?;
    ryeos_state::project_sync::validate_captured_policy_source(&cas, &tree, &policy)?;
    let policy_after = ryeos_state::project_sync::capture_snapshot_policy_from_pinned(
        &project_root,
        &state.ignore_matcher,
        ryeos_state::project_sync::ProjectSyncScope::FullProject,
    )?;
    if policy_after != policy {
        anyhow::bail!("project snapshot policy changed during project capture");
    }
    project_root.ensure_path_binding()?;
    let hash = staged_roots.store_object_admitted(&guard, &cas, &tree.to_value())?;
    Ok(StagedProjectTree {
        hash,
        policy_hash,
        publication: PendingCasPublication::new(authority, staged_roots),
    })
}

/// Promote an already-staged project tree to a project snapshot under the
/// same pinned runtime/CAS/recovery authority and durable recovery lease.
pub(crate) fn capture_tree_project_snapshot(
    state: &ryeos_app::state::AppState,
    tree_hash: String,
    policy_hash: String,
    stable_project_identity: ryeos_app::launch_metadata::StableProjectIdentity,
    source: &str,
    mut publication: PendingCasPublication,
) -> Result<CapturedProjectGeneration> {
    let guard = publication.authority().acquire_shared_guard()?;
    publication.authority().ensure_guard(&guard)?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| anyhow::anyhow!("cannot acquire CAS write permit: {error}"))?;
    let cas = publication.authority().cas_store()?;
    ryeos_state::project_materialization::VerifiedProjectTreeClosure::load(
        &cas,
        &tree_hash,
        &policy_hash,
    )?;
    publication
        .staged_roots_mut()
        .protect_object_hash_admitted(&guard, &tree_hash)?;
    publication
        .staged_roots_mut()
        .protect_object_hash_admitted(&guard, &policy_hash)?;
    let hash = store_project_snapshot(
        publication.staged_roots_mut(),
        &guard,
        &cas,
        tree_hash.clone(),
        policy_hash.clone(),
        source,
    )?;
    Ok(CapturedProjectGeneration {
        snapshot_hash: hash,
        stable_project_identity,
        publication,
    })
}

fn store_project_snapshot(
    staged_roots: &mut ryeos_state::StagedCasRootLease,
    guard: &ryeos_state::CasMutationGuard,
    cas: &lillux::cas::CasStore,
    tree_hash: String,
    policy_hash: String,
    source: &str,
) -> Result<String> {
    let snapshot = ryeos_state::objects::ProjectSnapshot {
        project_tree_hash: tree_hash,
        effective_policy_hash: policy_hash,
        message: None,
        parent_hashes: Vec::new(),
        created_at: lillux::time::iso8601_now(),
        source: source.to_string(),
        restored_from: None,
    };
    staged_roots.store_object_admitted(guard, cas, &snapshot.to_value())
}

/// Select how an immutable snapshot becomes visible to one execution.
///
/// A shared cache and the canonical project supplied to an enforced CoW
/// backend remain read-only, so both may safely share verified content inodes.
/// Disabled isolation executes directly in its daemon-owned project, making
/// that tree writable; it must receive independent inodes materialized from
/// CAS instead of links into the immutable cache.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ProjectMaterialization<'a> {
    SharedReadOnly,
    EnforcedCowProject(&'a Path),
    PrivateWritableWorkspace {
        target_dir: &'a Path,
        budget: Option<&'a external_content::PrivateMaterializationBudget>,
    },
}

/// Materialize one immutable snapshot for the selected execution boundary.
/// Content inodes in shared/read-only trees are keyed by blob digest and
/// normalized mode. Writable private workspaces receive byte-identical but
/// inode-independent files so one execution can never mutate another
/// execution's snapshot authority.
pub(crate) fn checkout_project_snapshot(
    authority: &ryeos_state::PinnedStateAuthority,
    cas_mutation_guard: &ryeos_state::CasMutationGuard,
    snapshot_hash: &str,
    materialization: ProjectMaterialization<'_>,
    cache: &MaterializationCache,
) -> Result<(
    PathBuf,
    std::fs::File,
    ryeos_state::PinnedProjectMaterialization,
)> {
    authority.ensure_guard(cas_mutation_guard)?;
    let cas = authority.cas_store()?;
    let closure = ryeos_state::project_materialization::VerifiedProjectSnapshotClosure::load(
        &cas,
        snapshot_hash,
    )?;
    tracing::debug!(
        snapshot_hash,
        checkout_stage = "closure-loaded",
        "project checkout stage"
    );
    let project_files = closure.tree().files();

    let _build_lock = cache.generation_build_lock(snapshot_hash)?;
    tracing::debug!(
        snapshot_hash,
        checkout_stage = "build-lock-acquired",
        "project checkout stage"
    );
    if cache
        .verify_completion_marker_for_files(project_files, snapshot_hash)
        .is_err()
    {
        cache.discard_generation(snapshot_hash, &_build_lock)?;
        let cache_root = cache.pinned_root()?;
        let (staging_name, staging_root) =
            cache_root.create_unique_child(&format!("{snapshot_hash}.staging"), 0o700)?;
        let construction = (|| {
            for (relative, project_file) in project_files {
                let content = cache.ensure_content_file(&cas, project_file)?;
                let (parent, name) = pinned_output_parent(&staging_root, relative)?;
                content.link_to(&parent, &name)?;
            }
            cache.publish_tree(&cache_root, &staging_name, &staging_root, snapshot_hash)
        })();
        if construction.is_err() {
            // A durability-uncertain publication has already moved this
            // descriptor to the final generation name. Only clean it when
            // the original staging pathname still binds to the same inode.
            if staging_root.ensure_path_binding().is_ok() {
                let _ = staging_root.remove_contents_recursive().and_then(|()| {
                    cache_root
                        .remove_empty_child_if_same(&staging_name, &staging_root)
                        .map(|receipt| receipt.is_some())
                        .and_then(|removed| {
                            if removed {
                                Ok(())
                            } else {
                                anyhow::bail!("materialization staging remained non-empty")
                            }
                        })
                });
            }
        }
        construction?;
    }
    tracing::debug!(
        snapshot_hash,
        checkout_stage = "generation-available",
        "project checkout stage"
    );
    let realized_path = match materialization {
        ProjectMaterialization::SharedReadOnly => cache.cache_dir(snapshot_hash),
        ProjectMaterialization::EnforcedCowProject(target_dir) => {
            let target_root = lillux::secure_fs::PinnedDirectory::open_or_create(target_dir)?;
            for (relative, project_file) in project_files {
                let content = cache.ensure_content_file(&cas, project_file)?;
                let (parent, name) = pinned_output_parent(&target_root, relative)?;
                content.link_to(&parent, &name)?;
            }
            target_dir.to_path_buf()
        }
        ProjectMaterialization::PrivateWritableWorkspace { target_dir, budget } => {
            let target_root = lillux::secure_fs::PinnedDirectory::open_or_create(target_dir)?;
            let owned_budget;
            let budget = match budget {
                Some(budget) => budget,
                None => {
                    owned_budget = external_content::private_materialization_budget()?;
                    &owned_budget
                }
            };
            for (relative, project_file) in project_files {
                let content = cache.ensure_content_file(&cas, project_file)?;
                let (parent, name) = pinned_output_parent(&target_root, relative)?;
                budget.materialize_regular(
                    &parent,
                    &name,
                    content.descriptor(),
                    project_file.size,
                    project_file.normalized_mode,
                )?;
            }
            target_dir.to_path_buf()
        }
    };
    let materialization = match ryeos_state::PinnedProjectMaterialization::verify_from_closure(
        authority,
        cas_mutation_guard,
        &closure,
        &realized_path,
    ) {
        Ok(materialization) => materialization,
        Err(error) if matches!(materialization, ProjectMaterialization::SharedReadOnly) => {
            // A valid marker beside a mutated generation is not authority.
            // Rebuild once beneath the still-held construction lock, then
            // mint the proof from the rebuilt descriptor tree.
            cache.discard_generation(snapshot_hash, &_build_lock)?;
            let cache_root = cache.pinned_root()?;
            let (staging_name, staging_root) =
                cache_root.create_unique_child(&format!("{snapshot_hash}.staging"), 0o700)?;
            for (relative, project_file) in project_files {
                let content = cache.ensure_content_file(&cas, project_file)?;
                let (parent, name) = pinned_output_parent(&staging_root, relative)?;
                content.link_to(&parent, &name)?;
            }
            cache.publish_tree(&cache_root, &staging_name, &staging_root, snapshot_hash)?;
            ryeos_state::PinnedProjectMaterialization::verify_from_closure(
                authority,
                cas_mutation_guard,
                &closure,
                &realized_path,
            )
            .with_context(|| {
                format!(
                    "rebuilt materialization remained invalid after prior verification failure: {error:#}"
                )
            })?
        }
        Err(error) => return Err(error),
    };
    tracing::debug!(
        snapshot_hash,
        checkout_stage = "materialization-verified",
        "project checkout stage"
    );
    let lease = cache.generation_lease(snapshot_hash)?;
    tracing::debug!(
        snapshot_hash,
        checkout_stage = "lease-acquired",
        "project checkout stage"
    );
    drop(_build_lock);
    tracing::debug!(
        snapshot_hash,
        checkout_stage = "cache-prune",
        "project checkout stage"
    );
    cache.prune(128)?;
    tracing::debug!(
        snapshot_hash,
        checkout_stage = "cache-pruned",
        "project checkout stage"
    );
    Ok((realized_path, lease, materialization))
}

pub(super) fn pinned_output_parent(
    root: &lillux::secure_fs::PinnedDirectory,
    relative: &str,
) -> Result<(lillux::secure_fs::PinnedDirectory, OsString)> {
    let path = Path::new(relative);
    if path.is_absolute() {
        anyhow::bail!("materialization path must be relative: {relative}");
    }
    let mut components = path.components().peekable();
    let mut parent = root.try_clone()?;
    let mut filename = None;
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            anyhow::bail!("materialization path is not normalized: {relative}");
        };
        if components.peek().is_none() {
            filename = Some(name.to_os_string());
        } else {
            parent = parent.open_or_create_child(name, 0o700)?;
        }
    }
    let filename = filename.ok_or_else(|| anyhow::anyhow!("materialization path is empty"))?;
    if filename == OsStr::new(".") || filename == OsStr::new("..") {
        anyhow::bail!("materialization filename is not a normal component");
    }
    Ok((parent, filename))
}

// ── Fold-back ───────────────────────────────────────────────────────

fn admitted_operational_shadow_paths(
    state: &ryeos_app::state::AppState,
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
) -> Result<Vec<String>> {
    let request: ryeos_app::thread_lifecycle::SealedRootExecutionRequest =
        serde_json::from_value(capsule.sealed_invocation.clone())?;
    let resolution = request.admitted_effective_resolution()?;
    let mut paths = external_content::admitted_realization_mounts(resolution)?;
    if source_closure::capsule_source_placement(
        &capsule.execution_closure,
        state.isolation.is_enforced(),
    )? == source_closure::SourceMountPlacement::Project
        && let Some(source_mount) = source_closure::admitted_source_mount(state, resolution)?
    {
        paths.push(source_mount);
    }
    if let ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
        prepared_runtime_launch,
        ..
    } = &capsule.execution_closure
    {
        let prepared: launch_preparation::PreparedRuntimeLaunch =
            serde_json::from_value(prepared_runtime_launch.clone())?;
        for binding in prepared.evidence_attachments {
            binding.validate()?;
            paths.push(binding.destination_path);
        }
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

/// A mount placeholder the executor will not send to the isolation backend.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum MountPlaceholderRefusal {
    #[error("mount placeholder `{0}` was not derived from the admitted source closure")]
    NotDerived(String),
    #[error("mount placeholder `{0}` is not an admitted operational shadow path")]
    OutsideShadowPaths(String),
    #[error("mount placeholder `{0}` is not a canonical project-relative path")]
    NotCanonical(String),
    #[error(
        "borrowing launch declares mount placeholder `{0}` outside its workspace owner's derived set"
    )]
    OutsideWorkspaceOwner(String),
    #[error(
        "source mount `{path}` cannot be placed: `{ancestor}` is a file in the base project generation"
    )]
    AncestorIsFile { path: String, ancestor: String },
    #[error("source mount `{0}` is a file, not a directory, in the base project generation")]
    LeafNotDirectory(String),
}

/// The exact project-relative mount placeholders of one launch: the
/// destination of the signed source closure's mount when that closure is
/// placed in the project namespace AND that destination is absent from the
/// base project generation the copy-on-write lower was materialized from.
/// A destination present in that generation needs no placeholder and is not
/// declared. Request input, tool input, bundle data and the live project never
/// contribute. `base_snapshot` is that pinned generation; without one there is
/// no copy-on-write lower and nothing is declared. Launch calls this to
/// declare what it may create beneath the view, a borrowing launch is checked
/// against the owner's result, and the freeze calls it again, from the
/// admitted capsule, to declare the same set for filtering from the diff.
pub(crate) fn declared_mount_placeholders(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    placement: source_closure::SourceMountPlacement,
    base_snapshot: Option<&str>,
) -> Result<Vec<String>> {
    derive_mount_placeholders(
        placement,
        || source_closure::admitted_source_mount(state, resolution),
        || {
            base_snapshot
                .map(|snapshot| {
                    let authority = pinned_state_authority(state)?;
                    load_base_project_tree(&authority.cas_store()?, snapshot)
                })
                .transpose()
        },
    )
}

/// The project tree of one pinned base generation, read from CAS by its
/// snapshot hash; never from a materialized or live directory.
fn load_base_project_tree(cas: &lillux::CasStore, snapshot_hash: &str) -> Result<ProjectTree> {
    let snapshot =
        ryeos_state::project_materialization::load_project_snapshot_bounded(cas, snapshot_hash)?
            .ok_or_else(|| anyhow::anyhow!("base project snapshot {snapshot_hash} is absent"))?;
    ryeos_state::project_materialization::load_project_tree_bounded(
        cas,
        &snapshot.project_tree_hash,
    )?
    .ok_or_else(|| anyhow::anyhow!("base project tree of {snapshot_hash} is absent"))
}

/// The state-free core of [`declared_mount_placeholders`]. The source mount
/// is consulted only for project placement, and the base tree only when a
/// source mount exists.
fn derive_mount_placeholders(
    placement: source_closure::SourceMountPlacement,
    source_mount: impl FnOnce() -> Result<Option<String>>,
    base_tree: impl FnOnce() -> Result<Option<ProjectTree>>,
) -> Result<Vec<String>> {
    if placement != source_closure::SourceMountPlacement::Project {
        return Ok(Vec::new());
    }
    let Some(mount) = source_mount()? else {
        return Ok(Vec::new());
    };
    let Some(tree) = base_tree()? else {
        return Ok(Vec::new());
    };
    Ok(match base_presence(&tree, &mount)? {
        BasePresence::Present => Vec::new(),
        BasePresence::Absent => vec![mount],
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BasePresence {
    /// Some file lies beneath the destination: the directory is in the lower.
    Present,
    /// Neither the destination nor anything beneath it is in the lower.
    Absent,
}

/// Where one source-mount destination stands in the base tree. A base tree
/// holds files only, so a directory is present exactly when some file lies
/// beneath it. A file at the destination or at any ancestor refuses.
fn base_presence(
    tree: &ProjectTree,
    relative: &str,
) -> std::result::Result<BasePresence, MountPlaceholderRefusal> {
    for (end, _) in relative.match_indices('/') {
        let ancestor = &relative[..end];
        if tree.files.contains_key(ancestor) {
            return Err(MountPlaceholderRefusal::AncestorIsFile {
                path: relative.to_owned(),
                ancestor: ancestor.to_owned(),
            });
        }
    }
    if tree.files.contains_key(relative) {
        return Err(MountPlaceholderRefusal::LeafNotDirectory(
            relative.to_owned(),
        ));
    }
    let prefix = format!("{relative}/");
    Ok(
        if tree
            .files
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(path, _)| path.starts_with(&prefix))
        {
            BasePresence::Present
        } else {
            BasePresence::Absent
        },
    )
}

/// Refuse, before anything is sent, a placeholder this launch did not derive
/// or one that is not an admitted operational shadow path of its capsule.
/// `shadow_paths` is `None` only at launch binding, where the derivation
/// itself is the shadow-path source; the freeze always supplies the capsule's
/// shadow paths.
pub(crate) fn require_derived_mount_placeholders(
    sent: &[String],
    derived: &[String],
    shadow_paths: Option<&[String]>,
) -> std::result::Result<(), MountPlaceholderRefusal> {
    for path in sent {
        if ryeos_state::objects::validate_canonical_project_relative_path(path).is_err() {
            return Err(MountPlaceholderRefusal::NotCanonical(path.clone()));
        }
        if !derived.contains(path) {
            return Err(MountPlaceholderRefusal::NotDerived(path.clone()));
        }
        if shadow_paths.is_some_and(|shadow| !shadow.contains(path)) {
            return Err(MountPlaceholderRefusal::OutsideShadowPaths(path.clone()));
        }
    }
    Ok(())
}

/// Refuse a borrowing launch that declares any placeholder outside the
/// workspace owner's derived set. The owner's freeze filters only its own set,
/// so a borrower's extra placeholder would otherwise reach capture; the sets
/// are never merged.
pub(crate) fn require_placeholders_within_owner(
    borrower: &[String],
    owner: &[String],
) -> std::result::Result<(), MountPlaceholderRefusal> {
    match borrower.iter().find(|path| !owner.contains(path)) {
        Some(path) => Err(MountPlaceholderRefusal::OutsideWorkspaceOwner(path.clone())),
        None => Ok(()),
    }
}

/// The overlay placeholders one launch declares: exactly the mounts its
/// source binding marked, in canonical order.
pub(crate) fn declared_overlay_placeholders(
    mounts: &[ryeos_engine::isolation::IsolationReadOnlyMountAuthority],
) -> Vec<String> {
    let mut declared = mounts
        .iter()
        .filter_map(|mount| mount.overlay_placeholder().map(str::to_owned))
        .collect::<Vec<_>>();
    declared.sort();
    declared.dedup();
    declared
}

/// The mount placeholders a workspace freeze declares: re-derived from the
/// admitted capsule with the same function launch used, against the
/// workspace's base generation, and each checked to be one of the capsule's
/// operational shadow paths.
fn admitted_mount_placeholders(
    state: &ryeos_app::state::AppState,
    thread_id: &str,
    base_snapshot: &str,
) -> Result<Vec<String>> {
    let capsule = state
        .state_store
        .admitted_launch_capsule_with_coordinates(thread_id)?
        .ok_or_else(|| anyhow::anyhow!("workspace freeze lost its admitted capsule"))?
        .2;
    let request: ryeos_app::thread_lifecycle::SealedRootExecutionRequest =
        serde_json::from_value(capsule.sealed_invocation.clone())?;
    let resolution = request.admitted_effective_resolution()?;
    let placement = source_closure::capsule_source_placement(
        &capsule.execution_closure,
        state.isolation.is_enforced(),
    )?;
    let derived = declared_mount_placeholders(state, resolution, placement, Some(base_snapshot))?;
    let shadow_paths = admitted_operational_shadow_paths(state, &capsule)?;
    require_derived_mount_placeholders(&derived, &derived, Some(shadow_paths.as_slice()))?;
    Ok(derived)
}

/// Capture the authoritative post-execution tree under the exact immutable
/// policy that produced the base generation.
pub(crate) struct FoldBackOutputsParams<'a> {
    pub authority: &'a ryeos_state::PinnedStateAuthority,
    pub cas_mutation_guard: &'a ryeos_state::CasMutationGuard,
    pub isolation: &'a ryeos_engine::isolation::IsolationRuntime,
    /// The frozen workspace evidence from `freeze_workspace_for_foldback`,
    /// taken before the caller acquired its CAS mutation guard.
    pub lifecycle: ryeos_engine::isolation::PinnedWorkspaceLifecycleResult,
    pub working_dir: &'a Path,
    pub pre_tree_hash: &'a str,
    pub policy_hash: &'a str,
    pub workspace_record: &'a ryeos_app::runtime_db::WorkspaceRecord,
    pub operational_shadow_paths: &'a [String],
    pub output_partition: Option<&'a ryeos_state::objects::WorkspaceOutputPartition>,
    /// The admitted process cannot mutate the retained workspace in this mode;
    /// all project changes are daemon-mediated callbacks against that exact
    /// pinned root. Freeze still fences callbacks and validates the workspace
    /// lifetime, then capture reads the retained root rather than an unrelated
    /// process-overlay delta.
    pub daemon_mediated_source_capture: bool,
}

pub(crate) struct FoldBackCapture {
    pub tree_hash: Option<String>,
    pub outputs: Option<
        std::collections::BTreeMap<String, ryeos_state::objects::WorkspaceOutputCaptureState>,
    >,
    pub publication: PendingCasPublication,
}

struct WorkspaceOutputCaptureContext {
    partition: ryeos_state::objects::WorkspaceOutputPartition,
    producer_chain_root_id: String,
    producer_thread_id: String,
    admitted_launch_capsule_hash: String,
}

fn workspace_output_capture_context(
    state: &ryeos_app::state::AppState,
    thread_id: &str,
    record: &ryeos_app::runtime_db::WorkspaceRecord,
) -> Result<Option<WorkspaceOutputCaptureContext>> {
    Ok(admitted_workspace_capture_inputs(state, thread_id, record)?.1)
}

/// One verified capsule supplies both exclusion and output authority. No
/// mutable workspace scan or repeated full capsule verification under the
/// state-store mutex is needed to derive these immutable projections.
fn admitted_workspace_capture_inputs(
    state: &ryeos_app::state::AppState,
    thread_id: &str,
    record: &ryeos_app::runtime_db::WorkspaceRecord,
) -> Result<(Vec<String>, Option<WorkspaceOutputCaptureContext>)> {
    let (chain_root_id, capsule_hash, capsule) = state
        .state_store
        .admitted_launch_capsule_with_coordinates(thread_id)?
        .ok_or_else(|| anyhow::anyhow!("workspace capture lost its admitted capsule"))?;
    let paths = admitted_operational_shadow_paths(state, &capsule)?;
    let Some(outputs) = capsule.project_authority.workspace_outputs() else {
        if record.workspace_output_partition_identity.is_some()
            || record.base_output_capture_hash.is_some()
        {
            anyhow::bail!("ordinary workspace journal contains output authority");
        }
        return Ok((paths, None));
    };
    if record.workspace_output_partition_identity.as_deref()
        != Some(outputs.partition.partition_identity.as_str())
        || record.base_output_capture_hash != outputs.capture_hash
        || capsule.project_authority.operational_snapshot_projection()
            != Some(record.base_snapshot.as_str())
    {
        anyhow::bail!("workspace output journal contradicts the admitted source/output generation");
    }
    Ok((
        paths,
        Some(WorkspaceOutputCaptureContext {
            partition: outputs.partition.clone(),
            producer_chain_root_id: chain_root_id,
            producer_thread_id: thread_id.to_owned(),
            admitted_launch_capsule_hash: capsule_hash,
        }),
    ))
}

/// Store the output half only after the source snapshot is known, in the same
/// guarded publication lease. The caller must atomically root the pair in the
/// existing workspace/operation transaction before retiring that lease.
fn store_workspace_output_capture(
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    context: Option<&WorkspaceOutputCaptureContext>,
    outputs: Option<
        std::collections::BTreeMap<String, ryeos_state::objects::WorkspaceOutputCaptureState>,
    >,
    base_snapshot: &str,
    result_snapshot: &str,
    publication: &mut PendingCasPublication,
) -> Result<Option<String>> {
    let (context, outputs) = match (context, outputs) {
        (None, None) => return Ok(None),
        (Some(context), Some(outputs)) => (context, outputs),
        _ => anyhow::bail!("workspace capture produced an incomplete source/output pair"),
    };
    authority.ensure_guard(guard)?;
    let cas = authority.cas_store()?;
    let base =
        ryeos_state::project_materialization::load_project_snapshot_bounded(&cas, base_snapshot)?
            .ok_or_else(|| anyhow::anyhow!("workspace capture base snapshot is absent"))?;
    let result =
        ryeos_state::project_materialization::load_project_snapshot_bounded(&cas, result_snapshot)?
            .ok_or_else(|| anyhow::anyhow!("workspace capture result snapshot is absent"))?;
    let policy = ryeos_state::project_materialization::load_project_policy_bounded(
        &cas,
        &context.partition.project_snapshot_policy_hash,
    )?
    .ok_or_else(|| anyhow::anyhow!("workspace capture policy is absent"))?;
    context
        .partition
        .validate_source_output_pair(&base, &result, &policy)?;
    let capture = ryeos_state::objects::WorkspaceOutputCapture {
        schema: ryeos_state::objects::WORKSPACE_OUTPUT_CAPTURE_SCHEMA.to_owned(),
        kind: ryeos_state::objects::WORKSPACE_OUTPUT_CAPTURE_KIND.to_owned(),
        producer_chain_root_id: context.producer_chain_root_id.clone(),
        producer_thread_id: context.producer_thread_id.clone(),
        admitted_launch_capsule_hash: context.admitted_launch_capsule_hash.clone(),
        base_project_snapshot_hash: base_snapshot.to_owned(),
        result_project_snapshot_hash: result_snapshot.to_owned(),
        partition: context.partition.clone(),
        outputs,
    };
    Ok(Some(publication.staged_roots_mut().store_object_admitted(
        guard,
        &cas,
        &capture.to_value()?,
    )?))
}

fn verified_frozen_generation(
    authority: &ryeos_state::PinnedStateAuthority,
    record: &ryeos_app::runtime_db::WorkspaceRecord,
    context: Option<&WorkspaceOutputCaptureContext>,
) -> Result<Option<ryeos_state::objects::WorkspaceGenerationPair>> {
    let Some(snapshot_hash) = &record.frozen_snapshot_hash else {
        if record.frozen_output_capture_hash.is_some() {
            anyhow::bail!("workspace has output capture without its frozen source snapshot");
        }
        return Ok(None);
    };
    let generation = ryeos_state::objects::WorkspaceGenerationPair {
        snapshot_hash: snapshot_hash.clone(),
        output_capture_hash: record.frozen_output_capture_hash.clone(),
    };
    generation.validate()?;
    match (context, generation.output_capture_hash.as_deref()) {
        (None, None) => {}
        (Some(context), Some(hash)) => {
            let cas = authority.cas_store()?;
            let value = ryeos_state::object_closure::load_exact_cas_object_with_cas(
                &cas,
                hash,
                ryeos_state::objects::MAX_WORKSPACE_OUTPUT_CAPTURE_BYTES as u64,
            )?;
            let capture = ryeos_state::objects::WorkspaceOutputCapture::from_value(&value)?;
            if capture.partition != context.partition
                || capture.base_project_snapshot_hash != record.base_snapshot
                || capture.result_project_snapshot_hash != *snapshot_hash
                || capture.producer_chain_root_id != context.producer_chain_root_id
                || capture.producer_thread_id != context.producer_thread_id
                || capture.admitted_launch_capsule_hash != context.admitted_launch_capsule_hash
            {
                anyhow::bail!(
                    "frozen workspace capture contradicts its exact producer/generation authority"
                );
            }
        }
        _ => anyhow::bail!("frozen workspace source/output pair is incomplete"),
    }
    Ok(Some(generation))
}

/// Load the exact output half paired with the workspace's current source
/// generation. The previous producer capsule is intentionally not consulted:
/// this object is the retained, owning recovery edge after that capsule may
/// have been collected.
fn load_workspace_output_base_capture(
    authority: &ryeos_state::PinnedStateAuthority,
    record: &ryeos_app::runtime_db::WorkspaceRecord,
    partition: &ryeos_state::objects::WorkspaceOutputPartition,
    policy: &ryeos_state::objects::ProjectSnapshotPolicy,
) -> Result<Option<ryeos_state::objects::WorkspaceOutputCapture>> {
    if record.workspace_output_partition_identity.as_deref()
        != Some(partition.partition_identity.as_str())
    {
        anyhow::bail!("workspace output partition contradicts its durable journal");
    }
    let Some(capture_hash) = record.base_output_capture_hash.as_deref() else {
        return Ok(None);
    };
    let cas = authority.cas_store()?;
    let value = ryeos_state::object_closure::load_exact_cas_object_with_cas(
        &cas,
        capture_hash,
        ryeos_state::objects::MAX_WORKSPACE_OUTPUT_CAPTURE_BYTES as u64,
    )?;
    let capture = ryeos_state::objects::WorkspaceOutputCapture::from_value(&value)?;
    if capture.partition != *partition
        || capture.result_project_snapshot_hash != record.base_snapshot
    {
        anyhow::bail!(
            "workspace output base capture contradicts its source generation or partition"
        );
    }
    let result = ryeos_state::project_materialization::load_project_snapshot_bounded(
        &cas,
        &capture.result_project_snapshot_hash,
    )?
    .ok_or_else(|| anyhow::anyhow!("workspace output capture result snapshot is absent"))?;
    partition.validate_result_source_policy(&result, policy)?;
    Ok(Some(capture))
}

/// Freeze the workspace and capture its mutation evidence. The adapter
/// starts a process, which a thread retaining a CAS mutation guard or other
/// fork-sensitive descriptor authority cannot do, so every fold-back caller
/// runs this before acquiring its guard. The result is plain evidence plus
/// pinned workspace roots; nothing in it is staged CAS state.
pub(crate) fn freeze_workspace_for_foldback(
    state: &ryeos_app::state::AppState,
    thread_id: &str,
    workspace_id: &str,
    launch_owner: &str,
    base_snapshot_hash: &str,
    working_dir: &Path,
    workspace_record: &ryeos_app::runtime_db::WorkspaceRecord,
) -> Result<ryeos_engine::isolation::PinnedWorkspaceLifecycleResult> {
    let layout = workspace::WorkspaceLayout::from_root(working_dir.to_path_buf());
    let declared_placeholders =
        admitted_mount_placeholders(state, thread_id, &workspace_record.base_snapshot)?;
    let lifecycle = state
        .isolation
        .workspace_lifecycle_pinned(ryeos_engine::isolation::WorkspaceLifecycleInvocation {
            operation: ryeos_isolation_protocol::WorkspaceLifecycleOperation::FreezeAndDiff,
            workspace_id,
            launch_owner,
            base_snapshot: base_snapshot_hash,
            project_path: &layout.project,
            mount_identity: workspace_record.mount_identity.as_deref(),
            declared_placeholders: &declared_placeholders,
        })
        // Keep the typed engine error: a refused overlay placeholder is read
        // from it, by type, for the run's failure.
        .map_err(anyhow::Error::new)?;
    let pinned = lillux::canonical_json(&serde_json::to_value(
        &lifecycle.evidence.pinned_root_identities,
    )?)?;
    if workspace_record.workspace_id != workspace_id
        || workspace_record.base_snapshot != base_snapshot_hash
        || workspace_record.launch_owner.as_deref() != Some(launch_owner)
        || workspace_record.backend_id.as_deref() != Some(lifecycle.evidence.backend_id.as_str())
        || workspace_record.backend_version.as_deref()
            != Some(lifecycle.evidence.backend_version.as_str())
        || workspace_record.pinned_root_identities.as_deref() != Some(pinned.as_str())
        || workspace_record.mount_identity != lifecycle.evidence.mount_identity
    {
        anyhow::bail!("workspace freeze evidence does not match the durable creation journal");
    }
    Ok(lifecycle)
}

pub(crate) fn fold_back_outputs(params: FoldBackOutputsParams<'_>) -> Result<FoldBackCapture> {
    let FoldBackOutputsParams {
        authority,
        cas_mutation_guard,
        isolation,
        lifecycle,
        working_dir,
        pre_tree_hash,
        policy_hash,
        workspace_record,
        operational_shadow_paths,
        output_partition,
        daemon_mediated_source_capture,
    } = params;
    authority.ensure_guard(cas_mutation_guard)?;
    let cas = authority.cas_store()?;
    let mut staged_roots = authority
        .require_recovery()?
        .begin_staged_cas_roots_admitted(cas_mutation_guard, "workspace-foldback")?;

    let closure = ryeos_state::project_materialization::VerifiedProjectTreeClosure::load(
        &cas,
        pre_tree_hash,
        policy_hash,
    )?;
    let pre_tree = closure.tree();
    let policy = closure.policy();
    let base_output_capture = if let Some(partition) = output_partition {
        partition.validate()?;
        if partition.project_snapshot_policy_hash != policy_hash {
            anyhow::bail!("workspace output capture lost its admitted source policy");
        }
        for root in &partition.roots {
            for path in pre_tree.files.keys().chain(operational_shadow_paths.iter()) {
                let output = Path::new(&root.path);
                let input = Path::new(path);
                if input.starts_with(output) || output.starts_with(input) {
                    anyhow::bail!("workspace output capture overlaps source/input `{path}`");
                }
            }
        }
        load_workspace_output_base_capture(authority, workspace_record, partition, policy)?
    } else {
        if workspace_record
            .workspace_output_partition_identity
            .is_some()
            || workspace_record.base_output_capture_hash.is_some()
        {
            anyhow::bail!("ordinary fold-back retained workspace output authority");
        }
        None
    };

    let layout = workspace::WorkspaceLayout::from_root(working_dir.to_path_buf());
    let mut captured_outputs = None;
    let new_tree = if daemon_mediated_source_capture {
        if output_partition.is_some() {
            anyhow::bail!("daemon-mediated source capture cannot carry workspace-output authority");
        }
        if !lifecycle.evidence.mutations.is_empty() {
            anyhow::bail!(
                "daemon-mediated source capture observed unexpected process workspace mutations"
            );
        }
        let project = lillux::PinnedDirectory::open(&layout.project)?
            .ok_or_else(|| anyhow::anyhow!("daemon-private workspace project disappeared"))?;
        let mut captured = ryeos_project_capture::ingest_project_tree_with_operational_exclusions(
            authority,
            cas_mutation_guard,
            &project,
            policy,
            operational_shadow_paths,
        )?;
        ryeos_project_capture::restore_operational_shadow_files(
            &mut captured,
            pre_tree,
            operational_shadow_paths,
        )?;
        ryeos_state::project_sync::validate_stored_project_tree_paths(&captured, policy)?;
        (captured != *pre_tree).then_some(captured)
    } else if isolation.is_enforced() {
        let mutation_content = lifecycle.mutation_content.as_ref().ok_or_else(|| {
            anyhow::anyhow!("workspace adapter omitted its pinned mutation-content root")
        })?;
        let mut source_exclusions = operational_shadow_paths.to_vec();
        if let Some(partition) = output_partition {
            source_exclusions.extend(partition.roots.iter().map(|root| root.path.clone()));
            source_exclusions.sort();
            source_exclusions.dedup();
            captured_outputs = Some(workspace_outputs::apply_output_delta(
                authority,
                cas_mutation_guard,
                &mut staged_roots,
                mutation_content,
                partition,
                policy,
                base_output_capture.as_ref(),
                &lifecycle.evidence.mutations,
            )?);
        }
        workspace::apply_workspace_delta(
            authority,
            cas_mutation_guard,
            &mut staged_roots,
            mutation_content,
            pre_tree,
            policy,
            &lifecycle.evidence.mutations,
            &source_exclusions,
        )?
    } else {
        let project = lillux::PinnedDirectory::open(&layout.project)?
            .ok_or_else(|| anyhow::anyhow!("daemon-private workspace project disappeared"))?;
        let mut source_exclusions = operational_shadow_paths.to_vec();
        if let Some(partition) = output_partition {
            captured_outputs = Some(workspace_outputs::capture_native_workspace_outputs(
                authority,
                cas_mutation_guard,
                &mut staged_roots,
                &project,
                partition,
                policy,
                isolation,
            )?);
            source_exclusions.extend(partition.roots.iter().map(|root| root.path.clone()));
            source_exclusions.sort();
            source_exclusions.dedup();
        }
        let mut captured = ryeos_project_capture::ingest_project_tree_with_operational_exclusions(
            authority,
            cas_mutation_guard,
            &project,
            policy,
            &source_exclusions,
        )?;
        // Copy-bound inputs shadow project files just as read-only mounts do.
        // Omitting their process-visible bytes must preserve any original
        // project bytes underneath, rather than turning an input overlay into
        // an authored deletion during native fold-back.
        ryeos_project_capture::restore_operational_shadow_files(
            &mut captured,
            pre_tree,
            operational_shadow_paths,
        )?;
        ryeos_state::project_sync::validate_stored_project_tree_paths(&captured, policy)?;
        (captured != *pre_tree).then_some(captured)
    };
    let Some(new_tree) = new_tree else {
        return Ok(FoldBackCapture {
            tree_hash: None,
            outputs: captured_outputs,
            publication: PendingCasPublication::new(authority.try_clone()?, staged_roots),
        });
    };
    let new_hash =
        staged_roots.store_object_admitted(cas_mutation_guard, &cas, &new_tree.to_value())?;

    tracing::debug!(
        old_hash = pre_tree_hash,
        new_hash = %new_hash,
        "fold-back produced new project tree"
    );

    Ok(FoldBackCapture {
        tree_hash: Some(new_hash),
        outputs: captured_outputs,
        publication: PendingCasPublication::new(authority.try_clone()?, staged_roots),
    })
}

/// Publish one immutable result generation over a verified workspace delta.
pub(crate) fn store_foldback_snapshot(
    authority: &ryeos_state::PinnedStateAuthority,
    cas_mutation_guard: &ryeos_state::CasMutationGuard,
    new_tree_hash: &str,
    current_snapshot_hash: &str,
    publication: &mut PendingCasPublication,
) -> Result<String> {
    authority.ensure_guard(cas_mutation_guard)?;
    let cas = authority.cas_store()?;
    let current_snapshot = ryeos_state::project_materialization::load_project_snapshot_bounded(
        &cas,
        current_snapshot_hash,
    )?
    .ok_or_else(|| {
        anyhow::anyhow!(
            "current snapshot {} not found in CAS",
            current_snapshot_hash
        )
    })?;
    let snapshot = ryeos_state::objects::ProjectSnapshot {
        project_tree_hash: new_tree_hash.to_string(),
        effective_policy_hash: current_snapshot.effective_policy_hash,
        message: None,
        parent_hashes: vec![current_snapshot_hash.to_string()],
        created_at: lillux::time::iso8601_now(),
        source: "workspace_foldback".to_string(),
        restored_from: None,
    };
    publication.staged_roots_mut().store_object_admitted(
        cas_mutation_guard,
        &cas,
        &snapshot.to_value(),
    )
}

/// Seal the exact generation visible at a synchronous runtime callback
/// barrier. The runtime is blocked in the callback protocol while this runs;
/// it cannot resume until the daemon either rejects the intent or has durably
/// published the generation used for child/successor birth.
pub(crate) fn seal_callback_workspace_generation(
    state: &ryeos_app::state::AppState,
    thread_id: &str,
    effective_project: &Path,
    base_snapshot_hash: &str,
    _root_contact_fence: &ryeos_app::hosted_operation::HostedRootTerminalizationGuard,
) -> Result<PendingProjectResult> {
    // The caller acquired this exact placement's existing root gate BEFORE
    // taking a capture-work permit. Acquiring it here can deadlock all capture
    // slots while an earlier root operation waits for a slot to finish. A
    // held worker may already possess the view before attachment, so draining
    // that gate cannot be replaced by inspecting only attached process rows.
    // The caller does not commit it: Freezing is the durable contact fence;
    // a follow/continuation capture does not itself terminalize the root.
    let authority = pinned_state_authority(state)?;
    let read_guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    let workspace = workspace::WorkspaceLayout::from_project(effective_project)?;
    let workspace_id = workspace
        .root
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| anyhow::anyhow!("workspace id is not valid UTF-8"))?;
    let record = state
        .state_store
        .execution_workspace(workspace_id)?
        .ok_or_else(|| anyhow::anyhow!("workspace journal row is missing"))?;
    let launch_owner = record
        .launch_owner
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("workspace has no launch owner"))?;
    state
        .state_store
        .assert_launch_owner(thread_id, launch_owner)?;
    if record.base_snapshot != base_snapshot_hash {
        anyhow::bail!("callback workspace base snapshot contradicts its resume base");
    }
    // Freezing is one-way: a node that cannot quiesce every bound borrower
    // refuses here, while the workspace is still Active, rather than after
    // fencing it for a capture that can never run.
    require_workspace_quiescence_admitted(state, &record, "callback workspace freeze")?;
    let snapshot = ryeos_state::project_materialization::load_project_snapshot_bounded(
        &cas,
        base_snapshot_hash,
    )?
    .ok_or_else(|| anyhow::anyhow!("base project snapshot {base_snapshot_hash} is absent"))?;
    match record.state {
        WorkspaceState::Active => state.state_store.transition_execution_workspace_owned(
            workspace_id,
            thread_id,
            launch_owner,
            &[WorkspaceState::Active],
            WorkspaceState::Freezing,
            None,
        )?,
        WorkspaceState::Freezing => {}
        state => {
            anyhow::bail!("callback workspace {workspace_id} cannot freeze from state {state}")
        }
    }
    let quiesced = quiesce_bound_workspace(state, &record)?;
    let (operational_shadow_paths, output_context) =
        admitted_workspace_capture_inputs(state, thread_id, &record)?;
    if let Some(generation) =
        verified_frozen_generation(&authority, &record, output_context.as_ref())?
    {
        return Ok(PendingProjectResult {
            generation,
            publication: None,
            quiesced: Some(quiesced),
        });
    }
    // The freeze adapter starts a process, so the read guard ends first and
    // the publishing guard is taken only after the evidence is in hand.
    drop(read_guard);
    let lifecycle = freeze_workspace_for_foldback(
        state,
        thread_id,
        workspace_id,
        launch_owner,
        base_snapshot_hash,
        &workspace.root,
        &record,
    )?;
    let guard = authority.acquire_shared_guard()?;
    let permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| anyhow::anyhow!("acquire callback generation write permit: {error}"))?;
    let FoldBackCapture {
        tree_hash: next_tree,
        outputs,
        mut publication,
    } = fold_back_outputs(FoldBackOutputsParams {
        authority: &authority,
        cas_mutation_guard: &guard,
        isolation: &state.isolation,
        lifecycle,
        working_dir: &workspace.root,
        pre_tree_hash: &snapshot.project_tree_hash,
        policy_hash: &snapshot.effective_policy_hash,
        workspace_record: &record,
        operational_shadow_paths: &operational_shadow_paths,
        output_partition: output_context.as_ref().map(|context| &context.partition),
        daemon_mediated_source_capture: false,
    })?;
    let snapshot_hash = match next_tree {
        Some(tree_hash) => store_foldback_snapshot(
            &authority,
            &guard,
            &tree_hash,
            base_snapshot_hash,
            &mut publication,
        )?,
        None => base_snapshot_hash.to_string(),
    };
    let generation = ryeos_state::objects::WorkspaceGenerationPair {
        output_capture_hash: store_workspace_output_capture(
            &authority,
            &guard,
            output_context.as_ref(),
            outputs,
            base_snapshot_hash,
            &snapshot_hash,
            &mut publication,
        )?,
        snapshot_hash,
    };
    // StateStore owns the same write barrier for its runtime transaction; CAS
    // writes are complete and protected by the staged-root lease at this point.
    drop(permit);
    state
        .state_store
        .assert_launch_owner(thread_id, launch_owner)?;
    state.state_store.bind_frozen_execution_workspace(
        workspace_id,
        thread_id,
        launch_owner,
        &generation,
    )?;
    Ok(PendingProjectResult {
        generation,
        publication: Some(publication),
        quiesced: Some(quiesced),
    })
}

/// Capture the exact current COW generation for a workload-delegated
/// immutable child without entering the workspace's one-way candidate-freeze
/// lifecycle. `RuntimeActionIntent` owns the durable barrier and selected
/// input; `execution_workspace` remains only the materialization journal.
pub(crate) fn capture_runtime_workspace_input_generation(
    state: &ryeos_app::state::AppState,
    operation_id: &str,
    thread_id: &str,
    effective_project: &Path,
    base_snapshot_hash: &str,
) -> Result<PendingProjectResult> {
    // A node that cannot quiesce workspace borrowers refuses before the
    // operation is read or moved out of Reserved.
    require_workspace_quiescence_qualified(
        &state.isolation.inspection().process_scopes,
        &state.isolation.inspection().process_scope_capabilities,
        "workspace-input capture",
    )?;
    let intent = state
        .state_store
        .get_runtime_action_intent(operation_id)?
        .ok_or_else(|| anyhow::anyhow!("runtime workspace-operation intent is absent"))?;
    let operation = intent
        .workspace_operation
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("runtime action has no workspace-operation authority"))?;
    if operation.access != ryeos_engine::kind_registry::WorkspaceAccess::ImmutableCurrentGeneration
        || operation.phase != ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Reserved
        || intent.first_caller_thread_id != thread_id
    {
        anyhow::bail!("runtime workspace operation is not an unstarted immutable capture");
    }

    let workspace = workspace::WorkspaceLayout::from_project(effective_project)?;
    let workspace_id = workspace
        .root
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| anyhow::anyhow!("workspace id is not valid UTF-8"))?;
    if operation.workspace_id != workspace_id {
        anyhow::bail!("runtime workspace operation names a different execution workspace");
    }
    let record = state
        .state_store
        .execution_workspace(workspace_id)?
        .ok_or_else(|| anyhow::anyhow!("workspace journal row is missing"))?;
    let launch_owner = record
        .launch_owner
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("workspace has no launch owner"))?;
    if record.state != WorkspaceState::Active
        || record.thread_id.as_deref() != Some(thread_id)
        || record.base_snapshot != base_snapshot_hash
    {
        anyhow::bail!("runtime workspace capture contradicts its active workspace journal");
    }
    state
        .state_store
        .assert_launch_owner(thread_id, launch_owner)?;
    // Each current borrower's process scope is judged while the operation
    // is still Reserved, so a refusal never leaves it Quiescing.
    bound_workspace_targets(state, &record)
        .context("workspace-input capture refused before it started")?;
    state.state_store.transition_runtime_workspace_operation(
        operation_id,
        &[ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Reserved],
        ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Quiescing,
    )?;
    let quiesced = quiesce_bound_workspace(state, &record)?;

    let capture = (|| -> Result<(ryeos_state::objects::WorkspaceGenerationPair, PendingCasPublication)> {
        let authority = pinned_state_authority(state)?;
        // The freeze adapter starts a process, so it runs before this
        // thread takes the CAS mutation guard.
        let lifecycle = freeze_workspace_for_foldback(
            state,
            thread_id,
            workspace_id,
            launch_owner,
            base_snapshot_hash,
            &workspace.root,
            &record,
        )?;
        let guard = authority.acquire_shared_guard()?;
        let cas = authority.cas_store()?;
        let snapshot = ryeos_state::project_materialization::load_project_snapshot_bounded(
            &cas,
            base_snapshot_hash,
        )?
        .ok_or_else(|| anyhow::anyhow!("base project snapshot {base_snapshot_hash} is absent"))?;
        let permit = state
            .write_barrier
            .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
            .map_err(|error| anyhow::anyhow!("acquire workspace-input write permit: {error}"))?;
        let (operational_shadow_paths, output_context) =
            admitted_workspace_capture_inputs(state, thread_id, &record)?;
        let FoldBackCapture { tree_hash: next_tree, outputs, mut publication } = fold_back_outputs(FoldBackOutputsParams {
            authority: &authority,
            cas_mutation_guard: &guard,
            isolation: &state.isolation,
            lifecycle,
            working_dir: &workspace.root,
            pre_tree_hash: &snapshot.project_tree_hash,
            policy_hash: &snapshot.effective_policy_hash,
            workspace_record: &record,
            operational_shadow_paths: &operational_shadow_paths,
            output_partition: output_context.as_ref().map(|context| &context.partition),
            daemon_mediated_source_capture: false,
        })?;
        let snapshot_hash = match next_tree {
            Some(tree_hash) => store_foldback_snapshot(
                &authority,
                &guard,
                &tree_hash,
                base_snapshot_hash,
                &mut publication,
            )?,
            None => base_snapshot_hash.to_owned(),
        };
        let generation = ryeos_state::objects::WorkspaceGenerationPair {
            output_capture_hash: store_workspace_output_capture(
                &authority, &guard, output_context.as_ref(), outputs,
                base_snapshot_hash, &snapshot_hash, &mut publication,
            )?,
            snapshot_hash,
        };
        drop(permit);
        state
            .state_store
            .assert_launch_owner(thread_id, launch_owner)?;
        state
            .state_store
            .bind_runtime_workspace_input_generation(operation_id, &generation)?;
        Ok((generation, publication))
    })();

    match capture {
        Ok((generation, publication)) => Ok(PendingProjectResult {
            generation,
            publication: Some(publication),
            quiesced: Some(quiesced),
        }),
        Err(error) => match quiesced.resume_or_terminate() {
            Ok(()) => {
                state.state_store.transition_runtime_workspace_operation(
                    operation_id,
                    &[ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Quiescing],
                    ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Released,
                )?;
                Err(error)
            }
            Err(settle_error) => Err(error.context(format!(
                "workspace-input capture failed and exact borrower resume/termination was not proved: {settle_error:#}"
            ))),
        },
    }
}

/// Quiesce every exact view borrower while a workload-delegated child receives
/// exclusive access to its existing mutable CoW workspace.
///
/// The durable barrier and phase live on the existing `RuntimeActionIntent`;
/// `execution_workspace` remains only the materialization/candidate journal.
/// Do not add an exclusive-operation table or reuse the one-way `Freezing`
/// state for this transient operation.
pub(crate) fn quiesce_runtime_workspace_exclusive(
    state: &ryeos_app::state::AppState,
    operation_id: &str,
    thread_id: &str,
    effective_project: &Path,
    base_snapshot_hash: &str,
) -> Result<ExclusiveWorkspaceQuiescence> {
    let intent = state
        .state_store
        .get_runtime_action_intent(operation_id)?
        .ok_or_else(|| anyhow::anyhow!("runtime workspace-operation intent is absent"))?;
    let operation = intent
        .workspace_operation
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("runtime action has no workspace-operation authority"))?;
    if operation.access != ryeos_engine::kind_registry::WorkspaceAccess::SharedExclusive
        || operation.phase != ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Reserved
        || intent.first_caller_thread_id != thread_id
    {
        anyhow::bail!("runtime workspace operation is not an unstarted exclusive operation");
    }
    // Refuse while the operation is still unstarted: an exclusive operation
    // on a scope-configured node freezes every borrower's scope, and that
    // freeze must not be the barrier's first use.
    require_workspace_quiescence_qualified(
        &state.isolation.inspection().process_scopes,
        &state.isolation.inspection().process_scope_capabilities,
        "exclusive workspace operation",
    )?;

    let workspace = workspace::WorkspaceLayout::from_project(effective_project)?;
    let workspace_id = workspace
        .root
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| anyhow::anyhow!("workspace id is not valid UTF-8"))?;
    if operation.workspace_id != workspace_id {
        anyhow::bail!("runtime workspace operation names a different execution workspace");
    }
    let record = state
        .state_store
        .execution_workspace(workspace_id)?
        .ok_or_else(|| anyhow::anyhow!("workspace journal row is missing"))?;
    let launch_owner = record
        .launch_owner
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("workspace has no launch owner"))?;
    if record.state != WorkspaceState::Active
        || record.thread_id.as_deref() != Some(thread_id)
        || record.base_snapshot != base_snapshot_hash
    {
        anyhow::bail!("exclusive workspace operation contradicts its active workspace journal");
    }
    state
        .state_store
        .assert_launch_owner(thread_id, launch_owner)?;
    // Each current borrower's process scope is judged while the operation
    // is still unstarted, so an execution recovered with a scope on a node
    // whose policy no longer configures scopes refuses here rather than
    // after strict groups were stopped. Stopping re-resolves the borrowers
    // under the quiescing barrier and judges them again.
    bound_workspace_targets(state, &record)
        .context("exclusive workspace operation refused before it started")?;
    state.state_store.transition_runtime_workspace_operation(
        operation_id,
        &[ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Reserved],
        ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Quiescing,
    )?;
    let quiesced = quiesce_bound_workspace(state, &record)?;
    if let Err(error) = state.state_store.transition_runtime_workspace_operation(
        operation_id,
        &[ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Quiescing],
        ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Quiesced,
    ) {
        return match quiesced.resume_or_terminate() {
            Ok(()) => {
                state.state_store.transition_runtime_workspace_operation(
                    operation_id,
                    &[ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Quiescing],
                    ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Released,
                )?;
                Err(error.context("record exact exclusive workspace quiescence"))
            }
            Err(settle_error) => Err(error.context(format!(
                "exclusive quiescence could not be recorded and exact borrower resume/termination was not proved: {settle_error:#}"
            ))),
        };
    }
    Ok(ExclusiveWorkspaceQuiescence {
        group: Some(quiesced),
    })
}

/// Whether a runtime's own terminal callback advances HEAD to its frozen
/// result. Every terminal status does except a continuation segment, whose
/// successor carries the work on. A run stopped by its deadline advances HEAD
/// like any other stop: the daemon's own settlement of a stopped runtime
/// (`capture_stopped_managed_runtime_result`) advances it with no status guard,
/// so a deadline stop ends in the same HEAD state whichever side settles it.
fn callback_terminal_advances_head(
    reported_status: &ryeos_engine::contracts::ThreadTerminalStatus,
    authoritative_status: &str,
) -> bool {
    *reported_status != ryeos_engine::contracts::ThreadTerminalStatus::Continued
        && authoritative_status != ryeos_state::objects::ThreadStatus::Continued.as_str()
}

/// Seal the result generation required by a managed runtime's terminal
/// project authority. This runs before terminal state commits and while the
/// runtime is blocked in its authenticated callback, so no process in the
/// execution group can mutate the generation between capture and admission.
///
/// `Discard` owns a COW workspace but deliberately publishes no generation;
/// its workspace is destroyed after the runtime process has exited. Borrowed
/// children never settle the workspace owned by their parent.
pub async fn prepare_managed_runtime_terminal_project_result(
    state: &ryeos_app::state::AppState,
    capability: &ryeos_app::callback_token::CallbackCapability,
    reported_status: &ryeos_engine::contracts::ThreadTerminalStatus,
) -> Result<Option<PreparedManagedRuntimeProjectResult>> {
    let provenance = &capability.provenance;
    if provenance.is_borrowed_child() || !provenance.project_authority().requires_project_foldback()
    {
        return Ok(None);
    }
    let terminal_publication = provenance
        .project_authority()
        .terminal_publication()
        .ok_or_else(|| {
            anyhow::anyhow!("managed COW runtime has no terminal publication authority")
        })?
        .clone();
    if matches!(
        terminal_publication,
        ryeos_state::objects::PinnedTerminalPublication::Discard
    ) {
        return Ok(None);
    }

    let base_snapshot_hash = provenance
        .pinned_snapshot_hash()
        .ok_or_else(|| anyhow::anyhow!("managed COW runtime has no admitted base generation"))?
        .to_string();
    let effective_path = provenance.effective_path().to_path_buf();
    let thread_id = capability.thread_id.clone();
    let launch_owner = capability
        .launch_owner
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("managed runtime callback has no launch owner"))?
        .to_string();
    state
        .state_store
        .assert_launch_owner(&thread_id, &launch_owner)?;

    let capture_state = state.clone();
    let capture_thread_id = thread_id.clone();
    // Drain root-owned contacts before occupying a scarce capture slot. Move
    // the guard into the blocking closure so cancellation cannot release the
    // fence while filesystem capture is still running.
    let root_contact_fence = ryeos_app::hosted_operation::begin_hosted_root_terminalization_async(
        &state.state_store,
        &thread_id,
    )
    .await?;
    let pending = run_bounded_project_capture(move || {
        seal_callback_workspace_generation(
            &capture_state,
            &capture_thread_id,
            &effective_path,
            &base_snapshot_hash,
            &root_contact_fence,
        )
    })
    .await?;

    let authoritative_status = state
        .threads
        .get_thread(&thread_id)?
        .ok_or_else(|| anyhow::anyhow!("managed runtime thread disappeared during finalization"))?
        .status;
    if callback_terminal_advances_head(reported_status, &authoritative_status)
        && let ryeos_state::objects::PinnedTerminalPublication::AdvanceHead {
            head_ref,
            expected_hash,
        } = &terminal_publication
    {
        advance_head_to_frozen_runtime_result(
            state,
            &thread_id,
            &launch_owner,
            head_ref,
            expected_hash,
            pending.generation(),
        )?;
    }

    Ok(Some(PreparedManagedRuntimeProjectResult { pending }))
}

/// Seal a retained generation after the supervisor has proved the managed
/// runtime process dead but before fallback terminal state is written. This is
/// the crash/timeout counterpart to the synchronous callback barrier above;
/// it must never be used while an execution process remains attached.
pub(crate) fn prepare_stopped_managed_runtime_terminal_project_result(
    state: &ryeos_app::state::AppState,
    provenance: &ryeos_app::execution_provenance::ExecutionProvenance,
    thread_id: &str,
    launch_owner: &str,
) -> Result<Option<ryeos_state::objects::WorkspaceGenerationPair>> {
    let Some(terminal_publication) = stopped_runtime_capture_publication(provenance)? else {
        return Ok(None);
    };
    // The later terminal-state commit acquires its own guard. This temporary
    // disposition fence drains worker starts before any post-exit capture;
    // missing attachment metadata alone is not a no-contact proof.
    let root_contact_fence = ryeos_app::hosted_operation::begin_hosted_root_terminalization(
        &state.state_store,
        thread_id,
    )?;
    capture_stopped_managed_runtime_result(
        state,
        provenance,
        thread_id,
        launch_owner,
        terminal_publication,
        &root_contact_fence,
    )
}

/// Same capture for a caller that already holds the root terminalization
/// fence across its whole settlement. The fence is exclusive and not
/// reentrant (a second acquisition for the same root is refused), so such a
/// caller must pass its own guard here instead of calling
/// [`prepare_stopped_managed_runtime_terminal_project_result`], which would
/// try to reserve the root again and refuse.
pub(crate) fn prepare_stopped_managed_runtime_terminal_project_result_under_fence(
    state: &ryeos_app::state::AppState,
    provenance: &ryeos_app::execution_provenance::ExecutionProvenance,
    thread_id: &str,
    launch_owner: &str,
    root_contact_fence: &ryeos_app::hosted_operation::HostedRootTerminalizationGuard,
) -> Result<Option<ryeos_state::objects::WorkspaceGenerationPair>> {
    let Some(terminal_publication) = stopped_runtime_capture_publication(provenance)? else {
        return Ok(None);
    };
    capture_stopped_managed_runtime_result(
        state,
        provenance,
        thread_id,
        launch_owner,
        terminal_publication,
        root_contact_fence,
    )
}

/// The publication a stopped runtime's capture must honour, or `None` when
/// no capture applies (a borrowed child, no project foldback, or a discarded
/// result).
fn stopped_runtime_capture_publication(
    provenance: &ryeos_app::execution_provenance::ExecutionProvenance,
) -> Result<Option<&ryeos_state::objects::PinnedTerminalPublication>> {
    if provenance.is_borrowed_child() || !provenance.project_authority().requires_project_foldback()
    {
        return Ok(None);
    }
    let terminal_publication = provenance
        .project_authority()
        .terminal_publication()
        .ok_or_else(|| {
            anyhow::anyhow!("managed COW runtime has no terminal publication authority")
        })?;
    if matches!(
        terminal_publication,
        ryeos_state::objects::PinnedTerminalPublication::Discard
    ) {
        return Ok(None);
    }
    Ok(Some(terminal_publication))
}

fn capture_stopped_managed_runtime_result(
    state: &ryeos_app::state::AppState,
    provenance: &ryeos_app::execution_provenance::ExecutionProvenance,
    thread_id: &str,
    launch_owner: &str,
    terminal_publication: &ryeos_state::objects::PinnedTerminalPublication,
    _root_contact_fence: &ryeos_app::hosted_operation::HostedRootTerminalizationGuard,
) -> Result<Option<ryeos_state::objects::WorkspaceGenerationPair>> {
    state
        .state_store
        .assert_execution_process_detached_owned(thread_id, launch_owner)?;

    let external_generation =
        ryeos_app::external_placement::completed_external_candidate_generation(state, thread_id)?;

    let layout = workspace::WorkspaceLayout::from_project(provenance.effective_path())?;
    let workspace_id = layout
        .root
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("execution workspace id is not valid UTF-8"))?;
    let mut record = state
        .state_store
        .execution_workspace(workspace_id)?
        .ok_or_else(|| anyhow::anyhow!("execution workspace journal row is missing"))?;
    if record.thread_id.as_deref() != Some(thread_id)
        || record.launch_owner.as_deref() != Some(launch_owner)
    {
        anyhow::bail!("stopped managed workspace belongs to another execution owner");
    }
    match record.state {
        WorkspaceState::Ready | WorkspaceState::Active => {
            state.state_store.transition_execution_workspace_owned(
                workspace_id,
                thread_id,
                launch_owner,
                &[record.state],
                WorkspaceState::Freezing,
                None,
            )?;
            record = state
                .state_store
                .execution_workspace(workspace_id)?
                .ok_or_else(|| anyhow::anyhow!("execution workspace disappeared while freezing"))?;
        }
        WorkspaceState::Freezing => {}
        state => anyhow::bail!("stopped managed workspace cannot freeze from state {state}"),
    }
    let completed_external_result = external_generation.is_some();
    let generation = select_stopped_managed_runtime_result(external_generation, || {
        recover_interrupted_workspace_freeze(state, &record)
    })?;
    if completed_external_result {
        // The controller workspace remains B. Bind the independently verified
        // remote C to the existing workspace/result owner without inspecting
        // or relabelling local bytes as candidate output.
        state.state_store.bind_frozen_execution_workspace(
            workspace_id,
            thread_id,
            launch_owner,
            &generation,
        )?;
    }
    if let ryeos_state::objects::PinnedTerminalPublication::AdvanceHead {
        head_ref,
        expected_hash,
    } = terminal_publication
    {
        advance_head_to_frozen_runtime_result(
            state,
            thread_id,
            launch_owner,
            head_ref,
            expected_hash,
            &generation,
        )?;
    }
    Ok(Some(generation))
}

fn select_stopped_managed_runtime_result(
    external_generation: Option<ryeos_state::objects::WorkspaceGenerationPair>,
    capture_local_generation: impl FnOnce() -> Result<ryeos_state::objects::WorkspaceGenerationPair>,
) -> Result<ryeos_state::objects::WorkspaceGenerationPair> {
    external_generation.map_or_else(capture_local_generation, Ok)
}

/// An `AdvanceHead` publication refused before any HEAD write. The frozen
/// generation was already bound to the workspace journal (journal before
/// contact), so it stays retained as the execution's result; only the HEAD
/// did not move. A thread that hits this fails with
/// [`HEAD_ADVANCE_NOT_APPLIED`] and reports the retained generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadAdvanceNotApplied {
    pub refusal: ryeos_state::refs::ProjectHeadAdvanceRefusal,
    pub expected_head: String,
    pub retained: ryeos_state::objects::WorkspaceGenerationPair,
}

/// Outcome code of a thread whose requested HEAD advance was not applied.
pub const HEAD_ADVANCE_NOT_APPLIED: &str = "head_advance_not_applied";

impl HeadAdvanceNotApplied {
    /// The typed refusal anywhere in an error chain.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.downcast_ref::<Self>()
    }

    /// Durable error payload of the failed thread.
    pub fn error_payload(&self) -> serde_json::Value {
        let observed_head = match &self.refusal {
            ryeos_state::refs::ProjectHeadAdvanceRefusal::Conflict { observed, .. } => {
                observed.clone()
            }
            _ => None,
        };
        serde_json::json!({
            "code": HEAD_ADVANCE_NOT_APPLIED,
            "reason": self.refusal.reason(),
            "message": self.to_string(),
            "expected_head": self.expected_head,
            "observed_head": observed_head,
            "retained_snapshot_hash": self.retained.snapshot_hash,
            "retained_output_capture_hash": self.retained.output_capture_hash,
        })
    }
}

impl HeadAdvanceNotApplied {
    /// The terminal completion of a managed runtime whose fold-back HEAD
    /// advance was refused: `failed` with outcome
    /// [`HEAD_ADVANCE_NOT_APPLIED`] and the retained-generation payload,
    /// keeping the runtime's cost and its reported status as testimony. The
    /// runtime's own result is not committed; its publication did not happen.
    pub fn failed_completion(
        &self,
        reported: &ryeos_engine::contracts::ExecutionCompletion,
    ) -> ryeos_engine::contracts::ExecutionCompletion {
        let mut error = self.error_payload();
        error
            .as_object_mut()
            .expect("head-advance payload is an object")
            .insert(
                "reported_status".into(),
                serde_json::Value::String(reported.status.as_str().to_owned()),
            );
        ryeos_engine::contracts::ExecutionCompletion {
            launch_failure_diagnostic: None,
            status: ryeos_engine::contracts::ThreadTerminalStatus::Failed,
            outcome_code: Some(HEAD_ADVANCE_NOT_APPLIED.to_owned()),
            result: None,
            error: Some(error),
            artifacts: Vec::new(),
            final_cost: reported.final_cost.clone(),
            continuation_request: None,
            metadata: None,
        }
    }
}

/// Outcome code of a run interrupted after its HEAD advance applied but
/// before its own completion was confirmed.
pub const HEAD_ADVANCED_BEFORE_INTERRUPTION: &str = "head_advanced_before_interruption";

/// Outcome code and error payload of a run whose fold-back froze and bound a
/// generation and was then interrupted. Recovery never publishes:
/// - HEAD does not name the generation: [`HEAD_ADVANCE_NOT_APPLIED`] with
///   reason `interrupted`;
/// - HEAD already names it, so the advance applied before the interruption:
///   [`HEAD_ADVANCED_BEFORE_INTERRUPTION`], recording the publication although
///   the run's own completion was never confirmed.
pub fn interrupted_head_advance_outcome(
    expected_head: &str,
    observed_head: Option<&str>,
    retained: &ryeos_state::objects::WorkspaceGenerationPair,
) -> (&'static str, serde_json::Value) {
    if observed_head == Some(retained.snapshot_hash.as_str()) {
        return (
            HEAD_ADVANCED_BEFORE_INTERRUPTION,
            serde_json::json!({
                "code": HEAD_ADVANCED_BEFORE_INTERRUPTION,
                "message": format!(
                    "HEAD advanced from {expected_head} to the run's result generation {} \
                     before the run was interrupted; its own completion was never confirmed",
                    retained.snapshot_hash
                ),
                "advanced_from": expected_head,
                "head": retained.snapshot_hash,
                "snapshot_hash": retained.snapshot_hash,
                "output_capture_hash": retained.output_capture_hash,
            }),
        );
    }
    (
        HEAD_ADVANCE_NOT_APPLIED,
        serde_json::json!({
            "code": HEAD_ADVANCE_NOT_APPLIED,
            "reason": "interrupted",
            "message": format!(
                "the run was interrupted after freezing its result generation {} and before \
                 advancing HEAD; recovery never publishes, so the generation is retained",
                retained.snapshot_hash
            ),
            "expected_head": expected_head,
            "observed_head": observed_head,
            "retained_snapshot_hash": retained.snapshot_hash,
            "retained_output_capture_hash": retained.output_capture_hash,
        }),
    )
}

impl std::fmt::Display for HeadAdvanceNotApplied {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "HEAD advance not applied ({}); the result generation {} is retained",
            self.refusal, self.retained.snapshot_hash
        )
    }
}

impl std::error::Error for HeadAdvanceNotApplied {}

fn advance_head_to_frozen_runtime_result(
    state: &ryeos_app::state::AppState,
    thread_id: &str,
    launch_owner: &str,
    head_ref: &str,
    expected_hash: &str,
    generation: &ryeos_state::objects::WorkspaceGenerationPair,
) -> Result<()> {
    let head = ryeos_state::project_identity::ProjectHeadKey::parse_ref_path(head_ref)
        .context("managed runtime advance-head authority has a non-canonical ref")?;

    let authority = pinned_state_authority(state)?;
    let cas_guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&cas_guard)?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| anyhow::anyhow!("acquire result-generation write permit: {error}"))?;
    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    // The key moving the head is the thread's acting principal from its
    // authoritative record, never the launch-owner claim token.
    let acting_principal = state
        .state_store
        .get_thread(thread_id)?
        .and_then(|thread| thread.requested_by)
        .with_context(|| format!("thread {thread_id} has no acting principal to advance HEAD"))?;
    let advancer = ryeos_app::project_owner::head_advancer(state, &acting_principal, head.owner())?;
    state
        .state_store
        .advance_project_head_ref_owned(
            thread_id,
            launch_owner,
            &head,
            &generation.snapshot_hash,
            expected_hash,
            &advancer,
            &signer,
            &cas_guard,
        )
        .map_err(|error| {
            match error
                .downcast_ref::<ryeos_state::refs::ProjectHeadAdvanceRefusal>()
                .cloned()
            {
                Some(refusal) => HeadAdvanceNotApplied {
                    refusal,
                    expected_head: expected_hash.to_owned(),
                    retained: generation.clone(),
                }
                .into(),
                None => error,
            }
        })
}

/// Complete a write-ahead callback freeze whose runtime owner died after the
/// workspace entered `freezing` but before its snapshot binding committed.
/// The dead process makes the backend-owned mutation state stable; the exact
/// captured adapter replays FreezeAndDiff against the preserved journal
/// identity.
pub fn recover_interrupted_workspace_freeze(
    state: &ryeos_app::state::AppState,
    record: &ryeos_app::runtime_db::WorkspaceRecord,
) -> Result<ryeos_state::objects::WorkspaceGenerationPair> {
    recover_interrupted_workspace_freeze_inner(state, record, false)
}

/// Startup recovery for the same journal after the prior daemon's launch
/// claim has already been cleared. The StateStore retains a distinct,
/// dead-generation-only bind fence; ordinary live freeze completion continues
/// to require the active launch claim.
pub fn recover_abandoned_interrupted_workspace_freeze(
    state: &ryeos_app::state::AppState,
    record: &ryeos_app::runtime_db::WorkspaceRecord,
) -> Result<ryeos_state::objects::WorkspaceGenerationPair> {
    recover_interrupted_workspace_freeze_inner(state, record, true)
}

fn recovered_freeze_uses_daemon_mediated_source_capture(
    state: &ryeos_app::state::AppState,
    thread_id: &str,
) -> Result<bool> {
    let thread = state
        .state_store
        .get_thread(thread_id)?
        .ok_or_else(|| anyhow::anyhow!("freezing workspace thread disappeared"))?;
    let Some(capsule_hash) = thread.admitted_launch_capsule_hash.as_deref() else {
        return Ok(false);
    };
    let capsule = state
        .state_store
        .admitted_launch_capsule(thread_id)?
        .ok_or_else(|| anyhow::anyhow!("freezing workspace admitted capsule disappeared"))?;
    if capsule.content_hash()? != capsule_hash {
        anyhow::bail!("freezing workspace admitted capsule identity changed");
    }
    let sealed =
        ryeos_app::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
            &capsule,
        )?;
    let Some(authority) = sealed.candidate_evaluation_authority() else {
        return Ok(false);
    };
    if !matches!(
        &authority.purpose,
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. }
    ) {
        return Ok(false);
    }
    let operation_id =
        ryeos_app::thread_lifecycle::CandidateIntegrationProcessCompletionFact::operation_id(
            authority,
            thread_id,
            capsule_hash,
        )?;
    let lookup = ryeos_app::authoritative_root_fact::lookup(
        state,
        thread_id,
        ryeos_app::thread_lifecycle::CANDIDATE_INTEGRATION_PROCESS_COMPLETED_EVENT,
        &operation_id,
    )?;
    if lookup.count > 1 {
        anyhow::bail!("candidate integration completion fact is duplicated");
    }
    let Some(payload) = lookup.payload else {
        return if lookup.count == 0 {
            Ok(false)
        } else {
            Err(anyhow::anyhow!(
                "candidate integration completion fact payload is unavailable"
            ))
        };
    };
    let fact: ryeos_app::thread_lifecycle::CandidateIntegrationProcessCompletionFact =
        serde_json::from_value(payload)
            .context("decode candidate integration completion fact during workspace recovery")?;
    fact.validate_for(authority, thread_id, capsule_hash)?;
    Ok(true)
}

fn recover_interrupted_workspace_freeze_inner(
    state: &ryeos_app::state::AppState,
    record: &ryeos_app::runtime_db::WorkspaceRecord,
    abandoned_owner: bool,
) -> Result<ryeos_state::objects::WorkspaceGenerationPair> {
    if record.state != WorkspaceState::Freezing {
        anyhow::bail!("only a freezing workspace can recover a callback generation");
    }
    let thread_id = record
        .thread_id
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("freezing workspace has no thread owner"))?;
    let launch_owner = record
        .launch_owner
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("freezing workspace has no launch owner"))?;
    let daemon_mediated_source_capture =
        recovered_freeze_uses_daemon_mediated_source_capture(state, thread_id)?;
    assert_workspace_capture_processes_settled(state, record)?;
    let authority = pinned_state_authority(state)?;
    let (operational_shadow_paths, output_context) =
        admitted_workspace_capture_inputs(state, thread_id, record)?;
    {
        let read_guard = authority.acquire_shared_guard()?;
        let verified = verified_frozen_generation(&authority, record, output_context.as_ref())?;
        authority.ensure_guard(&read_guard)?;
        if let Some(generation) = verified {
            return Ok(generation);
        }
    }
    // The freeze adapter starts a process, so it runs with no guard held.
    let lifecycle = freeze_workspace_for_foldback(
        state,
        thread_id,
        &record.workspace_id,
        launch_owner,
        &record.base_snapshot,
        Path::new(&record.root_path),
        record,
    )?;
    let guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    let base = ryeos_state::project_materialization::load_project_snapshot_bounded(
        &cas,
        &record.base_snapshot,
    )?
    .ok_or_else(|| anyhow::anyhow!("freezing workspace base snapshot is absent"))?;
    let permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| anyhow::anyhow!("acquire recovery freeze write permit: {error}"))?;
    let FoldBackCapture {
        tree_hash: next_tree,
        outputs,
        mut publication,
    } = fold_back_outputs(FoldBackOutputsParams {
        authority: &authority,
        cas_mutation_guard: &guard,
        isolation: &state.isolation,
        lifecycle,
        working_dir: Path::new(&record.root_path),
        pre_tree_hash: &base.project_tree_hash,
        policy_hash: &base.effective_policy_hash,
        workspace_record: record,
        operational_shadow_paths: &operational_shadow_paths,
        output_partition: output_context.as_ref().map(|context| &context.partition),
        daemon_mediated_source_capture,
    })?;
    let snapshot_hash = match next_tree {
        Some(tree_hash) => store_foldback_snapshot(
            &authority,
            &guard,
            &tree_hash,
            &record.base_snapshot,
            &mut publication,
        )?,
        None => record.base_snapshot.clone(),
    };
    let generation = ryeos_state::objects::WorkspaceGenerationPair {
        output_capture_hash: store_workspace_output_capture(
            &authority,
            &guard,
            output_context.as_ref(),
            outputs,
            &record.base_snapshot,
            &snapshot_hash,
            &mut publication,
        )?,
        snapshot_hash,
    };
    drop(permit);
    if abandoned_owner {
        state
            .state_store
            .bind_abandoned_frozen_execution_workspace(
                &record.workspace_id,
                thread_id,
                launch_owner,
                &generation,
            )?;
    } else {
        state.state_store.bind_frozen_execution_workspace(
            &record.workspace_id,
            thread_id,
            launch_owner,
            &generation,
        )?;
    }
    publication.publish()?;
    Ok(generation)
}

/// Stop every current borrower under the caller's existing admission barrier.
/// RuntimeActionIntent fences transient input/exclusive operations; a callback
/// first enters Freezing. Neither barrier permits a new same-view admission.
/// The caller must also drain any already-started worker contact through the
/// existing root operation owner before a one-way callback/terminal freeze.
///
/// This is an invocation-local set of retained Lillux stop authorities, not a
/// new borrower registry. An indexed member with no attached exact process is
/// unfinished contact, never an ignorable idle thread. Any refusal drops and
/// resumes all groups already stopped during this acquisition.
fn quiesce_bound_workspace(
    state: &ryeos_app::state::AppState,
    record: &ryeos_app::runtime_db::WorkspaceRecord,
) -> Result<QuiescedExecutionGroup> {
    let qualified = &state.isolation.inspection().process_scope_capabilities;
    let targets = bound_workspace_targets(state, record)?;
    let mut quiesced = QuiescedExecutionGroup {
        authorities: Vec::new(),
    };
    let mut groups = std::collections::BTreeMap::new();
    for identity in &targets {
        quiesced.stop_once(identity, qualified, &mut groups)?;
    }
    Ok(quiesced)
}

/// Every live execution bound to the workspace, by exact identity, after
/// checking that this node can freeze each one's process scope. Nothing is
/// stopped here: a refusal leaves every group running.
fn bound_workspace_targets(
    state: &ryeos_app::state::AppState,
    record: &ryeos_app::runtime_db::WorkspaceRecord,
) -> Result<Vec<ryeos_app::process::ExecutionProcessIdentity>> {
    let view_identity = record
        .mount_identity
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("workspace capture has no created view identity"))?;
    let root = record
        .thread_id
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("workspace capture has no root owner"))?;
    let launch_owner = record
        .launch_owner
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("workspace capture has no exact launch owner"))?;
    // The existing pool/durable session owners also cover pre-attachment
    // starts and failed cleanup that cannot be inferred from the journal PID.
    // Resolve that readiness before stopping any process group.
    let worker_identity =
        ryeos_app::dedicated_session_service::workspace_worker_capture_identity(state, record)?;
    let workspace_identity: Option<ryeos_app::process::ExecutionProcessIdentity> = record
        .process_identity
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .context("decode workspace process owner")?;
    let qualified = &state.isolation.inspection().process_scope_capabilities;
    // Every bound execution's exact identity is resolved, and every process
    // scope among them checked against what this node can freeze, before any
    // group is stopped: a refusal after some groups stopped would leave them
    // stopped for an operation that never runs.
    let mut targets = vec![
        state
            .state_store
            .execution_process_identity_owned(root, launch_owner)?,
    ];
    let mut after = None;
    let mut root_seen = false;
    loop {
        let members = state.state_store.workspace_members_for_recovery_after(
            &record.workspace_id,
            after.as_deref(),
            ryeos_app::runtime_db::WORKSPACE_MEMBER_PAGE_SIZE,
        )?;
        if members.is_empty() {
            break;
        }
        for member in &members {
            if member.binding.view_identity != view_identity {
                anyhow::bail!("workspace capture retains an unresolved prior view incarnation");
            }
            let owner = lillux::canonical_json(&serde_json::to_value(
                &member.binding.borrower_launch_owner,
            )?)?;
            if member.thread_id == root {
                if owner != launch_owner {
                    anyhow::bail!("workspace capture root membership changed launch owner");
                }
                root_seen = true;
            }
            let identity = state
                .state_store
                .execution_process_identity_owned(&member.thread_id, &owner)
                .with_context(|| {
                    format!(
                        "workspace member {} has unresolved process contact",
                        member.thread_id
                    )
                })?;
            targets.push(identity);
        }
        after = members.last().map(|member| member.thread_id.clone());
    }
    if !root_seen {
        anyhow::bail!("live workspace capture has no exact root view membership");
    }
    // An exclusive worker has its own process owner, while the placement
    // thread's runtime identity names its controller. Stop both; stopping the
    // controller alone does not stabilize the shared upper tree.
    for identity in worker_identity.iter().chain(workspace_identity.iter()) {
        match ryeos_app::process::execution_liveness(identity) {
            ryeos_app::process::IdentityLiveness::DeadOrStale => {
                // A callback may freeze after an exclusive worker has been
                // retired. Its exact retained identity still requires whole
                // group absence; a dead leader alone does not stabilize it.
                ryeos_app::process::assert_reaped_process_group_absent(identity)?;
            }
            _ => targets.push(identity.clone()),
        }
    }
    require_bound_scopes_quiescence_qualified(&targets, qualified)?;
    Ok(targets)
}

/// Refuse when any bound execution runs in a process scope and this node
/// has not qualified scope quiescence. It is judged per identity, not from
/// the node's scope policy: an execution recovered with a scope still needs
/// its scope frozen on a node that no longer configures scopes.
fn require_bound_scopes_quiescence_qualified(
    identities: &[ryeos_app::process::ExecutionProcessIdentity],
    qualified: &std::collections::BTreeSet<lillux::ProcessScopeCapability>,
) -> Result<()> {
    // A PID-namespace-contained execution can be terminated and settled but
    // never frozen, whatever the node qualified for cgroup scopes.
    if let Some((scoped, refusal)) = identities.iter().find_map(|identity| {
        identity
            .process_scope
            .as_ref()
            .and_then(lillux::ProcessScopeRecovery::quiescence_refusal)
            .map(|refusal| (identity, refusal))
    }) {
        anyhow::bail!(
            "workspace quiescence refused before any process group was stopped: the execution \
             with process group leader {} cannot be quiesced: {refusal}",
            scoped.group_leader_pid
        );
    }
    match identities
        .iter()
        .find(|identity| identity.process_scope.is_some())
    {
        Some(scoped) => ryeos_app::process::require_scope_quiescence_qualified(qualified)
            .with_context(|| {
                format!(
                    "workspace quiescence refused before any process group was stopped: the \
                     execution with process group leader {} runs in a process scope",
                    scoped.group_leader_pid
                )
            }),
        None => Ok(()),
    }
}

/// The caller already owns the root contact fence. Empty membership is the
/// result of exact process/contact settlement, not an inference from a missing
/// PID. Retained workspace identity separately covers a dedicated worker.
pub(crate) fn assert_workspace_capture_processes_settled(
    state: &ryeos_app::state::AppState,
    record: &ryeos_app::runtime_db::WorkspaceRecord,
) -> Result<()> {
    let worker_identity =
        ryeos_app::dedicated_session_service::workspace_worker_capture_identity(state, record)?;
    if state
        .state_store
        .execution_workspace_has_members(&record.workspace_id)?
    {
        anyhow::bail!("terminal workspace capture retains unresolved view members");
    }
    let root = record
        .thread_id
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("terminal workspace capture has no root owner"))?;
    let thread = state
        .state_store
        .get_thread(root)?
        .ok_or_else(|| anyhow::anyhow!("terminal workspace capture root disappeared"))?;
    if let Some(identity) = thread.runtime.process_identity.as_ref() {
        ryeos_app::process::assert_reaped_process_group_absent_as(identity, "root runtime")?;
    } else if thread.runtime.pid.is_some() || thread.runtime.pgid.is_some() {
        anyhow::bail!("terminal workspace capture root has incomplete process identity");
    }
    if let Some(encoded) = record.process_identity.as_deref() {
        let identity = serde_json::from_str(encoded).context("decode workspace process owner")?;
        ryeos_app::process::assert_reaped_process_group_absent_as(&identity, "workspace owner")?;
    }
    if let Some(identity) = worker_identity.as_ref() {
        ryeos_app::process::assert_reaped_process_group_absent_as(identity, "dedicated worker")?;
    }
    Ok(())
}

/// One capture guard can cover multiple process groups borrowing the same
/// created view. The individual Lillux guards remain the signal/death owners.
pub(crate) struct QuiescedExecutionGroup {
    authorities: Vec<lillux::QuiescedProcesses>,
}

/// Local capture inventory only, never another durable process registry.
/// Whole scopes may contain several groups; deduplicating them by PGID would
/// either omit a scope or try to acquire its freeze barrier twice.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum WorkspaceCaptureOwner {
    Group(i64),
    Scope(String),
}

/// A group or scope may appear as both membership and workspace owner. Scope
/// identity is the complete Lillux token, not its original target/group PID.
fn register_workspace_capture_group(
    groups: &mut std::collections::BTreeMap<WorkspaceCaptureOwner, Option<(String, i64)>>,
    identity: &ryeos_app::process::ExecutionProcessIdentity,
) -> Result<bool> {
    ryeos_app::process::validate_execution_process_identity_shape(identity)?;
    if let Some(scope) = &identity.process_scope {
        let key =
            WorkspaceCaptureOwner::Scope(lillux::canonical_json(&serde_json::to_value(scope)?)?);
        return Ok(groups.insert(key, None).is_none());
    }
    let key = WorkspaceCaptureOwner::Group(identity.group_leader_pid);
    let incarnation = (&identity.boot_id, identity.group_leader_start_time_ticks);
    if let Some(Some((boot, birth))) = groups.get(&key) {
        if (boot, *birth) != incarnation {
            anyhow::bail!("workspace members name conflicting process-group incarnations");
        }
        return Ok(false);
    }
    groups.insert(
        key,
        Some((
            identity.boot_id.clone(),
            identity.group_leader_start_time_ticks,
        )),
    );
    Ok(true)
}

impl QuiescedExecutionGroup {
    fn stop_once(
        &mut self,
        identity: &ryeos_app::process::ExecutionProcessIdentity,
        qualified: &std::collections::BTreeSet<lillux::ProcessScopeCapability>,
        groups: &mut std::collections::BTreeMap<WorkspaceCaptureOwner, Option<(String, i64)>>,
    ) -> Result<()> {
        let first = register_workspace_capture_group(groups, identity)?;
        // Even another target in an already-stopped group must still match
        // its exact recorded incarnation. Never waive stale member evidence
        // merely because another member happens to share its numeric PGID.
        if ryeos_app::process::execution_liveness(identity)
            != ryeos_app::process::IdentityLiveness::Alive
        {
            anyhow::bail!("workspace member exact process liveness is not proved");
        }
        if first {
            self.authorities
                .push(ryeos_app::process::quiesce_exact_process_group(
                    identity,
                    qualified,
                    lillux::time::Duration::from_secs(2),
                )?);
        }
        Ok(())
    }

    pub(crate) fn resume_or_terminate(mut self) -> Result<()> {
        let mut failures = Vec::new();
        for authority in self.authorities.drain(..) {
            if let Err(error) = authority.resume_or_terminate(lillux::time::Duration::from_secs(5))
            {
                failures.push(error);
            }
        }
        if !failures.is_empty() {
            anyhow::bail!(
                "workspace group resume/termination failed: {}",
                failures.join("; ")
            );
        }
        Ok(())
    }

    pub(crate) fn terminate(mut self) -> Result<()> {
        let mut failures = Vec::new();
        for authority in self.authorities.drain(..) {
            if let Err(error) = authority.terminate(lillux::time::Duration::from_secs(5)) {
                failures.push(error);
            }
        }
        if !failures.is_empty() {
            anyhow::bail!(
                "workspace group termination failed: {}",
                failures.join("; ")
            );
        }
        Ok(())
    }
}

/// Whether this node can freeze the borrowers of a workspace operation that
/// quiesces them (`operation` names it in the refusal). A node without
/// configured process scopes stops strict process groups by signal and needs
/// no scope guarantee; a scope-configured node freezes each borrower's scope,
/// so it must have qualified quiescence.
fn require_workspace_quiescence_qualified(
    process_scopes: &ryeos_engine::isolation::IsolationProcessScopePolicy,
    qualified: &std::collections::BTreeSet<lillux::ProcessScopeCapability>,
    operation: &str,
) -> Result<()> {
    match process_scopes {
        ryeos_engine::isolation::IsolationProcessScopePolicy::Unconfigured {} => Ok(()),
        ryeos_engine::isolation::IsolationProcessScopePolicy::Required {
            control_timeout_ms: _,
        } => ryeos_app::process::require_scope_quiescence_qualified(qualified)
            .with_context(|| format!("{operation} refused before it started")),
    }
}

/// The node-level and per-borrower quiescence judgement, run before an
/// operation's first durable transition. Nothing is stopped here.
fn require_workspace_quiescence_admitted(
    state: &ryeos_app::state::AppState,
    record: &ryeos_app::runtime_db::WorkspaceRecord,
    operation: &str,
) -> Result<()> {
    require_workspace_quiescence_qualified(
        &state.isolation.inspection().process_scopes,
        &state.isolation.inspection().process_scope_capabilities,
        operation,
    )?;
    bound_workspace_targets(state, record)
        .with_context(|| format!("{operation} refused before it started"))?;
    Ok(())
}

/// Cancellation-safe ownership of exclusively quiesced workspace borrowers.
///
/// An ordinary capture guard resumes on drop. Exclusive workspace execution
/// cannot do that: if its async owner is cancelled while the durable intent
/// still names a running child, resuming would allow two writers. This wrapper
/// therefore proves termination with the retained pidfds unless the normal
/// settlement path explicitly resumes first.
pub(crate) struct ExclusiveWorkspaceQuiescence {
    group: Option<QuiescedExecutionGroup>,
}

impl ExclusiveWorkspaceQuiescence {
    pub(crate) fn resume_or_terminate(mut self) -> Result<()> {
        self.group
            .take()
            .ok_or_else(|| anyhow::anyhow!("exclusive workspace quiescence is absent"))?
            .resume_or_terminate()
    }
}

impl Drop for ExclusiveWorkspaceQuiescence {
    fn drop(&mut self) {
        let Some(group) = self.group.take() else {
            return;
        };
        if let Err(error) = group.terminate() {
            tracing::error!(
                %error,
                "failed to terminate exclusively quiesced workspace execution groups"
            );
        }
    }
}

impl Drop for QuiescedExecutionGroup {
    fn drop(&mut self) {
        for authority in self.authorities.drain(..) {
            if let Err(error) = authority.resume(lillux::time::Duration::from_secs(5)) {
                tracing::error!(%error, "failed to resume an exact quiesced execution group");
            }
        }
    }
}

/// Callback handoff resolves already-verified child requests through the
/// parent's immutable launch engine. Runtime data mutations are allowed, but
/// changing `.ryeos` definitions inside the same segment would make that engine
/// disagree with the frozen generation. Refuse that ambiguous handoff; the
/// author can start a new root from the newly committed generation instead.
pub(crate) fn ensure_control_tree_unchanged(
    state: &ryeos_app::state::AppState,
    before_snapshot_hash: &str,
    after_snapshot_hash: &str,
) -> Result<()> {
    if before_snapshot_hash == after_snapshot_hash {
        return Ok(());
    }
    let read = state.acquire_cas_read()?;
    let load_tree = |snapshot_hash: &str| -> Result<ProjectTree> {
        let snapshot = ryeos_state::project_materialization::load_project_snapshot_bounded(
            read.cas(),
            snapshot_hash,
        )?
        .ok_or_else(|| anyhow::anyhow!("project snapshot {snapshot_hash} is absent"))?;
        ryeos_state::project_materialization::load_project_tree_bounded(
            read.cas(),
            &snapshot.project_tree_hash,
        )?
        .ok_or_else(|| anyhow::anyhow!("project tree {} is absent", snapshot.project_tree_hash))
    };
    let before = load_tree(before_snapshot_hash)?;
    let after = load_tree(after_snapshot_hash)?;
    let before_control = before
        .files
        .iter()
        .filter(|(path, _)| *path == ".ryeos" || path.starts_with(".ryeos/"))
        .collect::<std::collections::BTreeMap<_, _>>();
    let after_control = after
        .files
        .iter()
        .filter(|(path, _)| *path == ".ryeos" || path.starts_with(".ryeos/"))
        .collect::<std::collections::BTreeMap<_, _>>();
    if before_control != after_control {
        anyhow::bail!(
            "follow handoff changed .ryeos control files after launch; start the new item from the committed generation"
        );
    }
    Ok(())
}

#[cfg(test)]
mod head_advance_on_terminal_tests {
    use super::callback_terminal_advances_head;
    use ryeos_engine::contracts::ThreadTerminalStatus as Reported;
    use ryeos_state::objects::ThreadStatus;

    /// The daemon's settlement of a stopped runtime advances HEAD for every
    /// status (it has no status guard), so the runtime's own callback must
    /// advance it for every status but a continuation. A deadline stop then
    /// ends in the same HEAD state whichever side settles it.
    #[test]
    fn a_deadline_stop_advances_head_like_every_other_terminal() {
        let running = ThreadStatus::Running.as_str();
        for reported in [
            Reported::Completed,
            Reported::Failed,
            Reported::Cancelled,
            Reported::Killed,
            Reported::TimedOut,
        ] {
            assert!(
                callback_terminal_advances_head(&reported, running),
                "{reported:?}"
            );
        }
        assert!(!callback_terminal_advances_head(
            &Reported::Continued,
            running
        ));
        assert!(!callback_terminal_advances_head(
            &Reported::TimedOut,
            ThreadStatus::Continued.as_str()
        ));
    }
}

#[cfg(test)]
pub(crate) mod pinned_child_authority_tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use ryeos_state::objects::{
        ChildProjectAuthorityPolicy, EnvironmentAuthority, ExecutionProjectAuthority,
        LiveFilesystemConfinement, LiveProjectAccess, PinnedChildProjectRealization, ProjectFile,
        ProjectSnapshot, ProjectSnapshotPolicy, ProjectTree,
    };

    #[test]
    fn verified_external_c_bypasses_local_b_capture_at_the_terminal_result_owner() {
        let root = tempfile::tempdir().unwrap();
        let controller_workspace = root.path().join("controller-workspace");
        std::fs::create_dir(&controller_workspace).unwrap();
        let base_file = controller_workspace.join("strategy.txt");
        std::fs::write(&base_file, b"base B\n").unwrap();
        let external = ryeos_state::objects::WorkspaceGenerationPair {
            snapshot_hash: "c".repeat(64),
            output_capture_hash: Some("d".repeat(64)),
        };

        let selected = select_stopped_managed_runtime_result(Some(external.clone()), || {
            std::fs::write(&base_file, b"incorrect local capture\n").unwrap();
            Ok(ryeos_state::objects::WorkspaceGenerationPair {
                snapshot_hash: "b".repeat(64),
                output_capture_hash: None,
            })
        })
        .unwrap();

        assert_eq!(selected, external);
        assert_eq!(std::fs::read(&base_file).unwrap(), b"base B\n");
    }

    #[test]
    fn workspace_capture_group_deduplication_requires_exact_group_birth() {
        let identity = ryeos_app::process::ExecutionProcessIdentity {
            schema_version: ryeos_app::process::PROCESS_IDENTITY_SCHEMA_VERSION,
            process_scope: None,
            boot_id: "fixture-boot".to_owned(),
            target_pid: 40,
            target_start_time_ticks: 200,
            group_leader_pid: 39,
            group_leader_start_time_ticks: 190,
            pid_namespace: lillux::current_pid_namespace().unwrap(),
            resource_selections: Vec::new(),
            resource_settlement_authority: None,
            resource_operations: Vec::new(),
            resource_allocation_limit: None,
            resource_occupancy_start: None,
            resource_occupancy_limit: None,
            resource_cleanup_allowance_ms: None,
        };
        let mut groups = BTreeMap::new();
        assert!(register_workspace_capture_group(&mut groups, &identity).unwrap());
        assert!(!register_workspace_capture_group(&mut groups, &identity).unwrap());
        let mut same_group_target = identity.clone();
        same_group_target.target_pid = 41;
        same_group_target.target_start_time_ticks = 201;
        assert!(!register_workspace_capture_group(&mut groups, &same_group_target).unwrap());

        let mut reused_group = identity.clone();
        reused_group.group_leader_start_time_ticks += 1;
        assert!(register_workspace_capture_group(&mut groups, &reused_group).is_err());
        let mut other_boot = identity.clone();
        other_boot.boot_id = "another-boot".to_owned();
        assert!(register_workspace_capture_group(&mut groups, &other_boot).is_err());
        assert_eq!(groups.len(), 1);

        let mut separate_group = identity;
        separate_group.group_leader_pid = 49;
        assert!(register_workspace_capture_group(&mut groups, &separate_group).unwrap());
        assert_eq!(groups.len(), 2);
    }

    fn bound_identity(
        process_scope: Option<lillux::ProcessScopeRecovery>,
        leader: i64,
    ) -> ryeos_app::process::ExecutionProcessIdentity {
        ryeos_app::process::ExecutionProcessIdentity {
            schema_version: ryeos_app::process::PROCESS_IDENTITY_SCHEMA_VERSION,
            process_scope,
            boot_id: "00000000-0000-4000-8000-000000000000".to_owned(),
            target_pid: leader + 1,
            target_start_time_ticks: 200,
            group_leader_pid: leader,
            group_leader_start_time_ticks: 190,
            pid_namespace: lillux::current_pid_namespace().unwrap(),
            resource_selections: Vec::new(),
            resource_settlement_authority: None,
            resource_operations: Vec::new(),
            resource_allocation_limit: None,
            resource_occupancy_start: None,
            resource_occupancy_limit: None,
            resource_cleanup_allowance_ms: None,
        }
    }

    #[test]
    fn a_recovered_scope_on_an_unconfigured_node_refuses_before_any_stop() {
        let scope: lillux::ProcessScopeRecovery = serde_json::from_value(serde_json::json!({
            "version": 5, "control_timeout": {"secs": 1, "nanos": 0}, "configuration": {"version": 3, "backend": {
                "implementation": "linux_cgroup_v2", "parent": "/fixture/delegation"
            }},
            "backend": {"implementation": "linux_cgroup_v2", "boot_id": "00000000-0000-4000-8000-000000000000",
                "parent": {"filesystem": {"device": 1}, "inode": 2},
                "directory": {"filesystem": {"device": 1}, "inode": 3}, "name": "fixture-scope"}
        }))
        .unwrap();
        // An unconfigured node qualifies no scope capability. Its node-level
        // pre-check admits, yet a strict group listed before the recovered
        // scoped borrower must not be stopped and then abandoned: the whole
        // set is judged first.
        let unconfigured = std::collections::BTreeSet::new();
        require_workspace_quiescence_qualified(
            &ryeos_engine::isolation::IsolationProcessScopePolicy::Unconfigured {},
            &unconfigured,
            "exclusive workspace operation",
        )
        .unwrap();
        let targets = [bound_identity(None, 39), bound_identity(Some(scope), 49)];
        let message = format!(
            "{:#}",
            require_bound_scopes_quiescence_qualified(&targets, &unconfigured).unwrap_err()
        );
        assert!(
            message.contains("before any process group was stopped"),
            "{message}"
        );
        assert!(message.contains("process group leader 49"), "{message}");
        assert!(
            message.contains("this node did not qualify scope quiescence"),
            "{message}"
        );
        // Strict groups alone need no scope guarantee.
        require_bound_scopes_quiescence_qualified(&targets[..1], &unconfigured).unwrap();
        let qualified: std::collections::BTreeSet<_> =
            [lillux::ProcessScopeCapability::Quiescence].into();
        require_bound_scopes_quiescence_qualified(&targets, &qualified).unwrap();
    }

    #[test]
    fn pid_namespace_contained_borrower_is_refused_workspace_quiescence_by_name() {
        let boot = "00000000-0000-4000-8000-000000000000";
        let scope: lillux::ProcessScopeRecovery = serde_json::from_value(serde_json::json!({
            "version": 5, "control_timeout": {"secs": 1, "nanos": 0},
            "configuration": {"version": 3, "backend": {"implementation": "pid_namespace_init"}},
            "backend": {"implementation": "pid_namespace_init", "boot_id": boot,
                "init_pid": 40, "init_start_time_ticks": 200,
                "namespace": {"device": 1, "inode": 2}}
        }))
        .unwrap();
        let targets = [bound_identity(None, 39), bound_identity(Some(scope), 49)];
        // Even a node that qualified scope quiescence cannot freeze this
        // execution: containment by namespace init is not a writer barrier.
        let qualified: std::collections::BTreeSet<_> =
            [lillux::ProcessScopeCapability::Quiescence].into();
        let message = format!(
            "{:#}",
            require_bound_scopes_quiescence_qualified(&targets, &qualified).unwrap_err()
        );
        assert!(
            message.contains("before any process group was stopped"),
            "{message}"
        );
        assert!(message.contains("cannot quiesce"), "{message}");
        assert!(message.contains("process group leader 49"), "{message}");
        // Strict groups alone are unaffected.
        require_bound_scopes_quiescence_qualified(&targets[..1], &qualified).unwrap();
    }

    #[test]
    fn unqualified_scope_quiescence_is_refused_before_any_freeze() {
        let boot = "00000000-0000-4000-8000-000000000000";
        let scope: lillux::ProcessScopeRecovery = serde_json::from_value(serde_json::json!({
            "version": 5, "control_timeout": {"secs": 1, "nanos": 0}, "configuration": {"version": 3, "backend": {
                "implementation": "linux_cgroup_v2", "parent": "/fixture/delegation"
            }},
            "backend": {"implementation": "linux_cgroup_v2", "boot_id": boot,
                "parent": {"filesystem": {"device": 1}, "inode": 2},
                "directory": {"filesystem": {"device": 1}, "inode": 3}, "name": "fixture-scope"}
        }))
        .unwrap();
        let identity = ryeos_app::process::ExecutionProcessIdentity {
            schema_version: ryeos_app::process::PROCESS_IDENTITY_SCHEMA_VERSION,
            process_scope: Some(scope),
            boot_id: boot.to_owned(),
            target_pid: 40,
            target_start_time_ticks: 200,
            group_leader_pid: 39,
            group_leader_start_time_ticks: 190,
            pid_namespace: lillux::current_pid_namespace().unwrap(),
            resource_selections: Vec::new(),
            resource_settlement_authority: None,
            resource_operations: Vec::new(),
            resource_allocation_limit: None,
            resource_occupancy_start: None,
            resource_occupancy_limit: None,
            resource_cleanup_allowance_ms: None,
        };
        // Termination and recovery qualified, the freezer not: the fixture
        // scope names no real cgroup, so reaching the freezer would fail
        // differently from this refusal.
        let without_quiescence: std::collections::BTreeSet<_> = [
            lillux::ProcessScopeCapability::Termination,
            lillux::ProcessScopeCapability::Recovery,
        ]
        .into();
        let error = ryeos_app::process::quiesce_exact_process_group(
            &identity,
            &without_quiescence,
            lillux::time::Duration::from_secs(1),
        )
        .err()
        .expect("unqualified scope quiescence must refuse");
        assert!(
            error
                .to_string()
                .contains("this node did not qualify scope quiescence"),
            "{error:#}"
        );

        let required = ryeos_engine::isolation::IsolationProcessScopePolicy::Required {
            control_timeout_ms: 1000,
        };
        let error = require_workspace_quiescence_qualified(
            &required,
            &without_quiescence,
            "exclusive workspace operation",
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("refused before it started"), "{message}");
        assert!(
            message.contains("this node did not qualify scope quiescence"),
            "{message}"
        );
        let mut with_quiescence = without_quiescence.clone();
        with_quiescence.insert(lillux::ProcessScopeCapability::Quiescence);
        require_workspace_quiescence_qualified(
            &required,
            &with_quiescence,
            "exclusive workspace operation",
        )
        .unwrap();
        // Strict process groups are stopped by signal, not frozen.
        require_workspace_quiescence_qualified(
            &ryeos_engine::isolation::IsolationProcessScopePolicy::Unconfigured {},
            &std::collections::BTreeSet::new(),
            "exclusive workspace operation",
        )
        .unwrap();
    }

    /// A scope-configured node whose freezer is unqualified: termination
    /// and recovery are proved, quiescence is not.
    #[cfg(target_os = "linux")]
    fn unqualified_scope_quiescence_isolation(
        app_root: &Path,
    ) -> Arc<ryeos_engine::isolation::IsolationRuntime> {
        let mut policy = ryeos_engine::isolation::IsolationPolicy::disabled_for_authoring();
        policy.process_scopes = ryeos_engine::isolation::IsolationProcessScopePolicy::Required {
            control_timeout_ms: 1_000,
        };
        policy.requires_capabilities = vec!["recovery:scope".into(), "termination:scope".into()];
        let runtime =
            ryeos_engine::isolation::IsolationRuntime::resolve_compiled_policy_for_definition_validation(
                app_root,
                policy,
                app_root.join("isolation-policy.json"),
                "0".repeat(64),
                None,
            )
            .unwrap();
        assert!(
            !runtime
                .inspection()
                .process_scope_capabilities
                .contains(&lillux::ProcessScopeCapability::Quiescence)
        );
        Arc::new(runtime)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unqualified_callback_freeze_refuses_while_the_workspace_is_still_active() {
        let (temp, _store_owner, mut state) =
            crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture(
            );
        state.isolation = unqualified_scope_quiescence_isolation(temp.path());
        let workspace_id = "workspace-runtime-parent";
        let parent = "T-runtime-parent";
        let before = state
            .state_store
            .execution_workspace(workspace_id)
            .unwrap()
            .unwrap();
        assert_eq!(before.state, WorkspaceState::Active);
        let fence = ryeos_app::hosted_operation::begin_hosted_root_terminalization(
            &state.state_store,
            parent,
        )
        .unwrap();
        let project = temp
            .path()
            .join(workspace_id)
            .join(ryeos_engine::execution_workspace::PROJECT_DIR);
        let error = seal_callback_workspace_generation(
            &state,
            parent,
            &project,
            &before.base_snapshot,
            &fence,
        )
        .err()
        .expect("an unqualified node must refuse the callback freeze");
        let message = format!("{error:#}");
        assert!(
            message.contains("callback workspace freeze refused before it started"),
            "{message}"
        );
        assert!(
            message.contains("this node did not qualify scope quiescence"),
            "{message}"
        );
        let after = state
            .state_store
            .execution_workspace(workspace_id)
            .unwrap()
            .unwrap();
        assert_eq!(after.state, WorkspaceState::Active);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unqualified_workspace_input_capture_refuses_before_any_operation_phase_moves() {
        let (temp, _store_owner, mut state) =
            crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture(
            );
        state.isolation = unqualified_scope_quiescence_isolation(temp.path());
        let workspace_id = "workspace-runtime-parent";
        let before = state
            .state_store
            .execution_workspace(workspace_id)
            .unwrap()
            .unwrap();
        let project = temp
            .path()
            .join(workspace_id)
            .join(ryeos_engine::execution_workspace::PROJECT_DIR);
        // No intent is reserved: the refusal names the node's missing
        // guarantee, not the absent operation, so it precedes every read
        // and every phase transition of the operation.
        let error = capture_runtime_workspace_input_generation(
            &state,
            "runtime-op-unqualified-capture",
            "T-runtime-parent",
            &project,
            &before.base_snapshot,
        )
        .err()
        .expect("an unqualified node must refuse workspace-input capture");
        let message = format!("{error:#}");
        assert!(
            message.contains("workspace-input capture refused before it started"),
            "{message}"
        );
        assert!(
            message.contains("this node did not qualify scope quiescence"),
            "{message}"
        );
        assert!(
            state
                .state_store
                .runtime_action_intents()
                .unwrap()
                .is_empty()
        );
        let after = state
            .state_store
            .execution_workspace(workspace_id)
            .unwrap()
            .unwrap();
        assert_eq!(after.state, WorkspaceState::Active);
    }

    #[test]
    fn workspace_capture_deduplicates_scope_across_distinct_process_groups() {
        let boot = "00000000-0000-4000-8000-000000000000";
        let scope: lillux::ProcessScopeRecovery = serde_json::from_value(serde_json::json!({
            "version": 5, "control_timeout": {"secs": 1, "nanos": 0}, "configuration": {"version": 3, "backend": {
                "implementation": "linux_cgroup_v2", "parent": "/fixture/delegation"
            }},
            "backend": {"implementation": "linux_cgroup_v2", "boot_id": boot,
                "parent": {"filesystem": {"device": 1}, "inode": 2},
                "directory": {"filesystem": {"device": 1}, "inode": 3}, "name": "fixture-scope"}
        }))
        .unwrap();
        let mut identity = ryeos_app::process::ExecutionProcessIdentity {
            schema_version: ryeos_app::process::PROCESS_IDENTITY_SCHEMA_VERSION,
            process_scope: Some(scope),
            boot_id: boot.to_owned(),
            target_pid: 40,
            target_start_time_ticks: 200,
            group_leader_pid: 39,
            group_leader_start_time_ticks: 190,
            pid_namespace: lillux::current_pid_namespace().unwrap(),
            resource_selections: Vec::new(),
            resource_settlement_authority: None,
            resource_operations: Vec::new(),
            resource_allocation_limit: None,
            resource_occupancy_start: None,
            resource_occupancy_limit: None,
            resource_cleanup_allowance_ms: None,
        };
        let mut groups = BTreeMap::new();
        assert!(register_workspace_capture_group(&mut groups, &identity).unwrap());
        identity.target_pid = 51;
        identity.target_start_time_ticks = 301;
        identity.group_leader_pid = 50;
        identity.group_leader_start_time_ticks = 300;
        assert!(!register_workspace_capture_group(&mut groups, &identity).unwrap());
        assert_eq!(groups.len(), 1);
        // A strict group is a different control owner, even with the same
        // numeric leader as a target retained inside an admitted scope.
        identity.process_scope = None;
        assert!(register_workspace_capture_group(&mut groups, &identity).unwrap());
        assert_eq!(groups.len(), 2);
    }

    #[test]
    fn workspace_capture_group_inventory_refuses_incomplete_identity() {
        let identity = ryeos_app::process::ExecutionProcessIdentity {
            schema_version: ryeos_app::process::PROCESS_IDENTITY_SCHEMA_VERSION,
            process_scope: None,
            boot_id: "fixture-boot".to_owned(),
            target_pid: 40,
            target_start_time_ticks: 200,
            group_leader_pid: 39,
            group_leader_start_time_ticks: 0,
            pid_namespace: lillux::current_pid_namespace().unwrap(),
            resource_selections: Vec::new(),
            resource_settlement_authority: None,
            resource_operations: Vec::new(),
            resource_allocation_limit: None,
            resource_occupancy_start: None,
            resource_occupancy_limit: None,
            resource_cleanup_allowance_ms: None,
        };
        let mut groups = BTreeMap::new();
        assert!(register_workspace_capture_group(&mut groups, &identity).is_err());
        assert!(groups.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn writable_private_workspaces_do_not_share_snapshot_cache_inodes() {
        use std::os::unix::fs::MetadataExt as _;

        let state_root = tempfile::tempdir().unwrap();
        let state_db = ryeos_app::test_support::TestState::open(
            state_root.path(),
            Arc::new(ryeos_state::TrustStore::new()),
        )
        .unwrap();
        let authority = state_db.pinned_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let cas = authority.cas_store().unwrap();

        let bytes = b"immutable snapshot bytes\n";
        let blob_hash = cas.store_blob(bytes).unwrap();
        let project_file = ProjectFile {
            blob_hash,
            size: bytes.len() as u64,
            normalized_mode: ProjectFile::REGULAR_MODE,
        };
        let file_hash = cas.store_object(&project_file.to_value()).unwrap();
        let tree = ProjectTree {
            files: BTreeMap::from([("vendor/runtime/stable.txt".to_owned(), file_hash)]),
        };
        let tree_hash = cas.store_object(&tree.to_value()).unwrap();
        let policy = ProjectSnapshotPolicy::from_matcher(
            ryeos_state::project_sync::ProjectSyncScope::FullProject,
            &ryeos_state::ignore::IgnoreMatcher::from_config(&ryeos_state::ignore::IgnoreConfig {
                patterns: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();
        let policy_hash = cas.store_object(&policy.to_value()).unwrap();
        let snapshot = ProjectSnapshot {
            project_tree_hash: tree_hash,
            effective_policy_hash: policy_hash,
            message: None,
            parent_hashes: Vec::new(),
            created_at: "2026-08-11T00:00:00Z".to_owned(),
            source: "private-workspace-test".to_owned(),
            restored_from: None,
        };
        let snapshot_hash = cas.store_object(&snapshot.to_value()).unwrap();
        let cache_root = tempfile::tempdir().unwrap();
        let cache = MaterializationCache::new(cache_root.path().to_path_buf());

        let (shared_path, _shared_lease, shared) = checkout_project_snapshot(
            &authority,
            &guard,
            &snapshot_hash,
            ProjectMaterialization::SharedReadOnly,
            &cache,
        )
        .unwrap();
        let first_root = tempfile::tempdir().unwrap();
        let second_root = tempfile::tempdir().unwrap();
        let first_budget = external_content::PrivateMaterializationBudget::new(1024);
        let second_budget = external_content::PrivateMaterializationBudget::new(1024);
        let (first_path, _first_lease, _first) = checkout_project_snapshot(
            &authority,
            &guard,
            &snapshot_hash,
            ProjectMaterialization::PrivateWritableWorkspace {
                target_dir: first_root.path(),
                budget: Some(&first_budget),
            },
            &cache,
        )
        .unwrap();
        let (second_path, _second_lease, second) = checkout_project_snapshot(
            &authority,
            &guard,
            &snapshot_hash,
            ProjectMaterialization::PrivateWritableWorkspace {
                target_dir: second_root.path(),
                budget: Some(&second_budget),
            },
            &cache,
        )
        .unwrap();

        let relative = Path::new("vendor/runtime/stable.txt");
        let shared_file = shared_path.join(relative);
        let first_file = first_path.join(relative);
        let second_file = second_path.join(relative);
        assert_ne!(
            std::fs::metadata(&shared_file).unwrap().ino(),
            std::fs::metadata(&first_file).unwrap().ino(),
            "a writable workspace must not share the immutable cache inode"
        );
        assert_ne!(
            std::fs::metadata(&first_file).unwrap().ino(),
            std::fs::metadata(&second_file).unwrap().ino(),
            "two writable workspaces must not share one another's inode"
        );

        std::fs::write(&first_file, b"first workspace mutation\n").unwrap();
        assert_eq!(std::fs::read(&shared_file).unwrap(), bytes);
        assert_eq!(std::fs::read(&second_file).unwrap(), bytes);
        shared.ensure_path_binding().unwrap();
        second.ensure_path_binding().unwrap();
    }

    /// Store one project snapshot of exactly these files and return its hash.
    #[cfg(target_os = "linux")]
    pub(crate) fn store_test_snapshot(
        authority: &ryeos_state::PinnedStateAuthority,
        files: &[(&str, &str)],
    ) -> String {
        let cas = authority.cas_store().unwrap();
        let mut tree_files = BTreeMap::new();
        for (path, text) in files {
            let bytes = text.as_bytes();
            let blob_hash = cas.store_blob(bytes).unwrap();
            let project_file = ProjectFile {
                blob_hash,
                size: bytes.len() as u64,
                normalized_mode: ProjectFile::REGULAR_MODE,
            };
            tree_files.insert(
                (*path).to_owned(),
                cas.store_object(&project_file.to_value()).unwrap(),
            );
        }
        let tree = ProjectTree { files: tree_files };
        let tree_hash = cas.store_object(&tree.to_value()).unwrap();
        let policy = ProjectSnapshotPolicy::from_matcher(
            ryeos_state::project_sync::ProjectSyncScope::FullProject,
            &ryeos_state::ignore::IgnoreMatcher::from_config(&ryeos_state::ignore::IgnoreConfig {
                patterns: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();
        let policy_hash = cas.store_object(&policy.to_value()).unwrap();
        let snapshot = ProjectSnapshot {
            project_tree_hash: tree_hash,
            effective_policy_hash: policy_hash,
            message: None,
            parent_hashes: Vec::new(),
            created_at: "2026-11-25T00:00:00Z".to_owned(),
            source: "control-tree-test".to_owned(),
            restored_from: None,
        };
        cas.store_object(&snapshot.to_value()).unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn control_tree_guard_compares_only_the_control_files_of_two_generations() {
        let (_temp, _store_owner, state) =
            crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture(
            );
        let authority = pinned_state_authority(&state).unwrap();
        let base = store_test_snapshot(
            &authority,
            &[
                (".ryeos/tools/x.yaml", "control v1\n"),
                ("data/a.txt", "data v1\n"),
            ],
        );
        // The same generation is trivially unchanged.
        ensure_control_tree_unchanged(&state, &base, &base).unwrap();
        // A different data file leaves the control tree unchanged.
        let data_changed = store_test_snapshot(
            &authority,
            &[
                (".ryeos/tools/x.yaml", "control v1\n"),
                ("data/a.txt", "data v2\n"),
            ],
        );
        assert_ne!(base, data_changed);
        ensure_control_tree_unchanged(&state, &base, &data_changed).unwrap();
        // A changed, added or removed control file is refused.
        let control_changed = store_test_snapshot(
            &authority,
            &[
                (".ryeos/tools/x.yaml", "control v2\n"),
                ("data/a.txt", "data v1\n"),
            ],
        );
        let control_added = store_test_snapshot(
            &authority,
            &[
                (".ryeos/tools/x.yaml", "control v1\n"),
                (".ryeos/tools/y.yaml", "new control\n"),
                ("data/a.txt", "data v1\n"),
            ],
        );
        let control_removed = store_test_snapshot(&authority, &[("data/a.txt", "data v1\n")]);
        for after in [&control_changed, &control_added, &control_removed] {
            let error = ensure_control_tree_unchanged(&state, &base, after)
                .expect_err("a changed control tree must be refused");
            assert!(
                format!("{error:#}").contains("changed .ryeos control files"),
                "{error:#}"
            );
        }
    }

    #[test]
    fn pin_at_spawn_preserves_the_sealed_parent_capability_ceiling() {
        let root = tempfile::tempdir().unwrap();
        let parent = ExecutionProjectAuthority::live(
            root.path().canonicalize().unwrap(),
            "project:test".to_string(),
            LiveProjectAccess::ReadWrite,
            LiveFilesystemConfinement::standard_fixed_parents(),
            EnvironmentAuthority::None,
            vec!["sealed.project.cap".to_string()],
        )
        .unwrap()
        .with_child_policy(ChildProjectAuthorityPolicy::PinAtSpawn {
            realization: PinnedChildProjectRealization::ReadOnly,
        })
        .unwrap();

        let child = derive_pinned_child_authority(
            &parent,
            "a".repeat(64),
            PinnedChildProjectRealization::ReadOnly,
        )
        .unwrap();
        let ExecutionProjectAuthority::PinnedGeneration {
            capability_ceiling, ..
        } = child
        else {
            panic!("pin-at-spawn must produce pinned authority");
        };
        assert_eq!(capability_ceiling, vec!["sealed.project.cap".to_string()]);
    }

    #[test]
    fn pin_at_spawn_can_retain_a_private_child_result_without_head_authority() {
        let root = tempfile::tempdir().unwrap();
        let parent = ExecutionProjectAuthority::live(
            root.path().canonicalize().unwrap(),
            "project:test".to_string(),
            LiveProjectAccess::ReadWrite,
            LiveFilesystemConfinement::standard_fixed_parents(),
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();

        let child = derive_pinned_child_authority(
            &parent,
            "a".repeat(64),
            PinnedChildProjectRealization::CowRetainResult,
        )
        .unwrap();
        let ExecutionProjectAuthority::PinnedGeneration {
            realization:
                ryeos_state::objects::PinnedProjectRealization::Cow {
                    terminal_publication,
                },
            ..
        } = child
        else {
            panic!("retained child policy must produce a private COW authority");
        };
        assert_eq!(
            terminal_publication,
            ryeos_state::objects::PinnedTerminalPublication::RetainResult
        );
    }
}

#[cfg(test)]
mod head_advance_not_applied_tests {
    use super::*;

    fn not_applied(refusal: ryeos_state::refs::ProjectHeadAdvanceRefusal) -> HeadAdvanceNotApplied {
        HeadAdvanceNotApplied {
            refusal,
            expected_head: "b".repeat(64),
            retained: ryeos_state::objects::WorkspaceGenerationPair {
                snapshot_hash: "c".repeat(64),
                output_capture_hash: Some("d".repeat(64)),
            },
        }
    }

    #[test]
    fn head_conflict_reports_the_retained_generation_and_observed_head() {
        let error: anyhow::Error =
            not_applied(ryeos_state::refs::ProjectHeadAdvanceRefusal::Conflict {
                expected: "b".repeat(64),
                observed: Some("e".repeat(64)),
            })
            .into();
        let found = HeadAdvanceNotApplied::find(&error).expect("typed not-applied error");
        let payload = found.error_payload();
        assert_eq!(payload["code"], HEAD_ADVANCE_NOT_APPLIED);
        assert_eq!(payload["reason"], "head_moved");
        assert_eq!(payload["expected_head"], "b".repeat(64));
        assert_eq!(payload["observed_head"], "e".repeat(64));
        assert_eq!(payload["retained_snapshot_hash"], "c".repeat(64));
        assert_eq!(payload["retained_output_capture_hash"], "d".repeat(64));
    }

    #[test]
    fn failed_completion_replaces_a_reported_success_with_the_typed_failure() {
        let reported = ryeos_engine::contracts::ExecutionCompletion {
            launch_failure_diagnostic: None,
            status: ryeos_engine::contracts::ThreadTerminalStatus::Completed,
            outcome_code: Some("success".into()),
            result: Some(serde_json::json!({"answer": 42})),
            error: None,
            artifacts: Vec::new(),
            final_cost: None,
            continuation_request: None,
            metadata: None,
        };
        let failed = not_applied(ryeos_state::refs::ProjectHeadAdvanceRefusal::Conflict {
            expected: "b".repeat(64),
            observed: Some("e".repeat(64)),
        })
        .failed_completion(&reported);
        assert_eq!(
            failed.status,
            ryeos_engine::contracts::ThreadTerminalStatus::Failed
        );
        assert_eq!(
            failed.outcome_code.as_deref(),
            Some(HEAD_ADVANCE_NOT_APPLIED)
        );
        assert!(
            failed.result.is_none(),
            "the unpublished result is not committed"
        );
        let error = failed.error.unwrap();
        assert_eq!(error["code"], HEAD_ADVANCE_NOT_APPLIED);
        assert_eq!(error["reported_status"], "completed");
        assert_eq!(error["retained_snapshot_hash"], "c".repeat(64));
        assert_eq!(error["observed_head"], "e".repeat(64));
    }

    #[test]
    fn an_interrupted_advance_is_not_applied_unless_head_names_the_generation() {
        let retained = ryeos_state::objects::WorkspaceGenerationPair {
            snapshot_hash: "c".repeat(64),
            output_capture_hash: Some("d".repeat(64)),
        };
        let base = "b".repeat(64);
        let (code, payload) = interrupted_head_advance_outcome(&base, Some(&base), &retained);
        assert_eq!(code, HEAD_ADVANCE_NOT_APPLIED);
        assert_eq!(payload["code"], HEAD_ADVANCE_NOT_APPLIED);
        assert_eq!(payload["reason"], "interrupted");
        assert_eq!(payload["expected_head"], base);
        assert_eq!(payload["observed_head"], base);
        assert_eq!(payload["retained_snapshot_hash"], "c".repeat(64));
        assert_eq!(payload["retained_output_capture_hash"], "d".repeat(64));
        assert!(
            interrupted_head_advance_outcome(&base, None, &retained).1["observed_head"].is_null()
        );
    }

    #[test]
    fn an_advance_applied_before_the_interruption_is_recorded_as_such() {
        let retained = ryeos_state::objects::WorkspaceGenerationPair {
            snapshot_hash: "c".repeat(64),
            output_capture_hash: None,
        };
        let base = "b".repeat(64);
        let (code, payload) =
            interrupted_head_advance_outcome(&base, Some(&"c".repeat(64)), &retained);
        assert_eq!(code, HEAD_ADVANCED_BEFORE_INTERRUPTION);
        assert_eq!(payload["code"], HEAD_ADVANCED_BEFORE_INTERRUPTION);
        assert_eq!(payload["advanced_from"], base);
        assert_eq!(payload["head"], "c".repeat(64));
        assert_eq!(payload["snapshot_hash"], "c".repeat(64));
        assert!(payload["output_capture_hash"].is_null());
    }

    #[test]
    fn other_pre_write_refusals_keep_their_reason_and_no_observed_head() {
        let payload = not_applied(ryeos_state::refs::ProjectHeadAdvanceRefusal::Fenced(
            "handoff reservation".into(),
        ))
        .error_payload();
        assert_eq!(payload["reason"], "fenced");
        assert!(payload["observed_head"].is_null());
        assert!(
            HeadAdvanceNotApplied::find(&anyhow::anyhow!("fold-back capture failed")).is_none(),
            "an untyped fold-back failure stays foldback_failed"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod managed_advance_owner_tests {
    use super::*;
    use lillux::crypto::Ed25519SigningKey;
    use ryeos_engine::trust::{
        SignerRecord, SignerRole, SignerScope, SignerStatus, TrustStore, compute_fingerprint,
    };
    use ryeos_state::project_identity::{ProjectHeadKey, ProjectName};

    fn engine_trusting(
        key: &Ed25519SigningKey,
        status: SignerStatus,
    ) -> std::sync::Arc<ryeos_engine::engine::Engine> {
        let node = Ed25519SigningKey::from_seed(&[1u8; 32]).public_key();
        let record = SignerRecord::new(
            &key.public_key(),
            "launcher",
            SignerRole::ProjectAuthor,
            SignerScope::authoring_default(),
            status,
        );
        let trust = TrustStore::from_registry(node, vec![record])
            .unwrap()
            .with_succession_chain(&[]);
        std::sync::Arc::new(
            ryeos_engine::engine::Engine::new(
                ryeos_engine::kind_registry::KindRegistry::empty(),
                ryeos_engine::parsers::ParserDispatcher::new(
                    ryeos_engine::parsers::ParserRegistry::empty(),
                    std::sync::Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
                ),
                Vec::new(),
            )
            .with_trust_store(trust),
        )
    }

    fn advance_as(
        status: SignerStatus,
    ) -> (
        tempfile::TempDir,
        ryeos_app::test_support::TestStateStore,
        ryeos_app::state::AppState,
        Result<()>,
        ProjectHeadKey,
    ) {
        let (temp, store_owner, state) =
            crate::augmentations::compose_context_positions::tests::lifecycle_test_state();
        let launcher = Ed25519SigningKey::from_seed(&[7u8; 32]);
        let fingerprint = compute_fingerprint(&launcher.public_key());
        let state = ryeos_app::state::AppState {
            engine: engine_trusting(&launcher, status),
            ..state
        };
        let mut record =
            crate::augmentations::compose_context_positions::tests::augmentation_child_record(
                "T-managed-advance",
            );
        record.requested_by = Some(fingerprint.clone());
        state.state_store.create_thread_for_test(&record).unwrap();

        let owner = ryeos_engine::trust::SuccessionGraph::default()
            .ownership_of(&fingerprint)
            .unwrap()
            .principal;
        let head = ProjectHeadKey::owned_by(&owner, &ProjectName::new("managed-advance").unwrap());
        let generation = ryeos_state::objects::WorkspaceGenerationPair {
            snapshot_hash: "c".repeat(64),
            output_capture_hash: None,
        };
        let result = advance_head_to_frozen_runtime_result(
            &state,
            "T-managed-advance",
            "launch-owner-token",
            &head.ref_path(),
            &"b".repeat(64),
            &generation,
        );
        // Destructured in this order, the application drops before the Store
        // owner closes, as the fixture requires.
        (temp, store_owner, state, result, head)
    }

    #[test]
    fn a_launcher_key_retired_before_the_advance_is_refused_with_no_head_written() {
        let (_temp, _store_owner, state, result, head) = advance_as(SignerStatus::Retired);
        let error = result.expect_err("a retired launcher key must not advance HEAD");
        assert!(
            format!("{error:#}").contains("owner_key_not_active"),
            "{error:#}"
        );
        assert!(
            state
                .state_store
                .with_state_db(|db| db.read_project_head(&head))
                .unwrap()
                .is_none(),
            "the refused advance left a head behind"
        );
        // No head ref was ever written, so no head directory exists to hold
        // an advance record either.
    }

    #[test]
    fn an_active_launcher_key_passes_the_owner_check() {
        let (_temp, _store_owner, _state, result, _head) = advance_as(SignerStatus::Active);
        // The fixture holds no CAS objects, so the advance may still refuse
        // later; it must not refuse on ownership.
        if let Err(error) = result {
            let message = format!("{error:#}");
            assert!(!message.contains("owner_key_not_active"), "{message}");
            assert!(!message.contains("owner_not_spoken_for"), "{message}");
        }
    }
}
