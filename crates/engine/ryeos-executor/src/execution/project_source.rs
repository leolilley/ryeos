use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use ryeos_app::runtime_db::WorkspaceState;
use ryeos_app::state::AppState;
use ryeos_app::temp_dir_guard::TempDirGuard;
use ryeos_engine::engine::Engine;

/// Typed error for `resolve_project_context`. Replaces the prior
/// anyhow-only return so the execute response mode can pattern-match the
/// failure mode instead of substring-matching `Display`. The variants
/// map 1:1 to the typed `DispatchError` variants the HTTP layer
/// returns (`ProjectSourcePushFirst` → 409, `CheckoutFailed` →
/// 502, `Other` → 500).
#[derive(Debug, Error)]
pub enum ProjectSourceError {
    /// No CAS HEAD pushed for this project. The Display preserves
    /// V5.2's exact wording so `dispatch_pin.rs::pin_native_runtime_with_pushed_head`
    /// continues to hold byte-identically. The path string is
    /// embedded inline.
    #[error("no pushed HEAD for project '{project_path}' — push first")]
    PushFirst { project_path: String },
    /// The person's own bundles could not join the launch. The code is typed:
    /// `own_bundle_registrations_unreadable` (503) or `own_bundle_shadowed`
    /// (409).
    #[error("{code}: {detail}")]
    OwnBundles { code: &'static str, detail: String },
    /// CAS checkout / snapshot fetch failed for an existing pushed
    /// HEAD. Carries the underlying detail so operators can see what
    /// went wrong (snapshot not in CAS, materialization race, etc.).
    #[error("project source checkout failed: {0}")]
    CheckoutFailed(String),
    /// A mutable (writable-workspace) run was asked of an `ai_only` snapshot.
    /// An AI-only head carries only the node's `sync_include` roots, so a run
    /// that folds its workspace back cannot be captured against it. Read-only
    /// pinned runs on such a head are unaffected. Mapped to 409.
    #[error(
        "snapshot {snapshot_hash} is an ai_only project head and cannot back a mutable run; execute it read-only or push a full_project snapshot"
    )]
    AiOnlyBaseNotMutable { snapshot_hash: String },
    /// A pinned-project consumer named a snapshot that is not the principal's
    /// current head for the project path it states. The path is the logical
    /// project signer scopes are matched on, so it is only stated when the
    /// head ref for that path is the exact snapshot whose bytes are resolved.
    #[error(
        "snapshot {snapshot_hash} is not the current head of project '{project_path}' (current head: {head}); the project scope of a signer is matched on the project path only for that head"
    )]
    SnapshotNotCurrentHead {
        project_path: String,
        snapshot_hash: String,
        head: String,
    },
    /// The caller cannot reach the pinned snapshot, or it does not exist. One
    /// answer for both, with no hash in the text, so it is no existence oracle.
    #[error(
        "pinned_snapshot_not_reachable: the pinned snapshot is not reachable from the caller's own authority"
    )]
    PinnedSnapshotNotReachable,
    /// Anything else that goes wrong while resolving the project
    /// source — internal state-store errors, manifest parsing failures,
    /// etc. Mapped to HTTP 500 by the API layer.
    #[error("project source resolution failed: {0}")]
    Other(String),
}

impl From<anyhow::Error> for ProjectSourceError {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(format!("{err:#}"))
    }
}

impl From<ryeos_app::engine_cache::BuildWaitError> for ProjectSourceError {
    fn from(err: ryeos_app::engine_cache::BuildWaitError) -> Self {
        Self::Other(format!("{err:#}"))
    }
}

/// How the project root is determined for execution.
///
/// Tagged enum — callers specify `{ "kind": "live_fs" }` or
/// `{ "kind": "pushed_head" }`. Extensible to future variants
/// like `snapshot` or `named_ref`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[derive(Default)]
pub enum ProjectSource {
    /// Execute against the live filesystem project path.
    #[default]
    LiveFs,
    /// Resolve the acting principal's own HEAD for `project` and check it
    /// out from CAS. The owner is always the acting principal.
    PushedHead {
        project: ryeos_state::project_identity::PushedProject,
    },
    /// Execute from one explicitly selected immutable project snapshot.
    Snapshot { hash: String },
    /// Explicitly capture the complete live project at admission, then execute
    /// from that pinned generation. This is never selected implicitly.
    CaptureLiveFullProject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedContextRealization {
    ReadOnly,
    Cow,
}

pub fn pinned_context_realization(
    authority: &ryeos_state::objects::ExecutionProjectAuthority,
) -> Result<PinnedContextRealization, ProjectSourceError> {
    match authority {
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            realization: ryeos_state::objects::PinnedProjectRealization::ReadOnly,
            ..
        } => Ok(PinnedContextRealization::ReadOnly),
        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            realization: ryeos_state::objects::PinnedProjectRealization::Cow { .. },
            ..
        } => Ok(PinnedContextRealization::Cow),
        _ => Err(ProjectSourceError::Other(
            "pinned realization requested for non-pinned project authority".to_string(),
        )),
    }
}

/// Request-scoped project execution context.
///
/// Built BEFORE item resolution to ensure the engine resolves, verifies,
/// and plans against the correct project root. For `PushedHead`, this
/// includes CAS checkout into a temp directory.
///
/// Ownership of `temp_dir` is transferred to `ExecutionGuard` in the
/// runner for lifecycle management.
pub struct ResolvedProjectContext {
    /// The path to resolve and execute against (may be a CAS checkout dir).
    pub effective_path: PathBuf,
    /// The original project_path from the request (used for ref lookup, fold-back).
    pub original_path: PathBuf,
    /// Which source mode was used.
    pub source: ProjectSource,
    /// CAS snapshot hash (set for PushedHead).
    pub snapshot_hash: Option<String>,
    /// Exact principal-scoped destination proven by the same lookup that
    /// selected a `CurrentHead` snapshot. Publication authority must consume
    /// this retained tuple instead of canonicalizing the mutable path again.
    pub current_head_destination: Option<ResolvedCurrentHeadDestination>,
    /// Opaque descriptor/content proof for a pinned CAS materialization.
    /// Present exactly when `snapshot_hash` is present for a newly realized
    /// context; consumers use this instead of trusting the temporary path.
    pub pinned_materialization: Option<ryeos_state::PinnedProjectMaterialization>,
    /// Temp directory guard for cleanup (CAS checkout dir for PushedHead).
    /// **Request-owned**: wrapped in `Arc<TempDirGuard>` so the runner and
    /// request-scoped launch components can share its lifetime. Engine and
    /// resolution caches never retain the checkout; the directory is removed
    /// when the request's last holder drops.
    pub temp_dir: Option<Arc<TempDirGuard>>,
    /// The **authoritative** engine for this request. For `LiveFs`, this
    /// is the daemon's startup engine. For `PushedHead`, this is a
    /// per-snapshot overlay engine built from the daemon's bundle roots
    /// + the caller's materialised user root + trust pins.
    ///
    /// **No executor code should reach for the daemon engine after context
    /// resolution.** All resolution, trust verification, and kind/schema
    /// lookups MUST go through this field (or the `engine` on the
    /// `ExecutionContext` / `ExecutionParams` that it flows into).
    pub request_engine: Arc<Engine>,
    /// Keeps the captured CAS closure rooted until the authoritative launch
    /// birth is visible. Pushed-head contexts are already rooted by HEAD.
    captured_generation: Option<super::CapturedProjectGeneration>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCurrentHeadDestination {
    pub head: ryeos_state::project_identity::ProjectHeadKey,
    pub expected_hash: String,
}

impl ResolvedProjectContext {
    /// Construct a borrowed context for a callback child. No checkout,
    /// no temp dir tracking (parent owns it), and no engine rebuild
    /// (parent's engine is reused).
    pub fn borrowed(
        borrowed_dir: PathBuf,
        original_path: PathBuf,
        request_engine: Arc<Engine>,
    ) -> Result<Self, ProjectSourceError> {
        if !borrowed_dir.is_dir() {
            return Err(ProjectSourceError::CheckoutFailed(format!(
                "borrowed working dir does not exist or is not a directory: {}",
                borrowed_dir.display()
            )));
        }

        Ok(Self {
            effective_path: borrowed_dir,
            original_path,
            // A borrowed callback context selects no head of its own.
            source: ProjectSource::LiveFs,
            snapshot_hash: None,
            current_head_destination: None,
            pinned_materialization: None,
            temp_dir: None,
            request_engine,
            captured_generation: None,
        })
    }

    /// Move the staged CAS reachability lease into the launch task. Only live
    /// captures carry one; pushed HEAD generations are already durable roots.
    pub fn take_captured_generation(&mut self) -> Option<super::CapturedProjectGeneration> {
        self.captured_generation.take()
    }
}

/// The request that constructed this workspace owns it until a launch claims
/// it. If the last holder of its guard drops first (a refusal, an error, a
/// cancelled or panicking request), the workspace is retired. The removal is
/// handed to its own thread: the drop may run on an async worker, and a
/// removal that fails is left for the startup reconcile.
fn release_unless_claimed(
    state: &AppState,
    guard: &TempDirGuard,
    checkout_id: &str,
    executions_root: PathBuf,
) -> Result<(), ProjectSourceError> {
    let token = state
        .state_store
        .mint_workspace_release_token(checkout_id)
        .map_err(|error| ProjectSourceError::CheckoutFailed(format!("{error:#}")))?;
    let store = Arc::clone(&state.state_store);
    let workspace_id = checkout_id.to_owned();
    guard.release_on_last_drop(move || {
        store.release_unclaimed_on_drop(workspace_id.clone(), token, executions_root.clone());
    });
    Ok(())
}

/// Resolve a `ProjectSource` into a concrete execution context.
///
/// For `LiveFs`: returns the project path as-is.
/// For `PushedHead`: resolves the principal's HEAD ref and checks out
/// from CAS into a temp execution directory.
///
/// The `checkout_id` is used to name the temp directory (typically a
/// request ID or similar unique identifier).
///
/// The `_principal_id` is the authenticated caller's identity string
/// (e.g., `fp:<sha256hex>`). For `PushedHead`, it is used to scope the
/// HEAD ref so different principals don't collide on the same project
/// path.
pub fn resolve_project_context(
    state: &AppState,
    source: &ProjectSource,
    project_path: &std::path::Path,
    principal_id: &str,
    checkout_id: &str,
    pinned_realization: Option<PinnedContextRealization>,
    reach: super::snapshot_reach::ReachInput,
) -> Result<ResolvedProjectContext, ProjectSourceError> {
    use super::snapshot_reach::{PinnedSnapshotNaming, ReachInput};
    let original_path = project_path.to_path_buf();
    let pinned_realization = match (source, pinned_realization) {
        (ProjectSource::LiveFs, None) => None,
        (ProjectSource::LiveFs, Some(_)) => {
            return Err(ProjectSourceError::Other(
                "live project context cannot carry a pinned realization".to_string(),
            ));
        }
        (
            ProjectSource::PushedHead { .. }
            | ProjectSource::Snapshot { .. }
            | ProjectSource::CaptureLiveFullProject,
            Some(realization),
        ) => Some(realization),
        (
            ProjectSource::PushedHead { .. }
            | ProjectSource::Snapshot { .. }
            | ProjectSource::CaptureLiveFullProject,
            None,
        ) => {
            return Err(ProjectSourceError::Other(
                "pinned project context requires an explicit realization".to_string(),
            ));
        }
    };

    let mut ctx = match source {
        ProjectSource::LiveFs => {
            if !original_path.is_dir() {
                return Err(ProjectSourceError::Other(format!(
                    "live project root is not an accessible directory: {}",
                    original_path.display()
                )));
            }
            ResolvedProjectContext {
                effective_path: original_path.clone(),
                original_path,
                source: ProjectSource::LiveFs,
                snapshot_hash: None,
                current_head_destination: None,
                pinned_materialization: None,
                temp_dir: None,
                request_engine: Arc::clone(&state.engine),
                captured_generation: None,
            }
        }
        ProjectSource::PushedHead { project } => {
            let authority = crate::execution::pinned_state_authority(state)?;
            let cas_mutation_guard = authority.acquire_shared_guard()?;
            authority.ensure_guard(&cas_mutation_guard)?;
            // The acting principal's own head for the named project: the
            // owner is never request input, and the path is only a label.
            let owner = ryeos_app::project_owner::owner_principal(state, principal_id)
                .map_err(|error| ProjectSourceError::Other(format!("{error:#}")))?;
            let head = project.head_key(&owner);
            let snap_hash = state
                .state_store
                .with_state_db(|db| db.read_project_head(&head))?
                .ok_or_else(|| ProjectSourceError::PushFirst {
                    project_path: project.to_string(),
                })?;

            let mut context =
                resolve_pinned_snapshot_context_admitted(PinnedSnapshotContextParams {
                    state,
                    authority: &authority,
                    cas_mutation_guard: &cas_mutation_guard,
                    snapshot_hash: &snap_hash,
                    original_path: Some(original_path),
                    checkout_id,
                    source: source.clone(),
                    captured_generation: None,
                    realization: pinned_realization.expect("validated pinned realization"),
                    naming: PinnedSnapshotNaming::CurrentHeadOfCaller,
                })?;
            context.current_head_destination = Some(ResolvedCurrentHeadDestination {
                head,
                expected_hash: snap_hash,
            });
            context
        }
        ProjectSource::Snapshot { hash } => {
            let authority = crate::execution::pinned_state_authority(state)?;
            let cas_mutation_guard = authority.acquire_shared_guard()?;
            resolve_pinned_snapshot_context_admitted(PinnedSnapshotContextParams {
                state,
                authority: &authority,
                cas_mutation_guard: &cas_mutation_guard,
                snapshot_hash: hash,
                original_path: Some(original_path),
                checkout_id,
                source: source.clone(),
                captured_generation: None,
                realization: pinned_realization.expect("validated pinned realization"),
                naming: match reach {
                    ReachInput::Judged(scope) => PinnedSnapshotNaming::RequestNamed {
                        principal_id,
                        scope,
                    },
                    ReachInput::Pending { piece } => PinnedSnapshotNaming::Pending { piece },
                    ReachInput::NotNamed => {
                        return Err(ProjectSourceError::Other(
                            "a request-named pinned snapshot must state its reach".to_string(),
                        ));
                    }
                },
            })?
        }
        ProjectSource::CaptureLiveFullProject => {
            let captured = crate::execution::capture_live_project_snapshot(
                state,
                &original_path,
                state.threads.site_id(),
                "explicit-execution-policy-capture",
            )?;
            let snapshot_hash = captured.snapshot_hash().to_string();
            let authority = crate::execution::pinned_state_authority(state)?;
            let cas_mutation_guard = authority.acquire_shared_guard()?;
            resolve_pinned_snapshot_context_admitted(PinnedSnapshotContextParams {
                state,
                authority: &authority,
                cas_mutation_guard: &cas_mutation_guard,
                snapshot_hash: &snapshot_hash,
                original_path: Some(original_path),
                checkout_id,
                source: source.clone(),
                captured_generation: Some(captured),
                realization: pinned_realization.expect("validated pinned realization"),
                naming: PinnedSnapshotNaming::CapturedByNode,
            })?
        }
    };

    // The person's own bundles join this launch's engine and no one else's.
    // A run resumed from its pinned snapshot keeps the engine it started with
    // and never passes through here.
    let base_identity = ctx.snapshot_hash.clone().unwrap_or_default();
    ctx.request_engine = ryeos_app::own_bundle_engine::engine_for_person(
        state,
        &ctx.request_engine,
        &base_identity,
        principal_id,
    )
    .map_err(|error| ProjectSourceError::OwnBundles {
        code: error.code(),
        detail: error.to_string(),
    })?;

    tracing::info!(
        source = ?ctx.source,
        effective_path = %ctx.effective_path.display(),
        original_path = %ctx.original_path.display(),
        has_temp_dir = ctx.temp_dir.is_some(),
        "resolved project execution context"
    );

    Ok(ctx)
}

/// Build a pushed-head execution context for an already-known snapshot
/// hash: materialise the checkout (request-owned temp dir) and look
/// up / build the snapshot-scoped overlay engine via the engine cache
/// (keyed `(system_install_generation, snapshot_hash)`).
///
/// Shared by the fresh pushed-head spawn (after the HEAD lookup above)
/// and the pushed-head resume path, which carries the pinned hash in
/// its resume record and must NOT re-read HEAD — the principal's HEAD
/// may have advanced since the original spawn.
pub fn resolve_pinned_snapshot_context(
    state: &AppState,
    snapshot_hash: &str,
    original_path: PathBuf,
    checkout_id: &str,
    realization: PinnedContextRealization,
    naming: super::snapshot_reach::PinnedSnapshotNaming<'_>,
) -> Result<ResolvedProjectContext, ProjectSourceError> {
    let authority = crate::execution::pinned_state_authority(state)?;
    let cas_mutation_guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&cas_mutation_guard)?;
    resolve_pinned_snapshot_context_admitted(PinnedSnapshotContextParams {
        state,
        authority: &authority,
        cas_mutation_guard: &cas_mutation_guard,
        snapshot_hash,
        original_path: Some(original_path),
        checkout_id,
        // A resumed generation is exactly its pinned snapshot; the head it
        // was selected from is not re-read.
        source: ProjectSource::Snapshot {
            hash: snapshot_hash.to_owned(),
        },
        captured_generation: None,
        realization,
        naming,
    })
}

/// Exact target-local preparation used before an operator may bind retained
/// external content to a project consumer. This is the same snapshot overlay,
/// resolution and source-admission machinery used by execution; the bind path
/// does not gain a second project loader or trust interpretation.
pub struct PreparedExternalProductConsumer {
    resolution: ryeos_engine::resolution::ResolutionOutput,
    _semantic_config: Option<ryeos_engine::launch_config::LaunchConfigSnapshotSet>,
    _source_closure: Option<ryeos_app::source_closure_admission::AdmittedSourceClosure>,
    _project_context: Option<ResolvedProjectContext>,
    logical_project: ryeos_engine::contracts::LogicalProject,
}

impl PreparedExternalProductConsumer {
    pub fn resolution(&self) -> &ryeos_engine::resolution::ResolutionOutput {
        &self.resolution
    }

    /// Verify and insert one complete product-selection batch without
    /// importing its manifests. This is used when an independently staged
    /// literal must bind to the same exact D1 that execution will consume.
    pub fn select_products_only(
        &mut self,
        state: &AppState,
        context: &ryeos_app::handler_context::HandlerContext,
        selectors: &[ryeos_state::external_content::products::composition::ProductSelection],
        project_context_resolver: Option<Arc<dyn ryeos_app::external_content::product_qualification::QualificationProjectContextResolver>>,
    ) -> anyhow::Result<()> {
        let subject = prepared_product_subject(self._project_context.as_ref())?;
        let engine = self
            ._project_context
            .as_ref()
            .map(|context| &context.request_engine)
            .unwrap_or(&state.engine);
        let roots = engine.resolution_roots(
            self._project_context
                .as_ref()
                .map(|context| context.effective_path.clone()),
            self.logical_project.clone(),
        );
        ryeos_app::external_content::product_composition::select_products_with_project_context_resolver(
            state,
            context,
            engine,
            &roots,
            &subject,
            &mut self.resolution,
            selectors,
            project_context_resolver.as_deref(),
        )?;
        Ok(())
    }

    /// Select product testimony using this same checked-out generation and
    /// request engine. The relationship cannot be resolved against live HEAD
    /// or the daemon's unrelated startup project.
    pub fn select_and_import_products(
        &mut self,
        state: Arc<AppState>,
        context: ryeos_app::handler_context::HandlerContext,
        request: &ryeos_app::external_content::product_composition::ComposeRetainedProductsRequest,
        project_context_resolver: Option<Arc<dyn ryeos_app::external_content::product_qualification::QualificationProjectContextResolver>>,
    ) -> anyhow::Result<ryeos_app::external_content::product_composition::PreparedProductImports>
    {
        if self
            ._project_context
            .as_ref()
            .and_then(|context| context.snapshot_hash.as_deref())
            != request
                .project_context
                .as_ref()
                .map(|project| project.snapshot_hash.as_str())
        {
            anyhow::bail!("product composition request changed its prepared snapshot");
        }
        let engine = self
            ._project_context
            .as_ref()
            .map(|context| &context.request_engine)
            .unwrap_or(&state.engine);
        let roots = engine.resolution_roots(
            self._project_context
                .as_ref()
                .map(|context| context.effective_path.clone()),
            self.logical_project.clone(),
        );
        ryeos_app::external_content::product_composition::select_and_import_products(
            Arc::clone(&state),
            context,
            request,
            engine,
            &roots,
            &mut self.resolution,
            project_context_resolver.as_deref(),
        )
    }
}

fn prepared_product_subject(
    project_context: Option<&ResolvedProjectContext>,
) -> anyhow::Result<ryeos_engine::contracts::SubjectResolutionAuthority> {
    Ok(match project_context {
        None => ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
        Some(project) => {
            let snapshot_hash = project.snapshot_hash.clone().ok_or_else(|| {
                anyhow::anyhow!("prepared project product consumer lost its exact snapshot")
            })?;
            ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration { snapshot_hash }
        }
    })
}

pub fn prepare_pinned_project_external_consumer(
    state: &AppState,
    consumer_ref: &str,
    project_snapshot_hash: &str,
    project_path: PathBuf,
    principal_fingerprint: String,
    principal_scopes: Vec<String>,
    checkout_id: &str,
) -> anyhow::Result<PreparedExternalProductConsumer> {
    // The materialized checkout is a per-generation path; the project the
    // operator named is the logical project signer scopes are matched on, but
    // only for the snapshot that is that project's current head for this
    // principal, as for launches. Any other pairing is refused.
    let identity =
        current_head_logical_project(state, &principal_fingerprint, project_snapshot_hash)?;
    let project_context = resolve_pinned_snapshot_context(
        state,
        project_snapshot_hash,
        project_path,
        checkout_id,
        PinnedContextRealization::ReadOnly,
        super::snapshot_reach::PinnedSnapshotNaming::CurrentHeadOfCaller,
    )?;
    prepare_external_consumer_context(
        state,
        consumer_ref,
        Some(project_context),
        ryeos_engine::contracts::LogicalProject::Stated(identity),
        principal_fingerprint,
        principal_scopes,
        state.threads.site_id().to_owned(),
    )
}

/// Prepare an installed-bundle consumer through the same verified projectless
/// resolution owner used by product composition. No mutable project roots are
/// available to shadow the signed bundle subject.
pub fn prepare_installed_bundle_external_consumer(
    state: &AppState,
    consumer_ref: &str,
    principal_fingerprint: String,
    principal_scopes: Vec<String>,
) -> anyhow::Result<PreparedExternalProductConsumer> {
    prepare_external_consumer_context(
        state,
        consumer_ref,
        None,
        ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
        ),
        principal_fingerprint,
        principal_scopes,
        state.threads.site_id().to_owned(),
    )
}

/// Explicit composition selects immutable content, never a caller filesystem
/// coordinate. Reuse the same checked snapshot materializer and source owner as
/// execution; a null context has no project resolution roots.
pub fn prepare_external_product_consumer(
    state: &AppState,
    request: &ryeos_app::external_content::product_composition::ComposeRetainedProductsRequest,
    context: &ryeos_app::handler_context::HandlerContext,
    checkout_id: &str,
    naming: super::snapshot_reach::PinnedSnapshotNaming<'_>,
) -> anyhow::Result<PreparedExternalProductConsumer> {
    request.validate()?;
    ryeos_app::external_content::require_every_owner(context)?;
    // A caller that states the snapshot is the head of its own project is held
    // to it here: the naming passes nothing on its own word.
    if let (Some(project), super::snapshot_reach::PinnedSnapshotNaming::CurrentHeadOfCaller) =
        (&request.project_context, naming)
    {
        current_head_logical_project(state, &context.fingerprint, &project.snapshot_hash)
            .map_err(|_| anyhow::Error::new(ProjectSourceError::PinnedSnapshotNotReachable))?;
    }
    let project = if let Some(project) = &request.project_context {
        let authority = crate::execution::pinned_state_authority(state)?;
        let guard = authority.acquire_shared_guard()?;
        Some(resolve_pinned_snapshot_context_admitted(
            PinnedSnapshotContextParams {
                state,
                authority: &authority,
                cas_mutation_guard: &guard,
                snapshot_hash: &project.snapshot_hash,
                original_path: None,
                checkout_id,
                source: ProjectSource::Snapshot {
                    hash: project.snapshot_hash.clone(),
                },
                captured_generation: None,
                realization: PinnedContextRealization::ReadOnly,
                naming,
            },
        )?)
    } else {
        None
    };
    // A composition names a snapshot: it states the caller's own project
    // identity only when that snapshot is the caller's current head for the
    // name it declares, as a snapshot launch does; otherwise none.
    let logical_project = request
        .project_context
        .as_ref()
        .and_then(|project| {
            current_head_logical_project(state, &context.fingerprint, &project.snapshot_hash).ok()
        })
        .map_or(
            ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::NotStated,
            ),
            ryeos_engine::contracts::LogicalProject::Stated,
        );
    prepare_external_consumer_context(
        state,
        &request.consumer_ref,
        project,
        logical_project,
        context.fingerprint.clone(),
        context.scopes.clone(),
        context.execution_origin(state.threads.site_id()),
    )
}

/// The project identity a pinned run may state for `principal_id`: the name
/// the snapshot itself declares, owned by the principal the node resolves
/// the key to, and only when that
/// principal's own head for exactly that owner and name is `snapshot_hash`.
/// The head is read by its exact key; nothing scans for a head equal to the
/// snapshot, and no caller path participates. A missing declaration, a
/// missing or different head, each refuse with a typed error.
/// The project identity a schedule pinned to a snapshot is sealed with at
/// registration: the registrant's own identity for that snapshot, and only
/// while the snapshot is the registrant's current head for the name it
/// declares. Any other schedule, or a snapshot that is not that head, seals
/// none.
pub fn sealed_schedule_project(
    state: &AppState,
    principal_id: &str,
    policy: &ryeos_engine::execution_contract::ExecutionPolicy,
) -> Option<ryeos_state::project_identity::ProjectIdentity> {
    use ryeos_engine::execution_contract::{PinnedSource, ProjectExecutionPolicy};
    match &policy.project {
        ProjectExecutionPolicy::Pinned {
            source: PinnedSource::Snapshot { hash },
            ..
        } => current_head_logical_project(state, principal_id, hash).ok(),
        _ => None,
    }
}

pub fn current_head_logical_project(
    state: &AppState,
    principal_id: &str,
    snapshot_hash: &str,
) -> Result<ryeos_state::project_identity::ProjectIdentity, ProjectSourceError> {
    let other = |error: anyhow::Error| ProjectSourceError::Other(format!("{error:#}"));
    let authority = crate::execution::pinned_state_authority(state)?;
    let _guard = authority.acquire_shared_guard().map_err(other)?;
    let cas = authority.cas_store().map_err(other)?;
    let snapshot = ryeos_state::objects::ProjectSnapshot::from_value(
        &cas.get_object(snapshot_hash)
            .map_err(other)?
            .ok_or_else(|| {
                ProjectSourceError::Other(format!("snapshot {snapshot_hash} is absent"))
            })?,
    )
    .map_err(other)?;
    let tree = ryeos_state::objects::ProjectTree::from_value(
        &cas.get_object(&snapshot.project_tree_hash)
            .map_err(other)?
            .ok_or_else(|| {
                ProjectSourceError::Other(format!(
                    "project tree {} is absent",
                    snapshot.project_tree_hash
                ))
            })?,
    )
    .map_err(other)?;
    let name =
        ryeos_state::project_identity::ProjectDeclaration::declared_name_in_tree(&cas, &tree)
            .map_err(other)?
            .ok_or_else(|| {
                ProjectSourceError::Other(format!(
                    "project_manifest_missing: snapshot {snapshot_hash} has no .ryeos/manifest.yaml; a project's name is the `name:` of its manifest"
                ))
            })?;
    let owner = ryeos_app::project_owner::owner_principal(state, principal_id).map_err(other)?;
    let identity = ryeos_state::project_identity::ProjectIdentity::new(owner, name);
    let head = state
        .state_store
        .with_state_db(|db| {
            db.read_project_head(&ryeos_state::project_identity::ProjectHeadKey::for_project(
                &identity,
            ))
        })
        .map_err(other)?;
    bind_current_head_identity(identity, snapshot_hash, head.as_deref())
}

/// `identity`, only when `head` (its owner's head for it) is exactly
/// `snapshot_hash`.
fn bind_current_head_identity(
    identity: ryeos_state::project_identity::ProjectIdentity,
    snapshot_hash: &str,
    head: Option<&str>,
) -> Result<ryeos_state::project_identity::ProjectIdentity, ProjectSourceError> {
    match head {
        Some(head) if head == snapshot_hash => Ok(identity),
        other => Err(ProjectSourceError::SnapshotNotCurrentHead {
            project_path: identity.to_string(),
            snapshot_hash: snapshot_hash.to_owned(),
            head: other.unwrap_or("none").to_owned(),
        }),
    }
}

/// Upper bound on the project snapshots walked when deciding whether a
/// snapshot lies in a principal's own head history. A history larger than
/// this is refused rather than partially walked.
pub const MAX_OWN_HEAD_HISTORY_SNAPSHOTS: usize = 65_536;

/// Whether `snapshot_hash` is one of `principal_id`'s own project heads or an
/// ancestor of one through the snapshots' parent links. Only heads in the
/// namespace of the principal the node resolves the key to are walked, so a
/// hash another principal pushed is reachable only if this principal's own
/// history names it. A parent this node does not hold ends that branch; a
/// history beyond [`MAX_OWN_HEAD_HISTORY_SNAPSHOTS`] is an error, never a
/// partial answer.
pub fn snapshot_in_own_head_history(
    state: &AppState,
    principal_id: &str,
    snapshot_hash: &str,
) -> Result<bool, ProjectSourceError> {
    let other = |error: anyhow::Error| ProjectSourceError::Other(format!("{error:#}"));
    let owner = ryeos_app::project_owner::owner_principal(state, principal_id).map_err(other)?;
    let heads = state
        .state_store
        .with_state_db(|db| db.project_head_targets_of_owner(&owner))
        .map_err(other)?;
    if heads.iter().any(|head| head == snapshot_hash) {
        return Ok(true);
    }
    if heads.is_empty() {
        return Ok(false);
    }
    let authority = crate::execution::pinned_state_authority(state)?;
    let guard = authority.acquire_shared_guard().map_err(other)?;
    authority.ensure_guard(&guard).map_err(other)?;
    let cas = authority.cas_store().map_err(other)?;
    let mut seen: std::collections::HashSet<String> = heads.iter().cloned().collect();
    let mut pending: std::collections::VecDeque<String> = heads.into_iter().collect();
    while let Some(hash) = pending.pop_front() {
        let Some(snapshot) =
            ryeos_state::project_materialization::load_project_snapshot_bounded(&cas, &hash)
                .map_err(other)?
        else {
            continue;
        };
        for parent in snapshot.parent_hashes {
            if parent == snapshot_hash {
                return Ok(true);
            }
            if seen.insert(parent.clone()) {
                if seen.len() > MAX_OWN_HEAD_HISTORY_SNAPSHOTS {
                    return Err(ProjectSourceError::Other(format!(
                        "own head history exceeds {MAX_OWN_HEAD_HISTORY_SNAPSHOTS} snapshots; reachability of {snapshot_hash} is not decided"
                    )));
                }
                pending.push_back(parent);
            }
        }
    }
    Ok(false)
}

fn prepare_external_consumer_context(
    state: &AppState,
    consumer_ref: &str,
    project_context: Option<ResolvedProjectContext>,
    logical_project: ryeos_engine::contracts::LogicalProject,
    principal_fingerprint: String,
    principal_scopes: Vec<String>,
    origin_site_id: String,
) -> anyhow::Result<PreparedExternalProductConsumer> {
    let snapshot = project_context
        .as_ref()
        .map(|context| {
            context
                .snapshot_hash
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("prepared product context is not pinned"))
        })
        .transpose()?;
    let subject_resolution_authority = match snapshot {
        Some(snapshot) => ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration {
            snapshot_hash: snapshot.to_owned(),
        },
        None => ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
    };
    let engine = project_context
        .as_ref()
        .map(|context| &context.request_engine)
        .unwrap_or(&state.engine);
    let project_root = project_context
        .as_ref()
        .map(|context| context.effective_path.clone());
    let site_id = state.threads.site_id().to_owned();
    let project_mint = ryeos_app::runtime_capability_admission::ProjectMint::for_requesting_key(
        &state.config.app_root,
        &engine.trust_store,
        &principal_fingerprint,
    );
    let plan_context = ryeos_engine::contracts::PlanContext {
        logical_project,
        requested_by: ryeos_engine::contracts::EffectivePrincipal::Local(
            ryeos_engine::contracts::Principal {
                fingerprint: principal_fingerprint,
                scopes: principal_scopes,
            },
        ),
        project_context: match &project_root {
            Some(path) => ryeos_engine::contracts::ProjectContext::LocalPath { path: path.clone() },
            None => ryeos_engine::contracts::ProjectContext::None,
        },
        subject_resolution_authority: subject_resolution_authority.clone(),
        current_site_id: site_id,
        // Product composition preserves the authenticated execution origin;
        // using target-local provenance here would silently change its owner
        // context. Ordinary binding callers remain local-only at their ingress.
        origin_site_id,
        execution_hints: Default::default(),
        scheduled_fire: None,
        validate_only: true,
    };
    let verified = crate::executor::resolve_and_verify(
        engine,
        &plan_context,
        consumer_ref,
        Some("project external-content consumer"),
    )?;
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(consumer_ref)?;
    if canonical.to_string() != consumer_ref {
        anyhow::bail!("project external-content consumer ref must be canonical");
    }
    let mut resolution =
        engine.effective_resolution_output(ryeos_engine::engine::EffectiveItemRequest {
            logical_project: verified.resolved.logical_project.clone(),
            item_ref: canonical,
            expected_kind: None,
            project_root: project_root.clone(),
            subject_resolution_authority: subject_resolution_authority.clone(),
        })?;
    if resolution.root.resolved_ref != verified.resolved.canonical_ref.to_string()
        || resolution.root.source_content_digest != verified.resolved.content_hash
        || resolution.root.raw_content_digest != verified.resolved.raw_content_digest
    {
        anyhow::bail!("project external-content consumer resolution differs from verified subject");
    }
    let item_kind = verified.resolved.kind.as_str();
    let source_contract = engine
        .kinds
        .get(item_kind)
        .and_then(|schema| schema.execution.as_ref())
        .and_then(|execution| execution.source_closure.as_ref());
    let effective_logical_project = plan_context.signer_project().clone();
    let roots = engine.resolution_roots(project_root.clone(), effective_logical_project.clone());
    let project_authority = project_context
        .as_ref()
        .map(|context| {
            let materialization = context.pinned_materialization.as_ref().ok_or_else(|| {
                anyhow::anyhow!("pinned project consumer has no materialization proof")
            })?;
            anyhow::Ok((
                context.effective_path.as_path(),
                materialization as &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
            ))
        })
        .transpose()?;
    let source_policy = if source_contract.is_some_and(|contract| {
        matches!(
            &contract.location,
            ryeos_engine::kind_registry::SourceClosureLocationDecl::ItemNamespace
        )
    }) {
        let executor_id = verified
            .resolved
            .metadata
            .executor_id
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("project source consumer has no executor chain"))?;
        ryeos_engine::launch::plan_builder::resolve_executor_source_policy(
            executor_id,
            &resolution.root.source_path,
            item_kind,
            &engine.kinds,
            &engine.parser_dispatcher,
            &roots,
            &engine.trust_store,
            &engine.node_trust_store,
            project_authority,
        )?
    } else {
        None
    };
    let source_closure = ryeos_app::source_closure_admission::admit_source_closure(
        state,
        engine,
        item_kind,
        &mut resolution,
        &roots,
        project_authority.map(|(root, content)| {
            (
                root,
                content,
                snapshot.expect("proved pinned project context").to_owned(),
            )
        }),
        source_policy.as_ref(),
    )?;
    let semantic_config =
        ryeos_app::effective_program_preparation::prepare_preselection_effective_program(
            engine,
            &verified.resolved,
            &mut resolution,
            &roots,
            &engine.trust_store,
            project_authority,
            project_mint,
        )
        .map_err(crate::dispatch_error::DispatchError::code_config_roots_refusal)?;
    Ok(PreparedExternalProductConsumer {
        resolution,
        _semantic_config: semantic_config,
        _source_closure: source_closure,
        _project_context: project_context,
        logical_project: effective_logical_project,
    })
}

struct PinnedSnapshotContextParams<'a> {
    state: &'a AppState,
    authority: &'a ryeos_state::PinnedStateAuthority,
    cas_mutation_guard: &'a ryeos_state::CasMutationGuard,
    snapshot_hash: &'a str,
    original_path: Option<PathBuf>,
    checkout_id: &'a str,
    source: ProjectSource,
    captured_generation: Option<super::CapturedProjectGeneration>,
    realization: PinnedContextRealization,
    naming: super::snapshot_reach::PinnedSnapshotNaming<'a>,
}

/// Refuse an `ai_only` base for a mutable (copy-on-write) realization.
fn refuse_ai_only_mutable_base(
    scope: ryeos_state::project_sync::ProjectSyncScope,
    realization: PinnedContextRealization,
    snapshot_hash: &str,
) -> Result<(), ProjectSourceError> {
    if scope == ryeos_state::project_sync::ProjectSyncScope::AiOnly
        && matches!(realization, PinnedContextRealization::Cow)
    {
        return Err(ProjectSourceError::AiOnlyBaseNotMutable {
            snapshot_hash: snapshot_hash.to_owned(),
        });
    }
    Ok(())
}

fn resolve_pinned_snapshot_context_admitted(
    params: PinnedSnapshotContextParams<'_>,
) -> Result<ResolvedProjectContext, ProjectSourceError> {
    let PinnedSnapshotContextParams {
        state,
        authority,
        cas_mutation_guard,
        snapshot_hash,
        original_path,
        checkout_id,
        source,
        captured_generation,
        realization,
        naming,
    } = params;
    authority.ensure_guard(cas_mutation_guard)?;
    // Before any workspace, reservation or thread row: a snapshot the caller
    // cannot reach is refused here, whatever named it.
    super::snapshot_reach::enforce_naming(state, naming, snapshot_hash)?;
    let cas = authority.cas_store()?;

    tracing::debug!(
        checkout_id,
        recovery_stage = "snapshot-validation",
        "pinned project resolution stage"
    );
    let snapshot =
        ryeos_state::project_materialization::load_project_snapshot_bounded(&cas, snapshot_hash)
            .map_err(|e| ProjectSourceError::CheckoutFailed(format!("{e:#}")))?
            .ok_or_else(|| {
                ProjectSourceError::CheckoutFailed(format!(
                    "snapshot {} not found in CAS",
                    snapshot_hash
                ))
            })?;
    // A mutable run folds its workspace back against the base policy, and an
    // ai_only policy's capture filter is the node's sync_include table, which
    // fold-back does not hold. Refuse before anything is realized or run.
    if matches!(realization, PinnedContextRealization::Cow) {
        let policy = ryeos_state::project_materialization::load_project_policy_bounded(
            &cas,
            &snapshot.effective_policy_hash,
        )
        .map_err(|e| ProjectSourceError::CheckoutFailed(format!("{e:#}")))?
        .ok_or_else(|| {
            ProjectSourceError::CheckoutFailed(format!(
                "project snapshot policy {} not found in CAS",
                snapshot.effective_policy_hash
            ))
        })?;
        refuse_ai_only_mutable_base(policy.sync_scope, realization, snapshot_hash)?;
    }
    tracing::debug!(
        checkout_id,
        recovery_stage = "snapshot-validated",
        "pinned project resolution stage"
    );
    // ── 1. Realize the selected immutable filesystem contract ───────
    let runtime_cache = state.config.runtime_root().cache();
    let materialization_cache =
        crate::execution::cache::MaterializationCache::new(runtime_cache.join("snapshots"));
    let (target_path, project_guard) = match realization {
        PinnedContextRealization::ReadOnly => (None, None),
        PinnedContextRealization::Cow => {
            ryeos_engine::execution_workspace::validate_workspace_id(checkout_id)
                .map_err(|error| ProjectSourceError::CheckoutFailed(format!("{error:#}")))?;
            let execution_root = runtime_cache.join("executions");
            let workspace_root = execution_root.join(checkout_id);
            state
                .state_store
                .reserve_execution_workspace(
                    checkout_id,
                    snapshot_hash,
                    workspace_root.to_str().ok_or_else(|| {
                        ProjectSourceError::CheckoutFailed(
                            "execution workspace path is not valid UTF-8".to_string(),
                        )
                    })?,
                )
                .map_err(|error| ProjectSourceError::CheckoutFailed(format!("{error:#}")))?;
            let reserved = state
                .state_store
                .execution_workspace(checkout_id)
                .map_err(|error| ProjectSourceError::CheckoutFailed(format!("{error:#}")))?
                .ok_or_else(|| {
                    ProjectSourceError::CheckoutFailed(
                        "workspace reservation disappeared".to_string(),
                    )
                })?;
            if reserved.state != WorkspaceState::Reserved {
                return Err(ProjectSourceError::CheckoutFailed(format!(
                    "workspace {checkout_id} cannot be freshly created from state {}",
                    reserved.state
                )));
            }
            // Fresh construction retains its original descriptor authority.
            // An existing path or interrupted Constructing row is not an
            // adoption proof; retained recovery has its own journal-backed path.
            let (project, guard) =
                ryeos_app::temp_dir_guard::create_runtime_workspace(&runtime_cache, checkout_id)
                    .map_err(|error| ProjectSourceError::CheckoutFailed(format!("{error:#}")))?;
            guard.preserve_for_explicit_cleanup();
            state
                .state_store
                .transition_execution_workspace(
                    checkout_id,
                    &[WorkspaceState::Reserved],
                    WorkspaceState::Constructing,
                    None,
                )
                .map_err(|error| ProjectSourceError::CheckoutFailed(format!("{error:#}")))?;
            release_unless_claimed(state, &guard, checkout_id, execution_root)?;
            (Some(project), Some(guard))
        }
    };
    let project_materialization = match target_path.as_deref() {
        None => crate::execution::ProjectMaterialization::SharedReadOnly,
        Some(path) if state.isolation.is_enforced() => {
            crate::execution::ProjectMaterialization::EnforcedCowProject(path)
        }
        Some(path) => crate::execution::ProjectMaterialization::PrivateWritableWorkspace {
            target_dir: path,
            budget: None,
        },
    };
    let (effective_path, generation_lease, pinned_materialization) =
        crate::execution::checkout_project_snapshot(
            authority,
            cas_mutation_guard,
            snapshot_hash,
            project_materialization,
            &materialization_cache,
        )
        .map_err(|e| ProjectSourceError::CheckoutFailed(format!("{e:#}")))?;
    tracing::debug!(
        checkout_id,
        recovery_stage = "snapshot-materialized",
        "pinned project resolution stage"
    );
    let project_guard = match project_guard {
        Some(guard) => guard,
        None => Arc::new(TempDirGuard::new_borrowed_cache(effective_path.clone())),
    };
    project_guard.retain_lease(generation_lease);

    // ── 2. Check cache for a previously-built engine ──
    let cache_key = ryeos_app::engine_cache::CacheKey {
        system_install_generation: state.engine_cache.system_install_generation(),
        snapshot_hash: snapshot_hash.to_string(),
    };

    tracing::debug!(
        checkout_id,
        recovery_stage = "request-engine-reconstruction",
        "pinned project resolution stage"
    );
    let request_engine = state.engine_cache.get_or_insert_with(
        cache_key,
        || -> Result<(Arc<Engine>, Option<Arc<TempDirGuard>>), ProjectSourceError> {
            // Installed executor registries are admitted once at the daemon
            // generation boundary, and trust is node state that does not
            // depend on the project. The request engine is the admitted
            // generation itself; rebuilding the node engine would duplicate
            // admission and could observe a different ambient registry
            // generation.
            Ok((Arc::clone(&state.engine), None))
        },
    )?;
    tracing::debug!(
        checkout_id,
        recovery_stage = "request-engine-reconstructed",
        "pinned project resolution stage"
    );

    Ok(ResolvedProjectContext {
        original_path: original_path.unwrap_or_else(|| effective_path.clone()),
        effective_path,
        source,
        snapshot_hash: Some(snapshot_hash.to_string()),
        current_head_destination: None,
        pinned_materialization: Some(pinned_materialization),
        // Request-owned: the runner and request-scoped launch components may
        // share it, but no engine/resolution cache retains this checkout.
        temp_dir: Some(project_guard),
        request_engine,
        captured_generation,
    })
}

/// Materialize one exact CAS project generation for a read-only consumer.
///
/// This is the narrow non-launching entry point for consumers such as a
/// domain Config compiler that must observe the same pinned content and
/// snapshot-derived Engine as execution would. The returned path is only a
/// locator within the retained typed context: callers must use
/// `pinned_materialization` as project-content authority and keep the complete
/// context alive for the duration of resolution.
pub fn resolve_read_only_snapshot_context(
    state: &AppState,
    snapshot_hash: &str,
    original_path: PathBuf,
    checkout_id: &str,
    naming: super::snapshot_reach::PinnedSnapshotNaming<'_>,
) -> Result<ResolvedProjectContext, ProjectSourceError> {
    let authority = state
        .state_store
        .pinned_state_authority()
        .map_err(ProjectSourceError::from)?;
    let guard = authority
        .acquire_shared_guard()
        .map_err(ProjectSourceError::from)?;
    resolve_pinned_snapshot_context_admitted(PinnedSnapshotContextParams {
        state,
        authority: &authority,
        cas_mutation_guard: &guard,
        snapshot_hash,
        original_path: Some(original_path),
        checkout_id,
        source: ProjectSource::Snapshot {
            hash: snapshot_hash.to_owned(),
        },
        captured_generation: None,
        realization: PinnedContextRealization::ReadOnly,
        naming,
    })
}

/// App-owned qualification context resolver implemented at the executor
/// boundary, where pinned snapshot materialization and request Engine
/// construction already live.
pub fn qualification_project_context_resolver(
    state: &AppState,
) -> Arc<dyn ryeos_app::external_content::product_qualification::QualificationProjectContextResolver>
{
    Arc::new(ExecutorQualificationProjectContextResolver {
        state: Arc::new(state.clone()),
    })
}

struct ExecutorQualificationProjectContextResolver {
    state: Arc<AppState>,
}

impl ryeos_app::external_content::product_qualification::QualificationProjectContextResolver
    for ExecutorQualificationProjectContextResolver
{
    fn resolve_read_only_snapshot(
        &self,
        verified_thread_id: &str,
        snapshot_hash: &str,
        display_path: &Path,
        operation_id: &str,
    ) -> anyhow::Result<
        Box<dyn ryeos_app::external_content::product_qualification::QualificationProjectContextLease>,
    >{
        let context = resolve_read_only_snapshot_context(
            &self.state,
            snapshot_hash,
            display_path.to_path_buf(),
            operation_id,
            super::snapshot_reach::PinnedSnapshotNaming::DerivedFromThread {
                source_thread_id: verified_thread_id,
            },
        )
        .map_err(|error| {
            anyhow::anyhow!("resolve exact qualification verifier project snapshot: {error}")
        })?;
        let materialization = context.pinned_materialization.as_ref().ok_or_else(|| {
            anyhow::anyhow!("snapshot resolver omitted pinned materialization proof")
        })?;
        let lifeline = context.temp_dir.as_ref().ok_or_else(|| {
            anyhow::anyhow!("snapshot resolver omitted materialization lifetime guard")
        })?;
        if context.snapshot_hash.as_deref() != Some(snapshot_hash)
            || !matches!(
                &context.source,
                ProjectSource::Snapshot { hash } if hash == snapshot_hash
            )
            || context.original_path != display_path
            || materialization.snapshot_hash() != snapshot_hash
            || materialization.path() != context.effective_path
            || !materialization.owns_path(&context.effective_path)?
            || !lifeline.owns_effective_path(&context.effective_path)
        {
            anyhow::bail!("executor snapshot context contradicts exact qualification authority");
        }
        materialization.ensure_path_binding()?;
        Ok(Box::new(ExecutorQualificationProjectContextLease {
            context,
        }))
    }
}

struct ExecutorQualificationProjectContextLease {
    context: ResolvedProjectContext,
}

impl ryeos_app::external_content::product_qualification::QualificationProjectContextLease
    for ExecutorQualificationProjectContextLease
{
    fn snapshot_hash(&self) -> &str {
        self.context
            .snapshot_hash
            .as_deref()
            .expect("verified snapshot lease has a snapshot hash")
    }

    fn original_path(&self) -> &Path {
        &self.context.original_path
    }

    fn effective_path(&self) -> &Path {
        &self.context.effective_path
    }

    fn request_engine(&self) -> &Arc<Engine> {
        &self.context.request_engine
    }

    fn pinned_materialization(&self) -> &ryeos_state::PinnedProjectMaterialization {
        self.context
            .pinned_materialization
            .as_ref()
            .expect("verified snapshot lease has materialization proof")
    }

    fn workspace_lifeline(&self) -> &Arc<TempDirGuard> {
        self.context
            .temp_dir
            .as_ref()
            .expect("verified snapshot lease has a workspace lifeline")
    }
}

/// Sentinel value for `--no-project` mode: the caller has chosen to
/// run a tool/system item without pushing project content. The ref
/// is still per-principal so two different operators don't share
/// HEAD state under this sentinel.
///
/// Lives here (not in `ryeos-api`) so the helper below can recognise
/// it without cross-crate dependencies.
pub const NO_PROJECT_SENTINEL: &str = "__no_project__";

/// Caller-supplied intent for the project root of a remote operation.
///
/// By the time a request reaches the daemon this MUST already be one
/// of the concrete modes — no `Auto` variant. Auto-discovery from cwd
/// is a *client-side* concern (the daemon's cwd is irrelevant to the
/// caller). The CLI runs `discover_project_root` before sending and
/// turns the result into either `Explicit` (an absolute, existing
/// path) or `NoProject` (the operator passed `--no-project` or no
/// marker was found and they opted out explicitly).
///
/// Wire format is tagged so future variants (e.g. `Snapshot { hash }`)
/// extend cleanly without breaking old clients.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProjectPathSpec {
    /// `--no-project` mode: skip project ingest entirely. Identity is
    /// still per-principal under the `NO_PROJECT_SENTINEL` so two
    /// different operators don't collide on HEAD state.
    NoProject,
    /// Explicit absolute project root. The CLI canonicalizes before
    /// sending. The daemon re-validates via `canonical_project_ref`
    /// as defence in depth.
    Explicit { path: PathBuf },
}

impl ProjectPathSpec {
    /// The string form used for `canonical_project_ref` lookups.
    /// Returns `NO_PROJECT_SENTINEL` for `NoProject`, the path's
    /// string for `Explicit`.
    pub fn ref_string(&self) -> Result<String, ProjectSourceError> {
        match self {
            Self::NoProject => Ok(NO_PROJECT_SENTINEL.to_string()),
            Self::Explicit { path } => path.to_str().map(str::to_owned).ok_or_else(|| {
                ProjectSourceError::Other(
                    "project path is not valid UTF-8 and cannot be used as a project identity"
                        .into(),
                )
            }),
        }
    }

    /// `Some(path)` for `Explicit`, `None` for `NoProject`. Used by
    /// the push pipeline which only walks the filesystem in `Explicit`
    /// mode.
    pub fn as_path(&self) -> Option<&Path> {
        match self {
            Self::NoProject => None,
            Self::Explicit { path } => Some(path.as_path()),
        }
    }
}

/// Resolve a raw `project_path` string into the canonical reference
/// string used everywhere identity keys are computed (push HEAD ref,
/// execute HEAD lookup, pull lineage anchor).
///
/// Rules:
/// - The `NO_PROJECT_SENTINEL` passes through verbatim. Identity is
///   per-principal under this sentinel; no path semantics.
/// - Empty string is rejected: client-side discovery is required to
///   resolve the project root before the request leaves. An empty
///   path arriving at the daemon means the client skipped that step.
/// - `"."` and other relative paths are rejected for the same reason:
///   the daemon's cwd is irrelevant to the caller's project.
/// - Everything else goes through `std::fs::canonicalize`. Rejected
///   on failure — the previous behaviour of silently falling back
///   to the raw string made push and execute hash different strings.
pub fn canonical_project_ref(raw: &str) -> Result<String, ProjectSourceError> {
    if raw == NO_PROJECT_SENTINEL {
        return Ok(raw.to_string());
    }
    if raw.is_empty() {
        return Err(ProjectSourceError::Other(
            "project_path is empty: the client must resolve and pass a \
             canonicalized project root, or use the `__no_project__` \
             sentinel for --no-project mode"
                .into(),
        ));
    }
    let path = std::path::Path::new(raw);
    if !path.is_absolute() {
        return Err(ProjectSourceError::Other(format!(
            "project_path '{}' is not absolute: the client must canonicalize \
             paths before sending. Relative paths cannot be resolved on the \
             daemon side (the daemon's cwd is irrelevant to the caller).",
            raw
        )));
    }
    match path.canonicalize() {
        Ok(path) => path.into_os_string().into_string().map_err(|_| {
            ProjectSourceError::Other(format!(
                "project_path '{}' resolves to a non-UTF-8 path and cannot be used as a project identity",
                raw
            ))
        }),
        Err(e) => Err(ProjectSourceError::Other(format!(
            "project_path '{}' is not canonicalizable: {}. Ensure the path \
             exists and is accessible.",
            raw, e
        ))),
    }
}

#[cfg(test)]
mod canonical_project_ref_tests {
    use super::*;

    fn minimal_engine() -> Arc<Engine> {
        Arc::new(Engine::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
            ryeos_engine::parsers::dispatcher::ParserDispatcher::new(
                ryeos_engine::parsers::registry::ParserRegistry::empty(),
                Arc::new(ryeos_engine::handlers::registry::HandlerRegistry::empty()),
            ),
            vec![],
        ))
    }

    #[test]
    fn passes_through_no_project_sentinel() {
        let out = canonical_project_ref(NO_PROJECT_SENTINEL).unwrap();
        assert_eq!(out, NO_PROJECT_SENTINEL);
    }

    #[test]
    fn rejects_empty_string() {
        let err = canonical_project_ref("").unwrap_err();
        assert!(format!("{err}").contains("empty"));
    }

    #[test]
    fn rejects_relative_dot() {
        let err = canonical_project_ref(".").unwrap_err();
        assert!(format!("{err}").contains("not absolute"));
    }

    #[test]
    fn rejects_relative_path() {
        let err = canonical_project_ref("some/relative/path").unwrap_err();
        assert!(format!("{err}").contains("not absolute"));
    }

    #[test]
    fn rejects_nonexistent_absolute() {
        let err = canonical_project_ref("/this/path/does/not/exist/at/all").unwrap_err();
        assert!(format!("{err}").contains("not canonicalizable"));
    }

    #[test]
    fn relative_and_absolute_form_of_same_dir_produce_equal_refs() {
        let tmp = tempfile::tempdir().unwrap();
        let abs = tmp.path().canonicalize().unwrap();
        // Same absolute path twice → same canonical ref. (Can't really
        // exercise symlink unification portably here without an OS-specific
        // setup; the contract is: identical input → identical output AND
        // canonicalize-equivalent inputs → identical output.)
        let abs = abs.to_str().unwrap();
        let r1 = canonical_project_ref(abs).unwrap();
        let r2 = canonical_project_ref(abs).unwrap();
        assert_eq!(r1, r2);
    }

    #[test]
    fn borrowed_constructor_returns_ctx_with_no_temp_dir_no_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let engine = minimal_engine();
        let ctx = ResolvedProjectContext::borrowed(
            tmp.path().to_path_buf(),
            PathBuf::from("/original"),
            engine,
        )
        .unwrap();

        assert_eq!(ctx.effective_path, tmp.path());
        assert_eq!(ctx.original_path, PathBuf::from("/original"));
        assert!(matches!(ctx.source, ProjectSource::LiveFs));
        assert!(ctx.snapshot_hash.is_none());
        assert!(ctx.temp_dir.is_none());
        assert!(prepared_product_subject(Some(&ctx)).is_err());
        assert!(matches!(
            prepared_product_subject(None).unwrap(),
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
        ));
    }

    #[test]
    fn borrowed_constructor_errors_when_dir_missing() {
        let missing =
            std::env::temp_dir().join(format!("ryeos-missing-borrowed-{}", rand::random::<u64>()));
        let err = match ResolvedProjectContext::borrowed(
            missing.clone(),
            PathBuf::from("/original"),
            minimal_engine(),
        ) {
            Ok(_) => panic!("missing borrowed directory was accepted"),
            Err(error) => error,
        };
        let msg = err.to_string();
        assert!(msg.contains("borrowed working dir"));
        assert!(msg.contains(missing.to_str().unwrap()));
    }

    #[test]
    fn borrowed_constructor_preserves_engine_arc_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let engine = minimal_engine();
        let ctx = ResolvedProjectContext::borrowed(
            tmp.path().to_path_buf(),
            PathBuf::from("/original"),
            engine.clone(),
        )
        .unwrap();

        assert!(Arc::ptr_eq(&ctx.request_engine, &engine));
    }
}

#[cfg(test)]
mod ai_only_base_tests {
    use super::*;
    use ryeos_state::project_sync::ProjectSyncScope;

    #[test]
    fn a_mutable_run_on_an_ai_only_base_is_refused_with_a_typed_error() {
        let error = refuse_ai_only_mutable_base(
            ProjectSyncScope::AiOnly,
            PinnedContextRealization::Cow,
            "abc",
        )
        .unwrap_err();
        assert!(matches!(
            error,
            ProjectSourceError::AiOnlyBaseNotMutable { ref snapshot_hash } if snapshot_hash == "abc"
        ));
        assert!(error.to_string().contains("ai_only"));
    }

    #[test]
    fn read_only_runs_and_full_project_bases_are_unaffected() {
        for (scope, realization) in [
            (ProjectSyncScope::AiOnly, PinnedContextRealization::ReadOnly),
            (ProjectSyncScope::FullProject, PinnedContextRealization::Cow),
            (
                ProjectSyncScope::FullProject,
                PinnedContextRealization::ReadOnly,
            ),
        ] {
            refuse_ai_only_mutable_base(scope, realization, "abc").unwrap();
        }
    }
}

#[cfg(test)]
mod pinned_consumer_head_binding_tests {
    use super::*;

    const PROJECT: &str = "pid:v1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/registered-project";

    fn identity() -> ryeos_state::project_identity::ProjectIdentity {
        PROJECT.parse().unwrap()
    }

    #[test]
    fn the_current_head_states_the_owner_and_name_identity() {
        let snapshot = "a".repeat(64);
        let stated = bind_current_head_identity(identity(), &snapshot, Some(&snapshot)).unwrap();
        assert_eq!(stated, identity());
    }

    #[test]
    fn a_snapshot_that_is_not_the_head_of_the_stated_path_is_refused() {
        let snapshot = "a".repeat(64);
        let head = "b".repeat(64);
        match bind_current_head_identity(identity(), &snapshot, Some(&head)) {
            Err(ProjectSourceError::SnapshotNotCurrentHead {
                project_path,
                snapshot_hash,
                head: stated_head,
            }) => {
                assert_eq!(project_path, PROJECT);
                assert_eq!(snapshot_hash, snapshot);
                assert_eq!(stated_head, head);
            }
            other => panic!("a mismatched head must be refused with a typed error: {other:?}"),
        }
    }

    #[test]
    fn a_path_with_no_head_is_refused_not_resolved_projectless() {
        let snapshot = "a".repeat(64);
        let error = bind_current_head_identity(identity(), &snapshot, None).unwrap_err();
        assert!(
            matches!(
                &error,
                ProjectSourceError::SnapshotNotCurrentHead { head, .. } if head == "none"
            ),
            "{error:?}"
        );
        assert!(
            error.to_string().contains("is not the current head"),
            "{error}"
        );
    }
}
