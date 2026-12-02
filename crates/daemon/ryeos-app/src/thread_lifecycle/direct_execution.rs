use super::*;
use anyhow::ensure;

mod external_projection;
#[cfg(test)]
pub(crate) use external_projection::external_direct_program_test_fixture;
pub(crate) use external_projection::{
    CompiledExternalDirectProgram, compile_external_direct_program,
    validate_retained_external_direct_program,
};
pub use external_projection::{
    PreparedExternalDirectProjectFile, capsule_requires_external_direct,
    external_direct_environment, prepare_external_direct_project_file,
};

fn persistent_session_spawn_error(error: ryeos_engine::error::EngineError) -> anyhow::Error {
    // Lillux's held-launch owner can prove group cleanup before reporting a
    // target identity. Preserve that typed testimony; absent proof remains
    // fenced. Never infer death from diagnostic text, attempted kill/wait, or
    // a missing PID, including when replaying an older failed admission.
    // Even a generic generation error can follow successful held-process
    // creation: the engine checks its generation again after the operation.
    let contact_uncertain = !matches!(
        error,
        ryeos_engine::error::EngineError::SubprocessSpawnFailed {
            aborted_before_attachment: Some(_),
            ..
        }
    );
    let error = anyhow::Error::new(error).context("spawn persistent session");
    if contact_uncertain {
        error.context(crate::persistent_session::PersistentSessionCleanupUnproved)
    } else {
        error
    }
}

/// Read-only testimony from the existing item-spawn owner. Error text, an
/// absent PID, or an arbitrary engine error never establish no process contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnItemFailureDisposition {
    BeforeContact,
    AbortedBeforeAttachment(lillux::AbortedProcess),
    ScopeRetiredBeforeAttachment,
    ContactUncertain,
}

/// A failed spawn together with the proof available at that exact boundary.
/// Construction is private: only the bounded preparation region and checked
/// held-process cleanup below may authorize borrower settlement.
#[derive(Debug)]
pub struct SpawnItemFailure {
    error: anyhow::Error,
    disposition: SpawnItemFailureDisposition,
}

impl SpawnItemFailure {
    fn before_contact(error: anyhow::Error) -> Self {
        Self {
            error,
            disposition: SpawnItemFailureDisposition::BeforeContact,
        }
    }

    fn engine(error: ryeos_engine::error::EngineError) -> Self {
        let disposition = match &error {
            ryeos_engine::error::EngineError::SubprocessSpawnFailed {
                aborted_before_attachment: Some(proof),
                ..
            } => SpawnItemFailureDisposition::AbortedBeforeAttachment(*proof),
            // The engine also checks its generation AFTER obtaining the held
            // process. A generic error can therefore follow contact; do not
            // classify it by its name or by the absence of a spawn marker.
            _ => SpawnItemFailureDisposition::ContactUncertain,
        };
        Self {
            error: anyhow::Error::new(error).context("spawn item"),
            disposition,
        }
    }

    fn after_identity_failure(
        error: anyhow::Error,
        cleanup: std::result::Result<lillux::AbortedProcess, ryeos_engine::error::EngineError>,
    ) -> Self {
        match cleanup {
            Ok(proof) => Self {
                error,
                disposition: SpawnItemFailureDisposition::AbortedBeforeAttachment(proof),
            },
            Err(cleanup) => Self {
                error: error.context(format!("pending-process cleanup failed: {cleanup}")),
                disposition: SpawnItemFailureDisposition::ContactUncertain,
            },
        }
    }

    fn after_scope_cleanup(
        error: ryeos_engine::error::EngineError,
        cleanup: anyhow::Result<()>,
    ) -> Self {
        match cleanup {
            Ok(()) => Self {
                error: anyhow::Error::new(error).context("spawn item"),
                disposition: SpawnItemFailureDisposition::ScopeRetiredBeforeAttachment,
            },
            Err(cleanup) => Self {
                error: anyhow::Error::new(error)
                    .context("spawn item")
                    .context(format!("resource scope cleanup failed: {cleanup:#}")),
                disposition: SpawnItemFailureDisposition::ContactUncertain,
            },
        }
    }

    pub fn disposition(&self) -> SpawnItemFailureDisposition {
        self.disposition
    }

    pub fn contact_is_settled(&self) -> bool {
        !matches!(
            self.disposition,
            SpawnItemFailureDisposition::ContactUncertain
        )
    }

    pub fn into_error(self) -> anyhow::Error {
        anyhow::Error::new(self)
    }
}

impl std::fmt::Display for SpawnItemFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.error)
    }
}

impl std::error::Error for SpawnItemFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}

fn abort_spawned_with_resource_reservation(
    state: &crate::state::AppState,
    reservation: Option<&crate::runtime_db::ProcessResourceReservationRecord>,
    spawned: ryeos_engine::dispatch::SpawnedExecutionAwaitingAttachment,
) -> std::result::Result<lillux::AbortedProcess, ryeos_engine::error::EngineError> {
    let proof = spawned.abort_and_reap()?;
    if let Some(reservation) = reservation {
        crate::execution_resources::cleanup_process_resource_reservation(state, reservation)
            .map_err(|error| {
                ryeos_engine::error::EngineError::Internal(format!(
                    "held process was reaped but resource reservation cleanup failed: {error:#}"
                ))
            })?;
    }
    Ok(proof)
}

fn abort_spawned_item_with_reservations(
    state: &crate::state::AppState,
    resource: Option<&crate::runtime_db::ProcessResourceReservationRecord>,
    thread_scope: Option<&crate::runtime_db::ThreadProcessScopeReservationRecord>,
    spawned: ryeos_engine::dispatch::SpawnedExecutionAwaitingAttachment,
) -> std::result::Result<lillux::AbortedProcess, ryeos_engine::error::EngineError> {
    let proof = spawned.abort_and_reap()?;
    let cleanup = match (resource, thread_scope) {
        (Some(reservation), None) => {
            crate::execution_resources::cleanup_process_resource_reservation(state, reservation)
        }
        (None, Some(reservation)) => {
            crate::execution_resources::cleanup_thread_scope_only(state, reservation)
        }
        (None, None) => Ok(()),
        (Some(_), Some(_)) => Err(anyhow!("item launch owns conflicting scope reservations")),
    };
    cleanup.map_err(|error| {
        ryeos_engine::error::EngineError::Internal(format!(
            "held process was reaped but scope reservation cleanup failed: {error:#}"
        ))
    })?;
    Ok(proof)
}

/// Stable target-side root for project-relative paths retained in a direct
/// execution plan. A daemon workspace is operational state selected after
/// admission; its thread-specific host path must not fragment artifact,
/// capsule, or replay identity.
pub const ADMITTED_DIRECT_PROJECT_ROOT: &str = ryeos_state::objects::ADMITTED_DIRECT_PROJECT_ROOT;

/// Reconstruct this child's normalized declaration authority independently of
/// the finalized operational realization union, which may also contain parent
/// entries admitted only for sealed byte reuse.
pub fn effective_child_external_content_declarations(
    engine: &ryeos_engine::engine::Engine,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> Result<Option<Vec<ryeos_engine::external_content::ExternalContentDeclaration>>> {
    let canonical =
        ryeos_engine::canonical_ref::CanonicalRef::parse(&resolution.root.resolved_ref)?;
    let schema = engine.kinds.get(&canonical.kind).ok_or_else(|| {
        anyhow!(
            "effective child kind `{}` is not registered",
            canonical.kind
        )
    })?;
    let contract = schema.external_content_contract();
    let declarer = ryeos_engine::external_content::declaring_authority(resolution)?;
    let mut declared_resolution = resolution.clone();
    declared_resolution
        .composed
        .derived
        .remove(ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY);
    ryeos_engine::external_content::effective_external_content_declarations(
        &declared_resolution,
        contract,
        declarer,
    )
}

/// Declarations a `realization:` command may resolve in: only those of the
/// owner that supplied the interpreter. `root` is the launched item's own
/// effective declarations. A runtime owner never reads them as its own, and the
/// root owner never reads the runtime's; an id declared by both is refused
/// because the command would otherwise have two owners.
fn owned_realization_declarations(
    root: Option<Vec<ryeos_engine::external_content::ExternalContentDeclaration>>,
    owner: &ryeos_engine::contracts::RealizationCommandOwner,
    runtime_contract: Option<&ryeos_engine::kind_registry::KindExternalContentDecl>,
) -> Result<Vec<ryeos_engine::external_content::ExternalContentDeclaration>> {
    use ryeos_engine::contracts::RealizationCommandOwner;
    match owner {
        RealizationCommandOwner::Root => {
            root.ok_or_else(|| {
                crate::operator_external_content::product_composition::standing_realization_refused(
                    crate::operator_external_content::product_composition::REALIZATION_COMMAND_UNDECLARED,
                    "realization command requires a child-owned declaration",
                )
            })
        }
        RealizationCommandOwner::Runtime {
            source_root,
            source_space,
            authored,
            ..
        } => {
            let owned =
                ryeos_engine::external_content::runtime_owned_external_content_declarations(
                    source_root,
                    *source_space,
                    authored,
                    runtime_contract,
                )?;
            if let Some(duplicate) = owned.iter().find(|declaration| {
                root.as_ref()
                    .is_some_and(|root| root.iter().any(|entry| entry.id == declaration.id))
            }) {
                return Err(anyhow::Error::new(
                    ryeos_engine::error::EngineError::RealizationIdDeclaredTwice {
                        id: duplicate.id.clone(),
                    },
                ));
            }
            Ok(owned)
        }
    }
}

/// The declaration of a runtime-owned product slot a `realization:` command
/// names, built from the launch's standing realization record. Fails closed:
/// a slot with no record is refused typed, and so is one the applied profile
/// leaves to the host interpreter, because a `realization:` command contradicts
/// a host line. `None` means the id names no product slot of the owner, so it
/// resolves among the owner's literal declarations or not at all.
fn runtime_owned_standing_declaration(
    owner: &ryeos_engine::contracts::RealizationCommandOwner,
    realization_id: &str,
    standing: Option<&ryeos_engine::external_content::StandingRuntimeRealizations>,
    runtime_contract: Option<&ryeos_engine::kind_registry::KindExternalContentDecl>,
    root: Option<&[ryeos_engine::external_content::ExternalContentDeclaration]>,
) -> Result<Option<ryeos_engine::external_content::ExternalContentDeclaration>> {
    use crate::operator_external_content::product_composition::{
        STANDING_REALIZATION_HOST_SLOT, STANDING_REALIZATION_MISSING,
        STANDING_REALIZATION_SLOT_DISAGREES, standing_realization_refused,
    };
    use ryeos_engine::external_content::StandingRuntimeSource;
    let ryeos_engine::contracts::RealizationCommandOwner::Runtime {
        resolved_ref,
        source_root,
        source_space,
        authored,
        ..
    } = owner
    else {
        return Ok(None);
    };
    let declarer =
        ryeos_engine::external_content::runtime_declaring_authority(source_root, *source_space)?;
    let Some(shape) = ryeos_engine::external_content::authored_external_content_shape(
        authored,
        runtime_contract,
        declarer,
    )?
    else {
        return Ok(None);
    };
    let Some(slot) = shape
        .product_slots
        .iter()
        .find(|slot| slot.id == realization_id)
    else {
        return Ok(None);
    };
    let record = standing
        .and_then(|standing| standing.get(resolved_ref, realization_id))
        .ok_or_else(|| {
            standing_realization_refused(
                STANDING_REALIZATION_MISSING,
                format!(
                    "no standing realization is recorded for slot `{realization_id}` of `{resolved_ref}`"
                ),
            )
        })?;
    let StandingRuntimeSource::Pinned {
        manifest_hash,
        kind,
        mount_root,
        mount,
        ..
    } = &record.source
    else {
        return Err(standing_realization_refused(
            STANDING_REALIZATION_HOST_SLOT,
            format!(
                "slot `{realization_id}` of `{resolved_ref}` is left to the host interpreter, so a realization command cannot name it"
            ),
        ));
    };
    if slot.kind != *kind || slot.mount_root != *mount_root || slot.mount != *mount {
        return Err(standing_realization_refused(
            STANDING_REALIZATION_SLOT_DISAGREES,
            format!(
                "standing realization of slot `{realization_id}` of `{resolved_ref}` disagrees with the slot the runtime declares"
            ),
        ));
    }
    if root.is_some_and(|root| root.iter().any(|entry| entry.id == realization_id)) {
        return Err(anyhow::Error::new(
            ryeos_engine::error::EngineError::RealizationIdDeclaredTwice {
                id: realization_id.to_owned(),
            },
        ));
    }
    Ok(Some(
        ryeos_engine::external_content::ExternalContentDeclaration {
            id: slot.id.clone(),
            kind: slot.kind,
            mode: ryeos_engine::external_content::ExternalContentMode::Pinned,
            locator: None,
            bundle_binary: None,
            digest: Some(manifest_hash.clone()),
            exclude: Vec::new(),
            metadata_hint: None,
            qualification_allowance: None,
            mount_root: slot.mount_root,
            mount: slot.mount.clone(),
        },
    ))
}

fn ensure_realization_command_declaration_matches(
    declaration: &ryeos_engine::external_content::ExternalContentDeclaration,
    realization: &ryeos_engine::external_realization::RealizedExternalContent,
) -> Result<()> {
    if declaration.kind != ryeos_engine::external_content::ExternalContentKind::Tree
        || declaration.mode != ryeos_engine::external_content::ExternalContentMode::Pinned
    {
        bail!(
            "realization command requires a child-owned pinned tree declaration, got `{}`",
            declaration.id
        );
    }
    if realization.kind != ryeos_state::objects::ExternalContentKind::Tree
        || realization.mode != ryeos_state::objects::ExternalContentMode::Pinned
    {
        bail!(
            "realization command requires a pinned tree realization, got `{}`",
            realization.id
        );
    }
    if declaration.id != realization.id
        || declaration.digest.as_deref() != Some(realization.manifest_hash.as_str())
        || declaration.mount_root != realization.mount_root
        || declaration.mount != realization.mount
    {
        bail!(
            "realization command declaration and admitted realization identity disagree for `{}`",
            declaration.id
        );
    }
    Ok(())
}

/// Result of spawning the engine pipeline.
pub struct SpawnedItemAwaitingAttachment {
    pub pid: u32,
    pub pgid: i64,
    pub process_identity: crate::process::ExecutionProcessIdentity,
    /// Spawn-time metadata derived from the engine `SubprocessSpec`
    /// (e.g. `native_async` cancellation policy). Persisted alongside
    /// pid/pgid so the daemon shutdown / cancel paths can route
    /// termination without re-loading the spec.
    pub launch_metadata: crate::launch_metadata::RuntimeLaunchMetadata,
    state: crate::state::AppState,
    resource_reservation: Option<crate::runtime_db::ProcessResourceReservationRecord>,
    thread_scope_reservation: Option<crate::runtime_db::ThreadProcessScopeReservationRecord>,
    spawned: ryeos_engine::dispatch::SpawnedExecutionAwaitingAttachment,
}

/// Typed release failure that keeps the engine's cleanup testimony.
#[derive(Debug, thiserror::Error)]
pub enum ItemReleaseError {
    /// Refused before Lillux release; the held process was dropped without
    /// abort proof, so its cleanup is unproved.
    #[error("resource occupancy release contract is incomplete")]
    IncompleteOccupancyContract,
    #[error("release item after durable attachment")]
    Release(#[source] ryeos_engine::error::EngineError),
}

impl ItemReleaseError {
    /// True only when Lillux proved child/wrapper and scope cleanup.
    pub fn cleanup_is_settled(&self) -> bool {
        matches!(
            self,
            Self::Release(ryeos_engine::error::EngineError::AttachmentReleaseFailed { source })
                if source.cleanup_is_settled()
        )
    }
}

impl SpawnedItemAwaitingAttachment {
    pub fn release_after_attachment(self) -> std::result::Result<RunningItem, ItemReleaseError> {
        let running = match (
            self.process_identity.resource_occupancy_limit.clone(),
            self.process_identity.resource_cleanup_allowance_ms,
        ) {
            (Some(limit), Some(cleanup_ms)) => {
                self.spawned.release_after_attachment_with_occupancy(
                    limit,
                    std::time::Duration::from_millis(cleanup_ms),
                )
            }
            (None, None) => self.spawned.release_after_attachment(),
            _ => return Err(ItemReleaseError::IncompleteOccupancyContract),
        }
        .map_err(ItemReleaseError::Release)?;
        Ok(RunningItem {
            process_identity: self.process_identity,
            launch_metadata: self.launch_metadata,
            running,
        })
    }

    pub fn abort_and_reap(self) -> Result<()> {
        self.spawned
            .abort_and_reap()
            .map(|_| ())
            .map_err(|error| anyhow!("abort item awaiting attachment: {error}"))?;
        if let Some(reservation) = self.resource_reservation
            && self
                .state
                .state_store
                .process_resource_reservation(
                    &reservation.owner_kind,
                    &reservation.owner_coordinate,
                )?
                .is_some()
        {
            let evidence =
                crate::runtime_db::ProcessResourceCleanupEvidence::capture(&self.process_identity)?;
            crate::execution_resources::settle_process_resource_operations_after_cleanup(
                &self.state,
                &self.process_identity,
                &evidence,
            )?;
            crate::execution_resources::cleanup_process_resource_reservation(
                &self.state,
                &reservation,
            )?;
        }
        if let Some(reservation) = self.thread_scope_reservation
            && self
                .state
                .state_store
                .thread_process_scope_reservation(&reservation.thread_id)?
                .is_some()
        {
            crate::execution_resources::cleanup_thread_scope_only(&self.state, &reservation)?;
        }
        Ok(())
    }
}

pub struct RunningItem {
    pub process_identity: crate::process::ExecutionProcessIdentity,
    pub launch_metadata: crate::launch_metadata::RuntimeLaunchMetadata,
    running: ryeos_engine::dispatch::RunningExecution,
}

/// A kind-neutral persistent subprocess held at Lillux's attachment boundary.
///
/// Exclusive session owners must durably attach [`Self::process_identity`]
/// before calling [`Self::release_after_attachment`]. Pooled sessions may
/// attach ownership to their in-memory pool and release immediately.
pub struct SpawnedPersistentSessionAwaitingAttachment {
    pub process_identity: crate::process::ExecutionProcessIdentity,
    state: crate::state::AppState,
    resource_reservation: Option<crate::runtime_db::ProcessResourceReservationRecord>,
    spawned: ryeos_engine::dispatch::SpawnedExecutionAwaitingAttachment,
}

impl SpawnedPersistentSessionAwaitingAttachment {
    pub fn release_after_attachment(self) -> Result<ryeos_engine::dispatch::RunningExecution> {
        match (
            self.process_identity.resource_occupancy_limit.clone(),
            self.process_identity.resource_cleanup_allowance_ms,
        ) {
            (Some(limit), Some(cleanup_ms)) => {
                self.spawned.release_after_attachment_with_occupancy(
                    limit,
                    std::time::Duration::from_millis(cleanup_ms),
                )
            }
            (None, None) => self.spawned.release_after_attachment(),
            _ => return Err(anyhow!("resource occupancy release contract is incomplete")),
        }
        .map_err(anyhow::Error::new)
        .context("release daemon-owned persistent session")
    }

    pub fn abort_and_reap(self) -> Result<()> {
        self.spawned
            .abort_and_reap()
            .map(|_| ())
            .map_err(|error| anyhow!("abort persistent session awaiting attachment: {error}"))?;
        if let Some(reservation) = self.resource_reservation
            && self
                .state
                .state_store
                .process_resource_reservation(
                    &reservation.owner_kind,
                    &reservation.owner_coordinate,
                )?
                .is_some()
        {
            let evidence =
                crate::runtime_db::ProcessResourceCleanupEvidence::capture(&self.process_identity)?;
            crate::execution_resources::settle_process_resource_operations_after_cleanup(
                &self.state,
                &self.process_identity,
                &evidence,
            )?;
            crate::execution_resources::cleanup_process_resource_reservation(
                &self.state,
                &reservation,
            )?;
        }
        Ok(())
    }
}

impl RunningItem {
    /// Protocol observation over the same attached process used by ordinary
    /// Tools; do not build a second launcher to read framed stdout.
    pub fn take_stdout_reader(&mut self) -> Option<lillux::ProcessStdoutReader> {
        self.running.take_stdout_reader()
    }

    pub fn abort(self) {
        self.running.abort();
    }

    /// Block until subprocess completes.
    pub fn wait(self) -> ExecutionCompletion {
        let limit = self.process_identity.resource_occupancy_limit.clone();
        let cleanup = self.process_identity.resource_cleanup_allowance_ms;
        self.running.wait_interruptible(move || {
            crate::process::resource_service_window_exhausted(limit.as_ref(), cleanup)
        })
    }

    pub fn wait_interruptible(self, mut interrupted: impl FnMut() -> bool) -> ExecutionCompletion {
        let limit = self.process_identity.resource_occupancy_limit.clone();
        let cleanup = self.process_identity.resource_cleanup_allowance_ms;
        self.running.wait_interruptible(move || {
            interrupted()
                || crate::process::resource_service_window_exhausted(limit.as_ref(), cleanup)
        })
    }

    pub fn wait_with_stdout<T: Send, E: Send>(
        self,
        observe: impl FnOnce(lillux::ProcessStdoutReader) -> std::result::Result<T, E> + Send,
    ) -> (
        ExecutionCompletion,
        std::result::Result<T, lillux::ProcessObservationError<E>>,
    ) {
        let limit = self.process_identity.resource_occupancy_limit.clone();
        let cleanup = self.process_identity.resource_cleanup_allowance_ms;
        self.running
            .wait_with_stdout_interruptible(observe, move || {
                crate::process::resource_service_window_exhausted(limit.as_ref(), cleanup)
            })
    }
}

/// A verified, fully built item plan retained from callback credential minting
/// through spawn. Its timeout comes from the exact plan the engine executes, so
/// credential lifetime cannot drift from a later plan rebuild.
pub struct PreparedItemPlan {
    plan: ExecutionPlan,
    pub timeout_secs: u64,
    root_subject_source_identity: ryeos_state::objects::DirectRootSourceIdentity,
    admitted_command: Option<ryeos_engine::isolation::IsolationAdmittedCommand>,
    realization_command: Option<PreparedRealizationCommand>,
    resource_policy: PersistentSessionResourcePolicy,
    persistent_session_capsule_hash: Option<String>,
    /// Set by closure admission when a captured plan's callback authority was
    /// admitted through the captured-compatible protocol class.
    captured_callback_class: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PersistentSessionResourcePolicy {
    Ordinary,
    QualificationNoResources,
}

/// The Q process journal has no resource or financial owner. Check the signed
/// target itself as well as the node's current selection, so even a changed
/// selector or an unexpected financial ceiling fails before process contact.
fn require_qualification_no_resources(
    target: Option<&ryeos_engine::contracts::ExecutionTargetRequirement>,
    selected: &crate::execution_resources::SelectedExecutionResources,
) -> Result<()> {
    ensure!(
        target.is_none_or(|target| target.resources.is_empty())
            && selected.selections().is_empty()
            && selected.devices().is_none()
            && selected.accounting_authorities().is_empty()
            && selected.max_concurrent_exclusive_allocations().is_none()
            && selected.cleanup_allowance_ms().is_none(),
        "qualification-only Worker cannot select execution resources or financial operations"
    );
    Ok(())
}

/// Portable coordinate for an executable member of one admitted realization.
///
/// The app layer owns this identity because it is persisted in the launch
/// capsule. The executor may use the coordinate to select an already-bound
/// materialization, but it must not reinterpret or reconstruct it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedRealizationCommand {
    realization_id: String,
    manifest_hash: String,
    mount_root: ryeos_state::objects::ExternalContentMountRoot,
    mount: String,
    relative_path: String,
    executable_blob_hash: String,
}

impl PreparedRealizationCommand {
    pub fn realization_id(&self) -> &str {
        &self.realization_id
    }

    pub fn manifest_hash(&self) -> &str {
        &self.manifest_hash
    }

    pub fn mount(&self) -> &str {
        &self.mount
    }

    pub fn mount_root(&self) -> ryeos_state::objects::ExternalContentMountRoot {
        self.mount_root
    }

    pub fn relative_path(&self) -> &Path {
        Path::new(&self.relative_path)
    }

    pub fn executable_blob_hash(&self) -> &str {
        &self.executable_blob_hash
    }
}

impl PreparedItemPlan {
    /// Borrow the complete admitted command selected for this finalized spawn.
    /// A qualification child may clone this authority while the parent retains
    /// its process inputs. Realization members retain their pinned tree binding;
    /// neither variant may be reconstructed from a path after admission.
    pub fn admitted_command_for_scoped_producer(
        &self,
    ) -> Result<ryeos_engine::isolation::IsolationAdmittedCommand> {
        match self.admitted_command.as_ref() {
            Some(command) => Ok(command.clone()),
            None => bail!("scoped producer verifier executable is not bound"),
        }
    }

    /// Select the exact node-owned endpoint from the finalized signed subject,
    /// before sealing the ordinary plan/capsule/effect identity. This is content
    /// selection only, not permission to allocate or to replace local isolation.
    /// The placement owner still has to qualify the selected execution mechanism.
    pub fn bind_finalized_execution_endpoint(
        &mut self,
        state: &crate::state::AppState,
        engine: &ryeos_engine::engine::Engine,
        resolution: &ryeos_engine::resolution::ResolutionOutput,
    ) -> Result<()> {
        self.bind_execution_endpoint_from_bindings(
            &state.node_config.external_execution,
            engine,
            resolution,
        )
    }

    fn bind_execution_endpoint_from_bindings(
        &mut self,
        bindings: &[crate::node_config::sections::external_execution::InstalledExternalExecutionBinding],
        engine: &ryeos_engine::engine::Engine,
        resolution: &ryeos_engine::resolution::ResolutionOutput,
    ) -> Result<()> {
        if resolution.root.resolved_ref != self.plan.root_ref {
            bail!("execution endpoint subject differs from the prepared direct plan");
        }
        let execution = engine
            .kinds
            .get(&self.plan.item_kind)
            .and_then(|schema| schema.execution.as_ref())
            .ok_or_else(|| anyhow!("direct endpoint subject has no execution schema"))?;
        let requirement = execution.project_endpoint_requirement(&resolution.composed.composed)?;
        if self.plan.external_endpoint_binding.is_some()
            && self.plan.endpoint_requirement != requirement
        {
            bail!("sealed direct endpoint requirement cannot be reselected");
        }
        let binding_identity = match &requirement {
            ryeos_engine::contracts::ExecutionEndpointRequirement::Local {} => None,
            ryeos_engine::contracts::ExecutionEndpointRequirement::External {
                binding_id, ..
            } => {
                let binding = bindings
                    .iter()
                    .find(|binding| binding.id() == binding_id)
                    .ok_or_else(|| anyhow!("signed direct execution endpoint is not installed"))?;
                // Reverify the exact signed generation, not a path or an
                // author-supplied digest. Worker recipes cannot authorize an
                // ordinary command by supplying synthetic provider fields.
                binding.retained_generation()?;
                if !matches!(
                    binding.backend_contract().workload,
                    crate::node_config::sections::external_execution::ExternalWorkloadBinding::DirectCommand {}
                ) {
                    bail!("direct execution endpoint requires an ordinary-command binding");
                }
                Some(ryeos_engine::contracts::ExternalEndpointBindingIdentity {
                    binding_id: binding.id().to_owned(),
                    binding_digest: binding.digest().to_owned(),
                })
            }
        };
        if self.plan.external_endpoint_binding.is_some()
            && self.plan.external_endpoint_binding != binding_identity
        {
            bail!("sealed direct endpoint binding cannot be replaced by a current generation");
        }
        self.plan.endpoint_requirement = requirement;
        self.plan.external_endpoint_binding = binding_identity;
        self.plan.validate_endpoint_for_sealing()?;
        Ok(())
    }

    pub fn target_requirement(
        &self,
    ) -> Option<&ryeos_engine::contracts::ExecutionTargetRequirement> {
        self.plan.target_requirement.as_ref()
    }

    pub fn execution_plan(&self) -> &ExecutionPlan {
        &self.plan
    }

    /// Check an external ordinary plan before thread birth, without fabricating
    /// its eventual born-thread program or granting contact. The exact retained
    /// capsule, current launch claim and guest-native readiness must still be
    /// joined by the placement owner before execution can be released.
    pub fn preflight_external_execution(
        &self,
        state: &crate::state::AppState,
        protocol: &ryeos_engine::protocols::VerifiedProtocol,
        project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
    ) -> Result<()> {
        self.plan.validate_endpoint_for_sealing()?;
        if matches!(
            self.plan.endpoint_requirement,
            ryeos_engine::contracts::ExecutionEndpointRequirement::Local {}
        ) {
            return Ok(());
        }
        external_projection::validate_external_direct_project_authority(project_authority)?;
        external_projection::validate_external_direct_plan(&self.plan, &protocol.descriptor)?;
        let endpoint = self
            .plan
            .external_endpoint_binding
            .as_ref()
            .ok_or_else(|| anyhow!("external direct endpoint has not been sealed"))?;
        let spec = external_projection::ordinary_direct_subprocess(&self.plan)?;
        let required_features = external_projection::required_direct_feature_claims(&self.plan)?;
        crate::external_placement::preflight_external_direct_endpoint(
            state,
            &self.plan.endpoint_requirement,
            endpoint,
            spec.timeout_secs,
            &required_features,
        )?;
        Ok(())
    }

    pub fn consumes_source_members(&self) -> bool {
        self.plan.nodes.iter().any(|node| match node {
            ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } => spec
                .args
                .iter()
                .any(|arg| matches!(arg, PlanArgument::AdmittedSourceMember { .. })),
            _ => false,
        })
    }

    /// Redeem symbolic members only in the concrete spawn copy, after source
    /// admission and materialization. Retained capsules keep the symbolic plan.
    pub fn bind_source_members(
        &mut self,
        mut resolve: impl FnMut(&str) -> Result<String>,
    ) -> Result<()> {
        for node in &mut self.plan.nodes {
            if let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } = node {
                for arg in &mut spec.args {
                    if let PlanArgument::AdmittedSourceMember { relative_path } = arg {
                        ryeos_engine::runtime::validate_source_member_path(relative_path)?;
                        *arg = PlanArgument::literal(resolve(relative_path)?);
                    }
                }
            }
        }
        Ok(())
    }

    /// Freeze independently admitted parent restrictions into the child's
    /// existing serialized plan before capsule admission. Recovery then reads
    /// this plan; it must not infer a new ceiling from a mutable parent row.
    pub fn restrict_isolation_authority(
        &mut self,
        filesystem: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
        network: ryeos_engine::isolation::IsolationNetworkAuthorityCeiling,
        resources: ryeos_engine::contracts::ExecutionResourceAuthorityCeiling,
    ) {
        self.plan.filesystem_authority_ceiling =
            self.plan.filesystem_authority_ceiling.intersect(filesystem);
        self.plan.network_authority_ceiling =
            self.plan.network_authority_ceiling.intersect(network);
        self.plan.resource_authority_ceiling =
            self.plan.resource_authority_ceiling.intersect(resources);
    }

    /// A private admitted-input root intentionally omits ambient project
    /// dependencies such as `.venv`. Refuse a plan whose interpreter was
    /// selected from the live project instead of relocating that path into a
    /// sparse workspace where it is absent (or letting captured launcher bytes
    /// hide undeclared site-packages).
    pub fn ensure_no_project_local_interpreter(&self, project_root: &Path) -> Result<()> {
        let spec = match self.plan.nodes.first() {
            Some(ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. }) => spec,
            _ => return Ok(()),
        };
        let command_is_project_local = Path::new(&spec.cmd).starts_with(project_root);
        let project_interpreter = if command_is_project_local {
            Some(spec.cmd.as_str())
        } else {
            spec.env_sources.iter().find_map(|(name, source)| {
                (*source == ryeos_engine::contracts::RuntimeEnvSource::RuntimeInterpreter)
                    .then(|| spec.env.get(name))
                    .flatten()
                    .filter(|value| Path::new(value.as_str()).starts_with(project_root))
                    .map(String::as_str)
            })
        };
        if let Some(interpreter) = project_interpreter {
            return Err(ryeos_engine::error::EngineError::InterpreterNotAdmitted {
                command: PathBuf::from(interpreter),
                canonical: PathBuf::from(interpreter),
                rule: ryeos_engine::error::InterpreterRule::ProjectInterpreterForPrivateInput,
            }
            .into());
        }
        Ok(())
    }

    /// Replace the concrete project workspace with its stable logical target
    /// before artifact identity and closure admission. The returned root is
    /// retained in the capsule; a mutable spawn copy is relocated to the
    /// selected concrete workspace immediately before execution.
    pub fn bind_logical_project_root(
        &mut self,
        concrete_project_root: Option<&Path>,
    ) -> Result<Option<PathBuf>> {
        let logical_project_root =
            concrete_project_root.map(|_| PathBuf::from(ADMITTED_DIRECT_PROJECT_ROOT));
        relocate_admitted_direct_plan(
            &mut self.plan,
            concrete_project_root,
            logical_project_root.as_deref(),
        )?;
        if let Some(command) = &self.realization_command {
            let execution_path = command
                .mount_root
                .destination(logical_project_root.as_deref(), &command.mount)?
                .join(&command.relative_path);
            let spec = first_subprocess_spec_mut(&mut self.plan)?;
            spec.cmd = execution_path.display().to_string();
            spec.verified_command = Some(
                ryeos_engine::contracts::PlanVerifiedCommand::CapturedContent {
                    code: ryeos_engine::isolation::IsolationVerifiedCode {
                        source_path: execution_path,
                        content_hash: command.executable_blob_hash.clone(),
                    },
                },
            );
        }
        Ok(logical_project_root)
    }

    /// Resolve a signed `realization:<id>/<member>` command from this direct
    /// execution's own finalized external-realization set.
    ///
    /// Choose the arm of a runtime's slot interpreter from this launch's
    /// standing record, and only from it. A plan without a slot interpreter is
    /// untouched. Idempotent: a second call re-checks the record and must
    /// reach the arm already taken. Every path that binds or captures the
    /// command calls this first.
    pub fn select_slot_interpreter(
        &mut self,
        resolution: &ryeos_engine::resolution::ResolutionOutput,
    ) -> Result<Option<ryeos_engine::contracts::SlotArm>> {
        let spec = first_subprocess_spec_mut(&mut self.plan)?;
        Ok(ryeos_engine::external_content::select_slot_interpreter_arm(
            spec, resolution,
        )?)
    }

    /// Capture the host interpreter's verified content identity for a
    /// restart-recoverable launch whose slot took the host arm. Plan
    /// preparation could not do it: until the arm is chosen the command is the
    /// pinned arm's symbolic command. A no-op for any other plan.
    pub fn capture_selected_host_interpreter(
        &mut self,
        isolation: &ryeos_engine::isolation::IsolationRuntime,
        lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority,
        resolved: &ResolvedExecutionRequest,
        live_access: Option<&ryeos_engine::isolation::IsolationLiveAccessAuthority>,
    ) -> Result<()> {
        if lifecycle_authority.recovery
            != ryeos_state::objects::ExecutionRecoveryAuthority::RestartRecoverable
        {
            return Ok(());
        }
        let spec = first_subprocess_spec_mut(&mut self.plan)?;
        let took_host = spec
            .execution
            .slot_interpreter
            .as_ref()
            .is_some_and(|slot| slot.selected == Some(ryeos_engine::contracts::SlotArm::Host));
        if !took_host || spec.verified_command.is_some() {
            return Ok(());
        }
        let project_root = match &resolved.plan_context.project_context {
            ProjectContext::LocalPath { path } => Some(path.as_path()),
            ProjectContext::None
            | ProjectContext::SnapshotHash { .. }
            | ProjectContext::ProjectRef { .. } => None,
        };
        let captured = isolation
            .capture_verified_command(Path::new(&spec.cmd), project_root, live_access)
            .map_err(|error| {
                super::engine_error_in_context("capture direct executable identity", error)
            })?;
        spec.verified_command =
            Some(ryeos_engine::contracts::PlanVerifiedCommand::CapturedContent { code: captured });
        Ok(())
    }

    /// This deliberately happens at child admission, not in a parent launch
    /// preparer. The selector supplies no path or bytes: the finalized program
    /// supplies the exact manifest, the manifest supplies the executable blob
    /// identity, and target-local external-content admission has already
    /// proved the consumer binding. The retained command coordinate preserves
    /// the complete tree layout; the exact member descriptor is promoted to
    /// executable authority only after that tree has been materialized for
    /// this spawn.
    pub fn bind_realization_command(
        &mut self,
        state: &crate::state::AppState,
        engine: &ryeos_engine::engine::Engine,
        resolution: &ryeos_engine::resolution::ResolutionOutput,
        isolation: &ryeos_engine::isolation::IsolationRuntime,
    ) -> Result<bool> {
        let authority = state.state_store.pinned_state_authority()?;
        let guard = authority.acquire_shared_guard()?;
        self.bind_realization_command_guarded(&authority, &guard, engine, resolution, isolation)
    }

    /// Guard-aware form for callers that already hold one CAS mutation guard
    /// across a larger admission proof. This preserves the same realization
    /// and executable-member checks without recursively acquiring authority.
    pub fn bind_realization_command_guarded(
        &mut self,
        authority: &ryeos_state::PinnedStateAuthority,
        guard: &ryeos_state::CasMutationGuard,
        engine: &ryeos_engine::engine::Engine,
        resolution: &ryeos_engine::resolution::ResolutionOutput,
        isolation: &ryeos_engine::isolation::IsolationRuntime,
    ) -> Result<bool> {
        authority.ensure_guard(guard)?;
        self.select_slot_interpreter(resolution)?;
        let Some((selector, owner)) = self.realization_command_selector()? else {
            return Ok(false);
        };
        if !isolation.is_enforced() {
            bail!("realization-member commands require enforced descriptor-mounted isolation");
        }
        self.realization_command = Some(Self::resolve_realization_command_identity_guarded(
            authority,
            guard,
            engine,
            resolution,
            selector,
            &owner,
            isolation.verified_command_file_bytes(),
        )?);
        Ok(true)
    }

    /// Capture only the exact member identity for a finalized External plan.
    /// The explicit size limit is the existing node verified-command policy
    /// (`IsolationRuntime::verified_command_file_bytes`), not guest readiness.
    /// This neither redeems a controller executable nor admits dispatch; exact
    /// closure admission and guest launch authority remain separate checks.
    pub fn capture_external_realization_command_guarded(
        &mut self,
        authority: &ryeos_state::PinnedStateAuthority,
        guard: &ryeos_state::CasMutationGuard,
        engine: &ryeos_engine::engine::Engine,
        resolution: &ryeos_engine::resolution::ResolutionOutput,
        maximum_command_file_bytes: u64,
    ) -> Result<()> {
        authority.ensure_guard(guard)?;
        self.plan.validate_endpoint_for_sealing()?;
        if !matches!(
            self.plan.endpoint_requirement,
            ryeos_engine::contracts::ExecutionEndpointRequirement::External { .. }
        ) {
            bail!("external member capture requires a finalized external endpoint");
        }
        if self.plan.root_ref != resolution.root.resolved_ref {
            bail!("external member capture changed its finalized subject");
        }
        if self.admitted_command.is_some() || self.realization_command.is_some() {
            bail!("external member capture cannot replace existing command authority");
        }
        self.select_slot_interpreter(resolution)?;
        if maximum_command_file_bytes == 0 {
            bail!("external member capture requires a positive verified-command policy bound");
        }
        let (selector, owner) = self.realization_command_selector()?.ok_or_else(|| {
            anyhow!("external member capture requires an unresolved realization command")
        })?;
        let identity = Self::resolve_realization_command_identity_guarded(
            authority,
            guard,
            engine,
            resolution,
            selector,
            &owner,
            maximum_command_file_bytes,
        )?;
        self.realization_command = Some(identity);
        Ok(())
    }

    fn realization_command_selector(
        &self,
    ) -> Result<
        Option<(
            ryeos_engine::external_content::ExternalRealizationCommandRef,
            ryeos_engine::contracts::RealizationCommandOwner,
        )>,
    > {
        match self.plan.nodes.first() {
            Some(ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. }) => {
                if spec.verified_command.is_some() {
                    return Ok(None);
                }
                if spec
                    .execution
                    .slot_interpreter
                    .as_ref()
                    .is_some_and(|slot| slot.selected.is_none())
                {
                    bail!("a slot interpreter's arm must be chosen before its command is bound");
                }
                let Some(selector) =
                    ryeos_engine::external_content::parse_realization_command_ref(&spec.cmd)?
                else {
                    return Ok(None);
                };
                let owner = spec
                    .execution
                    .realization_command_owner
                    .clone()
                    .ok_or_else(|| anyhow!("realization command has no recorded owner"))?;
                if let ryeos_engine::contracts::RealizationCommandOwner::Runtime {
                    chain_index,
                    resolved_ref,
                    ..
                } = &owner
                {
                    // Chain index 0 is the root; executor authorities start at
                    // the first hop after it.
                    let authority = chain_index
                        .checked_sub(1)
                        .and_then(|index| self.plan.executor_authorities.get(index))
                        .ok_or_else(|| {
                            anyhow!("realization command owner is outside the verified chain")
                        })?;
                    if authority.canonical_ref != *resolved_ref {
                        bail!("realization command owner differs from its verified chain element");
                    }
                }
                Ok(Some((selector, owner)))
            }
            Some(ryeos_engine::contracts::PlanNode::Complete { .. }) | None => Ok(None),
        }
    }

    /// Prove exact content coordinates, not permission to execute them.
    /// Both current-artifact verification and new execution use this same
    /// member proof. Only the execution-facing binder admits a runnable plan.
    fn resolve_realization_command_identity_guarded(
        authority: &ryeos_state::PinnedStateAuthority,
        guard: &ryeos_state::CasMutationGuard,
        engine: &ryeos_engine::engine::Engine,
        resolution: &ryeos_engine::resolution::ResolutionOutput,
        selector: ryeos_engine::external_content::ExternalRealizationCommandRef,
        owner: &ryeos_engine::contracts::RealizationCommandOwner,
        maximum_command_file_bytes: u64,
    ) -> Result<PreparedRealizationCommand> {
        authority.ensure_guard(guard)?;
        // Inherited parent realizations permit sealed-byte reuse, not commands.
        // Require the owner's own signed declaration or authenticated product
        // selection before consulting the merged operational realization set.
        // The owner is the chain element that supplied the interpreter; the
        // other element's declarations are never consulted for the command.
        let root_declarations = effective_child_external_content_declarations(engine, resolution)?;
        let runtime_contract = match owner {
            ryeos_engine::contracts::RealizationCommandOwner::Root => None,
            ryeos_engine::contracts::RealizationCommandOwner::Runtime { resolved_ref, .. } => {
                let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(resolved_ref)?;
                engine
                    .kinds
                    .get(&canonical.kind)
                    .and_then(|schema| schema.external_content_contract())
            }
        };
        let standing = ryeos_engine::external_content::standing_runtime_realizations(resolution)?;
        let declarations = match runtime_owned_standing_declaration(
            owner,
            &selector.realization_id,
            standing.as_ref(),
            runtime_contract,
            root_declarations.as_deref(),
        )? {
            Some(declaration) => vec![declaration],
            None => owned_realization_declarations(root_declarations, owner, runtime_contract)?,
        };
        let declaration = declarations
            .iter()
            .find(|entry| entry.id == selector.realization_id)
            .ok_or_else(|| {
                anyhow!(
                    "realization command names undeclared child realization `{}`",
                    selector.realization_id
                )
            })?;
        let realized_value = resolution
            .composed
            .derived
            .get(ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY)
            .ok_or_else(|| anyhow!("realization command has no admitted realization set"))?;
        let realized = ryeos_engine::external_realization::RealizedExternalContentSet::from_value(
            realized_value,
        )?;
        let realization = realized
            .iter()
            .find(|entry| entry.id == selector.realization_id)
            .ok_or_else(|| {
                anyhow!(
                    "realization command names absent realization `{}`",
                    selector.realization_id
                )
            })?;
        ensure_realization_command_declaration_matches(declaration, realization)?;

        let cas = authority.cas_store()?;
        let manifest_value = cas.get_object(&realization.manifest_hash)?.ok_or_else(|| {
            anyhow!(
                "realization command manifest {} is unavailable",
                realization.manifest_hash
            )
        })?;

        let require_member_size = |size: u64| -> Result<()> {
            if size > maximum_command_file_bytes {
                bail!(
                    "realization command member `{}` is {} bytes, exceeding the node verified-command limit {}",
                    selector.relative_path,
                    size,
                    maximum_command_file_bytes,
                );
            }
            Ok(())
        };
        let blob_hash = match manifest_value
            .get("kind")
            .and_then(serde_json::Value::as_str)
        {
            Some(ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND) => {
                let manifest = ryeos_state::objects::ExternalContentManifestObject::from_value(
                    &manifest_value,
                )?;
                let entry = manifest
                    .entries
                    .iter()
                    .find(|entry| entry.path == selector.relative_path)
                    .ok_or_else(|| {
                        anyhow!(
                            "realization command member `{}` is absent from `{}`",
                            selector.relative_path,
                            selector.realization_id
                        )
                    })?;
                if entry.kind != ryeos_state::objects::ExternalContentManifestEntryKind::File
                    || entry.mode != Some(0o755)
                {
                    bail!(
                        "realization command member `{}` is not an executable regular file",
                        selector.relative_path
                    );
                }
                require_member_size(entry.size.expect("validated ordinary file has a size"))?;
                let blob_hash = entry
                    .blob_hash
                    .as_deref()
                    .expect("validated ordinary manifest file has a blob hash")
                    .to_owned();
                let (_, observed_size) = cas.open_blob(&blob_hash)?.ok_or_else(|| {
                    anyhow!("realization command blob {blob_hash} is unavailable")
                })?;
                if Some(observed_size) != entry.size {
                    bail!("realization command blob size contradicts its manifest");
                }
                blob_hash
            }
            Some(ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND) => {
                let manifest =
                    ryeos_state::objects::ExternalLargeContentManifestObject::from_value(
                        &manifest_value,
                    )?;
                let entry = manifest
                    .entries
                    .iter()
                    .find(|entry| entry.path == selector.relative_path)
                    .ok_or_else(|| {
                        anyhow!(
                            "realization command member `{}` is absent from `{}`",
                            selector.relative_path,
                            selector.realization_id
                        )
                    })?;
                if entry.kind != ryeos_state::objects::ExternalContentManifestEntryKind::File
                    || entry.mode != Some(0o755)
                {
                    bail!(
                        "realization command member `{}` is not an executable regular file",
                        selector.relative_path
                    );
                }
                require_member_size(
                    entry
                        .size
                        .expect("validated large-manifest file has a size"),
                )?;
                match (entry.blob_hash.as_deref(), entry.file_sha256.as_deref()) {
                    (Some(blob_hash), None) => {
                        let (_, observed_size) = cas.open_blob(blob_hash)?.ok_or_else(|| {
                            anyhow!("realization command blob {blob_hash} is unavailable")
                        })?;
                        if Some(observed_size) != entry.size {
                            bail!("realization command blob size contradicts its large manifest");
                        }
                        blob_hash.to_owned()
                    }
                    (None, Some(file_hash)) => {
                        let expected_size = entry
                            .size
                            .expect("validated large-manifest regular file has a size");
                        let store = authority.large_object_store()?;
                        store.verify_manifest_commitment(entry)?;
                        let _lease = store.lease_object(file_hash, expected_size)?;
                        file_hash.to_owned()
                    }
                    _ => unreachable!("validated large-manifest file has one content identity"),
                }
            }
            Some(other) => bail!("realization command names unsupported manifest kind `{other}`"),
            None => bail!("realization command manifest has no kind"),
        };
        authority.ensure_guard(guard)?;
        Ok(PreparedRealizationCommand {
            realization_id: selector.realization_id,
            manifest_hash: realization.manifest_hash.clone(),
            mount_root: realization.mount_root,
            mount: realization.mount.clone(),
            relative_path: selector.relative_path,
            executable_blob_hash: blob_hash,
        })
    }

    /// Reconstruct current identity without admitting another execution.
    ///
    /// This consumes the plan so the identity-only route cannot return a
    /// runnable plan or executable authority. It shares the exact member proof
    /// and canonical logical-path/artifact assembly with execution, but local
    /// spawn prerequisites do not apply to consumption of retained testimony.
    pub(crate) fn into_current_artifact_identity_guarded(
        mut self,
        authority: &ryeos_state::PinnedStateAuthority,
        guard: &ryeos_state::CasMutationGuard,
        engine: &ryeos_engine::engine::Engine,
        resolution: &ryeos_engine::resolution::ResolutionOutput,
        endpoint_bindings: &[crate::node_config::sections::external_execution::InstalledExternalExecutionBinding],
        maximum_command_file_bytes: u64,
        logical_project_root: Option<&Path>,
        resolved: &ResolvedExecutionRequest,
        protocol: &ryeos_engine::protocols::VerifiedProtocol,
    ) -> Result<(ryeos_state::objects::AdmittedLaunchArtifactIdentity, String)> {
        authority.ensure_guard(guard)?;
        self.bind_execution_endpoint_from_bindings(endpoint_bindings, engine, resolution)?;
        self.select_slot_interpreter(resolution)?;
        if let Some((selector, owner)) = self.realization_command_selector()? {
            self.realization_command = Some(Self::resolve_realization_command_identity_guarded(
                authority,
                guard,
                engine,
                resolution,
                selector,
                &owner,
                maximum_command_file_bytes,
            )?);
        }
        self.bind_logical_project_root(logical_project_root)?;
        let identity = self.admitted_artifact_identity(resolved, protocol)?;
        let comparable_plan_hash =
            plan_hash_ignoring_run_bound(&admitted_execution_plan_value_for_command(
                &self.plan,
                self.realization_command.is_some(),
            )?)?;
        authority.ensure_guard(guard)?;
        Ok((identity, comparable_plan_hash))
    }

    /// Return the portable realization coordinate that the executor must bind
    /// after materializing this spawn's exact external-content generation.
    pub fn realization_command(&self) -> Option<&PreparedRealizationCommand> {
        self.realization_command.as_ref()
    }

    /// Accept target-local command authority only after the executor has
    /// selected it from the materialized realization named by
    /// [`Self::realization_command`]. This crate validates identity equality;
    /// it deliberately knows nothing about the executor's cache or mounts.
    pub fn bind_realization_command_authority(
        &mut self,
        admitted: ryeos_engine::isolation::IsolationAdmittedCommand,
    ) -> Result<()> {
        if self.realization_command.is_none() {
            bail!("direct plan has no realization-member command to bind");
        }
        let expected = first_subprocess_spec_mut(&mut self.plan)?
            .verified_command
            .as_ref()
            .ok_or_else(|| anyhow!("realization-member plan has no verified command"))?
            .code()
            .clone();
        if ryeos_engine::isolation::IsolationCommandAuthority::authority(&admitted).identity()
            != &expected
        {
            bail!("materialized realization command contradicts its admitted plan identity");
        }
        self.admitted_command = Some(admitted);
        Ok(())
    }

    pub fn runtime_ref(&self) -> Result<&str> {
        self.plan
            .runtime_identity
            .as_ref()
            .map(|identity| identity.runtime_ref.as_str())
            .ok_or_else(|| anyhow!("direct execution plan has no verified runtime identity"))
    }

    /// Supply the absent default cwd on an operational spawn copy only.
    ///
    /// The executor owns selection and the lifeline of the exact private input
    /// root. This method validates its path shape; it neither acquires filesystem
    /// authority nor changes logical project authority. Call after recovering or
    /// cloning the admitted plan, never before retaining its portable identity.
    /// An explicitly authored cwd remains untouched. Recovery starts from the
    /// retained plan again, so it cannot reuse a predecessor's scratch path.
    pub fn bind_default_input_cwd_for_spawn(&mut self, input_root: &Path) -> Result<()> {
        bind_default_input_cwd_for_spawn(&mut self.plan, input_root)
    }

    /// Bind admitted behavior to its daemon-owned workspace. This mutation
    /// happens before artifact identity and closure admission, so the exact
    /// working directory is part of the retained execution plan.
    pub fn bind_persistent_session_workspace(&mut self, workspace: &Path) -> Result<()> {
        if !workspace.is_absolute()
            || workspace
                .components()
                .enumerate()
                .any(|(index, component)| {
                    !matches!(
                        (index, component),
                        (0, std::path::Component::RootDir) | (_, std::path::Component::Normal(_))
                    )
                })
        {
            bail!("persistent-session workspace must be an absolute normalized path");
        }
        let spec = first_subprocess_spec_mut(&mut self.plan)?;
        spec.cwd = Some(workspace.to_path_buf());
        spec.timeout_secs = 0;
        self.timeout_secs = 0;
        Ok(())
    }

    /// Bound this plan's process timeout by its caller's hard stop. Only ever
    /// shortens: a timeout the tool already declares stays when it is the
    /// shorter, and a tool with none gains the bound. Returns whether the
    /// bound is now the effective limit, so a timeout kill can be recorded as
    /// a cut at the deadline rather than the tool's own timeout.
    pub fn bound_timeout_at_deadline(
        &mut self,
        end_at_ms: Option<i64>,
        now_ms: i64,
    ) -> Result<bool> {
        let timeout =
            crate::run_deadline::clamp_tool_timeout(self.timeout_secs, end_at_ms, now_ms)?;
        let (secs, cut) = match timeout {
            crate::run_deadline::ToolTimeout::Own(secs) => (secs, false),
            crate::run_deadline::ToolTimeout::CutAtDeadline(secs) => (secs, true),
        };
        let spec = first_subprocess_spec_mut(&mut self.plan)?;
        spec.timeout_secs = secs;
        self.timeout_secs = secs;
        Ok(cut)
    }

    /// Add the per-realization descriptor delivery document after the
    /// realization set, root and delivery are bound. It names the files the
    /// trusted consumer receives as inherited descriptors instead of finding
    /// them in the runtime view, so it is meaningful only beside a bound set.
    pub fn bind_persistent_session_external_descriptors(
        &mut self,
        descriptors: &str,
    ) -> Result<()> {
        let spec = first_subprocess_spec_mut(&mut self.plan)?;
        if !spec.env.contains_key("RYEOS_EXTERNAL_REALIZATIONS") {
            bail!("persistent-session external descriptors require a bound realization set");
        }
        if spec
            .env
            .insert(
                ryeos_state::objects::EXTERNAL_REALIZATION_DESCRIPTORS_ENV.to_owned(),
                descriptors.to_owned(),
            )
            .is_some()
        {
            bail!("persistent-session plan attempts to override external descriptors");
        }
        spec.env_sources.insert(
            ryeos_state::objects::EXTERNAL_REALIZATION_DESCRIPTORS_ENV.to_owned(),
            RuntimeEnvSource::EnginePlan,
        );
        Ok(())
    }

    /// Add the operational realization-set binding after recovering the
    /// admitted plan. The session channel is carried separately as typed
    /// isolation authority and never written into the authored subprocess
    /// specification as a raw descriptor.
    pub fn bind_persistent_session_spawn_environment(
        &mut self,
        external_realizations: Option<&str>,
        external_root: Option<&Path>,
        external_delivery: Option<ryeos_state::objects::ExternalRealizationDelivery>,
        admitted_source: Option<&str>,
        admitted_source_entry: Option<&Path>,
        executable_search: Option<&str>,
    ) -> Result<()> {
        if external_realizations.is_some() != external_root.is_some()
            || external_realizations.is_some() != external_delivery.is_some()
        {
            bail!("persistent-session external identity, root and delivery must be bound together");
        }
        if admitted_source.is_some() != admitted_source_entry.is_some() {
            bail!("persistent-session source identity and entry must be bound together");
        }
        let spec = first_subprocess_spec_mut(&mut self.plan)?;
        if let Some(realizations) = external_realizations {
            spec.env.insert(
                "RYEOS_EXTERNAL_REALIZATIONS".to_owned(),
                realizations.to_owned(),
            );
            spec.env_sources.insert(
                "RYEOS_EXTERNAL_REALIZATIONS".to_owned(),
                RuntimeEnvSource::EnginePlan,
            );
        }
        if let Some(root) = external_root {
            let root = root
                .to_str()
                .ok_or_else(|| anyhow!("persistent-session external root is not valid UTF-8"))?;
            spec.env
                .insert("RYEOS_EXTERNAL_ROOT".to_owned(), root.to_owned());
            spec.env_sources.insert(
                "RYEOS_EXTERNAL_ROOT".to_owned(),
                RuntimeEnvSource::EnginePlan,
            );
        }
        if let Some(delivery) = external_delivery {
            spec.env.insert(
                "RYEOS_EXTERNAL_DELIVERY".to_owned(),
                serde_json::to_string(&delivery)?,
            );
            spec.env_sources.insert(
                "RYEOS_EXTERNAL_DELIVERY".to_owned(),
                RuntimeEnvSource::EnginePlan,
            );
        }
        if let Some(source) = admitted_source {
            if spec.env.contains_key("RYEOS_ADMITTED_SOURCE") {
                bail!("persistent-session plan attempts to override admitted source identity");
            }
            spec.env
                .insert("RYEOS_ADMITTED_SOURCE".to_owned(), source.to_owned());
            spec.env_sources.insert(
                "RYEOS_ADMITTED_SOURCE".to_owned(),
                RuntimeEnvSource::EnginePlan,
            );
        }
        if let Some(search) = executable_search {
            if spec.env.contains_key("RYEOS_EXECUTABLE_SEARCH") {
                bail!("persistent-session plan attempts to override executable search");
            }
            spec.env
                .insert("RYEOS_EXECUTABLE_SEARCH".to_owned(), search.to_owned());
            spec.env_sources.insert(
                "RYEOS_EXECUTABLE_SEARCH".to_owned(),
                RuntimeEnvSource::EnginePlan,
            );
        }
        let source_entry = admitted_source_entry
            .map(|path| {
                path.to_str()
                    .ok_or_else(|| anyhow!("admitted source entry path is not valid UTF-8"))
            })
            .transpose()?;
        let mut bound_entries = 0usize;
        for argument in &mut spec.args {
            if matches!(argument, PlanArgument::AdmittedExecutionProjectFile { .. }) {
                bail!("local execution cannot redeem candidate project file authority");
            }
            if matches!(argument, PlanArgument::AdmittedSourceMember { .. }) {
                bail!(
                    "persistent-session source member arguments are not supported by its source-entry contract"
                );
            }
            if matches!(argument, PlanArgument::AdmittedSourceEntry) {
                let entry = source_entry.ok_or_else(|| {
                    anyhow!("persistent-session plan requires an admitted source entry")
                })?;
                *argument = PlanArgument::literal(entry);
                bound_entries += 1;
            }
        }
        match (source_entry.is_some(), bound_entries) {
            (false, 0) | (true, 1) => {}
            (false, _) => bail!("persistent-session plan has an unowned source entry"),
            (true, 0) => {
                bail!("persistent-session plan does not consume its admitted source entry")
            }
            (true, _) => {
                bail!("persistent-session plan consumes its admitted source entry more than once")
            }
        }
        Ok(())
    }

    pub fn bind_persistent_session_runtime_environment(
        &mut self,
        environment: &std::collections::BTreeMap<String, String>,
        allowlist: &[String],
    ) -> Result<()> {
        let spec = first_subprocess_spec_mut(&mut self.plan)?;
        for (name, value) in environment {
            if !allowlist.contains(name) {
                bail!("persistent-session runtime environment `{name}` is not protocol-authorized");
            }
            let limit = if name == ryeos_state::objects::SESSION_PROCESS_ENVIRONMENT_ENV {
                ryeos_state::objects::MAX_PREPARED_SESSION_PROCESS_ENVIRONMENT_BYTES
            } else if name == ryeos_engine::route_fixed_params::ROUTE_FIXED_PARAMS_ENV {
                ryeos_engine::route_fixed_params::MAX_ROUTE_FIXED_PARAMS_BYTES
            } else {
                4096
            };
            if value.is_empty() || value.len() > limit || value.chars().any(char::is_control) {
                bail!("persistent-session runtime environment `{name}` is not bounded");
            }
            if name == ryeos_state::objects::SESSION_PROCESS_ENVIRONMENT_ENV {
                serde_json::from_str::<ryeos_state::objects::PreparedSessionProcessEnvironment>(
                    value,
                )?
                .validate()?;
            }
            if spec.env.contains_key(name) || spec.env_sources.contains_key(name) {
                bail!("persistent-session runtime environment attempts to override `{name}`");
            }
            spec.env.insert(name.clone(), value.clone());
            spec.env_sources
                .insert(name.clone(), RuntimeEnvSource::EnginePlan);
        }
        Ok(())
    }

    pub fn admitted_artifact_identity(
        &self,
        resolved: &ResolvedExecutionRequest,
        protocol: &ryeos_engine::protocols::VerifiedProtocol,
    ) -> Result<ryeos_state::objects::AdmittedLaunchArtifactIdentity> {
        let plan_value = admitted_execution_plan_value_for_command(
            &self.plan,
            self.realization_command.is_some(),
        )?;
        let canonical_plan = lillux::canonical_json_bounded(
            &plan_value,
            ryeos_state::objects::MAX_ADMITTED_LAUNCH_CAPSULE_BYTES,
        )?;
        let execution_plan_hash = lillux::sha256_hex(&canonical_plan);
        // Retained only in the daemon's log, so a later qualification that
        // re-derives this plan and finds a different hash can be compared
        // leaf by leaf without printing any value.
        tracing::info!(
            target: "ryeos_app::plan_outline",
            execution_plan_hash = %execution_plan_hash,
            outline = %redacted_plan_outline(&plan_value),
            "admitted execution plan outline"
        );
        let plan_runtime = self
            .plan
            .runtime_identity
            .as_ref()
            .ok_or_else(|| anyhow!("direct execution plan has no verified runtime identity"))?;
        let runtime_signer_fingerprint = plan_runtime
            .runtime_signer_fingerprint
            .clone()
            .ok_or_else(|| {
                anyhow!(
                    "direct runtime {} has no verified signer identity",
                    plan_runtime.runtime_ref
                )
            })?;
        let runtime_identity = ryeos_state::objects::DirectRuntimeIdentity {
            runtime_ref: plan_runtime.runtime_ref.clone(),
            runtime_source_space: match plan_runtime.runtime_source_space {
                ryeos_engine::contracts::ItemSpace::Project => {
                    ryeos_state::objects::DirectRuntimeSourceSpace::Project
                }
                ryeos_engine::contracts::ItemSpace::Bundle => {
                    ryeos_state::objects::DirectRuntimeSourceSpace::Bundle
                }
                ryeos_engine::contracts::ItemSpace::Node => {
                    anyhow::bail!("node-local configuration cannot be admitted as a direct runtime")
                }
            },
            runtime_content_hash: plan_runtime.runtime_content_hash.clone(),
            runtime_signer_fingerprint,
            runtime_bundle_manifest_hash: plan_runtime.runtime_bundle_manifest_hash.clone(),
            runtime_bundle_signer_fingerprint: plan_runtime
                .runtime_bundle_signer_fingerprint
                .clone(),
        };
        let executable_identity = match self.plan.nodes.first() {
            Some(ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. }) => {
                match spec.verified_command.as_ref() {
                    Some(ryeos_engine::contracts::PlanVerifiedCommand::BundleExecutor {
                        code,
                        provider: executor_bundle,
                    }) => ryeos_state::objects::DirectExecutableIdentity::BundleExecutor {
                        content_hash: code.content_hash.clone(),
                        executor_manifest_hash: executor_bundle.manifest_hash.clone(),
                        executor_manifest_signer_fingerprint: executor_bundle
                            .signer_fingerprint
                            .clone(),
                        member_source_proof: executor_bundle.member_source_proof.clone(),
                    },
                    Some(ryeos_engine::contracts::PlanVerifiedCommand::CapturedContent {
                        code,
                    }) => ryeos_state::objects::DirectExecutableIdentity::CapturedContent {
                        content_hash: code.content_hash.clone(),
                    },
                    None => ryeos_state::objects::DirectExecutableIdentity::NodePolicy,
                }
            }
            Some(ryeos_engine::contracts::PlanNode::Complete { .. }) | None => {
                ryeos_state::objects::DirectExecutableIdentity::NodePolicy
            }
        };
        let root_subject_source_identity = self.root_subject_source_identity.clone();
        let identity = ryeos_state::objects::AdmittedLaunchArtifactIdentity::DirectItemExecutor {
            executor_ref: resolved.executor_ref.clone(),
            root_subject_source_content_digest: resolved.resolved_item.content_hash.clone(),
            root_subject_signer_fingerprint: resolved
                .resolved_item
                .signature_header
                .as_ref()
                .map(|header| header.signer_fingerprint.clone()),
            root_subject_source_identity,
            protocol_ref: protocol.canonical_ref.clone(),
            protocol_content_hash: protocol.raw_content_digest.clone(),
            protocol_signer_fingerprint: protocol.signer_fingerprint.clone(),
            execution_plan_hash,
            executable_identity,
            runtime_identity,
        };
        identity.validate()?;
        Ok(identity)
    }

    pub fn admit_execution_closure(
        &mut self,
        cas: &lillux::cas::CasStore,
        isolation: &ryeos_engine::isolation::IsolationRuntime,
        protocol: &ryeos_engine::protocols::VerifiedProtocol,
        protocol_trust_store: &ryeos_engine::trust::TrustStore,
        admitted_project_root: Option<&Path>,
        project_authority: Option<&ryeos_state::objects::ExecutionProjectAuthority>,
    ) -> Result<ryeos_state::objects::AdmittedExecutionClosure> {
        self.plan.validate_endpoint_for_sealing()?;
        let external = matches!(
            self.plan.endpoint_requirement,
            ryeos_engine::contracts::ExecutionEndpointRequirement::External { .. }
        );
        if external {
            // Capture content, not controller-native execution authority. The
            // current final plan is checked again rather than trusting an
            // earlier preflight before argument/authority binding mutations.
            external_projection::validate_external_direct_project_authority(
                project_authority
                    .ok_or_else(|| anyhow!("external closure requires exact project authority"))?,
            )?;
            external_projection::validate_external_direct_plan(&self.plan, &protocol.descriptor)?;
            if self.realization_command.is_none() || self.admitted_command.is_some() {
                bail!(
                    "external closure requires an exact realization member without controller executable authority"
                );
            }
        }
        if !external
            && self.plan.filesystem_authority_ceiling
                == ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::CapturedExecution
        {
            if !isolation.is_enforced() {
                bail!("captured execution requires enforced isolation before admission");
            }
            let callback_authority = protocol.descriptor.callback_channel
                != ryeos_engine::protocol_vocabulary::CallbackChannel::None
                || protocol.descriptor.env_injections.iter().any(|injection| {
                    matches!(
                        injection.source,
                        ryeos_engine::protocol_vocabulary::EnvInjectionSource::CallbackSocketPath
                            | ryeos_engine::protocol_vocabulary::EnvInjectionSource::CallbackToken
                            | ryeos_engine::protocol_vocabulary::EnvInjectionSource::ThreadAuthToken
                    )
                });
            if callback_authority {
                admit_captured_compatible_callback(&protocol.descriptor)?;
                self.captured_callback_class = true;
            }
        }
        if !external
            && self.plan.network_authority_ceiling
                == ryeos_engine::isolation::IsolationNetworkAuthorityCeiling::Isolated
            && !isolation.is_enforced()
        {
            bail!("isolated network authority requires enforced isolation before admission");
        }
        validate_direct_plan_portability(&self.plan, admitted_project_root)?;
        let original_command = match self.plan.nodes.first() {
            Some(ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. }) => {
                spec.verified_command.clone()
            }
            _ => None,
        };
        let execution_plan = admitted_execution_plan_value_for_command(
            &self.plan,
            self.realization_command.is_some(),
        )?;
        let protocol_descriptor_document = capture_signed_descriptor_document(
            &protocol.descriptor_path,
            &protocol.raw_content_digest,
            &protocol.signer_fingerprint,
            protocol_trust_store,
        )?;
        if external {
            let retained_protocol: ryeos_engine::protocols::ProtocolDescriptor =
                serde_yaml::from_str(&protocol_descriptor_document)
                    .context("decode captured external direct protocol")?;
            if serde_json::to_value(&retained_protocol)?
                != serde_json::to_value(&protocol.descriptor)?
            {
                bail!("external closure protocol projection changed its signed descriptor");
            }
            external_projection::validate_external_direct_plan(&self.plan, &retained_protocol)?;
        }
        let Some(command) = original_command else {
            if self.realization_command.is_some() {
                bail!("realization-member command has no verified executable identity");
            }
            return Ok(
                ryeos_state::objects::AdmittedExecutionClosure::DirectItemExecutor {
                    execution_plan,
                    protocol_descriptor_document,
                    command: ryeos_state::objects::AdmittedDirectCommandClosure::NodePolicy,
                    admitted_project_root: admitted_project_root.map(Path::to_path_buf),
                },
            );
        };
        let original = command.code().clone();
        if let Some(realization) = self.realization_command.as_ref() {
            if self.admitted_command.is_some() {
                bail!("realization-member command was bound before materialization");
            }
            let execution_path = realization
                .mount_root
                .destination(
                    Some(Path::new(ADMITTED_DIRECT_PROJECT_ROOT)),
                    &realization.mount,
                )?
                .join(&realization.relative_path);
            let spec = match self.plan.nodes.first() {
                Some(ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. }) => spec,
                _ => bail!("realization-member execution plan has no subprocess entrypoint"),
            };
            if original.source_path != execution_path
                || spec.cmd != execution_path.display().to_string()
                || original.content_hash != realization.executable_blob_hash
            {
                bail!(
                    "realization-member execution plan contradicts its admitted command coordinate"
                );
            }
            return Ok(
                ryeos_state::objects::AdmittedExecutionClosure::DirectItemExecutor {
                    execution_plan,
                    protocol_descriptor_document,
                    command:
                        ryeos_state::objects::AdmittedDirectCommandClosure::RealizationMember {
                            executable_blob_hash: realization.executable_blob_hash.clone(),
                            realization_id: realization.realization_id.clone(),
                            realization_manifest_hash: realization.manifest_hash.clone(),
                            realization_mount_root: realization.mount_root,
                            realization_mount: realization.mount.clone(),
                            relative_path: realization.relative_path.clone(),
                            execution_path,
                        },
                    admitted_project_root: admitted_project_root.map(Path::to_path_buf),
                },
            );
        }
        let execution_path = admitted_direct_command_path(&original)?;
        let host_origin = match self.admitted_command.as_ref() {
            Some(ryeos_engine::isolation::IsolationAdmittedCommand::DescriptorBound(command)) => {
                command.host_origin().map(Path::to_path_buf)
            }
            Some(_) => None,
            None => Some(original.source_path.clone()),
        };
        let stored_hash = if self.admitted_command.is_some() {
            let expected_path = admitted_direct_command_path(&original)?;
            if original.source_path != expected_path {
                bail!("pre-admitted direct executable does not use its stable execution path");
            }
            if cas.open_blob(&original.content_hash)?.is_none() {
                bail!("pre-admitted direct executable blob disappeared");
            }
            original.content_hash.clone()
        } else {
            let source = lillux::open_pinned_regular_file_no_follow(&original.source_path)
                .with_context(|| {
                    format!(
                        "open admitted direct executable {} through Lillux",
                        original.source_path.display()
                    )
                })?;
            let stored = cas.put_blob_from_open_regular(
                source.try_clone_descriptor()?,
                &original.source_path,
            )?;
            if stored.hash != original.content_hash {
                bail!(
                    "direct executable changed before admission: expected {}, captured {}",
                    original.content_hash,
                    stored.hash
                );
            }
            stored.hash
        };
        let (blob, _) = cas
            .open_blob(&stored_hash)?
            .ok_or_else(|| anyhow!("admitted direct executable blob disappeared"))?;
        let cached_identity = ryeos_engine::isolation::IsolationVerifiedCode {
            source_path: execution_path.clone(),
            content_hash: stored_hash.clone(),
        };
        if self.admitted_command.is_none() {
            self.admitted_command = Some(
                isolation
                    .bind_admitted_verified_command(cached_identity.clone(), blob)?
                    .with_host_origin(host_origin.clone())
                    .into(),
            );
        }
        let spec = first_subprocess_spec_mut(&mut self.plan)?;
        spec.cmd = execution_path.display().to_string();
        match spec
            .verified_command
            .as_mut()
            .expect("verified command checked above")
        {
            ryeos_engine::contracts::PlanVerifiedCommand::BundleExecutor { code, .. }
            | ryeos_engine::contracts::PlanVerifiedCommand::CapturedContent { code } => {
                *code = cached_identity;
            }
        }
        self.timeout_secs = spec.timeout_secs;

        Ok(
            ryeos_state::objects::AdmittedExecutionClosure::DirectItemExecutor {
                execution_plan,
                protocol_descriptor_document,
                command: ryeos_state::objects::AdmittedDirectCommandClosure::ContentAddressed {
                    executable_blob_hash: stored_hash,
                    execution_path,
                    host_origin,
                },
                admitted_project_root: admitted_project_root.map(Path::to_path_buf),
            },
        )
    }

    pub fn recover_from_execution_closure(
        capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
        cas: &lillux::cas::CasStore,
        isolation: &ryeos_engine::isolation::IsolationRuntime,
        effective_project_root: Option<&Path>,
    ) -> Result<Self> {
        let prepared = Self::recover_from_direct_parts(
            &capsule.execution_closure,
            &capsule.artifact_identity,
            cas,
            isolation,
            effective_project_root,
        )?;
        // Capsule loading already verifies the node testimony. Check the
        // contract-specific property projection too: a retained plan and its
        // realization cannot describe different confinement for the same boot.
        let value = cas
            .get_object(&capsule.execution_realization_hash)?
            .context("direct recovery realization is missing")?;
        let realization =
            ryeos_state::objects::AdmittedExecutionRealization::from_current_value(&value)?;
        if realization.content_hash()? != capsule.execution_realization_hash {
            bail!("direct recovery realization hash mismatch");
        }
        use ryeos_engine::isolation::{
            IsolationFilesystemAuthorityCeiling, IsolationNetworkAuthorityCeiling,
        };
        if realization
            .properties
            .get(IsolationFilesystemAuthorityCeiling::REALIZATION_PROPERTY)
            != Some(&serde_json::to_value(
                prepared.plan.filesystem_authority_ceiling,
            )?)
            || realization
                .properties
                .get(IsolationNetworkAuthorityCeiling::REALIZATION_PROPERTY)
                != Some(&serde_json::to_value(
                    prepared.plan.network_authority_ceiling,
                )?)
        {
            bail!("direct recovery realization contradicts admitted plan isolation ceilings");
        }
        Ok(prepared)
    }

    pub fn recover_from_persistent_session_capsule(
        capsule: &ryeos_state::objects::AdmittedPersistentSessionCapsule,
        cas: &lillux::cas::CasStore,
        isolation: &ryeos_engine::isolation::IsolationRuntime,
        effective_workspace: &Path,
    ) -> Result<Self> {
        let mut prepared = Self::recover_from_direct_parts(
            &capsule.execution_closure,
            &capsule.artifact_identity,
            cas,
            isolation,
            Some(effective_workspace),
        )?;
        prepared.persistent_session_capsule_hash = Some(capsule.content_hash()?);
        Ok(prepared)
    }

    fn recover_from_direct_parts(
        execution_closure: &ryeos_state::objects::AdmittedExecutionClosure,
        artifact_identity: &ryeos_state::objects::AdmittedLaunchArtifactIdentity,
        cas: &lillux::cas::CasStore,
        isolation: &ryeos_engine::isolation::IsolationRuntime,
        effective_project_root: Option<&Path>,
    ) -> Result<Self> {
        let mut plan = decode_retained_direct_plan(execution_closure, artifact_identity)?;
        let ryeos_state::objects::AdmittedExecutionClosure::DirectItemExecutor {
            command,
            admitted_project_root,
            ..
        } = execution_closure
        else {
            unreachable!("direct closure checked by retained-plan decoder");
        };
        let ryeos_state::objects::AdmittedLaunchArtifactIdentity::DirectItemExecutor {
            root_subject_source_identity,
            ..
        } = artifact_identity
        else {
            unreachable!("direct artifact checked by retained-plan decoder");
        };
        let executable_blob_hash = match command {
            ryeos_state::objects::AdmittedDirectCommandClosure::ContentAddressed {
                executable_blob_hash,
                ..
            }
            | ryeos_state::objects::AdmittedDirectCommandClosure::RealizationMember {
                executable_blob_hash,
                ..
            } => executable_blob_hash,
            ryeos_state::objects::AdmittedDirectCommandClosure::NodePolicy => {
                unreachable!("node-policy command refused by retained-plan decoder")
            }
        };
        relocate_admitted_direct_plan(
            &mut plan,
            admitted_project_root.as_deref(),
            effective_project_root,
        )?;
        let spec = first_subprocess_spec_mut(&mut plan)?;
        let serialized_command = spec
            .verified_command
            .as_ref()
            .ok_or_else(|| anyhow!("admitted direct execution plan has no verified command"))?;
        if serialized_command.code().content_hash != *executable_blob_hash {
            bail!("admitted direct execution plan command contradicts executable blob");
        }
        let (admitted_command, realization_command) = match command {
            ryeos_state::objects::AdmittedDirectCommandClosure::ContentAddressed {
                executable_blob_hash,
                execution_path,
                host_origin,
            } => {
                let (blob, _) = cas
                    .open_blob(executable_blob_hash)?
                    .ok_or_else(|| anyhow!("admitted direct executable blob is unavailable"))?;
                let cached_identity = ryeos_engine::isolation::IsolationVerifiedCode {
                    source_path: execution_path.clone(),
                    content_hash: executable_blob_hash.clone(),
                };
                let admitted = isolation
                    .bind_admitted_verified_command(cached_identity.clone(), blob)?
                    .with_host_origin(host_origin.clone())
                    .into();
                spec.cmd = execution_path.display().to_string();
                match spec
                    .verified_command
                    .as_mut()
                    .expect("verified command checked above")
                {
                    ryeos_engine::contracts::PlanVerifiedCommand::BundleExecutor {
                        code, ..
                    }
                    | ryeos_engine::contracts::PlanVerifiedCommand::CapturedContent { code } => {
                        *code = cached_identity;
                    }
                }
                (Some(admitted), None)
            }
            ryeos_state::objects::AdmittedDirectCommandClosure::RealizationMember {
                executable_blob_hash,
                realization_id,
                realization_manifest_hash,
                realization_mount,
                realization_mount_root,
                relative_path,
                ..
            } => (
                None,
                Some(PreparedRealizationCommand {
                    realization_id: realization_id.clone(),
                    manifest_hash: realization_manifest_hash.clone(),
                    mount_root: *realization_mount_root,
                    mount: realization_mount.clone(),
                    relative_path: relative_path.clone(),
                    executable_blob_hash: executable_blob_hash.clone(),
                }),
            ),
            ryeos_state::objects::AdmittedDirectCommandClosure::NodePolicy => {
                unreachable!("node-policy command was refused above")
            }
        };
        let timeout_secs = spec.timeout_secs;
        Ok(Self {
            plan,
            timeout_secs,
            root_subject_source_identity: root_subject_source_identity.clone(),
            admitted_command,
            realization_command,
            resource_policy: PersistentSessionResourcePolicy::Ordinary,
            persistent_session_capsule_hash: None,
            captured_callback_class: false,
        })
    }

    /// Rebind only the operational project location of an already-admitted
    /// direct plan. The closure retains the original plan bytes; this mutable
    /// copy is the one handed to the current spawn.
    pub fn relocate_project_for_spawn(
        &mut self,
        admitted_project_root: Option<&Path>,
        effective_project_root: Option<&Path>,
    ) -> Result<()> {
        relocate_admitted_direct_plan(
            &mut self.plan,
            admitted_project_root,
            effective_project_root,
        )
    }

    /// Spawn an admitted persistent-session plan with its exact workspace
    /// view, when its signed protocol requires RuntimeWorkspace. The pool owns
    /// worker process/epoch retirement; the workspace owner retains the
    /// original template. Cold restart must admit a new root incarnation,
    /// never reopen lower/backend-state paths as a substitute for its view.
    pub fn spawn_persistent_session_held(
        mut self,
        state: &crate::state::AppState,
        workspace: &Path,
        workspace_view: Option<&lillux::InheritedDescriptorAuthority>,
        external_mounts: Vec<ryeos_engine::isolation::IsolationReadOnlyMountAuthority>,
        writable_runtime_view_mounts: Vec<
            ryeos_engine::isolation::IsolationWritableRuntimeViewMountAuthority,
        >,
        inherited_fds: Vec<lillux::InheritedDescriptorAuthority>,
        target_channels: Vec<ryeos_engine::isolation::IsolationTargetChannelAuthority>,
        target_sealed_payloads: Vec<ryeos_engine::isolation::IsolationTargetSealedPayloadAuthority>,
        lifecycle: &ryeos_state::objects::PersistentSessionLifecycleContract,
        workspace_authority: ryeos_engine::protocols::descriptor::PersistentSessionWorkspaceAuthority,
        network_authority: ryeos_engine::protocols::descriptor::PersistentSessionNetworkAuthority,
        state_root: Option<&Path>,
        session_identity: &str,
        accounting_scope: Option<&ryeos_state::objects::AdmittedAccountingScope>,
        funding_owner: &str,
        resource_owner_kind: &str,
        resource_owner_coordinate: &str,
        process_scope_allocation: Option<&lillux::ProcessScopeAllocation>,
        process_scope: Option<lillux::ProcessScope>,
        original_funded_owner: Option<&crate::persistent_session::PersistentSessionPooledStart>,
    ) -> Result<SpawnedPersistentSessionAwaitingAttachment> {
        if session_identity.is_empty() || session_identity.len() > 128 {
            bail!("persistent-session process identity is not canonical");
        }
        ensure_runtime_view_delivery_matches(
            first_subprocess_spec_mut(&mut self.plan)?
                .env
                .get(ryeos_state::objects::SESSION_PROCESS_ENVIRONMENT_ENV)
                .map(String::as_str),
            &writable_runtime_view_mounts,
            state.isolation.is_enforced(),
        )?;
        use ryeos_engine::protocols::descriptor::PersistentSessionWorkspaceAuthority;
        let project_authority = match workspace_authority {
            PersistentSessionWorkspaceAuthority::EphemeralScratch => {
                ryeos_engine::isolation::IsolationProjectAuthority::EphemeralScratch
            }
            PersistentSessionWorkspaceAuthority::RuntimeWorkspace => {
                ryeos_engine::isolation::IsolationProjectAuthority::RuntimeWorkspace
            }
        };
        if !persistent_session_state_root_admitted(
            state_root.is_some(),
            workspace_authority,
            // Only the qualification local Worker: a dedicated, resource-free
            // exclusive session whose state root is its private credential
            // home and whose descendants its own retained containment holds.
            process_scope.is_some()
                && self.resource_policy
                    == PersistentSessionResourcePolicy::QualificationNoResources,
        ) {
            bail!("persistent-session state root requires runtime-workspace authority");
        }
        let filesystem_authority_ceiling = self.plan.filesystem_authority_ceiling;
        let network_authority_ceiling = self.plan.network_authority_ceiling;
        if filesystem_authority_ceiling.intersect(workspace_authority.filesystem_ceiling())
            != filesystem_authority_ceiling
            || network_authority_ceiling.intersect(network_authority.network_ceiling())
                != network_authority_ceiling
        {
            bail!("persistent-session spawn would narrow an incorrectly sealed plan");
        }
        let selected_resources = state
            .execution_resources
            .select(self.plan.target_requirement.as_ref())?;
        if self.resource_policy == PersistentSessionResourcePolicy::QualificationNoResources {
            // Repeat the preflight against the selected generation immediately
            // before any scope/resource reservation or held child creation.
            require_qualification_no_resources(
                self.plan.target_requirement.as_ref(),
                &selected_resources,
            )?;
        }
        let mut original_window = None;
        let mut prepared_scope = None;
        let resource_reservation = if let Some(original) = original_funded_owner {
            if process_scope.is_some()
                || process_scope_allocation.is_some()
                || self.resource_policy == PersistentSessionResourcePolicy::QualificationNoResources
            {
                bail!(
                    "original trusted contact cannot acquire local scope or qualification resource policy"
                );
            }
            selected_resources
                .devices()
                .context("original trusted contact lacks selected device descriptors")?;
            let (window, intent) = original.take_original_funded_contact(
                state,
                &selected_resources,
                self.persistent_session_capsule_hash
                    .as_deref()
                    .context("original funded contact lacks owned persistent capsule plan")?,
                resource_owner_kind,
                resource_owner_coordinate,
            )?;
            original_window = Some(window);
            Some(intent)
        } else {
            match (process_scope.as_ref(), process_scope_allocation) {
                (Some(scope), Some(allocation)) => {
                    crate::execution_resources::reserve_bound_process_resource_scope(
                        state,
                        &selected_resources,
                        resource_owner_kind,
                        resource_owner_coordinate,
                        allocation,
                        scope.recovery(),
                    )?
                }
                (Some(scope), None) if scope.is_pid_namespace_init() => {
                    // Containment by the retained PID-namespace init has no
                    // cgroup to carry scope-wide limits or occupancy, so it
                    // cannot own execution resources.
                    if !selected_resources.selections().is_empty() {
                        bail!(
                            "PID-namespace containment cannot own execution resources; a cgroup scope is required"
                        );
                    }
                    None
                }
                (None, None) => {
                    prepared_scope = crate::execution_resources::prepare_process_resource_scope(
                        state,
                        &selected_resources,
                        resource_owner_kind,
                        resource_owner_coordinate,
                    )?;
                    prepared_scope
                        .as_ref()
                        .map(|prepared| prepared.reservation().clone())
                }
                _ => bail!("persistent-session process scope authority is incomplete"),
            }
        };
        let context = EngineContext {
            app_root: state.config.app_root.clone(),
            isolation: state.isolation.clone(),
            isolation_project_authority: project_authority,
            isolation_immutable_project: None,
            isolation_workspace_view: workspace_view.cloned(),
            isolation_filesystem_authority_ceiling: filesystem_authority_ceiling,
            isolation_network_authority_ceiling: network_authority_ceiling,
            isolation_live_access_authority: None,
            isolation_state_root: state_root.map(Path::to_path_buf),
            isolation_bundle_state_home: None,
            isolation_checkpoint_dir: None,
            isolation_checkpoint_authority: None,
            isolation_daemon_socket_path: None,
            isolation_captured_callback_socket: false,
            // A persistent session executes its captured command and exact
            // external realizations. Mutable bundle roots and node trust state
            // are neither inputs nor ambient read authority for that worker.
            isolation_bundle_roots: Vec::new(),
            isolation_verified_code: Vec::new(),
            isolation_verified_command: self.admitted_command,
            isolation_external_read_only_mounts: external_mounts,
            isolation_writable_runtime_view_mounts: writable_runtime_view_mounts,
            isolation_target_channels: target_channels,
            isolation_target_sealed_payloads: target_sealed_payloads,
            isolation_workspace: Some(workspace.to_path_buf()),
            subprocess_limits: Some(lillux::SubprocessLimits {
                max_open_files: None,
                max_address_space_bytes: Some(lifecycle.max_address_space_bytes),
                max_cpu_seconds: Some(lifecycle.max_cpu_seconds),
                max_processes: Some(lifecycle.real_uid_process_limit),
                deny_process_creation: false,
                max_stdout_bytes: None,
                max_stderr_bytes: None,
            }),
            inherited_fds,
            thread_id: session_identity.to_owned(),
            chain_root_id: session_identity.to_owned(),
            current_site_id: state.threads.site_id().to_owned(),
            origin_site_id: state.threads.site_id().to_owned(),
            upstream_site_id: None,
            upstream_thread_id: None,
            continuation_from_id: None,
            requested_by: ryeos_engine::contracts::EffectivePrincipal::Local(
                ryeos_engine::contracts::Principal {
                    fingerprint: state.identity.fingerprint().to_owned(),
                    scopes: Vec::new(),
                },
            ),
            project_context: ProjectContext::None,
            launch_mode: LaunchMode::Wait,
            secret_env: None,
        };
        let effective_scope = match process_scope {
            Some(scope) => Some(scope),
            None => prepared_scope
                .as_mut()
                .map(crate::execution_resources::PreparedProcessResourceScope::take_scope)
                .transpose()?,
        };
        let spawned_result = if let Some(window) = original_window {
            state.engine.spawn_plan_with_original_namespace_occupancy(
                &context,
                &self.plan,
                selected_resources.selections(),
                selected_resources
                    .devices()
                    .map(Arc::as_ref)
                    .context("original trusted contact lacks selected device descriptors")?,
                window,
            )
        } else {
            match effective_scope {
                Some(scope) => state.engine.spawn_plan_in_scope_with_resources(
                    &context,
                    &self.plan,
                    scope,
                    selected_resources.selections(),
                    selected_resources.devices().map(Arc::as_ref),
                ),
                None => state.engine.spawn_plan_with_resources(
                    &context,
                    &self.plan,
                    selected_resources.selections(),
                    selected_resources.devices().map(Arc::as_ref),
                ),
            }
        };
        let spawned = match spawned_result {
            Ok(spawned) => spawned,
            Err(error) => {
                let error = persistent_session_spawn_error(error);
                if original_funded_owner.is_some() {
                    return Err(
                        error.context(crate::persistent_session::PersistentSessionCleanupUnproved)
                    );
                }
                if let Some(reservation) = resource_reservation.as_ref() {
                    return Err(
                        match crate::execution_resources::cleanup_process_resource_reservation(
                            state,
                            reservation,
                        ) {
                            Ok(()) => error,
                            Err(cleanup) => error.context(format!(
                                "persistent-session resource scope cleanup failed: {cleanup:#}"
                            )),
                        },
                    );
                }
                return Err(error);
            }
        };
        let process_identity = if let Some(original) = original_funded_owner {
            match original.attach_original_funded_held(&spawned) {
                Ok(identity) => identity,
                Err(error) => {
                    let cleanup = abort_spawned_with_resource_reservation(
                        state,
                        resource_reservation.as_ref(),
                        spawned,
                    )
                    .err();
                    return Err(error
                        .context(format!(
                            "original funded held attachment remains quarantined: {cleanup:?}"
                        ))
                        .context(crate::persistent_session::PersistentSessionCleanupUnproved));
                }
            }
        } else {
            let identity_result = spawned
                .exact_process_identity()
                .map_err(anyhow::Error::from)
                .and_then(|identity| {
                    crate::process::execution_process_identity_from_lillux(
                        identity,
                        spawned.scope_recovery().cloned(),
                    )
                })
                .context("capture held persistent-session identity through Lillux");
            match identity_result {
                Ok(mut identity) => {
                    identity.process_scope = spawned.scope_recovery().cloned();
                    let financial =
                        match crate::execution_resources::reserve_process_resource_operations(
                            state,
                            &selected_resources,
                            accounting_scope,
                            session_identity,
                            session_identity,
                            funding_owner,
                            &identity,
                        ) {
                            Ok(financial) => financial,
                            Err(error) => {
                                let cleanup = abort_spawned_with_resource_reservation(
                                    state,
                                    resource_reservation.as_ref(),
                                    spawned,
                                )
                                .err();
                                return Err(match cleanup {
                            Some(cleanup) => error.context(format!(
                                "persistent-session resource reservation cleanup failed: {cleanup}"
                            )).context(crate::persistent_session::PersistentSessionCleanupUnproved),
                            None => error,
                        });
                            }
                        };
                    if let Err(error) = identity.bind_execution_resources(
                        selected_resources.selections().to_vec(),
                        financial.bindings().to_vec(),
                        selected_resources.max_concurrent_exclusive_allocations(),
                        financial.occupancy_start(),
                        financial.occupancy_limit(),
                        financial.cleanup_allowance_ms(),
                    ) {
                        let financial_cleanup =
                        crate::execution_resources::abandon_prepared_process_resource_operations(
                            state,
                            financial.bindings(),
                        );
                        let cleanup = abort_spawned_with_resource_reservation(
                            state,
                            resource_reservation.as_ref(),
                            spawned,
                        )
                        .err();
                        let error = match financial_cleanup {
                        Ok(()) => error,
                        Err(financial_cleanup) => error.context(format!(
                            "persistent-session resource binding reservation cleanup failed: {financial_cleanup:#}"
                        )),
                    };
                        return Err(match cleanup {
                        Some(cleanup) => error
                            .context(format!(
                                "held persistent-session resource binding cleanup failed: {cleanup}"
                            ))
                            .context(crate::persistent_session::PersistentSessionCleanupUnproved),
                        None => error,
                    });
                    }
                    identity
                }
                Err(error) => {
                    let cleanup = abort_spawned_with_resource_reservation(
                        state,
                        resource_reservation.as_ref(),
                        spawned,
                    )
                    .err();
                    return Err(match cleanup {
                        Some(cleanup) => {
                            // Failure before identity capture is still process
                            // contact. Preserve the existing pool cleanup marker
                            // so an exclusive owner cannot clear its durable
                            // credential/workspace fence as an uncontacted start.
                            error
                                .context(format!(
                                    "held persistent-session cleanup failed: {cleanup}"
                                ))
                                .context(
                                    crate::persistent_session::PersistentSessionCleanupUnproved,
                                )
                        }
                        None => error,
                    });
                }
            }
        };
        Ok(SpawnedPersistentSessionAwaitingAttachment {
            process_identity,
            state: state.clone(),
            resource_reservation,
            spawned,
        })
    }
}

/// A state root is session-private authority: one daemon-owned child beneath
/// the node state directory, pinned by descriptor and mounted alone (the
/// isolation compiler refuses the node state directory itself, anything
/// outside it and any sibling, drops every broader overlapping writable policy
/// mount, and under captured execution refuses all ambient authority beside
/// it). It belongs to a runtime workspace, or to the qualification local
/// Worker: a dedicated, resource-free session whose descendants its own
/// retained containment holds, over captured scratch. A cgroup-scoped
/// ordinary scratch session is NOT admitted here: its scope exists for
/// resource limits, and nothing else binds a private state root to it.
fn persistent_session_state_root_admitted(
    has_state_root: bool,
    workspace_authority: ryeos_engine::protocols::descriptor::PersistentSessionWorkspaceAuthority,
    qualification_worker_containment: bool,
) -> bool {
    use ryeos_engine::protocols::descriptor::PersistentSessionWorkspaceAuthority::{
        EphemeralScratch, RuntimeWorkspace,
    };
    !has_state_root
        || matches!(workspace_authority, RuntimeWorkspace)
        || (matches!(workspace_authority, EphemeralScratch) && qualification_worker_containment)
}

#[cfg(test)]
mod state_root_authority_tests {
    use super::persistent_session_state_root_admitted as admitted;
    use ryeos_engine::protocols::descriptor::PersistentSessionWorkspaceAuthority::{
        EphemeralScratch, RuntimeWorkspace,
    };

    #[test]
    fn state_root_follows_a_runtime_workspace_or_the_qualification_worker() {
        // (has root, authority, contained) -> admitted
        for (root, authority, contained, expected) in [
            (false, EphemeralScratch, false, true),
            (true, RuntimeWorkspace, false, true),
            (true, RuntimeWorkspace, true, true),
            (true, EphemeralScratch, true, true),
            (true, EphemeralScratch, false, false),
        ] {
            assert_eq!(
                admitted(root, authority, contained),
                expected,
                "root={root} {authority:?} contained={contained}"
            );
        }
    }
}

#[cfg(test)]
mod process_containment_settlement_mapping_tests {
    use super::ProcessContainmentRequirement as Requirement;
    use ryeos_state::external_content::products::qualification::VerifierProcessSettlementAuthority as Settlement;

    fn policy_files(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if path.is_dir() {
                if name != "node_modules" && name != "target" && name != ".git" {
                    policy_files(&path, found);
                }
            } else if path.extension().is_some_and(|ext| ext == "yaml") {
                found.push(path);
            }
        }
    }

    /// Every shipped signed qualification policy, whatever minimum it names,
    /// runs on an enforced node under at least qualified containment, so a
    /// newly added policy cannot slip past the enforced floor.
    #[test]
    fn every_shipped_policy_minimum_is_raised_to_containment_under_enforcement() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
        let mut files = Vec::new();
        policy_files(&root, &mut files);
        let mut checked = 0;
        let mut trusted_floor = 0;
        for path in files {
            let text = std::fs::read_to_string(&path).unwrap();
            if !text.contains("minimum_verifier_process_settlement:") {
                continue;
            }
            let doc: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
            let Some(minimum) = doc
                .get("product_qualification_policy")
                .and_then(|policy| policy.get("minimum_verifier_process_settlement"))
            else {
                continue;
            };
            let minimum: Settlement = serde_yaml::from_value(minimum.clone()).unwrap();
            let required = Requirement::for_settlement(minimum);
            assert!(
                required.with_enforced_floor(true).strength()
                    >= Requirement::AnyQualifiedContainment.strength(),
                "{}",
                path.display()
            );
            assert_eq!(required.with_enforced_floor(false), required);
            checked += 1;
            trusted_floor += usize::from(minimum == Settlement::TrustedProcessGroupAbsent);
        }
        assert!(
            checked >= 10 && trusted_floor >= 10,
            "{checked} {trusted_floor}"
        );
    }

    #[test]
    fn a_settlement_maps_to_its_containment_and_the_stricter_requirement_stands() {
        assert_eq!(
            Requirement::for_settlement(Settlement::TrustedProcessGroupAbsent),
            Requirement::None
        );
        assert_eq!(
            Requirement::for_settlement(Settlement::ContainmentEmpty),
            Requirement::AnyQualifiedContainment
        );
        assert_eq!(
            Requirement::for_settlement(Settlement::ScopeEmpty),
            Requirement::CgroupScope
        );
        assert_eq!(
            Requirement::None.at_least(Requirement::AnyQualifiedContainment),
            Requirement::AnyQualifiedContainment
        );
        assert_eq!(
            Requirement::CgroupScope.at_least(Requirement::AnyQualifiedContainment),
            Requirement::CgroupScope
        );
        assert_eq!(
            Requirement::AnyQualifiedContainment.at_least(Requirement::None),
            Requirement::AnyQualifiedContainment
        );
    }
}

/// Whether the session protocol a node selected for a qualification-only local
/// Worker agrees with what the node physically is. The selection reads the
/// node's reported guarantees; this check reads its isolation posture, and the
/// two must tell the same story: disabled isolation runs a trusted process
/// group over a runtime workspace, enforced isolation runs descendant
/// containment over captured scratch. The selected protocol's holding carries
/// both facts. Each launch repeats its own further checks.
pub fn qualification_worker_selection_admits_posture(
    descriptor: &ryeos_engine::protocols::ProtocolDescriptor,
    enforced: bool,
) -> Result<()> {
    use ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::{
        CapturedExecution, NodePolicy,
    };
    use ryeos_engine::protocols::descriptor::PersistentSessionProcessMode;
    use ryeos_state::external_content::products::qualification::VerifierProcessSettlementAuthority::{
        ContainmentEmpty, TrustedProcessGroupAbsent,
    };
    let session = ryeos_engine::protocols::validate_persistent_session_protocol(descriptor)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        session.process_mode == PersistentSessionProcessMode::ExclusiveSession
            && session.channel
                == ryeos_engine::protocols::PersistentSessionChannel::InheritedUnixSocket,
        "qualification-only local Worker requires an exclusive session over the inherited socket"
    );
    let holding = descriptor.holding.as_ref().ok_or_else(|| {
        anyhow!(
            "qualification-only local Worker requires a session protocol that declares its holding"
        )
    })?;
    let (authority, settlement, posture) = if enforced {
        (CapturedExecution, ContainmentEmpty, "enforced isolation")
    } else {
        (NodePolicy, TrustedProcessGroupAbsent, "disabled isolation")
    };
    ensure!(
        holding.filesystem_authority == authority && holding.root_settlement == settlement,
        "the selected qualification Worker protocol declares a holding ({:?}, {:?}) that disagrees with this node's physical posture; {posture} requires ({authority:?}, {settlement:?}): trusted process group over a runtime workspace when isolation is disabled, descendant containment over captured scratch when enforced",
        holding.filesystem_authority,
        holding.root_settlement
    );
    Ok(())
}

/// A captured-execution tool may hold callback and thread-auth credentials
/// only on a protocol that declares the captured-compatible class and whose
/// declared surface digest equals the closed surface the daemon issues for
/// the protocol's qualification authority. Ordinary tool callbacks, and a
/// declaration naming any other surface, stay refused.
pub(crate) fn admit_captured_compatible_callback(
    descriptor: &ryeos_engine::protocols::ProtocolDescriptor,
) -> Result<()> {
    let refused =
        || anyhow!("captured execution cannot receive daemon callback or thread-auth authority");
    let class = descriptor
        .captured_compatible_callback
        .as_ref()
        .ok_or_else(refused)?;
    // Only the remote-consumer authority is a captured-compatible surface.
    let authority = descriptor
        .qualification_callback
        .filter(|authority| {
            *authority == ryeos_engine::protocols::QualificationCallbackAuthority::RemoteConsumer
        })
        .ok_or_else(refused)?;
    let issued =
        crate::callback_token::CallbackRuntimeMethodSurface::for_qualification_authority(authority)
            .exact_surface_digest()?;
    if class.surface_digest != issued
        || descriptor.callback_channel
            != ryeos_engine::protocol_vocabulary::CallbackChannel::RuntimeSocket
        || descriptor.capabilities.allows_target_site
        || descriptor.capabilities.allows_detached
        || descriptor.session.is_some()
    {
        return Err(refused());
    }
    Ok(())
}

fn validate_admitted_direct_executor_binding(
    plan: &ExecutionPlan,
    admitted_executor_ref: &str,
) -> Result<()> {
    // `root_executor_id` is the resolved terminal executor. The admitted
    // artifact identity binds the executor declared by the root item, which
    // is the first hop after the root in the complete executor chain. These
    // identities differ whenever an alias/runtime chain has more than one
    // hop, so recovery must compare like with like.
    if plan.executor_chain.first().map(String::as_str) != Some(plan.root_ref.as_str())
        || plan.executor_chain.get(1).map(String::as_str) != Some(admitted_executor_ref)
    {
        bail!("admitted direct execution plan contradicts executor ref");
    }
    Ok(())
}

fn capture_signed_descriptor_document(
    path: &Path,
    expected_content_hash: &str,
    expected_signer: &str,
    trust_store: &ryeos_engine::trust::TrustStore,
) -> Result<String> {
    let bytes = lillux::read_regular_file_bounded_no_follow(path, 8 * 1024 * 1024)
        .with_context(|| format!("read admitted descriptor {} through Lillux", path.display()))?;
    let document = String::from_utf8(bytes)
        .with_context(|| format!("decode admitted descriptor {} as UTF-8", path.display()))?;
    let header =
        lillux::signature::parse_signature_line(document.lines().next().unwrap_or(""), "#", None)
            .ok_or_else(|| anyhow!("admitted descriptor has no valid signature header"))?;
    let body = lillux::signature::strip_signature_lines(&document);
    let observed_hash = lillux::signature::content_hash(&body);
    if observed_hash != expected_content_hash
        || header.content_hash != expected_content_hash
        || header.signer_fingerprint != expected_signer
    {
        bail!("admitted descriptor document contradicts its verified identity");
    }
    let signer = trust_store
        .get(expected_signer)
        .ok_or_else(|| anyhow!("admitted descriptor signer is no longer trusted"))?;
    if !lillux::signature::verify_signature(
        expected_content_hash,
        &header.signature_b64,
        &signer.verifying_key,
    ) {
        bail!("admitted descriptor signature does not verify");
    }
    Ok(document)
}

/// Stable target-side name for exact retained command bytes. The host path
/// used to open those bytes is operational admission state; it must not enter
/// the retained plan/capsule identity or make equal bundle installs differ.
fn admitted_direct_command_path(
    code: &ryeos_engine::isolation::IsolationVerifiedCode,
) -> Result<PathBuf> {
    ryeos_state::objects::admitted_direct_command_execution_path(
        &code.content_hash,
        &code.source_path,
    )
}

/// Canonical retained plan value. Diagnostic source paths are skipped by the
/// plan wire, and command pathnames are rewritten to their stable admitted
/// target path before the execution-plan hash is computed.
#[cfg(test)]
fn admitted_execution_plan_value(plan: &ExecutionPlan) -> Result<Value> {
    admitted_execution_plan_value_for_command(plan, false)
}

/// Preserve a realization member's already-canonical logical tree path. The
/// ordinary direct-command path below intentionally strips a standalone
/// executable into a content-addressed namespace; applying that rewrite to a
/// realization member would sever sibling-relative toolchain layout.
/// The hash of an admitted plan value with every subprocess node's process
/// timeout left out. A launch shortens that timeout to its caller's remaining
/// deadline, a later re-derivation of the same plan (a qualification) has no
/// deadline and keeps the tool's own, so two honest derivations differ only
/// there. The plan itself, timeout included, stays retained and hashed as
/// admitted; this hash is only for comparing a launch with its re-derivation.
pub(crate) fn plan_hash_ignoring_run_bound(plan_value: &Value) -> Result<String> {
    let mut plan = plan_value.clone();
    if let Some(nodes) = plan.get_mut("nodes").and_then(Value::as_array_mut) {
        for node in nodes {
            if let Some(spec) = node.get_mut("spec").and_then(Value::as_object_mut)
                && spec.contains_key("timeout_secs")
            {
                spec.insert("timeout_secs".to_owned(), Value::from(0_u64));
            }
        }
    }
    let canonical = lillux::canonical_json_bounded(
        &plan,
        ryeos_state::objects::MAX_ADMITTED_LAUNCH_CAPSULE_BYTES,
    )?;
    Ok(lillux::sha256_hex(&canonical))
}

/// Whether a launched verifier's retained plan and a deadline-free
/// re-derivation are the same plan up to every process timeout. The retained
/// plan is first checked against the hash its capsule recorded, so a plan and a
/// recorded hash that disagree are refused (typed, stale) before the
/// timeout-blind comparison can pass them.
pub(crate) fn retained_plan_matches_rederivation(
    retained_plan: &Value,
    recorded_plan_hash: &str,
    current_comparable_plan_hash: &str,
) -> Result<bool> {
    let canonical = lillux::canonical_json(retained_plan)?;
    if lillux::sha256_hex(canonical.as_bytes()) != recorded_plan_hash {
        return Err(
            ryeos_state::external_content::products::qualification::QualificationRefused::stale(
                "qualification verifier consistency failed: the retained execution plan does not \
                 match the capsule's recorded plan hash",
            ),
        );
    }
    Ok(plan_hash_ignoring_run_bound(retained_plan)? == current_comparable_plan_hash)
}

/// The most leaves an outline lists; the rest are summarised by a count.
const PLAN_OUTLINE_MAX_LEAVES: usize = 512;

/// Random bytes drawn once per daemon process. Leaf digests are keyed with
/// them, so a digest in the log cannot be matched against guessed values
/// offline; two outlines compare within one daemon run, which is where a
/// launch and its qualification happen.
fn plan_outline_key() -> &'static [u8; 16] {
    static KEY: std::sync::OnceLock<[u8; 16]> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let mut key = [0_u8; 16];
        key[..8].copy_from_slice(&rand::random::<u64>().to_le_bytes());
        key[8..].copy_from_slice(&rand::random::<u64>().to_le_bytes());
        key
    })
}

/// A plan's leaves as `<json pointer>=<first 12 hex of a keyed sha256 of the
/// leaf>`, sorted, one per line. It names every field path and environment
/// variable and shows no value, so two outlines from one daemon run differ
/// exactly where two plans do.
pub(crate) fn redacted_plan_outline(plan: &Value) -> String {
    fn walk(pointer: &str, value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                if map.is_empty() {
                    out.push(format!("{pointer}={{}}"));
                }
                for (key, child) in map {
                    let escaped = key.replace('~', "~0").replace('/', "~1");
                    walk(&format!("{pointer}/{escaped}"), child, out);
                }
            }
            Value::Array(items) => {
                if items.is_empty() {
                    out.push(format!("{pointer}=[]"));
                }
                for (index, child) in items.iter().enumerate() {
                    walk(&format!("{pointer}/{index}"), child, out);
                }
            }
            leaf => {
                let mut keyed = plan_outline_key().to_vec();
                keyed.extend_from_slice(leaf.to_string().as_bytes());
                let digest = lillux::sha256_hex(&keyed);
                out.push(format!("{pointer}={}", &digest[..12]));
            }
        }
    }
    let mut leaves = Vec::new();
    walk("", plan, &mut leaves);
    leaves.sort();
    let total = leaves.len();
    leaves.truncate(PLAN_OUTLINE_MAX_LEAVES);
    if total > PLAN_OUTLINE_MAX_LEAVES {
        leaves.push(format!(
            "...{} more leaves",
            total - PLAN_OUTLINE_MAX_LEAVES
        ));
    }
    leaves.join("\n")
}

fn admitted_execution_plan_value_for_command(
    plan: &ExecutionPlan,
    preserve_realization_path: bool,
) -> Result<Value> {
    plan.validate_endpoint_for_sealing()?;
    let mut admitted = plan.clone();
    if let Some(ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. }) =
        admitted.nodes.first_mut()
        && let Some(command) = spec.verified_command.as_mut()
        && !preserve_realization_path
    {
        let original = command.code().source_path.clone();
        let execution_path = admitted_direct_command_path(command.code())?;
        let original_text = original
            .to_str()
            .ok_or_else(|| anyhow!("admitted direct command source path is not valid UTF-8"))?;
        let execution_text = execution_path.to_str().expect("constant path is UTF-8");
        spec.cmd = execution_text.to_owned();
        for argument in &mut spec.args {
            if argument.literal_value() == Some(original_text) {
                *argument = PlanArgument::literal(execution_text);
            }
        }
        for value in spec.env.values_mut() {
            if value == original_text {
                *value = execution_text.to_owned();
            }
        }
        match command {
            ryeos_engine::contracts::PlanVerifiedCommand::BundleExecutor { code, .. }
            | ryeos_engine::contracts::PlanVerifiedCommand::CapturedContent { code } => {
                code.source_path = execution_path;
            }
        }
    }
    serde_json::to_value(admitted).context("encode admitted direct execution plan")
}

fn ensure_runtime_view_delivery_matches(
    encoded: Option<&str>,
    mounts: &[ryeos_engine::isolation::IsolationWritableRuntimeViewMountAuthority],
    enforced: bool,
) -> Result<()> {
    let Some(encoded) = encoded else {
        if !mounts.is_empty() {
            bail!("runtime-view mounts lack prepared environment delivery");
        }
        return Ok(());
    };
    let prepared: ryeos_state::objects::PreparedSessionProcessEnvironment =
        serde_json::from_str(encoded)?;
    prepared.validate()?;
    match prepared.runtime_view_delivery {
        ryeos_state::objects::SessionRuntimeViewDelivery::DescriptorWorkspace => {
            if enforced || !mounts.is_empty() {
                bail!("descriptor runtime-view delivery contradicts launch isolation");
            }
        }
        ryeos_state::objects::SessionRuntimeViewDelivery::MountedNamespace { destinations } => {
            let mut seen = std::collections::BTreeSet::new();
            if !enforced
                || mounts.len() != destinations.len()
                || mounts.iter().any(|mount| {
                    !seen.insert(mount.environment_name())
                        || destinations
                            .get(mount.environment_name())
                            .map(|path| path.as_os_str())
                            != Some(mount.destination().as_os_str())
                })
            {
                bail!("runtime-view mount authorities disagree with prepared environment delivery");
            }
        }
    }
    Ok(())
}

/// Decode the retained ordinary plan and rejoin its executor, runtime and
/// command identities without consulting host execution capabilities. Both
/// local recovery and external projection consume this same authority check.
fn decode_retained_direct_plan(
    execution_closure: &ryeos_state::objects::AdmittedExecutionClosure,
    artifact_identity: &ryeos_state::objects::AdmittedLaunchArtifactIdentity,
) -> Result<ExecutionPlan> {
    let ryeos_state::objects::AdmittedExecutionClosure::DirectItemExecutor {
        execution_plan,
        command,
        ..
    } = execution_closure
    else {
        bail!("direct recovery found a non-direct admitted execution closure");
    };
    let ryeos_state::objects::AdmittedLaunchArtifactIdentity::DirectItemExecutor {
        executor_ref,
        execution_plan_hash,
        executable_identity,
        runtime_identity,
        ..
    } = artifact_identity
    else {
        bail!("direct recovery found a non-direct admitted artifact identity");
    };
    let canonical_plan = lillux::canonical_json_bounded(
        execution_plan,
        ryeos_state::objects::MAX_ADMITTED_LAUNCH_CAPSULE_BYTES,
    )?;
    let observed_plan_hash = lillux::sha256_hex(&canonical_plan);
    if &observed_plan_hash != execution_plan_hash {
        bail!(
            "admitted direct execution plan hash mismatch: expected {execution_plan_hash}, observed {observed_plan_hash}"
        );
    }
    let expected_command_hash = match executable_identity {
        ryeos_state::objects::DirectExecutableIdentity::BundleExecutor { content_hash, .. }
        | ryeos_state::objects::DirectExecutableIdentity::CapturedContent { content_hash } => {
            content_hash
        }
        ryeos_state::objects::DirectExecutableIdentity::NodePolicy => {
            bail!("node-policy direct execution is not restart-recoverable")
        }
    };
    let executable_blob_hash = match command {
        ryeos_state::objects::AdmittedDirectCommandClosure::ContentAddressed {
            executable_blob_hash,
            ..
        }
        | ryeos_state::objects::AdmittedDirectCommandClosure::RealizationMember {
            executable_blob_hash,
            ..
        } => executable_blob_hash,
        ryeos_state::objects::AdmittedDirectCommandClosure::NodePolicy => {
            bail!("node-policy direct execution is not restart-recoverable")
        }
    };
    if expected_command_hash != executable_blob_hash {
        bail!("admitted direct executable blob contradicts artifact identity");
    }
    let plan: ExecutionPlan = serde_json::from_value(execution_plan.clone())
        .context("decode admitted direct execution plan")?;
    plan.validate_endpoint_for_sealing()?;
    validate_admitted_direct_executor_binding(&plan, executor_ref)?;
    let plan_runtime = plan
        .runtime_identity
        .as_ref()
        .ok_or_else(|| anyhow!("admitted direct execution plan has no runtime identity"))?;
    let expected_runtime_space = match runtime_identity.runtime_source_space {
        ryeos_state::objects::DirectRuntimeSourceSpace::Project => ItemSpace::Project,
        ryeos_state::objects::DirectRuntimeSourceSpace::Bundle => ItemSpace::Bundle,
    };
    if plan_runtime.runtime_ref != runtime_identity.runtime_ref
        || plan_runtime.runtime_source_space != expected_runtime_space
        || plan_runtime.runtime_content_hash != runtime_identity.runtime_content_hash
        || plan_runtime.runtime_signer_fingerprint.as_deref()
            != Some(runtime_identity.runtime_signer_fingerprint.as_str())
        || plan_runtime.runtime_bundle_manifest_hash
            != runtime_identity.runtime_bundle_manifest_hash
        || plan_runtime.runtime_bundle_signer_fingerprint
            != runtime_identity.runtime_bundle_signer_fingerprint
    {
        bail!("admitted direct execution plan contradicts runtime identity");
    }
    let original_spec = match plan.nodes.first() {
        Some(ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. }) => spec,
        Some(ryeos_engine::contracts::PlanNode::Complete { .. }) => {
            bail!("admitted direct execution plan entrypoint is complete")
        }
        None => bail!("admitted direct execution plan is empty"),
    };
    let original_command = original_spec
        .verified_command
        .as_ref()
        .ok_or_else(|| anyhow!("admitted direct execution plan has no verified command"))?;
    let command_identity_matches = match (executable_identity, original_command) {
        (
            ryeos_state::objects::DirectExecutableIdentity::BundleExecutor {
                content_hash,
                executor_manifest_hash,
                executor_manifest_signer_fingerprint,
                member_source_proof,
            },
            ryeos_engine::contracts::PlanVerifiedCommand::BundleExecutor {
                code,
                provider: executor_bundle,
            },
        ) => {
            &code.content_hash == content_hash
                && &executor_bundle.manifest_hash == executor_manifest_hash
                && &executor_bundle.signer_fingerprint == executor_manifest_signer_fingerprint
                && &executor_bundle.member_source_proof == member_source_proof
        }
        (
            ryeos_state::objects::DirectExecutableIdentity::CapturedContent { content_hash },
            ryeos_engine::contracts::PlanVerifiedCommand::CapturedContent { code },
        ) => &code.content_hash == content_hash,
        _ => false,
    };
    if !command_identity_matches {
        bail!("admitted direct execution plan contradicts command identity");
    }
    if let ryeos_state::objects::AdmittedDirectCommandClosure::RealizationMember {
        executable_blob_hash,
        realization_mount,
        realization_mount_root,
        relative_path,
        execution_path,
        ..
    } = command
    {
        let expected_path = realization_mount_root
            .destination(
                Some(Path::new(ADMITTED_DIRECT_PROJECT_ROOT)),
                realization_mount,
            )?
            .join(relative_path);
        if execution_path != &expected_path
            || original_spec.cmd != execution_path.display().to_string()
            || original_command.code().source_path.as_path() != execution_path.as_path()
            || original_command.code().content_hash != *executable_blob_hash
        {
            bail!("admitted realization-member plan contradicts its retained command coordinate");
        }
    }
    Ok(plan)
}

fn first_subprocess_spec_mut(plan: &mut ExecutionPlan) -> Result<&mut PlanSubprocessSpec> {
    match plan.nodes.first_mut() {
        Some(ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. }) => Ok(spec),
        Some(ryeos_engine::contracts::PlanNode::Complete { .. }) => {
            bail!("item plan entrypoint is complete, not a subprocess")
        }
        None => bail!("item plan is empty"),
    }
}

fn bind_default_input_cwd_for_spawn(plan: &mut ExecutionPlan, input_root: &Path) -> Result<()> {
    use std::path::Component;

    let normalized: std::path::PathBuf = input_root.components().collect();
    if !input_root.is_absolute()
        || input_root.components().count() < 2
        || input_root
            .components()
            .enumerate()
            .any(|(index, component)| {
                !matches!(
                    (index, component),
                    (0, Component::RootDir) | (_, Component::Normal(_))
                )
            })
        || normalized.as_os_str() != input_root.as_os_str()
        || input_root.as_os_str().as_encoded_bytes().contains(&0)
    {
        bail!("private input root must be an absolute normalized non-root path");
    }
    let spec = first_subprocess_spec_mut(plan)?;
    if spec.cwd.is_none() {
        spec.cwd = Some(input_root.to_path_buf());
    }
    Ok(())
}

/// Preserve the ordinary environment provenance rules for every endpoint.
/// Missing provenance is descriptor-authored data, never engine authority.
fn runtime_environment_bindings(spec: &PlanSubprocessSpec) -> Vec<crate::env_contract::EnvBinding> {
    use crate::env_contract::{EnvBinding, EnvSourceDetail};
    spec.env
        .iter()
        .map(|(key, value)| {
            let source = match spec.env_sources.get(key).copied() {
                Some(RuntimeEnvSource::EnginePlan) => EnvSourceDetail::EnginePlanEnv,
                Some(RuntimeEnvSource::RuntimeInterpreter) => EnvSourceDetail::RuntimeInterpreter,
                Some(RuntimeEnvSource::RuntimePathMutation) => EnvSourceDetail::RuntimePathMutation,
                Some(RuntimeEnvSource::RuntimeDescriptor) | None => {
                    EnvSourceDetail::RuntimeDescriptor
                }
            };
            EnvBinding::new(key.clone(), value.clone(), source)
        })
        .collect()
}

fn validate_direct_plan_portability(
    plan: &ExecutionPlan,
    admitted_project_root: Option<&Path>,
) -> Result<()> {
    let mut cloned = plan.clone();
    relocate_admitted_direct_plan(&mut cloned, admitted_project_root, admitted_project_root)
}

fn relocate_admitted_direct_plan(
    plan: &mut ExecutionPlan,
    admitted_project_root: Option<&Path>,
    effective_project_root: Option<&Path>,
) -> Result<()> {
    let (Some(admitted_root), Some(effective_root)) =
        (admitted_project_root, effective_project_root)
    else {
        if admitted_project_root.is_some() != effective_project_root.is_some() {
            bail!("admitted direct plan project authority changed during recovery");
        }
        return Ok(());
    };
    let normalized_absolute = |root: &Path| {
        root.is_absolute()
            && root.components().count() >= 2
            && root.components().enumerate().all(|(index, component)| {
                matches!(
                    (index, component),
                    (0, std::path::Component::RootDir) | (_, std::path::Component::Normal(_))
                )
            })
    };
    if !normalized_absolute(admitted_root) || !normalized_absolute(effective_root) {
        bail!("direct plan relocation roots must be absolute and normalized");
    }
    let relocate_path = |path: &mut PathBuf| -> Result<()> {
        if path.starts_with(admitted_root) {
            let relative = path
                .strip_prefix(admitted_root)
                .context("relocate admitted direct plan path")?;
            if relative
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
            {
                bail!("admitted direct plan path escapes its project root");
            }
            // Joining an empty suffix appends a slash. Preserve the exact
            // root spelling: the external execution contract hashes and
            // validates canonical namespace coordinates, not Path equality.
            *path = if relative.as_os_str().is_empty() {
                effective_root.to_path_buf()
            } else {
                effective_root.join(relative)
            };
        }
        Ok(())
    };
    let admitted_text = admitted_root
        .to_str()
        .ok_or_else(|| anyhow!("admitted direct plan project root is not valid UTF-8"))?;
    let effective_text = effective_root
        .to_str()
        .ok_or_else(|| anyhow!("effective direct plan project root is not valid UTF-8"))?;
    let relocate_string = |label: &str, value: &mut String| -> Result<()> {
        if value == admitted_text {
            *value = effective_text.to_string();
        } else {
            let prefix = format!("{}/", admitted_text.trim_end_matches('/'));
            if value.starts_with(&prefix) {
                let relative = &value[prefix.len()..];
                if relative.is_empty()
                    || Path::new(relative)
                        .components()
                        .any(|component| !matches!(component, std::path::Component::Normal(_)))
                {
                    bail!("admitted direct plan {label} escapes its project root");
                }
                *value = format!("{}/{}", effective_text.trim_end_matches('/'), relative);
            } else if value.contains(admitted_text) {
                bail!("admitted direct plan {label} embeds its project root in an untyped string");
            }
        }
        Ok(())
    };
    for node in &mut plan.nodes {
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess {
            spec, tool_path, ..
        } = node
        else {
            continue;
        };
        if let Some(path) = tool_path {
            relocate_path(path)?;
        }
        if let Some(cwd) = &mut spec.cwd {
            relocate_path(cwd)?;
        }
        for arg in &mut spec.args {
            if let PlanArgument::Literal { value } = arg {
                relocate_string("argument", value)?;
            }
        }
        for value in spec.env.values_mut() {
            relocate_string("environment value", value)?;
        }
        if let Some(stdin) = &mut spec.stdin {
            match stdin {
                ryeos_engine::contracts::PlanStdin::Opaque { data } => {
                    if data.contains(admitted_text) {
                        bail!("admitted direct plan opaque stdin embeds its project root");
                    }
                }
                ryeos_engine::contracts::PlanStdin::RuntimeParameters {
                    parameters,
                    project_path,
                } => {
                    if project_path
                        .as_deref()
                        .is_some_and(|path| path != admitted_root)
                    {
                        bail!(
                            "admitted direct plan runtime parameter project_path contradicts its project authority"
                        );
                    }
                    if project_path.is_some() {
                        *project_path = Some(effective_root.to_path_buf());
                    }
                    if json_value_contains_text(parameters, admitted_text) {
                        bail!(
                            "admitted direct plan runtime parameters embed its project root outside the project_path binding"
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn json_value_contains_text(value: &serde_json::Value, needle: &str) -> bool {
    match value {
        serde_json::Value::String(value) => value.contains(needle),
        serde_json::Value::Array(values) => values
            .iter()
            .any(|value| json_value_contains_text(value, needle)),
        serde_json::Value::Object(values) => values
            .iter()
            .any(|(key, value)| key.contains(needle) || json_value_contains_text(value, needle)),
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            false
        }
    }
}

pub fn prepare_item_plan(
    engine: &Engine,
    resolved: &ResolvedExecutionRequest,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority,
    live_access: Option<&ryeos_engine::isolation::IsolationLiveAccessAuthority>,
    sealed_content: Option<&dyn ryeos_engine::project_content::SealedDependencyBytes>,
    parent_filesystem_ceiling: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
) -> Result<PreparedItemPlan> {
    prepare_item_plan_with_logical_context(
        engine,
        resolved,
        isolation,
        lifecycle_authority,
        live_access,
        sealed_content,
        parent_filesystem_ceiling,
        None,
    )
}

/// Recompile current Bundle code with the already-admitted logical execution
/// root. This supplies template context only, never project source authority.
pub fn prepare_bundle_item_plan_for_qualification(
    engine: &Engine,
    resolved: &ResolvedExecutionRequest,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    program: &ryeos_engine::effective_program::FinalizedEffectiveProgram,
    logical_project_root: Option<&Path>,
) -> Result<PreparedItemPlan> {
    prepare_item_plan_with_logical_context(
        engine,
        resolved,
        isolation,
        ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
        None,
        None,
        ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
        Some((&program.resolution().root.raw_content, logical_project_root)),
    )
}

/// Compile the accepted qualification-only Worker as a local direct plan.
/// The typed root was joined to retained CAS Worker source and profile at
/// admission. The Worker, environment and WorkerExecution are re-resolved
/// from one current signed Bundle generation here; callers supply neither a
/// raw plan nor an ordinary persistent-session capsule. This has no contact
/// or resource-allocation authority.
pub fn prepare_external_qualification_local_worker_plan(
    state: &crate::state::AppState,
    root: &crate::operator_external_content::product_qualification::PreparedExternalQualificationRoot,
) -> Result<PreparedItemPlan> {
    with_prepared_external_qualification_local_worker_plan(state, root, |plan, _, _, _, _| Ok(plan))
}

/// Keep one checked signed Bundle generation through local Q material binding.
/// The caller may redeem only the accepted root's retained CAS source/products
/// and publish its profile into an already-owned state root in this window.
pub fn with_prepared_external_qualification_local_worker_plan<T>(
    state: &crate::state::AppState,
    root: &crate::operator_external_content::product_qualification::PreparedExternalQualificationRoot,
    bind: impl FnOnce(
        PreparedItemPlan,
        &ryeos_engine::kind_registry::PersistentSessionDecl,
        &ryeos_engine::protocols::VerifiedProtocol,
        &Value,
        crate::external_qualification_local::QualificationWorkerSelectedHolding,
    ) -> Result<T>,
) -> Result<T> {
    state.engine.with_checked_bundle_generation(|generation| {
        let resolution = root.current_local_worker_resolution(generation)?;
        let content = root
            .purpose()
            .consumer_content
            .as_ref()
            .context("qualification-only root has no accepted Worker content")?;
        let identity = &content.definitions.worker;
        let canonical = CanonicalRef::parse(&identity.canonical_ref)?;
        let execute_cap = ryeos_runtime::authorizer::canonical_cap(
            &canonical.kind,
            &canonical.bare_id,
            "execute",
        );
        let site = state.threads.site_id().to_owned();
        let context = PlanContext {
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::Projectless),
            requested_by: EffectivePrincipal::Local(Principal {
                fingerprint: state.identity.fingerprint().to_owned(),
                scopes: vec![execute_cap],
            }),
            project_context: ProjectContext::None,
            subject_resolution_authority: SubjectResolutionAuthority::Projectless,
            current_site_id: site.clone(),
            origin_site_id: site,
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            validate_only: false,
        };
        let resolved = generation.resolve(&context, &canonical)?;
        if resolved.canonical_ref != canonical
            || resolved.raw_content_digest != identity.raw_content_digest
            || resolved.source_space != ItemSpace::Bundle
            || !matches!(&resolved.source_root, ItemSourceRoot::Bundle { .. })
            || resolved
                .signature_header
                .as_ref()
                .map(|header| header.signer_fingerprint.as_str())
                != Some(identity.publisher_fingerprint.as_str())
        {
            bail!("qualification-only plan subject differs from accepted Worker definition");
        }
        let verified = generation.verify(&context, resolved)?;
        let execution = state
            .engine
            .kinds
            .get("worker")
            .and_then(|schema| schema.execution.as_ref())
            .context("qualification-only Worker has no execution schema")?;
        let declaration = execution
            .persistent_session
            .as_ref()
            .context("qualification-only Worker has no signed session lifecycle")?;
        match execution
            .terminator
            .as_ref()
            .context("qualification-only Worker has no terminator")?
        {
            ryeos_engine::kind_registry::TerminatorDecl::Subprocess { .. } => {}
            ryeos_engine::kind_registry::TerminatorDecl::InProcess { .. } => {
                bail!("qualification-only Worker has no subprocess session terminator")
            }
        }
        // The node selects the one admissible session protocol its own
        // guarantees meet, then the selected holding is checked against its
        // physical posture before anything is planned under it.
        let selected = ryeos_engine::protocols::select_subprocess_protocol(
            execution,
            &resolution.composed.composed,
            &state.engine.protocols,
            state.isolation.as_ref(),
        )?
        .context("qualification-only Worker has no subprocess session terminator")?;
        let signed_protocol = selected.protocol;
        let selected_holding = {
            let holding = selected.holding.context(
                "qualification-only Worker's selected protocol declares no holding",
            )?;
            let authority = serde_json::to_value(holding.filesystem_authority)?;
            crate::external_qualification_local::QualificationWorkerSelectedHolding::new(
                &signed_protocol.canonical_ref,
                authority
                    .as_str()
                    .context("selected holding filesystem authority is not a name")?,
            )?
        };
        let session = ryeos_engine::protocols::validate_persistent_session_protocol(
            &signed_protocol.descriptor,
        )
        .map_err(anyhow::Error::msg)?;
        qualification_worker_selection_admits_posture(
            &signed_protocol.descriptor,
            state.isolation.is_enforced(),
        )?;
        if session.readiness_identity_env.is_none()
            || (!content.process_environment.is_empty()
                && !session.runtime_env_allowlist.iter().any(|name| {
                    name == ryeos_state::objects::SESSION_PROCESS_ENVIRONMENT_ENV
                }))
        {
            bail!("qualification-only Worker protocol lacks its signed readiness or process environment slot");
        }
        let filesystem_ceiling = execution.project_filesystem_authority_ceiling_selected(
            &resolution.composed.composed,
            selected.holding,
        )?;
        let network_ceiling =
            execution.project_network_authority_ceiling(&resolution.composed.composed)?;
        let endpoint = execution.project_endpoint_requirement(&resolution.composed.composed)?;
        if !matches!(
            &endpoint,
            ryeos_engine::contracts::ExecutionEndpointRequirement::Local {}
        ) {
            bail!("qualification-only local Worker selects a nonlocal endpoint");
        }
        let mut plan = generation.build_plan(
            &context,
            &verified,
            &Value::Object(Default::default()),
            &context.execution_hints,
            None,
            filesystem_ceiling,
            Some(selected),
        )?;
        if plan.root_ref != identity.canonical_ref || plan.item_kind != "worker" {
            bail!("qualification-only plan changed its accepted Worker subject");
        }
        plan.network_authority_ceiling = network_ceiling;
        plan.filesystem_authority_ceiling = plan
            .filesystem_authority_ceiling
            .intersect(filesystem_ceiling);
        plan.endpoint_requirement = endpoint;
        plan.validate_endpoint_for_planning()?;
        let expected_name = match &verified.resolved.source_root {
            ItemSourceRoot::Bundle { name } => name.as_str(),
            other => bail!("qualification-only Worker has no Bundle source root: {other:?}"),
        };
        let bundle_root = state
            .engine
            .registered_bundle_root(expected_name)
            .context("qualification-only Worker Bundle root is absent")?;
        let bundle_identity = ryeos_engine::plan_builder::verify_bundle_source_manifest_identity(
            bundle_root,
            expected_name,
            &state.engine.node_trust_store,
        )?;
        let spec = first_subprocess_spec_mut(&mut plan)?;
        if spec.verified_command.is_none()
            && ryeos_engine::external_content::parse_realization_command_ref(&spec.cmd)?.is_none()
        {
            let captured = state
                .isolation
                .capture_verified_command(Path::new(&spec.cmd), None, None)
                .map_err(|error| {
                    super::engine_error_in_context(
                        "capture qualification-only Worker executable",
                        error,
                    )
                })?;
            spec.verified_command = Some(
                ryeos_engine::contracts::PlanVerifiedCommand::CapturedContent { code: captured },
            );
        }
        let timeout_secs = spec.timeout_secs;
        let selected_resources = state
            .execution_resources
            .select(plan.target_requirement.as_ref())?;
        require_qualification_no_resources(plan.target_requirement.as_ref(), &selected_resources)?;
        bind(
            PreparedItemPlan {
                plan,
                timeout_secs,
                root_subject_source_identity:
                    ryeos_state::objects::DirectRootSourceIdentity::Bundle {
                        manifest_hash: bundle_identity.body_digest,
                        manifest_signer_fingerprint: bundle_identity.signer_fingerprint,
                    },
                admitted_command: None,
                realization_command: None,
                resource_policy: PersistentSessionResourcePolicy::QualificationNoResources,
                persistent_session_capsule_hash: None,
                captured_callback_class: false,
            },
            declaration,
            signed_protocol,
            &resolution.composed.composed,
            selected_holding,
        )
    })
}

fn prepare_item_plan_with_logical_context(
    engine: &Engine,
    resolved: &ResolvedExecutionRequest,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority,
    live_access: Option<&ryeos_engine::isolation::IsolationLiveAccessAuthority>,
    sealed_content: Option<&dyn ryeos_engine::project_content::SealedDependencyBytes>,
    parent_filesystem_ceiling: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
    logical_context: Option<(&str, Option<&Path>)>,
) -> Result<PreparedItemPlan> {
    engine.with_checked_bundle_generation(|_generation| {
        let verified = super::verified_execution_subject(engine, resolved)?;
        let mut plan = super::build_execution_plan_for_request_with_logical_context(
            engine,
            resolved,
            &verified,
            isolation,
            sealed_content,
            parent_filesystem_ceiling,
            logical_context,
        )?;
        let root_subject_source_identity =
            if resolved.resolved_item.source_space == ryeos_engine::contracts::ItemSpace::Bundle {
                let expected_name = match &resolved.resolved_item.source_root {
                    ryeos_engine::contracts::ItemSourceRoot::Bundle { name } => name.as_str(),
                    other => bail!(
                        "bundle item has no registered typed source-root authority: {other:?}"
                    ),
                };
                let root = engine.registered_bundle_root(expected_name).ok_or_else(|| {
                    anyhow!(
                        "bundle `{expected_name}` is absent from the retained registered generation"
                    )
                })?;
                let identity = ryeos_engine::plan_builder::verify_bundle_source_manifest_identity(
                    root,
                    expected_name,
                    &engine.node_trust_store,
                )?;
                ryeos_state::objects::DirectRootSourceIdentity::Bundle {
                    manifest_hash: identity.body_digest,
                    manifest_signer_fingerprint: identity.signer_fingerprint,
                }
            } else {
                ryeos_state::objects::DirectRootSourceIdentity::Project
            };
        if lifecycle_authority.recovery
            == ryeos_state::objects::ExecutionRecoveryAuthority::RestartRecoverable
        {
            let spec = match plan.nodes.first_mut() {
                Some(ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. }) => spec,
                Some(ryeos_engine::contracts::PlanNode::Complete { .. }) => {
                    bail!("item plan entrypoint is complete, not a subprocess")
                }
                None => bail!("item plan is empty"),
            };
            // A realization command is resolved only after daemon-side
            // effective-program finalization has admitted its exact manifest.
            // Do not feed the symbolic selector to filesystem/PATH capture or
            // manufacture a parent launch context to resolve it.
            if spec.verified_command.is_none()
                && ryeos_engine::external_content::parse_realization_command_ref(&spec.cmd)?
                    .is_none()
            {
                let project_root = match &resolved.plan_context.project_context {
                    ProjectContext::LocalPath { path } => Some(path.as_path()),
                    ProjectContext::None
                    | ProjectContext::SnapshotHash { .. }
                    | ProjectContext::ProjectRef { .. } => None,
                };
                let captured = isolation
                    .capture_verified_command(Path::new(&spec.cmd), project_root, live_access)
                    .map_err(|error| {
                        super::engine_error_in_context("capture direct executable identity", error)
                    })?;
                spec.verified_command = Some(
                    ryeos_engine::contracts::PlanVerifiedCommand::CapturedContent {
                        code: captured,
                    },
                );
            }
        }
        let timeout_secs = match plan.nodes.first() {
            Some(ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. }) => {
                spec.timeout_secs
            }
            Some(ryeos_engine::contracts::PlanNode::Complete { .. }) => {
                bail!("item plan entrypoint is complete, not a subprocess")
            }
            None => bail!("item plan is empty"),
        };
        Ok(PreparedItemPlan {
            plan,
            timeout_secs,
            root_subject_source_identity,
            admitted_command: None,
            realization_command: None,
            resource_policy: PersistentSessionResourcePolicy::Ordinary,
            persistent_session_capsule_hash: None,
            captured_callback_class: false,
        })
    })
}

/// Compile a direct plan from the finalized dependency already captured by an
/// outer admitted launch. It is not another thread root: do not fabricate a
/// RootExecutionAdmission or borrow the outer runtime's composed subject.
/// The dependency's finalized composition owns its kind-declared isolation
/// projections; its retained root bytes own parsing. The pathname is context
/// only and is never reopened for program bytes.
pub fn prepare_captured_item_plan(
    engine: &Engine,
    resolved: &ResolvedExecutionRequest,
    verified: &VerifiedItem,
    program: &ryeos_engine::effective_program::FinalizedEffectiveProgram,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    sealed_content: Option<&dyn ryeos_engine::project_content::SealedDependencyBytes>,
    enclosing_filesystem_ceiling: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
) -> Result<PreparedItemPlan> {
    engine.with_checked_bundle_generation(|_| {
        let mut prepared = assemble_captured_item_plan(
            engine,
            resolved,
            verified,
            program,
            isolation,
            sealed_content,
            enclosing_filesystem_ceiling,
        )?;
        let spec = first_subprocess_spec_mut(&mut prepared.plan)?;
        if spec.verified_command.is_none() {
            let captured = isolation
                .capture_verified_command(Path::new(&spec.cmd), None, None)
                .map_err(|error| {
                    super::engine_error_in_context("capture persistent-session executable", error)
                })?;
            spec.verified_command = Some(
                ryeos_engine::contracts::PlanVerifiedCommand::CapturedContent { code: captured },
            );
        }
        Ok(prepared)
    })
}

fn assemble_captured_item_plan(
    engine: &Engine,
    resolved: &ResolvedExecutionRequest,
    verified: &VerifiedItem,
    program: &ryeos_engine::effective_program::FinalizedEffectiveProgram,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    sealed_content: Option<&dyn ryeos_engine::project_content::SealedDependencyBytes>,
    enclosing_filesystem_ceiling: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
) -> Result<PreparedItemPlan> {
    if verified.resolved.canonical_ref.to_string() != resolved.item_ref
        || verified.resolved.raw_content_digest != resolved.root_raw_content_digest
    {
        bail!("captured direct-plan subject contradicts its request carrier");
    }
    let execution = engine
        .kinds
        .get(&verified.resolved.kind)
        .and_then(|schema| schema.execution.as_ref())
        .ok_or_else(|| anyhow!("captured dependency has no execution schema"))?;
    // A dependency that lists several admissible protocols runs under the one
    // this node selects; its holding owns the filesystem ceiling.
    let selected = ryeos_engine::protocols::select_listed_protocol(
        execution,
        &program.resolution().composed.composed,
        &engine.protocols,
        isolation,
    )?;
    let (filesystem_ceiling, network_ceiling) = captured_plan_isolation_ceilings(
        execution,
        program,
        &resolved.item_ref,
        &resolved.root_raw_content_digest,
        selected.and_then(|selected| selected.holding),
        enclosing_filesystem_ceiling,
    )?;
    let mut plan = engine.build_plan_from_captured_root(
        &resolved.plan_context,
        verified,
        &program.resolution().root.raw_content,
        &resolved.parameters,
        &resolved.plan_context.execution_hints,
        sealed_content,
        filesystem_ceiling,
        selected,
    )?;
    plan.network_authority_ceiling = network_ceiling;
    plan.endpoint_requirement =
        execution.project_endpoint_requirement(&program.resolution().composed.composed)?;
    plan.validate_endpoint_for_planning()?;
    plan.filesystem_authority_ceiling = plan
        .filesystem_authority_ceiling
        .intersect(filesystem_ceiling);
    let expected_name = match &verified.resolved.source_root {
        ryeos_engine::contracts::ItemSourceRoot::Bundle { name } => name.as_str(),
        other => {
            bail!("captured bundle item has no registered typed source-root authority: {other:?}")
        }
    };
    let root = engine
        .registered_bundle_root(expected_name)
        .ok_or_else(|| {
            anyhow!("captured bundle `{expected_name}` is absent from the registered generation")
        })?;
    let identity = ryeos_engine::plan_builder::verify_bundle_source_manifest_identity(
        root,
        expected_name,
        &engine.node_trust_store,
    )?;
    let root_subject_source_identity = ryeos_state::objects::DirectRootSourceIdentity::Bundle {
        manifest_hash: identity.body_digest,
        manifest_signer_fingerprint: identity.signer_fingerprint,
    };
    let timeout_secs = first_subprocess_spec_mut(&mut plan)?.timeout_secs;
    Ok(PreparedItemPlan {
        plan,
        timeout_secs,
        root_subject_source_identity,
        admitted_command: None,
        realization_command: None,
        resource_policy: PersistentSessionResourcePolicy::Ordinary,
        persistent_session_capsule_hash: None,
        captured_callback_class: false,
    })
}

fn captured_plan_isolation_ceilings(
    execution: &ryeos_engine::kind_registry::ExecutionSchema,
    program: &ryeos_engine::effective_program::FinalizedEffectiveProgram,
    expected_ref: &str,
    expected_raw_digest: &str,
    selected_holding: Option<&ryeos_engine::protocols::ProtocolHolding>,
    enclosing_filesystem_ceiling: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
) -> Result<(
    ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
    ryeos_engine::isolation::IsolationNetworkAuthorityCeiling,
)> {
    let resolution = program.resolution();
    if resolution.root.resolved_ref != expected_ref
        || resolution.root.raw_content_digest != expected_raw_digest
    {
        bail!("finalized dependency contradicts its captured direct-plan subject");
    }
    let composed = &resolution.composed.composed;
    Ok((
        execution
            .project_filesystem_authority_ceiling_selected(composed, selected_holding)?
            .intersect(enclosing_filesystem_ceiling),
        execution.project_network_authority_ceiling(composed)?,
    ))
}

/// Run the prepared engine plan's spawn phase.
/// Returns a handle with pid/pgid that the daemon can persist before calling wait().
///
/// If `thread_state_dir` is supplied AND the resolved spec declares
/// `native_resume`, the daemon-side checkpoint directory
/// (`<thread_state_dir>/checkpoints/`) is created and injected as
/// `RYEOS_CHECKPOINT_DIR` into the subprocess env. The path is also
/// captured in `SpawnedItemAwaitingAttachment.launch_metadata.checkpoint_dir` so the
/// daemon can persist it for the resume path. When `is_resume = true`,
/// `RYEOS_RESUME=1` is also injected so replay-aware tools can branch
/// on cold-start vs. resume.
pub struct SpawnItemParams<'a> {
    pub state: &'a crate::state::AppState,
    pub engine: &'a Engine,
    pub resolved: &'a ResolvedExecutionRequest,
    /// Exact verified plan used to derive callback credential lifetime.
    pub prepared_plan: PreparedItemPlan,
    pub thread_id: &'a str,
    pub chain_root_id: &'a str,
    /// Canonical durable owner of this exact launch attempt. Resource
    /// operations retain it as their launch-generation fence.
    pub launch_owner: &'a str,
    pub accounting_scope: Option<&'a ryeos_state::objects::AdmittedAccountingScope>,
    /// Authorized declared-secret values. The plan spec receives their names
    /// only; values join the final process request inside the engine.
    pub secret_env: ryeos_engine::contracts::DeliveredSecretEnv,
    /// Exact signed-protocol environment, with each injection retaining its
    /// typed vocabulary source through final composition.
    pub protocol_env_bindings: Vec<EnvBinding>,
    pub roots: DaemonRootEnv,
    pub isolation: Arc<ryeos_engine::isolation::IsolationRuntime>,
    pub isolation_project_authority: ryeos_engine::isolation::IsolationProjectAuthority,
    pub isolation_immutable_project: Option<ryeos_state::PinnedProjectMaterialization>,
    pub isolation_workspace_view: Option<lillux::InheritedDescriptorAuthority>,
    pub isolation_live_access_authority:
        Option<ryeos_engine::isolation::IsolationLiveAccessAuthority>,
    /// The one node-owned bundle state namespace the launch's sealed
    /// capabilities name, mounted for the spawned process, or `None`.
    pub bundle_state_home: Option<ryeos_engine::isolation::IsolationBundleStateHome>,
    pub isolation_external_read_only_mounts:
        Vec<ryeos_engine::isolation::IsolationReadOnlyMountAuthority>,
    /// Protected launch channels derived from the admitted root purpose,
    /// never from tool parameters or a live project path.
    pub isolation_target_channels: Vec<ryeos_engine::isolation::IsolationTargetChannelAuthority>,
    /// Optional daemon-owned workspace for projectless admitted mechanics.
    /// Ordinary item launches leave this absent and retain their project
    /// context as the isolation root.
    pub isolation_workspace: Option<std::path::PathBuf>,
    /// Deliberately inherited, already-open protocol descriptors.
    pub inherited_fds: Vec<lillux::InheritedDescriptorAuthority>,
    /// Canonical JSON of the launch's sealed external realization set, or
    /// `None` when the program realizes nothing. Injected per spawn so a
    /// runtime references the identity it executes under without
    /// re-observing any content.
    pub external_realizations_env: Option<String>,
    /// Canonical, path-free identity of the source closure whose exact bytes
    /// are mounted for this spawn.
    pub admitted_source_env: Option<String>,
    /// Exact daemon socket requested by the verified callback channel, or
    /// `None` for a callback-free launch.
    pub isolation_daemon_socket_path: Option<&'a std::path::Path>,
    pub thread_state_dir: Option<&'a std::path::Path>,
    pub is_resume: bool,
    pub original_snapshot_hash: Option<&'a str>,
    /// The spawn's deliberate state-root override
    /// (`provenance.state_root_override()`), persisted on the resume
    /// context so a resumed run keeps the same state/callback anchor.
    pub state_root: Option<&'a std::path::Path>,
    /// Exact node-selected launch authority. Selection has already crossed
    /// replay/admission; this owner binds it to the held process before release.
    pub selected_resources: crate::execution_resources::SelectedExecutionResources,
    /// What whole-descendant containment the accepted root's signed product
    /// claim demands. Device selection is not a substitute for it, and an
    /// uncontained launch must refuse before process contact.
    pub process_containment: ProcessContainmentRequirement,
}

/// The containment a launch must run under, read from the sealed root's
/// signed minimum verifier settlement; never a later policy lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessContainmentRequirement {
    /// Nothing beyond the strict process group.
    None,
    /// A cgroup scope specifically (`scope_empty`).
    CgroupScope,
    /// Whole-descendant emptiness by whichever mechanism the node qualified
    /// (`containment_empty`): a cgroup scope or the PID-namespace init.
    AnyQualifiedContainment,
}

impl ProcessContainmentRequirement {
    /// The containment a root settlement demands: `scope_empty` a cgroup
    /// scope, `containment_empty` any qualified mechanism, and the weaker
    /// `trusted_process_group_absent` none.
    pub fn for_settlement(
        settlement: ryeos_state::external_content::products::qualification::VerifierProcessSettlementAuthority,
    ) -> Self {
        use ryeos_state::external_content::products::qualification::VerifierProcessSettlementAuthority as Settlement;
        match settlement {
            Settlement::ScopeEmpty => Self::CgroupScope,
            Settlement::ContainmentEmpty => Self::AnyQualifiedContainment,
            Settlement::TrustedProcessGroupAbsent => Self::None,
        }
    }

    /// An enforced node never settles a direct verifier by the trusted
    /// process-group lane, so its requirement is at least any qualified
    /// containment. A signed policy minimum is a floor, and the shipped
    /// bundle-release and environment-qualification policies name the lowest
    /// one (`trusted_process_group_absent`) while running on the enforced
    /// release-authority node; the node exceeds that floor with its own
    /// containment and the signed policy is not rewritten. A non-enforced
    /// node keeps the requirement unchanged.
    pub fn with_enforced_floor(self, enforced: bool) -> Self {
        if enforced {
            self.at_least(Self::AnyQualifiedContainment)
        } else {
            self
        }
    }

    fn strength(self) -> u8 {
        match self {
            Self::None => 0,
            Self::AnyQualifiedContainment => 1,
            Self::CgroupScope => 2,
        }
    }

    /// The stricter of two requirements. A cgroup scope also answers a demand
    /// for any qualified containment.
    pub fn at_least(self, other: Self) -> Self {
        if other.strength() > self.strength() {
            other
        } else {
            self
        }
    }

    /// The qualified mechanism answering this requirement on this node, or the
    /// refusal that names the missing guarantee.
    pub(crate) fn select(
        self,
        containment: &ryeos_engine::isolation::DescendantContainmentReadiness,
    ) -> Result<Option<ryeos_engine::isolation::DescendantContainmentGuarantee>> {
        use ryeos_engine::isolation::DescendantContainmentGuarantee as Guarantee;
        match self {
            Self::None => Ok(None),
            Self::CgroupScope => Ok(Some(Guarantee::CgroupScope)),
            Self::AnyQualifiedContainment => match containment.enforced_guarantee() {
                Some(guarantee) => Ok(Some(guarantee)),
                None => bail!(
                    "signed verifier policy demands `containment_empty` but this node reports no qualified descendant containment (cgroup scope: unavailable; PID-namespace init: {}); the trusted process-group lane is a weaker guarantee and is never a substitute",
                    containment.pid_namespace.detail
                ),
            },
        }
    }
}

#[tracing::instrument(
    name = "thread:spawn",
    skip(params),
    fields(
        thread_id = %params.thread_id,
        chain_root_id = %params.chain_root_id,
        item_ref = %params.resolved.item_ref,
        is_resume = params.is_resume,
        snapshot_pinned = params.original_snapshot_hash.is_some(),
    )
)]
pub fn spawn_item(
    params: SpawnItemParams<'_>,
) -> std::result::Result<SpawnedItemAwaitingAttachment, SpawnItemFailure> {
    // This bounded region only prepares the already-admitted item, environment,
    // and filesystem inputs. It must never launch a process or run isolation
    // setup. Crossing engine.spawn_plan below ends its no-contact guarantee.
    let (
        state,
        engine,
        engine_ctx,
        plan,
        launch_metadata,
        selected_resources,
        chain_root_id,
        thread_id,
        launch_owner,
        accounting_scope,
        process_containment,
    ) = (|| -> Result<_> {
        let SpawnItemParams {
            state,
            engine,
            resolved,
            prepared_plan,
            thread_id,
            chain_root_id,
            launch_owner,
            accounting_scope,
            secret_env,
            protocol_env_bindings,
            roots,
            isolation,
            isolation_project_authority,
            isolation_immutable_project,
            isolation_workspace_view,
            isolation_live_access_authority,
            bundle_state_home,
            isolation_external_read_only_mounts,
            isolation_target_channels,
            isolation_workspace,
            inherited_fds,
            external_realizations_env,
            admitted_source_env,
            isolation_daemon_socket_path,
            thread_state_dir,
            is_resume,
            original_snapshot_hash: _,
            state_root,
            selected_resources,
            process_containment,
        } = params;
        let app_root = roots
            .app_root
            .as_deref()
            .map(std::path::PathBuf::from)
            .context("spawn roots missing RYEOS_APP_ROOT")?;
        // secret_env: authorized declared-secret values, delivered by name.
        // protocol_env_bindings: the verified terminator protocol's exact signed
        // env contract. Values are produced from daemon-owned launch facts by the
        // runner, never inherited from the daemon's process environment.
        let mut plan = prepared_plan.plan;

        // Compose every subprocess node from allowlisted parent env, daemon roots,
        // declared secret names, engine-plan bindings, and the verified terminator
        // protocol's exact typed injections. No callback key is manufactured here;
        // callback-free protocols therefore stay callback-free through `env_clear`.

        // Allocate native-resume env before final env composition so the
        // builder remains the final authority. Preserve the existing
        // FirstWins behavior: only the first native_resume subprocess gets
        // the checkpoint/resume bindings.
        let mut allocated_checkpoint_dir: Option<std::path::PathBuf> = None;
        let mut allocated_checkpoint_authority: Option<Arc<lillux::PinnedDirectory>> = None;
        let mut resume_env_for_first_native_resume: Option<Vec<EnvBinding>> = None;
        // This is the executor-chain spawn path: native_resume here is the
        // SUBPROCESS/tool form declared via the `native_resume` decorate handler
        // (`spec.execution.native_resume`). A runtime-registry kind (graph) declares
        // native_resume on its runtime YAML and resumes through the managed
        // `spawn_runtime` path instead (it needs a LaunchEnvelope this path can't
        // build), so it never reaches here.
        if let Some(ts_dir) = thread_state_dir {
            for node in &plan.nodes {
                if let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } = node
                    && spec.execution.native_resume.is_some()
                {
                    let thread_state = lillux::PinnedDirectory::open_or_create(ts_dir)
                        .with_context(|| {
                            format!("pin daemon thread state dir {}", ts_dir.display())
                        })?;
                    let checkpoint = thread_state
                        .open_or_create_child(
                            std::ffi::OsStr::new(crate::launch_metadata::CHECKPOINTS_SUBDIR),
                            0o700,
                        )
                        .with_context(|| {
                            format!("create pinned checkpoint dir below {}", ts_dir.display())
                        })?;
                    let ckpt = checkpoint.path().to_path_buf();
                    let mut bindings = vec![EnvBinding::new(
                        "RYEOS_CHECKPOINT_DIR",
                        ckpt.display().to_string(),
                        EnvSourceDetail::DaemonResume,
                    )];
                    if is_resume {
                        bindings.push(EnvBinding::new(
                            "RYEOS_RESUME",
                            "1",
                            EnvSourceDetail::DaemonResume,
                        ));
                    }
                    allocated_checkpoint_dir = Some(ckpt);
                    allocated_checkpoint_authority = Some(Arc::new(checkpoint));
                    resume_env_for_first_native_resume = Some(bindings);
                    break; // first DispatchSubprocess wins, mirrors FirstWins
                }
            }
        }

        for node in &mut plan.nodes {
            if let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } = node {
                let mut builder = crate::env_contract::EnvContractBuilder::new()
                    .with_base_allowlist(
                        std::env::vars_os()
                            .filter(|_| {
                                plan.filesystem_authority_ceiling
                        == ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy
                            })
                            .map(|(key, value)| {
                                (
                                    key.to_string_lossy().into_owned(),
                                    value.to_string_lossy().into_owned(),
                                )
                            })
                            // A host-direct launch inherits only the names
                            // its operator grant lists, read from the
                            // daemon's own boot environment.
                            .filter(|(key, _)| {
                                isolation.host_direct_grant().is_none_or(|grant| {
                                    grant.host_env.iter().any(|name| name == key)
                                })
                            }),
                    )?
                    .with_daemon_roots(roots.clone())?
                    .with_declared_secret_names(secret_env.names())?;

                builder = builder.with_typed_bindings([
                    EnvBinding::new(
                        "RYEOS_THREAD_ID",
                        thread_id.to_string(),
                        EnvSourceDetail::EnginePlanEnv,
                    ),
                    EnvBinding::new(
                        "RYEOS_CHAIN_ROOT_ID",
                        chain_root_id.to_string(),
                        EnvSourceDetail::EnginePlanEnv,
                    ),
                ])?;

                builder = builder.with_typed_bindings(runtime_environment_bindings(spec))?;

                builder = builder.with_typed_bindings(protocol_env_bindings.iter().cloned())?;

                // The sealed realization identity travels with the spawn: a
                // runtime (or any tool it hosts) references the admitted set from
                // here rather than re-observing content the contract forbids it
                // to re-verify live.
                if let Some(sealed) = &external_realizations_env {
                    builder = builder.with_typed_bindings([EnvBinding::new(
                        "RYEOS_EXTERNAL_REALIZATIONS",
                        sealed.clone(),
                        EnvSourceDetail::PerSpawnDaemon,
                    )])?;
                }
                if let Some(sealed) = &admitted_source_env {
                    builder = builder.with_typed_bindings([EnvBinding::new(
                        "RYEOS_ADMITTED_SOURCE",
                        sealed.clone(),
                        EnvSourceDetail::PerSpawnDaemon,
                    )])?;
                }

                if spec.execution.native_resume.is_some()
                    && let Some(resume_bindings) = resume_env_for_first_native_resume.take()
                {
                    builder = builder.with_typed_bindings(resume_bindings)?;
                }

                spec.env = builder.build().into_iter().collect();
                spec.env_sources.clear();
            }
        }

        let isolation_project_root = match &resolved.plan_context.project_context {
            ryeos_engine::contracts::ProjectContext::LocalPath { path } => Some(path.clone()),
            _ => None,
        };
        let isolation_resolution_roots = engine.resolution_roots(
            isolation_project_root,
            resolved.plan_context.logical_project.clone(),
        );
        let isolation_bundle_roots = isolation_resolution_roots
            .ordered
            .iter()
            .filter(|root| root.space == ryeos_engine::contracts::ItemSpace::Bundle)
            .map(|root| {
                root.content_root.clone().ok_or_else(|| {
                    anyhow!(
                        "isolation root `{}` has no registered content-root authority",
                        root.label
                    )
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let isolation_verified_code = plan
            .nodes
            .iter()
            .filter_map(|node| match node {
                ryeos_engine::contracts::PlanNode::DispatchSubprocess {
                    tool_path: Some(source_path),
                    ..
                } => Some(ryeos_engine::isolation::IsolationVerifiedCode {
                    source_path: source_path.clone(),
                    content_hash: resolved.resolved_item.content_hash.clone(),
                }),
                _ => None,
            })
            .collect();
        let engine_ctx = EngineContext {
            app_root,
            isolation,
            isolation_project_authority,
            isolation_immutable_project,
            isolation_workspace_view,
            isolation_filesystem_authority_ceiling:
                ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            isolation_network_authority_ceiling:
                ryeos_engine::isolation::IsolationNetworkAuthorityCeiling::NodePolicy,
            isolation_live_access_authority,
            isolation_state_root: state_root.map(std::path::Path::to_path_buf),
            isolation_bundle_state_home: bundle_state_home,
            isolation_checkpoint_dir: allocated_checkpoint_dir.clone(),
            isolation_checkpoint_authority: allocated_checkpoint_authority,
            isolation_daemon_socket_path: isolation_daemon_socket_path
                .map(std::path::Path::to_path_buf),
            isolation_captured_callback_socket: prepared_plan.captured_callback_class,
            isolation_bundle_roots,
            isolation_verified_code,
            isolation_verified_command: prepared_plan.admitted_command,
            isolation_external_read_only_mounts,
            isolation_writable_runtime_view_mounts: Vec::new(),
            isolation_target_channels,
            isolation_target_sealed_payloads: Vec::new(),
            isolation_workspace,
            subprocess_limits: plan
                .subprocess_limits
                .map(|limits| limits.to_native())
                .transpose()?,
            inherited_fds,
            thread_id: thread_id.to_string(),
            chain_root_id: chain_root_id.to_string(),
            current_site_id: resolved.current_site_id.clone(),
            origin_site_id: resolved.origin_site_id.clone(),
            upstream_site_id: None,
            upstream_thread_id: None,
            continuation_from_id: None,
            requested_by: resolved.plan_context.requested_by.clone(),
            project_context: resolved.plan_context.project_context.clone(),
            launch_mode: if resolved.launch_mode == "detached" {
                LaunchMode::Detached
            } else {
                LaunchMode::Wait
            },
            secret_env: (!secret_env.is_empty()).then(|| Arc::new(secret_env)),
        };

        // Derive spawn-time launch metadata from the first DispatchSubprocess
        // node before handing the plan off to the engine. The engine remains
        // canonical for engine-known data (in `SubprocessSpec`); this snapshots
        // the daemon-relevant slice so shutdown/cancel can route without
        // re-loading the spec.
        let admitted_policy_generation =
            format!("sha256:{}", state.node_policy.generation_digest());
        let mut launch_metadata = plan
            .nodes
            .iter()
            .find_map(|n| match n {
                ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } => {
                    Some(crate::launch_metadata::RuntimeLaunchMetadata::from_spec(
                        spec,
                        admitted_policy_generation.clone(),
                    ))
                }
                _ => None,
            })
            .unwrap_or_else(|| {
                crate::launch_metadata::RuntimeLaunchMetadata::admitted(admitted_policy_generation)
            });
        if let Some(ckpt) = allocated_checkpoint_dir {
            launch_metadata = launch_metadata.with_checkpoint_dir(ckpt);
        }
        Ok((
            state,
            engine,
            engine_ctx,
            plan,
            launch_metadata,
            selected_resources,
            chain_root_id,
            thread_id,
            launch_owner,
            accounting_scope,
            process_containment,
        ))
    })()
    .map_err(SpawnItemFailure::before_contact)?;
    // Resource-bearing launches already run in the cgroup scope their
    // resources need, which satisfies either requirement. Otherwise choose the
    // mechanism now, before any process contact.
    let selected_mechanism = if selected_resources.selections().is_empty() {
        process_containment
            .select(
                &state
                    .isolation
                    .inspection()
                    .process_scope_readiness
                    .descendant_containment,
            )
            .map_err(SpawnItemFailure::before_contact)?
    } else {
        None
    };
    let mut thread_scope = if selected_mechanism
        == Some(ryeos_engine::isolation::DescendantContainmentGuarantee::CgroupScope)
    {
        Some(
            crate::execution_resources::prepare_thread_scope_only(state, thread_id, launch_owner)
                .map_err(SpawnItemFailure::before_contact)?,
        )
    } else {
        None
    };
    // The PID-namespace init is bound by the held launch itself: no cgroup
    // allocation and no pre-contact reservation exist to journal.
    let mut namespace_scope = (selected_mechanism
        == Some(ryeos_engine::isolation::DescendantContainmentGuarantee::PidNamespaceInit))
    .then(lillux::ProcessScope::pid_namespace_init);
    let mut resource_scope = crate::execution_resources::prepare_process_resource_scope(
        state,
        &selected_resources,
        "thread",
        thread_id,
    )
    .map_err(SpawnItemFailure::before_contact)?;
    let spawned_result = match (
        resource_scope.as_mut(),
        thread_scope.as_mut(),
        namespace_scope.take(),
    ) {
        (None, None, Some(scope)) => engine.spawn_plan_in_scope_with_resources(
            &engine_ctx,
            &plan,
            scope,
            selected_resources.selections(),
            selected_resources.devices().map(Arc::as_ref),
        ),
        (_, _, Some(_)) => {
            return Err(SpawnItemFailure::before_contact(anyhow!(
                "item launch prepared conflicting process scopes"
            )));
        }
        (Some(prepared), None, None) => engine.spawn_plan_in_scope_with_resources(
            &engine_ctx,
            &plan,
            prepared
                .take_scope()
                .map_err(SpawnItemFailure::before_contact)?,
            selected_resources.selections(),
            selected_resources.devices().map(Arc::as_ref),
        ),
        (None, Some(prepared), None) => engine.spawn_plan_in_scope_with_resources(
            &engine_ctx,
            &plan,
            prepared
                .take_scope()
                .map_err(SpawnItemFailure::before_contact)?,
            selected_resources.selections(),
            selected_resources.devices().map(Arc::as_ref),
        ),
        (None, None, None) => engine.spawn_plan_with_resources(
            &engine_ctx,
            &plan,
            selected_resources.selections(),
            selected_resources.devices().map(Arc::as_ref),
        ),
        (Some(_), Some(_), None) => {
            return Err(SpawnItemFailure::before_contact(anyhow!(
                "item launch prepared conflicting process scopes"
            )));
        }
    };
    let spawned = match spawned_result {
        Ok(spawned) => spawned,
        Err(error) => {
            let cleanup = match (resource_scope.as_ref(), thread_scope.as_ref()) {
                (Some(prepared), None) => {
                    crate::execution_resources::cleanup_process_resource_reservation(
                        state,
                        prepared.reservation(),
                    )
                }
                (None, Some(prepared)) => crate::execution_resources::cleanup_thread_scope_only(
                    state,
                    prepared.reservation(),
                ),
                (None, None) => return Err(SpawnItemFailure::engine(error)),
                (Some(_), Some(_)) => {
                    Err(anyhow!("item launch owns conflicting scope reservations"))
                }
            };
            return Err(SpawnItemFailure::after_scope_cleanup(error, cleanup));
        }
    };
    let process_identity_result = spawned
        .exact_process_identity()
        .map_err(anyhow::Error::from)
        .and_then(|identity| {
            crate::process::execution_process_identity_from_lillux(
                identity,
                spawned.scope_recovery().cloned(),
            )
        })
        .context("capture held spawned target identity through Lillux");
    let process_identity = match process_identity_result {
        Ok(mut identity) => {
            let financial = match crate::execution_resources::reserve_process_resource_operations(
                state,
                &selected_resources,
                accounting_scope,
                chain_root_id,
                thread_id,
                launch_owner,
                &identity,
            ) {
                Ok(financial) => financial,
                Err(error) => {
                    return Err(SpawnItemFailure::after_identity_failure(
                        error,
                        abort_spawned_item_with_reservations(
                            state,
                            resource_scope
                                .as_ref()
                                .map(|prepared| prepared.reservation()),
                            thread_scope.as_ref().map(|prepared| prepared.reservation()),
                            spawned,
                        ),
                    ));
                }
            };
            if let Err(error) = identity.bind_execution_resources(
                selected_resources.selections().to_vec(),
                financial.bindings().to_vec(),
                selected_resources.max_concurrent_exclusive_allocations(),
                financial.occupancy_start(),
                financial.occupancy_limit(),
                financial.cleanup_allowance_ms(),
            ) {
                let financial_cleanup =
                    crate::execution_resources::abandon_prepared_process_resource_operations(
                        state,
                        financial.bindings(),
                    );
                let error = match financial_cleanup {
                    Ok(()) => error,
                    Err(cleanup) => error.context(format!(
                        "resource binding failed and reservation cleanup failed: {cleanup:#}"
                    )),
                };
                return Err(SpawnItemFailure::after_identity_failure(
                    error,
                    abort_spawned_item_with_reservations(
                        state,
                        resource_scope
                            .as_ref()
                            .map(|prepared| prepared.reservation()),
                        thread_scope.as_ref().map(|prepared| prepared.reservation()),
                        spawned,
                    ),
                ));
            }
            identity
        }
        Err(error) => {
            return Err(SpawnItemFailure::after_identity_failure(
                error,
                abort_spawned_item_with_reservations(
                    state,
                    resource_scope
                        .as_ref()
                        .map(|prepared| prepared.reservation()),
                    thread_scope.as_ref().map(|prepared| prepared.reservation()),
                    spawned,
                ),
            ));
        }
    };
    let durable_pid = spawned.pid();

    Ok(SpawnedItemAwaitingAttachment {
        pid: durable_pid,
        pgid: spawned.pgid(),
        process_identity,
        launch_metadata,
        state: state.clone(),
        resource_reservation: resource_scope
            .as_ref()
            .map(|prepared| prepared.reservation().clone()),
        thread_scope_reservation: thread_scope
            .as_ref()
            .map(|prepared| prepared.reservation().clone()),
        spawned,
    })
}

#[cfg(test)]
mod process_containment_requirement_tests {
    use super::ProcessContainmentRequirement as Requirement;
    use ryeos_engine::isolation::{
        DescendantContainmentGuarantee as Guarantee, DescendantContainmentReadiness,
        PidNamespaceContainmentQualification as Namespace,
    };

    fn readiness(cgroup_scope: bool, namespace: bool) -> DescendantContainmentReadiness {
        DescendantContainmentReadiness {
            cgroup_scope,
            pid_namespace: if namespace {
                Namespace::qualified_by(lillux::process_control::ProofSource::Measured, "probed")
            } else {
                Namespace::not_probed("user namespaces refused")
            },
            trusted_process_group: true,
        }
    }

    #[test]
    fn each_demand_is_answered_by_the_mechanism_the_node_qualified() {
        // `scope_empty` is a cgroup demand whatever else the node has.
        for (cgroup, namespace) in [(true, true), (false, true), (false, false)] {
            assert_eq!(
                Requirement::CgroupScope
                    .select(&readiness(cgroup, namespace))
                    .unwrap(),
                Some(Guarantee::CgroupScope)
            );
            assert_eq!(
                Requirement::None
                    .select(&readiness(cgroup, namespace))
                    .unwrap(),
                None
            );
        }
        // `containment_empty` takes either mechanism, scope preferred.
        let any = Requirement::AnyQualifiedContainment;
        assert_eq!(
            any.select(&readiness(true, true)).unwrap(),
            Some(Guarantee::CgroupScope)
        );
        assert_eq!(
            any.select(&readiness(true, false)).unwrap(),
            Some(Guarantee::CgroupScope)
        );
        assert_eq!(
            any.select(&readiness(false, true)).unwrap(),
            Some(Guarantee::PidNamespaceInit)
        );
        // With neither it refuses, naming the missing guarantee and why the
        // always-available trusted lane is not a substitute.
        let error = any
            .select(&readiness(false, false))
            .unwrap_err()
            .to_string();
        assert!(error.contains("containment_empty"), "{error}");
        assert!(
            error.contains("no qualified descendant containment"),
            "{error}"
        );
        assert!(error.contains("user namespaces refused"), "{error}");
        assert!(error.contains("never a substitute"), "{error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn captured_callback_protocol(
        digest: &str,
        class: bool,
        qualification: &str,
    ) -> ryeos_engine::protocols::ProtocolDescriptor {
        let class_yaml = if class {
            format!("captured_compatible_callback:\n  surface_digest: {digest}\n")
        } else {
            String::new()
        };
        let qualification_yaml = if qualification.is_empty() {
            String::new()
        } else {
            format!("qualification_callback: {qualification}\n")
        };
        serde_yaml::from_str(&format!(
            "kind: protocol\nname: t\ncategory: ryeos/core\nabi_version: v1\nstdin:\n  shape: opaque\nstdout:\n  shape: opaque_bytes\n  mode: terminal\nenv_injections:\n  - {{ name: RYEOSD_SOCKET_PATH, source: callback_socket_path }}\n  - {{ name: RYEOSD_CALLBACK_TOKEN, source: callback_token }}\n  - {{ name: RYEOSD_THREAD_AUTH_TOKEN, source: thread_auth_token }}\ncapabilities:\n  allows_pushed_head: true\n  allows_target_site: false\n  allows_detached: false\nlifecycle:\n  mode: managed\ncallback_channel: runtime_socket\n{qualification_yaml}{class_yaml}"
        ))
        .unwrap()
    }

    #[test]
    fn captured_execution_admits_callback_only_on_the_declared_closed_surface() {
        use crate::callback_token::CallbackRuntimeMethodSurface as Surface;
        let remote = Surface::qualification_remote_consumer()
            .exact_surface_digest()
            .unwrap();
        let scoped = Surface::qualification_scoped_producer()
            .exact_surface_digest()
            .unwrap();
        assert_ne!(remote, scoped);
        // The declared class on the surface the daemon issues is admitted.
        admit_captured_compatible_callback(&captured_callback_protocol(
            &remote,
            true,
            "remote_consumer",
        ))
        .unwrap();
        // An ordinary tool callback protocol is refused.
        assert!(
            admit_captured_compatible_callback(&captured_callback_protocol(&remote, false, ""))
                .is_err()
        );
        // A class declared without qualification authority is refused.
        assert!(
            admit_captured_compatible_callback(&captured_callback_protocol(&remote, true, ""))
                .is_err()
        );
        // A declared surface that is not the issued one is refused, as is a stale
        // or arbitrary digest and the other authority's surface.
        assert!(
            admit_captured_compatible_callback(&captured_callback_protocol(
                &scoped,
                true,
                "remote_consumer"
            ))
            .is_err()
        );
        assert!(
            admit_captured_compatible_callback(&captured_callback_protocol(
                &"0".repeat(64),
                true,
                "remote_consumer"
            ))
            .is_err()
        );
        // The scoped-producer authority is never admitted, even with its own digest.
        assert!(
            admit_captured_compatible_callback(&captured_callback_protocol(
                &scoped,
                true,
                "scoped_producer"
            ))
            .is_err()
        );
        // Remote or detached capability reopens refusal.
        let mut detached = captured_callback_protocol(&remote, true, "remote_consumer");
        detached.capabilities.allows_detached = true;
        assert!(admit_captured_compatible_callback(&detached).is_err());
    }

    #[test]
    fn shipped_qualification_protocols_declare_the_captured_class_only_where_fitting() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/core/.ryeos/protocols/ryeos/core");
        let load = |name: &str| -> ryeos_engine::protocols::ProtocolDescriptor {
            serde_yaml::from_str(&std::fs::read_to_string(dir.join(name)).unwrap()).unwrap()
        };
        // The remote-consumer protocol names exactly the surface the daemon issues.
        let consumer = load("qualification_consumer_callback.yaml");
        assert!(consumer.captured_compatible_callback.is_some());
        admit_captured_compatible_callback(&consumer).unwrap();
        // The scoped-producer surface drives a daemon-owned process and stays outside the class.
        let scoped = load("qualification_scoped_callback.yaml");
        assert!(scoped.captured_compatible_callback.is_none());
        assert!(admit_captured_compatible_callback(&scoped).is_err());
        // Ordinary tool callbacks stay refused.
        let tool_callback = load("tool_callback.yaml");
        assert!(admit_captured_compatible_callback(&tool_callback).is_err());
    }

    #[test]
    fn item_spawn_failure_retains_only_boundary_proved_settlement() {
        use ryeos_engine::error::EngineError;
        let invalid_environment = crate::env_contract::EnvContractBuilder::new()
            .with_typed_bindings([EnvBinding::new(
                "PATH",
                "/ambient",
                EnvSourceDetail::RuntimeDescriptor,
            )]);
        let error = match invalid_environment {
            Ok(_) => panic!("descriptor PATH must remain forbidden"),
            Err(error) => anyhow::Error::new(error),
        };
        let before = SpawnItemFailure::before_contact(error);
        assert_eq!(
            before.disposition(),
            SpawnItemFailureDisposition::BeforeContact
        );
        assert!(before.contact_is_settled());
        assert!(before.into_error().is::<SpawnItemFailure>());

        let proof = lillux::AbortedProcess { pid: 42, pgid: 42 };
        for retained in [None, Some(proof)] {
            let failure = SpawnItemFailure::engine(EngineError::SubprocessSpawnFailed {
                placeholder_refusal: None,
                reason: "before contact (diagnostic text is not authority)".into(),
                aborted_before_attachment: retained,
            });
            assert_eq!(failure.contact_is_settled(), retained.is_some());
            assert_eq!(
                failure.disposition(),
                retained.map_or(
                    SpawnItemFailureDisposition::ContactUncertain,
                    SpawnItemFailureDisposition::AbortedBeforeAttachment,
                )
            );
            assert!(
                failure
                    .into_error()
                    .chain()
                    .any(|error| error.is::<EngineError>())
            );
        }
        for error in [
            EngineError::Internal("generation changed after held spawn".into()),
            EngineError::IsolationPolicyRefused {
                reason: "setup failed".into(),
            },
            EngineError::ExecutionFailed {
                reason: "no PID returned".into(),
            },
        ] {
            assert!(!SpawnItemFailure::engine(error).contact_is_settled());
        }
        let aborted =
            SpawnItemFailure::after_identity_failure(anyhow!("identity capture failed"), Ok(proof));
        assert_eq!(
            aborted.disposition(),
            SpawnItemFailureDisposition::AbortedBeforeAttachment(proof)
        );
        assert!(aborted.contact_is_settled());
        let unproved = SpawnItemFailure::after_identity_failure(
            anyhow!("identity capture failed"),
            Err(EngineError::Internal("abort failed".into())),
        );
        assert_eq!(
            unproved.disposition(),
            SpawnItemFailureDisposition::ContactUncertain
        );
        assert!(!unproved.contact_is_settled());
    }

    #[cfg(unix)]
    #[test]
    fn runtime_view_delivery_requires_exact_mount_authority_set() {
        use ryeos_engine::isolation::IsolationWritableRuntimeViewMountAuthority;
        let root = tempfile::tempdir().unwrap();
        let source = {
            let _lease = lillux::try_retain_fork_sensitive_descriptors().unwrap();
            lillux::PinnedDirectory::open(root.path())
                .unwrap()
                .unwrap()
                .into_inherited_descriptor_path()
                .unwrap()
        };
        let mount =
            IsolationWritableRuntimeViewMountAuthority::new("CARGO_HOME".to_owned(), source)
                .unwrap();
        let prepared = serde_json::json!({
            "bindings":{"CARGO_HOME":{"kind":"runtime_view_directory","relative_path":"cargo"}},
            "runtime_view_delivery":{"kind":"mounted_namespace","destinations":{"CARGO_HOME":"/ryeos/runtime-views/CARGO_HOME"}}
        }).to_string();
        ensure_runtime_view_delivery_matches(Some(&prepared), std::slice::from_ref(&mount), true)
            .unwrap();
        assert!(ensure_runtime_view_delivery_matches(Some(&prepared), &[], true).is_err());
        assert!(
            ensure_runtime_view_delivery_matches(
                Some(&prepared),
                std::slice::from_ref(&mount),
                false
            )
            .is_err()
        );
        assert!(
            ensure_runtime_view_delivery_matches(None, std::slice::from_ref(&mount), true).is_err()
        );
        assert!(
            ensure_runtime_view_delivery_matches(Some(&prepared), &[mount.clone(), mount], true)
                .is_err()
        );
        let descriptor = serde_json::json!({
            "bindings":{},"runtime_view_delivery":{"kind":"descriptor_workspace"}
        })
        .to_string();
        ensure_runtime_view_delivery_matches(Some(&descriptor), &[], false).unwrap();
        assert!(ensure_runtime_view_delivery_matches(Some(&descriptor), &[], true).is_err());
    }

    #[test]
    fn realization_command_requires_exact_normalized_declaration_coordinate() {
        let declaration: ryeos_engine::external_content::ExternalContentDeclaration =
            serde_json::from_value(json!({
                "id":"runtime", "kind":"tree", "mode":"pinned",
                "digest":"a".repeat(64), "mount_root":"execution_runtime",
                "mount":"runtime"
            }))
            .unwrap();
        let realization = ryeos_engine::external_realization::RealizedExternalContent {
            id: "runtime".to_owned(),
            kind: ryeos_state::objects::ExternalContentKind::Tree,
            mode: ryeos_state::objects::ExternalContentMode::Pinned,
            manifest_hash: "a".repeat(64),
            entry_count: 1,
            total_bytes: 1,
            mount_root: ryeos_state::objects::ExternalContentMountRoot::ExecutionRuntime,
            mount: "runtime".to_owned(),
        };
        ensure_realization_command_declaration_matches(&declaration, &realization).unwrap();

        for mutate in [
            |value: &mut ryeos_engine::external_realization::RealizedExternalContent| {
                value.manifest_hash = "b".repeat(64)
            },
            |value: &mut ryeos_engine::external_realization::RealizedExternalContent| {
                value.mount = "other".to_owned()
            },
            |value: &mut ryeos_engine::external_realization::RealizedExternalContent| {
                value.mount_root = ryeos_state::objects::ExternalContentMountRoot::Project
            },
        ] {
            let mut changed = realization.clone();
            mutate(&mut changed);
            assert!(
                ensure_realization_command_declaration_matches(&declaration, &changed).is_err()
            );
        }
    }

    #[test]
    fn persistent_session_spawn_cleanup_requires_lillux_testimony() {
        use crate::persistent_session::PersistentSessionCleanupUnproved;
        use ryeos_engine::error::EngineError;

        for proof in [None, Some(lillux::AbortedProcess { pid: 42, pgid: 42 })] {
            let error = persistent_session_spawn_error(EngineError::SubprocessSpawnFailed {
                placeholder_refusal: None,
                reason: "cleanup proved (diagnostic text is not authority)".into(),
                aborted_before_attachment: proof,
            });
            assert_eq!(
                error.is::<PersistentSessionCleanupUnproved>(),
                proof.is_none()
            );
        }
        assert!(
            persistent_session_spawn_error(EngineError::ExecutionFailed {
                reason: "launcher refused before reporting target".into(),
            })
            .is::<PersistentSessionCleanupUnproved>()
        );
        for error in [
            EngineError::Internal("post-spawn generation changed".into()),
            EngineError::IsolationPolicyRefused {
                reason: "setup failed".into(),
            },
        ] {
            assert!(persistent_session_spawn_error(error).is::<PersistentSessionCleanupUnproved>());
        }
    }

    fn finalized_dependency_fixture(
        composed: Value,
    ) -> ryeos_engine::effective_program::FinalizedEffectiveProgram {
        use ryeos_engine::resolution::{KindComposedView, ResolutionOutput, ResolvedAncestor};
        let engine = Engine::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
            ryeos_engine::parsers::ParserDispatcher::new(
                ryeos_engine::parsers::ParserRegistry::empty(),
                Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
            ),
            Vec::new(),
        );
        let resolution = ResolutionOutput {
            root: ResolvedAncestor {
                requested_id: "fixture:session".to_owned(),
                resolved_ref: "fixture:session".to_owned(),
                source_path: PathBuf::from("/not-reopened/session.yaml"),
                source_space: ItemSpace::Bundle,
                source_root: ItemSourceRoot::Bundle {
                    name: "fixture".to_owned(),
                },
                trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
                signer_fingerprint: Some("f".repeat(64)),
                alias_resolution: None,
                added_by: ryeos_engine::resolution::ResolutionStepName::PipelineInit,
                // Composition, not a second raw parse, owns the final ceilings.
                raw_content: "filesystem_authority: node_policy\nnetwork_authority: node_policy\n"
                    .to_owned(),
                source_content_digest: "a".repeat(64),
                raw_content_digest: "b".repeat(64),
            },
            ancestors: Vec::new(),
            references_edges: Vec::new(),
            referenced_items: Vec::new(),
            step_outputs: Default::default(),
            effective_trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
            composed: KindComposedView::identity(composed),
        };
        let validation = engine
            .effective_validators
            .validate("fixture", &resolution)
            .unwrap();
        let candidate = ryeos_engine::effective_program::lock_validated_effective_program(
            resolution, validation,
        )
        .unwrap();
        let proof = ryeos_engine::effective_program::prove_finalization_authority(
            &candidate,
            None,
            &[],
            &engine.resolution_roots(
                None,
                ryeos_engine::contracts::LogicalProject::Absent(
                    ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
                ),
            ),
            None,
            None,
            None,
        )
        .unwrap();
        ryeos_engine::effective_program::finalize_effective_program(candidate, proof).unwrap()
    }

    #[test]
    fn captured_dependency_projects_finalized_policy_without_a_synthetic_root() {
        use ryeos_engine::isolation::{
            IsolationFilesystemAuthorityCeiling::{CapturedExecution, NodePolicy},
            IsolationNetworkAuthorityCeiling::{Isolated, NodePolicy as NodeNetwork},
        };
        let execution: ryeos_engine::kind_registry::ExecutionSchema =
            serde_json::from_value(json!({
                "filesystem_authority_ceiling": {
                    "path": ["filesystem_authority"], "default": "node_policy"
                },
                "network_authority_ceiling": {
                    "path": ["network_authority"], "default": "node_policy"
                }
            }))
            .unwrap();
        let program = finalized_dependency_fixture(json!({
            "filesystem_authority": "captured_execution", "network_authority": "isolated"
        }));
        assert_eq!(
            captured_plan_isolation_ceilings(
                &execution,
                &program,
                "fixture:session",
                &"b".repeat(64),
                None,
                NodePolicy,
            )
            .unwrap(),
            (CapturedExecution, Isolated),
        );
        for (reference, digest) in [
            ("fixture:other", "b".repeat(64)),
            ("fixture:session", "c".repeat(64)),
        ] {
            assert!(
                captured_plan_isolation_ceilings(
                    &execution, &program, reference, &digest, None, NodePolicy,
                )
                .unwrap_err()
                .to_string()
                .contains("contradicts")
            );
        }
        let inherited = finalized_dependency_fixture(json!({}));
        assert_eq!(
            captured_plan_isolation_ceilings(
                &execution,
                &inherited,
                "fixture:session",
                &"b".repeat(64),
                None,
                CapturedExecution,
            )
            .unwrap(),
            (CapturedExecution, NodeNetwork),
        );
        for malformed in [
            json!({"filesystem_authority": "host"}),
            json!({"network_authority": "host"}),
        ] {
            assert!(
                captured_plan_isolation_ceilings(
                    &execution,
                    &finalized_dependency_fixture(malformed),
                    "fixture:session",
                    &"b".repeat(64),
                    None,
                    NodePolicy,
                )
                .is_err()
            );
        }
    }

    pub(super) fn portable_direct_plan(project_root: &Path) -> ExecutionPlan {
        // Match launch::plan_builder's ordinary terminal topology and IDs.
        // This remains a component fixture, not a public admission witness.
        let mut plan: ExecutionPlan = serde_json::from_value(serde_json::json!({
            "plan_id": "plan:test",
            "root_executor_id": "tool:test/runtime",
            "root_ref": "tool:test/run",
            "item_kind": "tool",
            "nodes": [{
                "node_type": "dispatch_subprocess",
                "id": "entry:tool:test/run",
                "spec": {
                    "cmd": "/usr/bin/python3",
                    "verified_command": {
                        "authority": "captured_content",
                        "code": {
                            "source_path": "/usr/bin/python3",
                            "content_hash": "a".repeat(64)
                        }
                    },
                    "args": [{
                        "kind": "literal",
                        "value": project_root.join("tool.py")
                    }],
                    "cwd": project_root,
                    "env": {
                        "RYEOS_PROJECT_FILE": project_root.join("data.json")
                    },
                    "stdin": {
                        "kind": "runtime_parameters",
                        "parameters": {"message": "hello"},
                        "project_path": project_root
                    }
                },
                "executor_chain": ["tool:test/run", "tool:test/runtime"]
            }, {
                "node_type": "complete",
                "id": "complete:tool:test/run"
            }],
            "entrypoint": "entry:tool:test/run",
            "capabilities": {
                "requires_model": false,
                "requires_subprocess": true,
                "requires_network": false,
                "custom": []
            },
            "materialization_requirements": [],
            "network_authority_ceiling": "node_policy",
            "filesystem_authority_ceiling": "node_policy",
            "target_requirement": null,
            "endpoint_requirement": {"kind": "local"},
            "external_endpoint_binding": null,
            "subprocess_limits":null, "resource_authority_ceiling": "node_policy",
            "cache_key": "test",
            "thread_kind": "tool",
            "executor_chain": ["tool:test/run", "tool:test/runtime"],
            "executor_authorities": [],
            "runtime_identity": null,
            "debug_raw": false
        }))
        .unwrap();
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess { tool_path, .. } =
            &mut plan.nodes[0]
        else {
            unreachable!("portable direct-plan fixture must dispatch")
        };
        *tool_path = Some(project_root.join(".ryeos/tools/test/run.yaml"));
        plan
    }

    #[test]
    fn source_member_binding_changes_only_spawn_copy() {
        let mut plan = portable_direct_plan(Path::new("/project"));
        first_subprocess_spec_mut(&mut plan).unwrap().args =
            vec![PlanArgument::AdmittedSourceMember {
                relative_path: "lib/run.py".into(),
            }];
        let symbolic = serde_json::to_value(&plan).unwrap();
        let mut prepared = prepared_plan(plan);
        assert!(prepared.consumes_source_members());
        let mut calls = 0;
        prepared
            .bind_source_members(|relative| {
                assert_eq!(relative, "lib/run.py");
                calls += 1;
                Ok(format!("/runtime/source-closures/exact/{relative}"))
            })
            .unwrap();
        assert_eq!(calls, 1);
        assert!(!prepared.consumes_source_members());
        let retained: ExecutionPlan = serde_json::from_value(symbolic).unwrap();
        assert!(prepared_plan(retained).consumes_source_members());
    }

    fn prepared_plan(plan: ExecutionPlan) -> PreparedItemPlan {
        PreparedItemPlan {
            timeout_secs: 300,
            plan,
            root_subject_source_identity: ryeos_state::objects::DirectRootSourceIdentity::Project,
            admitted_command: None,
            realization_command: None,
            resource_policy: PersistentSessionResourcePolicy::Ordinary,
            persistent_session_capsule_hash: None,
            captured_callback_class: false,
        }
    }

    /// The Store owner dereferences to the Store; it closes the Store when
    /// dropped and stays on the opening thread.
    pub(super) fn realization_identity_fixture(
        root: &Path,
    ) -> (crate::state_store::test_native::TestStateStore, Engine) {
        let identity =
            ryeos_node_runtime::identity::NodeIdentity::create(&root.join("node-key.pem")).unwrap();
        let signer = Arc::new(crate::state_store::NodeIdentitySigner::from_identity(
            &identity,
        ));
        let mut trust = ryeos_state::refs::TrustStore::new();
        trust.insert(identity.fingerprint().to_owned(), *identity.verifying_key());
        let store =
            crate::state_store::test_native::TestStateStore::open(root, signer, Arc::new(trust))
                .unwrap();
        // Qualify member verification against the exact current tool contract,
        // independently of the publisher-signing state of a dirty source tree.
        // This is not full live-registry or public-dispatch qualification.
        let source = std::fs::read_to_string(
            ryeos_engine::test_support::core_bundle_root()
                .join(ryeos_engine::AI_DIR)
                .join(ryeos_engine::KIND_SCHEMAS_DIR)
                .join("tool/tool.kind-schema.yaml"),
        )
        .unwrap();
        let (body, _) =
            lillux::signature::strip_canonical_signature_with_envelope(&source, "#", None, false)
                .unwrap();
        let kind_root = root.join("member-fixture-kinds");
        std::fs::create_dir_all(kind_root.join("tool")).unwrap();
        let key = lillux::crypto::SigningKey::from_bytes(&[39; 32]);
        std::fs::write(
            kind_root.join("tool/tool.kind-schema.yaml"),
            lillux::signature::sign_content_at(&body, &key, "#", None, "2026-09-23T00:00:00Z"),
        )
        .unwrap();
        let kind_trust = ryeos_engine::trust::TrustStore::from_signers(vec![
            ryeos_engine::trust::TrustedSigner {
                fingerprint: lillux::signature::compute_fingerprint(&key.verifying_key()),
                verifying_key: key.verifying_key(),
                label: Some("isolated current tool contract fixture".into()),
            },
        ]);
        let kinds = ryeos_engine::kind_registry::KindRegistry::load_base(&[kind_root], &kind_trust)
            .unwrap();
        let engine = Engine::new(
            kinds,
            ryeos_engine::parsers::ParserDispatcher::new(
                ryeos_engine::parsers::ParserRegistry::empty(),
                Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
            ),
            Vec::new(),
        );
        (store, engine)
    }

    fn realization_identity_resolution(
        manifest_hash: &str,
        total_bytes: u64,
    ) -> ryeos_engine::resolution::ResolutionOutput {
        let mut resolution = finalized_dependency_fixture(json!({})).resolution().clone();
        resolution.root.requested_id = "tool:test/run".to_owned();
        resolution.root.resolved_ref = "tool:test/run".to_owned();
        resolution.composed.composed = json!({"external_content": [{
            "id":"runtime", "kind":"tree", "mode":"pinned",
            "digest":manifest_hash, "mount_root":"execution_runtime", "mount":"runtime"
        }]});
        resolution.composed.derived.insert(
            ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY.to_owned(),
            json!([{
                "id":"runtime", "kind":"tree", "mode":"pinned",
                "manifest_hash":manifest_hash, "entry_count":1, "total_bytes":total_bytes,
                "mount_root":"execution_runtime", "mount":"runtime"
            }]),
        );
        resolution
    }

    #[test]
    fn realization_identity_checks_child_authority_and_exact_manifest_member() {
        let root = tempfile::tempdir().unwrap();
        let (store, engine) = realization_identity_fixture(root.path());
        let authority = store.pinned_state_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let cas = authority.cas_store().unwrap();
        let bytes = b"exact executable fixture";
        let blob_hash = cas.put_blob(bytes).unwrap().hash;
        let resolve = |resolution: &ryeos_engine::resolution::ResolutionOutput| {
            PreparedItemPlan::resolve_realization_command_identity_guarded(
                &authority,
                &guard,
                &engine,
                resolution,
                ryeos_engine::external_content::parse_realization_command_ref(
                    "realization:runtime/probe",
                )
                .unwrap()
                .unwrap(),
                &ryeos_engine::contracts::RealizationCommandOwner::Root,
                1024,
            )
        };
        // Both manifest tiers must prove the same CAS-backed member contract.
        for (schema, kind) in [
            (
                "ryeos.external_content.tree.v2",
                "external_content_manifest",
            ),
            (
                "ryeos.external_content.large.v2",
                "external_large_content_manifest",
            ),
        ] {
            let manifest = json!({
                "schema":schema, "kind":kind, "entry_count":1,
                "total_bytes":bytes.len(), "entries":[{
                    "path":"probe", "kind":"file", "mode":0o755,
                    "blob_hash":blob_hash, "size":bytes.len()
                }]
            });
            let manifest_hash = cas.put_object(&manifest).unwrap().hash;
            let resolution = realization_identity_resolution(&manifest_hash, bytes.len() as u64);
            let coordinate = resolve(&resolution).unwrap();
            assert_eq!(coordinate.realization_id, "runtime");
            assert_eq!(coordinate.manifest_hash, manifest_hash);
            assert_eq!(
                coordinate.mount_root,
                ryeos_state::objects::ExternalContentMountRoot::ExecutionRuntime
            );
            assert_eq!(coordinate.mount, "runtime");
            assert_eq!(coordinate.relative_path, "probe");
            assert_eq!(coordinate.executable_blob_hash, blob_hash);

            for (field, replacement, expected) in [
                ("path", json!("other"), "is absent from"),
                ("mode", json!(0o644), "not an executable regular file"),
                ("blob_hash", json!("f".repeat(64)), "is unavailable"),
                ("size", json!(bytes.len() + 1), "size contradicts"),
            ] {
                let mut changed = manifest.clone();
                changed["entries"][0][field] = replacement;
                changed["total_bytes"] = changed["entries"][0]["size"].clone();
                let hash = cas.put_object(&changed).unwrap().hash;
                let resolution = realization_identity_resolution(
                    &hash,
                    changed["total_bytes"].as_u64().unwrap(),
                );
                let error = resolve(&resolution).expect_err("member must be refused");
                assert!(
                    error.to_string().contains(expected),
                    "{kind}/{field}: {error:#}"
                );
            }
            let mut directory = manifest.clone();
            directory["entries"][0] = json!({"path":"probe", "kind":"dir"});
            directory["total_bytes"] = json!(0);
            let hash = cas.put_object(&directory).unwrap().hash;
            assert!(
                resolve(&realization_identity_resolution(&hash, 0))
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("not an executable regular file")
            );

            let mut inherited_only = resolution.clone();
            inherited_only.composed.composed = json!({});
            assert!(
                resolve(&inherited_only)
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("requires a child-owned declaration")
            );
            let mut undeclared = resolution.clone();
            undeclared.composed.composed["external_content"][0]["id"] = json!("other");
            assert!(
                resolve(&undeclared)
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("undeclared child realization")
            );
            let mut missing = resolution.clone();
            missing.composed.derived.clear();
            assert!(
                resolve(&missing)
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("no admitted realization set")
            );
            let mut absent = resolution.clone();
            absent.composed.derived.insert(
                ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY.to_owned(),
                json!([]),
            );
            assert!(
                resolve(&absent)
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("absent realization")
            );
            for (field, value) in [
                ("manifest_hash", json!("e".repeat(64))),
                ("mount", json!("other")),
                ("mount_root", json!("project")),
            ] {
                let mut mismatch = resolution.clone();
                mismatch
                    .composed
                    .derived
                    .get_mut(ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY)
                    .unwrap()[0][field] = value;
                assert!(resolve(&mismatch).is_err(), "{kind}/{field}");
            }

            let mut plan = portable_direct_plan(root.path());
            let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } =
                &mut plan.nodes[0]
            else {
                unreachable!()
            };
            spec.cmd = "realization:runtime/probe".to_owned();
            spec.execution.realization_command_owner =
                Some(ryeos_engine::contracts::RealizationCommandOwner::Root);
            spec.verified_command = None;
            let mut prepared = prepared_plan(plan);
            let error = prepared
                .bind_realization_command_guarded(
                    &authority,
                    &guard,
                    &engine,
                    &resolution,
                    &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
                )
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("require enforced descriptor-mounted isolation")
            );
            assert!(prepared.realization_command().is_none());
            assert!(prepared.admitted_command.is_none());

            // External capture shares this exact content proof but never
            // turns it into controller-native executable authority.
            let mut external_plan = prepared.plan.clone();
            external_plan.endpoint_requirement =
                ryeos_engine::contracts::ExecutionEndpointRequirement::External {
                    binding_id: "direct-test".into(),
                    stdout_max_bytes: 1024,
                    stderr_max_bytes: 1024,
                };
            external_plan.external_endpoint_binding =
                Some(ryeos_engine::contracts::ExternalEndpointBindingIdentity {
                    binding_id: "direct-test".into(),
                    binding_digest: "a".repeat(64),
                });
            let policy = ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring();
            let mut external = prepared_plan(external_plan.clone());
            external
                .capture_external_realization_command_guarded(
                    &authority,
                    &guard,
                    &engine,
                    &resolution,
                    policy.verified_command_file_bytes(),
                )
                .unwrap();
            assert_eq!(
                external.realization_command().unwrap().executable_blob_hash,
                blob_hash
            );
            assert!(external.admitted_command.is_none());
            assert!(external.plan.require_local_endpoint_for_dispatch().is_err());
            assert!(
                external
                    .capture_external_realization_command_guarded(
                        &authority,
                        &guard,
                        &engine,
                        &resolution,
                        policy.verified_command_file_bytes(),
                    )
                    .is_err()
            );
            let mut exact_bound = prepared_plan(external_plan.clone());
            exact_bound
                .capture_external_realization_command_guarded(
                    &authority,
                    &guard,
                    &engine,
                    &resolution,
                    bytes.len() as u64,
                )
                .unwrap();
            assert_eq!(
                exact_bound
                    .realization_command()
                    .unwrap()
                    .executable_blob_hash,
                blob_hash
            );
            assert!(exact_bound.admitted_command.is_none());
            let mut below_bound = prepared_plan(external_plan.clone());
            let error = below_bound
                .capture_external_realization_command_guarded(
                    &authority,
                    &guard,
                    &engine,
                    &resolution,
                    bytes.len() as u64 - 1,
                )
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("exceeding the node verified-command limit")
            );
            assert!(below_bound.realization_command().is_none());
            assert!(below_bound.admitted_command.is_none());
            for (invalid, bound) in [(&inherited_only, 1024), (&missing, 1024), (&resolution, 0)] {
                let mut refused = prepared_plan(external_plan.clone());
                assert!(
                    refused
                        .capture_external_realization_command_guarded(
                            &authority, &guard, &engine, invalid, bound,
                        )
                        .is_err()
                );
                assert!(refused.realization_command().is_none());
                assert!(refused.admitted_command.is_none());
            }
            assert!(
                prepared
                    .capture_external_realization_command_guarded(
                        &authority,
                        &guard,
                        &engine,
                        &resolution,
                        policy.verified_command_file_bytes(),
                    )
                    .is_err()
            );
        }
        assert!(
            resolve(&realization_identity_resolution(&"d".repeat(64), 1))
                .err()
                .unwrap()
                .to_string()
                .contains("is unavailable")
        );
    }

    fn runtime_owner(
        source_root: ryeos_engine::contracts::ItemSourceRoot,
        source_space: ryeos_engine::contracts::ItemSpace,
        authored: serde_json::Value,
    ) -> ryeos_engine::contracts::RealizationCommandOwner {
        ryeos_engine::contracts::RealizationCommandOwner::Runtime {
            chain_index: 1,
            resolved_ref: "tool:test/runtime".to_owned(),
            source_root,
            source_space,
            authored,
        }
    }

    fn bundle_runtime_owner(
        authored: serde_json::Value,
    ) -> ryeos_engine::contracts::RealizationCommandOwner {
        runtime_owner(
            ryeos_engine::contracts::ItemSourceRoot::Bundle {
                name: "fixture".to_owned(),
            },
            ryeos_engine::contracts::ItemSpace::Bundle,
            authored,
        )
    }

    fn runtime_declaration(id: &str, digest: &str) -> serde_json::Value {
        json!({"external_content": [{
            "id":id, "kind":"tree", "mode":"pinned",
            "digest":digest, "mount_root":"execution_runtime", "mount":"runtime"
        }]})
    }

    #[test]
    fn realization_owner_selects_only_its_own_declarations() {
        let directory = tempfile::tempdir().unwrap();
        let (_store, engine) = realization_identity_fixture(directory.path());
        let contract = engine
            .kinds
            .get("tool")
            .and_then(|schema| schema.external_content_contract());
        let digest = "a".repeat(64);
        let declared = |id: &str| {
            let value = runtime_declaration(id, &digest);
            serde_json::from_value::<Vec<ryeos_engine::external_content::ExternalContentDeclaration>>(
                value["external_content"].clone(),
            )
            .unwrap()
        };
        let ids =
            |declarations: Vec<ryeos_engine::external_content::ExternalContentDeclaration>| {
                declarations
                    .into_iter()
                    .map(|declaration| declaration.id)
                    .collect::<Vec<_>>()
            };

        // A runtime-owned id resolves while the tool declares nothing.
        let owner = bundle_runtime_owner(runtime_declaration("runtime", &digest));
        assert_eq!(
            ids(owned_realization_declarations(None, &owner, contract).unwrap()),
            ["runtime"]
        );
        // The tool's declarations never satisfy a runtime-owned command.
        let tool_only = Some(declared("tool-owned"));
        assert_eq!(
            ids(owned_realization_declarations(tool_only.clone(), &owner, contract).unwrap()),
            ["runtime"]
        );
        // The runtime's declarations never satisfy a root-owned command.
        let root = ryeos_engine::contracts::RealizationCommandOwner::Root;
        assert_eq!(
            ids(owned_realization_declarations(tool_only, &root, contract).unwrap()),
            ["tool-owned"]
        );
        assert!(
            owned_realization_declarations(None, &root, contract)
                .unwrap_err()
                .to_string()
                .contains("requires a child-owned declaration")
        );
        // The same id on both owners is a typed refusal.
        let error = owned_realization_declarations(Some(declared("runtime")), &owner, contract)
            .unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<ryeos_engine::error::EngineError>(),
                Some(ryeos_engine::error::EngineError::RealizationIdDeclaredTwice { id })
                    if id == "runtime"
            ),
            "{error:#}"
        );
        // A runtime that authored nothing owns nothing.
        assert!(
            owned_realization_declarations(
                Some(declared("runtime")),
                &bundle_runtime_owner(json!({})),
                contract
            )
            .is_err()
        );
    }

    #[test]
    fn project_or_node_runtime_cannot_declare_content_or_slots() {
        use ryeos_engine::contracts::{ItemSourceRoot, ItemSpace};
        let directory = tempfile::tempdir().unwrap();
        let (_store, engine) = realization_identity_fixture(directory.path());
        let contract = engine
            .kinds
            .get("tool")
            .and_then(|schema| schema.external_content_contract());
        let digest = "a".repeat(64);
        let slots = json!({"external_product_slots": [{
            "id":"runtime", "kind":"tree", "mount_root":"execution_runtime",
            "mount":"runtime", "relationship":"product", "relationship_ref":"config:test/rel"
        }]});
        for (root, space) in [
            (ItemSourceRoot::Project, ItemSpace::Project),
            (ItemSourceRoot::Node, ItemSpace::Node),
            (
                ItemSourceRoot::Search {
                    label: "fixture".to_owned(),
                },
                ItemSpace::Project,
            ),
        ] {
            for authored in [runtime_declaration("runtime", &digest), slots.clone()] {
                let owner = runtime_owner(root.clone(), space, authored);
                let error = owned_realization_declarations(None, &owner, contract).unwrap_err();
                assert!(
                    error.to_string().contains("only from a signed bundle"),
                    "{root:?}: {error:#}"
                );
            }
        }
        // A bundle runtime's product slot is not a literal declaration; the
        // standing realization record is what resolves it.
        assert!(
            owned_realization_declarations(None, &bundle_runtime_owner(slots), contract)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_runtime_slot_resolves_only_from_its_standing_record_and_fails_closed() {
        use crate::operator_external_content::product_composition::{
            STANDING_REALIZATION_HOST_SLOT, STANDING_REALIZATION_MISSING,
            StandingRealizationRefused,
        };
        use ryeos_engine::external_content::{
            ExternalContentKind, ExternalContentMountRoot, StandingRuntimeRealization,
            StandingRuntimeRealizations, StandingRuntimeSource, standing_realization_key,
        };
        let directory = tempfile::tempdir().unwrap();
        let (_store, engine) = realization_identity_fixture(directory.path());
        let contract = engine
            .kinds
            .get("tool")
            .and_then(|schema| schema.external_content_contract());
        let slots = json!({"external_product_slots": [{
            "id":"python", "kind":"tree", "mount_root":"execution_runtime",
            "mount":"python", "relationship":"product", "relationship_ref":"config:test/rel"
        }]});
        let owner = bundle_runtime_owner(slots);
        let record = |source: StandingRuntimeSource| {
            StandingRuntimeRealizations::new(std::collections::BTreeMap::from([(
                standing_realization_key("tool:test/runtime", "python"),
                StandingRuntimeRealization { source },
            )]))
            .unwrap()
        };
        let pinned = record(StandingRuntimeSource::Pinned {
            acceptance_hash: "1".repeat(64),
            manifest_hash: "2".repeat(64),
            qualification_hash: "3".repeat(64),
            product_witness_hash: "4".repeat(64),
            entry_digest: "5".repeat(64),
            generation_digest: "6".repeat(64),
            kind: ExternalContentKind::Tree,
            mount_root: ExternalContentMountRoot::ExecutionRuntime,
            mount: "python".to_owned(),
        });
        let host = record(StandingRuntimeSource::Host);
        let resolve = |standing: Option<&StandingRuntimeRealizations>, id: &str| {
            runtime_owned_standing_declaration(&owner, id, standing, contract, None)
        };

        // No record: typed, never a host or literal fallback.
        let error = resolve(None, "python").unwrap_err();
        assert_eq!(
            StandingRealizationRefused::find(&error).map(|refused| refused.code()),
            Some(STANDING_REALIZATION_MISSING),
            "{error:#}"
        );
        // A record for another runtime or slot is not this slot's record.
        let other = StandingRuntimeRealizations::new(std::collections::BTreeMap::from([(
            standing_realization_key("tool:test/other", "python"),
            StandingRuntimeRealization {
                source: StandingRuntimeSource::Host,
            },
        )]))
        .unwrap();
        let error = resolve(Some(&other), "python").unwrap_err();
        assert_eq!(
            StandingRealizationRefused::find(&error).map(|refused| refused.code()),
            Some(STANDING_REALIZATION_MISSING)
        );
        // A host line contradicts a realization command.
        let error = resolve(Some(&host), "python").unwrap_err();
        assert_eq!(
            StandingRealizationRefused::find(&error).map(|refused| refused.code()),
            Some(STANDING_REALIZATION_HOST_SLOT)
        );
        // A pinned record yields the exact pinned declaration from its manifest.
        let declaration = resolve(Some(&pinned), "python").unwrap().unwrap();
        assert_eq!(declaration.id, "python");
        assert_eq!(declaration.digest.as_deref(), Some("2".repeat(64).as_str()));
        assert_eq!(
            declaration.mode,
            ryeos_engine::external_content::ExternalContentMode::Pinned
        );
        assert!(declaration.locator.is_none() && declaration.bundle_binary.is_none());
        // An id that names no product slot is not decided here.
        assert!(resolve(Some(&pinned), "literal").unwrap().is_none());
        // The root declaring the same id is the typed double-owner refusal.
        let root = vec![
            serde_json::from_value::<ryeos_engine::external_content::ExternalContentDeclaration>(
                json!({"id":"python","kind":"tree","mode":"pinned","digest":"a".repeat(64),
                       "mount_root":"execution_runtime","mount":"python"}),
            )
            .unwrap(),
        ];
        let error = runtime_owned_standing_declaration(
            &owner,
            "python",
            Some(&pinned),
            contract,
            Some(&root),
        )
        .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<ryeos_engine::error::EngineError>(),
            Some(ryeos_engine::error::EngineError::RealizationIdDeclaredTwice { .. })
        ));
        // A project runtime never owns a slot, standing record or not.
        let project = runtime_owner(
            ryeos_engine::contracts::ItemSourceRoot::Project,
            ryeos_engine::contracts::ItemSpace::Project,
            json!({"external_product_slots": [{
                "id":"python", "kind":"tree", "mount_root":"execution_runtime",
                "mount":"python", "relationship":"product", "relationship_ref":"config:test/rel"
            }]}),
        );
        let error =
            runtime_owned_standing_declaration(&project, "python", Some(&pinned), contract, None)
                .unwrap_err();
        assert!(error.to_string().contains("only from a signed bundle"));
        // The root owner is not decided here.
        assert!(
            runtime_owned_standing_declaration(
                &ryeos_engine::contracts::RealizationCommandOwner::Root,
                "python",
                Some(&pinned),
                contract,
                None
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn runtime_owned_realization_resolves_and_foreign_ids_do_not() {
        let root = tempfile::tempdir().unwrap();
        let (store, engine) = realization_identity_fixture(root.path());
        let authority = store.pinned_state_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let cas = authority.cas_store().unwrap();
        let bytes = b"exact executable fixture";
        let blob_hash = cas.put_blob(bytes).unwrap().hash;
        let manifest = json!({
            "schema":"ryeos.external_content.tree.v2", "kind":"external_content_manifest",
            "entry_count":1, "total_bytes":bytes.len(), "entries":[{
                "path":"probe", "kind":"file", "mode":0o755,
                "blob_hash":blob_hash, "size":bytes.len()
            }]
        });
        let manifest_hash = cas.put_object(&manifest).unwrap().hash;
        // The tool declares nothing; the admitted set carries the runtime's id.
        let mut resolution = realization_identity_resolution(&manifest_hash, bytes.len() as u64);
        resolution.composed.composed = json!({});
        let selector = |id: &str| {
            ryeos_engine::external_content::parse_realization_command_ref(&format!(
                "realization:{id}/probe"
            ))
            .unwrap()
            .unwrap()
        };
        let resolve =
            |resolution: &ryeos_engine::resolution::ResolutionOutput,
             id: &str,
             owner: &ryeos_engine::contracts::RealizationCommandOwner| {
                PreparedItemPlan::resolve_realization_command_identity_guarded(
                    &authority,
                    &guard,
                    &engine,
                    resolution,
                    selector(id),
                    owner,
                    1024,
                )
            };
        let owner = bundle_runtime_owner(runtime_declaration("runtime", &manifest_hash));
        let identity = resolve(&resolution, "runtime", &owner).unwrap();
        assert_eq!(identity.executable_blob_hash, blob_hash);
        // A runtime-owned interpreter cannot name an id only the tool declares.
        let mut tool_declares = resolution.clone();
        tool_declares.composed.composed = runtime_declaration("tool-owned", &manifest_hash);
        let error = resolve(&tool_declares, "tool-owned", &owner).unwrap_err();
        assert!(
            error.to_string().contains("undeclared child realization"),
            "{error:#}"
        );
        // A root-owned interpreter cannot name an id only the runtime declares.
        let error = resolve(
            &resolution,
            "runtime",
            &ryeos_engine::contracts::RealizationCommandOwner::Root,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("requires a child-owned declaration"),
            "{error:#}"
        );
        // Both owners declaring one id refuses the launch with its typed code.
        let mut both = resolution.clone();
        both.composed.composed = runtime_declaration("runtime", &manifest_hash);
        let error = resolve(&both, "runtime", &owner).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<ryeos_engine::error::EngineError>(),
            Some(ryeos_engine::error::EngineError::RealizationIdDeclaredTwice { .. })
        ));
        // A project-space runtime cannot own the realization at all.
        let project = runtime_owner(
            ryeos_engine::contracts::ItemSourceRoot::Project,
            ryeos_engine::contracts::ItemSpace::Project,
            runtime_declaration("runtime", &manifest_hash),
        );
        assert!(resolve(&resolution, "runtime", &project).is_err());
    }

    #[test]
    fn realization_identity_large_object_checks_limit_before_missing_bytes() {
        let root = tempfile::tempdir().unwrap();
        let (store, engine) = realization_identity_fixture(root.path());
        let authority = store.pinned_state_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let manifest = json!({
            "schema":"ryeos.external_content.large.v2",
            "kind":"external_large_content_manifest", "entry_count":1, "total_bytes":2,
            "entries":[{"path":"probe", "kind":"file", "mode":0o755,
                "file_sha256":"a".repeat(64), "size":2,
                "chunk_size":1048576, "chunk_hashes":["a".repeat(64)]}]
        });
        ryeos_state::objects::ExternalLargeContentManifestObject::from_value(&manifest).unwrap();
        let hash = authority
            .cas_store()
            .unwrap()
            .put_object(&manifest)
            .unwrap()
            .hash;
        let resolution = realization_identity_resolution(&hash, 2);
        for limit in [1, 2] {
            let error = PreparedItemPlan::resolve_realization_command_identity_guarded(
                &authority,
                &guard,
                &engine,
                &resolution,
                ryeos_engine::external_content::parse_realization_command_ref(
                    "realization:runtime/probe",
                )
                .unwrap()
                .unwrap(),
                &ryeos_engine::contracts::RealizationCommandOwner::Root,
                limit,
            )
            .expect_err("unavailable large-object bytes must not become identity authority");
            assert_eq!(
                error
                    .to_string()
                    .contains("exceeding the node verified-command limit"),
                limit == 1
            );
            if limit == 2 {
                assert!(error.to_string().contains("is absent"), "{error:#}");
            }
        }
    }

    #[test]
    fn persistent_session_binds_one_typed_source_entry_and_protected_identity() {
        let mut plan = portable_direct_plan(Path::new("/ryeos/persistent-session-workspace"));
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } = &mut plan.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        spec.args = vec![PlanArgument::AdmittedSourceEntry];
        let mut prepared = prepared_plan(plan);
        let entry = Path::new(
            "/ryeos/persistent-session-workspace/.ryeos/workers/local-inference/lib/local-tinygrad/bootstrap.py",
        );

        prepared
            .bind_persistent_session_spawn_environment(
                None,
                None,
                None,
                Some("{\"binding_hash\":\"fixture\"}"),
                Some(entry),
                None,
            )
            .unwrap();

        let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } =
            &prepared.plan.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        assert_eq!(spec.args[0].literal_value(), Some(entry.to_str().unwrap()));
        assert_eq!(
            spec.env.get("RYEOS_ADMITTED_SOURCE").map(String::as_str),
            Some("{\"binding_hash\":\"fixture\"}")
        );
        assert_eq!(
            spec.env_sources.get("RYEOS_ADMITTED_SOURCE"),
            Some(&RuntimeEnvSource::EnginePlan)
        );
    }

    #[test]
    fn persistent_session_binds_descriptor_delivery_only_beside_a_realization_set() {
        let root = Path::new("/ryeos/private-runtime-view");
        let mut prepared = prepared_plan(portable_direct_plan(root));
        let document = "{\"realizations\":{\"harness\":9},\"schema\":\"ryeos.external_realization_descriptors.v1\"}";
        assert!(
            prepared
                .bind_persistent_session_external_descriptors(document)
                .is_err()
        );
        prepared
            .bind_persistent_session_spawn_environment(
                Some("[]"),
                Some(root),
                Some(ryeos_state::objects::ExternalRealizationDelivery::PrivateDescriptorRoot),
                None,
                None,
                None,
            )
            .unwrap();
        prepared
            .bind_persistent_session_external_descriptors(document)
            .unwrap();
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } =
            &prepared.plan.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        assert_eq!(
            spec.env
                .get("RYEOS_EXTERNAL_DESCRIPTORS")
                .map(String::as_str),
            Some(document)
        );
        assert_eq!(
            spec.env_sources.get("RYEOS_EXTERNAL_DESCRIPTORS"),
            Some(&RuntimeEnvSource::EnginePlan)
        );
        assert!(
            prepared
                .bind_persistent_session_external_descriptors(document)
                .is_err()
        );
    }

    #[test]
    fn persistent_session_binds_external_identity_root_and_delivery_together() {
        let root = Path::new("/ryeos/private-runtime-view");
        let mut prepared = prepared_plan(portable_direct_plan(root));
        prepared
            .bind_persistent_session_spawn_environment(
                Some("[]"),
                Some(root),
                Some(ryeos_state::objects::ExternalRealizationDelivery::PrivateDescriptorRoot),
                None,
                None,
                None,
            )
            .unwrap();
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } =
            &prepared.plan.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        assert_eq!(
            spec.env.get("RYEOS_EXTERNAL_DELIVERY").map(String::as_str),
            Some("\"private_descriptor_root\"")
        );
        assert_eq!(
            spec.env.get("RYEOS_EXTERNAL_ROOT").map(String::as_str),
            Some("/ryeos/private-runtime-view")
        );
        assert_eq!(
            spec.env_sources.get("RYEOS_EXTERNAL_DELIVERY"),
            Some(&RuntimeEnvSource::EnginePlan)
        );
    }

    #[test]
    fn persistent_session_refuses_incoherent_or_authored_source_bindings() {
        let project_root = Path::new("/ryeos/persistent-session-workspace");
        let mut plan = portable_direct_plan(project_root);
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } = &mut plan.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        spec.args = vec![PlanArgument::AdmittedSourceEntry];
        spec.env
            .insert("RYEOS_ADMITTED_SOURCE".to_owned(), "authored".to_owned());
        let mut prepared = prepared_plan(plan);
        assert!(
            prepared
                .bind_persistent_session_spawn_environment(
                    None,
                    None,
                    None,
                    Some("sealed"),
                    Some(&project_root.join("bootstrap.py")),
                    None,
                )
                .unwrap_err()
                .to_string()
                .contains("override admitted source identity")
        );

        let mut plan = portable_direct_plan(project_root);
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } = &mut plan.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        spec.args = vec![PlanArgument::AdmittedSourceEntry];
        let mut prepared = prepared_plan(plan);
        assert!(
            prepared
                .bind_persistent_session_spawn_environment(
                    None,
                    None,
                    None,
                    Some("sealed"),
                    None,
                    None,
                )
                .unwrap_err()
                .to_string()
                .contains("must be bound together")
        );
    }

    #[test]
    fn finalized_endpoint_binding_uses_signed_generation_and_preserves_sealed_selection() {
        use crate::node_config::sections::external_execution::InstalledExternalExecutionBinding;
        use ryeos_engine::contracts::ExecutionEndpointRequirement;

        // This unit fixture loads an actually signed schema rather than
        // depending on the signing state of the source-local bundle tree.
        let root = tempfile::tempdir().unwrap();
        let kind_dir = root.path().join("fixture");
        std::fs::create_dir(&kind_dir).unwrap();
        let key = lillux::crypto::SigningKey::from_bytes(&[39; 32]);
        let schema = "\
location:
  directory: tools
resolution: []
effective_trust:
  include_references: false
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {}
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
execution:
  delegate: {via: runtime_registry}
  endpoint:
    path: [execution_endpoint]
    default: {kind: local}
";
        std::fs::write(
            kind_dir.join("fixture.kind-schema.yaml"),
            lillux::signature::sign_content_at(schema, &key, "#", None, "2026-09-23T00:00:00Z"),
        )
        .unwrap();
        let trust = ryeos_engine::trust::TrustStore::from_signers(vec![
            ryeos_engine::trust::TrustedSigner {
                fingerprint: lillux::signature::compute_fingerprint(&key.verifying_key()),
                verifying_key: key.verifying_key(),
                label: None,
            },
        ]);
        let kinds = ryeos_engine::kind_registry::KindRegistry::load_base(
            &[root.path().to_path_buf()],
            &trust,
        )
        .unwrap();
        let engine = Engine::new(
            kinds,
            ryeos_engine::parsers::ParserDispatcher::new(
                ryeos_engine::parsers::ParserRegistry::empty(),
                Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
            ),
            Vec::new(),
        );
        let direct = InstalledExternalExecutionBinding::direct_test_fixture(60);
        let rotated = InstalledExternalExecutionBinding::direct_test_fixture(61);
        let session = InstalledExternalExecutionBinding::test_fixture();
        for binding in [&direct, &rotated, &session] {
            binding.retained_generation().unwrap();
        }
        assert_eq!(direct.id(), rotated.id());
        assert_ne!(direct.digest(), rotated.digest());
        assert_eq!(direct.capacity_owner(), rotated.capacity_owner());
        let program = finalized_dependency_fixture(json!({"execution_endpoint": {
            "kind":"external", "binding_id":direct.id(),
            "stdout_max_bytes":1024, "stderr_max_bytes":1024
        }}));
        let resolution = program.resolution();
        let fresh = || {
            let mut plan = portable_direct_plan(Path::new("/ryeos/project"));
            plan.root_ref = resolution.root.resolved_ref.clone();
            plan.item_kind = "fixture".into();
            prepared_plan(plan)
        };

        // Missing and wrong-workload bindings must leave the raw plan intact.
        for (bindings, expected) in [
            (Vec::new(), "not installed"),
            (vec![session], "ordinary-command binding"),
        ] {
            let mut prepared = fresh();
            let before = serde_json::to_value(prepared.execution_plan()).unwrap();
            let error = prepared
                .bind_execution_endpoint_from_bindings(&bindings, &engine, resolution)
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(
                serde_json::to_value(prepared.execution_plan()).unwrap(),
                before
            );
        }

        let mut prepared = fresh();
        assert!(matches!(
            prepared.plan.endpoint_requirement,
            ExecutionEndpointRequirement::Local {}
        ));
        assert!(!resolution.root.raw_content.contains("execution_endpoint"));
        prepared
            .bind_execution_endpoint_from_bindings(
                std::slice::from_ref(&direct),
                &engine,
                resolution,
            )
            .unwrap();
        assert!(matches!(
            prepared.plan.endpoint_requirement,
            ExecutionEndpointRequirement::External { .. }
        ));
        let selected = prepared.plan.external_endpoint_binding.as_ref().unwrap();
        assert_eq!(selected.binding_id, direct.id());
        assert_eq!(selected.binding_digest, direct.digest());
        let sealed = serde_json::to_value(prepared.execution_plan()).unwrap();
        prepared
            .bind_execution_endpoint_from_bindings(
                std::slice::from_ref(&direct),
                &engine,
                resolution,
            )
            .unwrap();
        assert_eq!(
            serde_json::to_value(prepared.execution_plan()).unwrap(),
            sealed
        );

        let error = prepared
            .bind_execution_endpoint_from_bindings(
                std::slice::from_ref(&rotated),
                &engine,
                resolution,
            )
            .unwrap_err();
        assert!(error.to_string().contains("cannot be replaced"));
        assert_eq!(
            serde_json::to_value(prepared.execution_plan()).unwrap(),
            sealed
        );
        assert!(
            prepared
                .bind_execution_endpoint_from_bindings(&[], &engine, resolution)
                .is_err()
        );
        assert_eq!(
            serde_json::to_value(prepared.execution_plan()).unwrap(),
            sealed
        );

        let local = finalized_dependency_fixture(json!({"execution_endpoint":{"kind":"local"}}));
        assert!(
            prepared
                .bind_execution_endpoint_from_bindings(
                    std::slice::from_ref(&direct),
                    &engine,
                    local.resolution()
                )
                .unwrap_err()
                .to_string()
                .contains("cannot be reselected")
        );
        assert_eq!(
            serde_json::to_value(prepared.execution_plan()).unwrap(),
            sealed
        );

        // A fresh launch may select the new signed generation; an existing
        // sealed launch may not silently replace its original endpoint.
        let mut fresh_rotated = fresh();
        fresh_rotated
            .bind_execution_endpoint_from_bindings(
                std::slice::from_ref(&rotated),
                &engine,
                resolution,
            )
            .unwrap();
        assert_eq!(
            fresh_rotated
                .plan
                .external_endpoint_binding
                .as_ref()
                .unwrap()
                .binding_digest,
            rotated.digest()
        );
        assert_ne!(
            serde_json::to_value(fresh_rotated.execution_plan()).unwrap(),
            sealed
        );
    }

    #[test]
    fn direct_endpoint_binding_changes_exact_admitted_plan_identity() {
        use ryeos_engine::contracts::{
            ExecutionEndpointRequirement, ExternalEndpointBindingIdentity,
        };

        let mut plan = portable_direct_plan(Path::new("/ryeos/project"));
        let local = admitted_execution_plan_value(&plan).unwrap();
        plan.endpoint_requirement = ExecutionEndpointRequirement::External {
            binding_id: "evaluator".into(),
            stdout_max_bytes: 4096,
            stderr_max_bytes: 4096,
        };
        assert!(admitted_execution_plan_value(&plan).is_err());
        plan.external_endpoint_binding = Some(ExternalEndpointBindingIdentity {
            binding_id: "evaluator".into(),
            binding_digest: "a".repeat(64),
        });
        let admitted = admitted_execution_plan_value(&plan).unwrap();
        let digest =
            |value: &Value| lillux::sha256_hex(lillux::canonical_json(value).unwrap().as_bytes());
        assert_ne!(digest(&local), digest(&admitted));
        assert_eq!(
            digest(&admitted),
            digest(&admitted_execution_plan_value(&plan.clone()).unwrap())
        );

        plan.external_endpoint_binding
            .as_mut()
            .unwrap()
            .binding_digest = "b".repeat(64);
        assert_ne!(
            digest(&admitted),
            digest(&admitted_execution_plan_value(&plan).unwrap())
        );
        plan.external_endpoint_binding.as_mut().unwrap().binding_id = "other".into();
        assert!(admitted_execution_plan_value(&plan).is_err());
        plan.endpoint_requirement = ExecutionEndpointRequirement::Local {};
        assert!(admitted_execution_plan_value(&plan).is_err());
    }

    #[test]
    fn retained_direct_plan_cannot_omit_endpoint_authority() {
        let plan = portable_direct_plan(Path::new("/ryeos/project"));
        let value = serde_json::to_value(&plan).unwrap();
        for field in ["endpoint_requirement", "external_endpoint_binding"] {
            let mut predecessor = value.clone();
            predecessor.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<ExecutionPlan>(predecessor).is_err());
        }
    }

    #[test]
    fn direct_recovery_binds_declared_executor_hop_not_terminal_executor() {
        let mut plan = portable_direct_plan(Path::new("/tmp/admitted-project"));
        plan.root_executor_id = "tool:test/subprocess-terminal".to_string();
        plan.executor_chain
            .push("tool:test/subprocess-terminal".to_string());

        validate_admitted_direct_executor_binding(&plan, "tool:test/runtime")
            .expect("the admitted executor is the first hop after the root");
        assert!(
            validate_admitted_direct_executor_binding(&plan, "tool:test/subprocess-terminal")
                .is_err()
        );
    }

    #[test]
    fn a_comparable_plan_hash_ignores_every_nodes_process_timeout_and_nothing_else() {
        let launch = json!({"nodes": [
            {"spec": {"cmd": "/a", "timeout_secs": 30, "cwd": "/w"}},
            {"spec": {"cmd": "/b", "timeout_secs": 300}},
        ]});
        let rederived = json!({"nodes": [
            {"spec": {"cmd": "/a", "timeout_secs": 7, "cwd": "/w"}},
            {"spec": {"cmd": "/b", "timeout_secs": 0}},
        ]});
        assert_eq!(
            plan_hash_ignoring_run_bound(&launch).unwrap(),
            plan_hash_ignoring_run_bound(&rederived).unwrap()
        );
        // The plan as admitted still differs, so the retained hash is unchanged.
        assert_ne!(launch, rederived);
        let other = json!({"nodes": [
            {"spec": {"cmd": "/a", "timeout_secs": 30, "cwd": "/elsewhere"}},
            {"spec": {"cmd": "/b", "timeout_secs": 300}},
        ]});
        assert_ne!(
            plan_hash_ignoring_run_bound(&launch).unwrap(),
            plan_hash_ignoring_run_bound(&other).unwrap()
        );
    }

    #[test]
    fn a_verifier_launched_under_a_deadline_cut_qualifies_against_its_deadline_free_rederivation() {
        // The launch: the plan's process timeout is cut to the caller's remaining
        // deadline by the real bound, then admitted, hashed and retained.
        let plan = portable_direct_plan(Path::new("/tmp/admitted-project"));
        let declared = first_subprocess_spec_mut(&mut plan.clone())
            .unwrap()
            .timeout_secs;
        let mut launched = prepared_plan(plan.clone());
        let now_ms = 1_000_000_i64;
        let cut = launched
            .bound_timeout_at_deadline(Some(now_ms + 5_000), now_ms)
            .unwrap();
        assert!(cut, "the deadline is nearer than the tool's own timeout");
        let retained = admitted_execution_plan_value(launched.execution_plan()).unwrap();
        let recorded_hash =
            lillux::sha256_hex(lillux::canonical_json(&retained).unwrap().as_bytes());
        // The qualification: the same plan re-derived with no deadline.
        let rederived = admitted_execution_plan_value(&plan).unwrap();
        assert_ne!(
            lillux::sha256_hex(lillux::canonical_json(&rederived).unwrap().as_bytes()),
            recorded_hash,
            "the clamp changes the plan hash ({declared} s declared, cut to 5 s)"
        );
        let current = plan_hash_ignoring_run_bound(&rederived).unwrap();
        assert!(retained_plan_matches_rederivation(&retained, &recorded_hash, &current).unwrap());
        // Another change to the plan is still refused.
        let mut changed = plan.clone();
        first_subprocess_spec_mut(&mut changed).unwrap().cwd = Some("/elsewhere".into());
        let other = plan_hash_ignoring_run_bound(&admitted_execution_plan_value(&changed).unwrap())
            .unwrap();
        assert!(!retained_plan_matches_rederivation(&retained, &recorded_hash, &other).unwrap());
        // A retained plan that is not the one the capsule recorded is refused as stale.
        let refusal =
            retained_plan_matches_rederivation(&rederived, &recorded_hash, &current).unwrap_err();
        let typed =
            ryeos_state::external_content::products::qualification::QualificationRefused::find(
                &refusal,
            )
            .expect("typed refusal");
        assert_eq!(
            typed.code(),
            ryeos_state::external_content::products::qualification::QualificationRefused::STALE_CODE
        );
    }

    #[test]
    fn a_verifier_with_a_pinned_realization_launched_under_a_deadline_cut_qualifies_against_its_rederivation()
     {
        use ryeos_state::objects::{
            AdmittedDirectCommandClosure, AdmittedExecutionClosure, ExternalContentKind,
            ExternalContentMode, ExternalContentMountRoot, ExternalContentRealization,
        };

        // Closure-construction fixture, not an opaque capsule or born-thread
        // launch. The real admission path records the pinned member coordinate.
        let root = tempfile::tempdir().unwrap();
        let (store, _engine) = realization_identity_fixture(root.path());
        let authority = store.pinned_state_authority().unwrap();
        let cas = authority.cas_store().unwrap();
        let isolation = ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring();

        let descriptor: ryeos_engine::protocols::ProtocolDescriptor = serde_yaml::from_str(
            "kind: protocol\nname: direct\ncategory: test\nabi_version: v1\nstdin: {shape: opaque}\nstdout: {shape: opaque_bytes, mode: terminal}\nenv_injections:\n  - {name: RYE_THREAD_ID, source: thread_id}\n  - {name: RYE_PROJECT_PATH, source: project_path}\ncapabilities: {allows_pushed_head: false, allows_target_site: false, allows_detached: false}\nlifecycle: {mode: managed}\ncallback_channel: none\n",
        )
        .unwrap();
        let body = serde_yaml::to_string(&descriptor).unwrap();
        let key = lillux::crypto::SigningKey::from_bytes(&[73; 32]);
        let signer_fingerprint = lillux::signature::compute_fingerprint(&key.verifying_key());
        let raw_content_digest = lillux::signature::content_hash(&body);
        let descriptor_path = root.path().join("protocol.yaml");
        std::fs::write(
            &descriptor_path,
            lillux::signature::sign_content_at(&body, &key, "#", None, "2026-09-23T00:00:00Z"),
        )
        .unwrap();
        let protocol = ryeos_engine::protocols::VerifiedProtocol {
            canonical_ref: "protocol:test/direct".into(),
            raw_content_digest,
            signer_fingerprint: signer_fingerprint.clone(),
            descriptor,
            trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
            bundle_root: root.path().join("bundle"),
            descriptor_path,
        };
        let trust = ryeos_engine::trust::TrustStore::from_signers(vec![
            ryeos_engine::trust::TrustedSigner {
                fingerprint: signer_fingerprint,
                verifying_key: key.verifying_key(),
                label: None,
            },
        ]);

        let realization = ExternalContentRealization {
            id: "verifier".to_owned(),
            kind: ExternalContentKind::Tree,
            mode: ExternalContentMode::Pinned,
            manifest_hash: "b".repeat(64),
            entry_count: 1,
            total_bytes: 1,
            mount_root: ExternalContentMountRoot::ExecutionRuntime,
            mount: "qualification/verifier".to_owned(),
        };
        let member = "bin/verifier";
        let execution_path = realization
            .mount_root
            .destination(
                Some(Path::new(ADMITTED_DIRECT_PROJECT_ROOT)),
                &realization.mount,
            )
            .unwrap()
            .join(member);
        let prepared_for = |realization: &ExternalContentRealization, member: &str| {
            let execution_path = realization
                .mount_root
                .destination(
                    Some(Path::new(ADMITTED_DIRECT_PROJECT_ROOT)),
                    &realization.mount,
                )
                .unwrap()
                .join(member);
            let mut plan = portable_direct_plan(Path::new("/tmp/admitted-project"));
            let spec = first_subprocess_spec_mut(&mut plan).unwrap();
            spec.cmd = execution_path.display().to_string();
            match spec.verified_command.as_mut().unwrap() {
                ryeos_engine::contracts::PlanVerifiedCommand::CapturedContent { code } => {
                    code.source_path = execution_path;
                }
                ryeos_engine::contracts::PlanVerifiedCommand::BundleExecutor { .. } => {
                    unreachable!("the portable direct-plan fixture uses captured content")
                }
            }
            PreparedItemPlan {
                timeout_secs: 300,
                plan,
                root_subject_source_identity:
                    ryeos_state::objects::DirectRootSourceIdentity::Project,
                admitted_command: None,
                realization_command: Some(PreparedRealizationCommand {
                    realization_id: realization.id.clone(),
                    manifest_hash: realization.manifest_hash.clone(),
                    mount_root: realization.mount_root,
                    mount: realization.mount.clone(),
                    relative_path: member.to_owned(),
                    executable_blob_hash: "a".repeat(64),
                }),
                resource_policy: PersistentSessionResourcePolicy::Ordinary,
                persistent_session_capsule_hash: None,
                captured_callback_class: false,
            }
        };
        let admit = |prepared: &mut PreparedItemPlan| {
            prepared
                .admit_execution_closure(&cas, &isolation, &protocol, &trust, None, None)
                .unwrap()
        };

        // Launch: the pinned member is admitted, then its timeout is cut at the
        // caller's nearer deadline. The retained plan is the admitted one.
        let mut launched = prepared_for(&realization, member);
        let now_ms = 1_000_000_i64;
        let cut = launched
            .bound_timeout_at_deadline(Some(now_ms + 5_000), now_ms)
            .unwrap();
        assert!(cut, "the deadline is nearer than the tool's own timeout");
        let launched_closure = admit(&mut launched);
        let AdmittedExecutionClosure::DirectItemExecutor {
            execution_plan: retained,
            command,
            ..
        } = &launched_closure
        else {
            unreachable!("a pinned realization member admits as a direct executor")
        };
        let expected_blob_hash = "a".repeat(64);
        let expected_manifest_hash = "b".repeat(64);
        let AdmittedDirectCommandClosure::RealizationMember {
            executable_blob_hash,
            realization_id,
            realization_manifest_hash,
            realization_mount_root,
            realization_mount,
            relative_path,
            execution_path: retained_path,
        } = command
        else {
            unreachable!("the admitted closure records a realization member")
        };
        assert_eq!(executable_blob_hash, &expected_blob_hash);
        assert_eq!(realization_id, "verifier");
        assert_eq!(realization_manifest_hash, &expected_manifest_hash);
        assert_eq!(
            *realization_mount_root,
            ExternalContentMountRoot::ExecutionRuntime
        );
        assert_eq!(realization_mount, "qualification/verifier");
        assert_eq!(relative_path, member);
        assert_eq!(retained_path, &execution_path);
        let recorded_hash =
            lillux::sha256_hex(lillux::canonical_json(retained).unwrap().as_bytes());

        // Qualification: re-derive the admitted closure with no deadline cut.
        let mut requalified = prepared_for(&realization, member);
        let requalified_closure = admit(&mut requalified);
        let AdmittedExecutionClosure::DirectItemExecutor {
            execution_plan: rederived,
            ..
        } = &requalified_closure
        else {
            unreachable!()
        };
        assert_ne!(
            lillux::sha256_hex(lillux::canonical_json(rederived).unwrap().as_bytes()),
            recorded_hash,
            "the deadline cut changes the retained plan hash"
        );
        let current = plan_hash_ignoring_run_bound(rederived).unwrap();
        assert!(retained_plan_matches_rederivation(retained, &recorded_hash, &current).unwrap());

        // A different pinned realization member must not qualify.
        let mut moved = realization.clone();
        moved.mount = "qualification/moved".to_owned();
        for (change, changed_realization, changed_member) in [
            ("mount", &moved, member),
            ("command", &realization, "bin/other"),
        ] {
            let mut changed = prepared_for(changed_realization, changed_member);
            let changed_closure = admit(&mut changed);
            let AdmittedExecutionClosure::DirectItemExecutor {
                execution_plan: changed_plan,
                ..
            } = &changed_closure
            else {
                unreachable!()
            };
            let other = plan_hash_ignoring_run_bound(changed_plan).unwrap();
            assert!(
                !retained_plan_matches_rederivation(retained, &recorded_hash, &other).unwrap(),
                "a changed realization {change} must not qualify"
            );
        }
    }

    #[test]
    fn private_input_spawn_defaults_only_absent_cwd() {
        let input_root = Path::new("/private/input-current");
        let mut plan = portable_direct_plan(Path::new("/admitted/base"));
        first_subprocess_spec_mut(&mut plan).unwrap().cwd = None;
        let mut expected = serde_json::to_value(&plan).unwrap();
        expected["nodes"][0]["spec"]["cwd"] = json!(input_root);
        let mut prepared = prepared_plan(plan);
        prepared
            .bind_default_input_cwd_for_spawn(input_root)
            .unwrap();
        assert_eq!(
            serde_json::to_value(prepared.execution_plan()).unwrap(),
            expected
        );
        assert_eq!(
            prepared.timeout_secs, 300,
            "default cwd cannot change timeout"
        );
    }

    #[test]
    fn private_input_spawn_preserves_explicit_cwd_and_all_other_plan_fields() {
        for cwd in [
            Path::new("/explicit/workdir"),
            Path::new("relative-authored"),
        ] {
            let mut plan = portable_direct_plan(Path::new("/admitted/base"));
            first_subprocess_spec_mut(&mut plan).unwrap().cwd = Some(cwd.to_path_buf());
            let retained = serde_json::to_value(&plan).unwrap();
            let mut prepared = prepared_plan(plan);
            prepared
                .bind_default_input_cwd_for_spawn(Path::new("/private/input-current"))
                .unwrap();
            assert_eq!(
                serde_json::to_value(prepared.execution_plan()).unwrap(),
                retained
            );
        }
    }

    #[test]
    fn private_input_spawn_keeps_retained_plan_portable_across_recovery_roots() {
        let mut retained = portable_direct_plan(Path::new("/admitted/base"));
        first_subprocess_spec_mut(&mut retained).unwrap().cwd = None;
        let retained_value = serde_json::to_value(&retained).unwrap();
        let mut first = prepared_plan(retained.clone());
        first
            .bind_default_input_cwd_for_spawn(Path::new("/private/first-generation"))
            .unwrap();
        let mut recovered = prepared_plan(retained.clone());
        recovered
            .bind_default_input_cwd_for_spawn(Path::new("/private/recovered-generation"))
            .unwrap();
        let first_value = serde_json::to_value(first.execution_plan()).unwrap();
        let recovered_value = serde_json::to_value(recovered.execution_plan()).unwrap();
        assert_eq!(
            first_value["nodes"][0]["spec"]["cwd"],
            "/private/first-generation"
        );
        assert_eq!(
            recovered_value["nodes"][0]["spec"]["cwd"],
            "/private/recovered-generation"
        );
        assert_ne!(first_value, recovered_value);
        assert_eq!(serde_json::to_value(&retained).unwrap(), retained_value);
        assert!(retained_value["nodes"][0]["spec"]["cwd"].is_null());
    }

    #[test]
    fn private_input_spawn_rejects_invalid_root_without_mutation() {
        for invalid in [
            "",
            ".",
            "relative",
            "/",
            "/private/../input",
            "/private//input",
            "/private/./input",
            "/private/input/",
            "/private/input\0bad",
        ] {
            let mut plan = portable_direct_plan(Path::new("/admitted/base"));
            first_subprocess_spec_mut(&mut plan).unwrap().cwd = None;
            let retained = serde_json::to_value(&plan).unwrap();
            let mut prepared = prepared_plan(plan);
            assert!(
                prepared
                    .bind_default_input_cwd_for_spawn(Path::new(invalid))
                    .is_err(),
                "{invalid:?}"
            );
            assert_eq!(
                serde_json::to_value(prepared.execution_plan()).unwrap(),
                retained
            );
        }
        let mut no_subprocess = portable_direct_plan(Path::new("/admitted/base"));
        no_subprocess.nodes.remove(0);
        assert!(
            bind_default_input_cwd_for_spawn(&mut no_subprocess, Path::new("/private/input"))
                .is_err()
        );
    }

    #[test]
    fn admitted_direct_plan_relocates_only_typed_project_paths() {
        let admitted = Path::new("/tmp/admitted-project");
        let effective = Path::new("/tmp/materialized-project");
        let mut plan = portable_direct_plan(admitted);

        relocate_admitted_direct_plan(&mut plan, Some(admitted), Some(effective)).unwrap();

        let ryeos_engine::contracts::PlanNode::DispatchSubprocess {
            spec, tool_path, ..
        } = &plan.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        assert_eq!(spec.cwd.as_deref(), Some(effective));
        // Path equality ignores a trailing separator; the retained guest
        // coordinate and its digest must preserve canonical bytes as well.
        assert_eq!(
            spec.cwd.as_ref().unwrap().as_os_str(),
            effective.as_os_str()
        );
        assert_eq!(
            spec.args[0].literal_value(),
            Some(effective.join("tool.py").display().to_string().as_str())
        );
        assert_eq!(
            spec.env["RYEOS_PROJECT_FILE"],
            effective.join("data.json").display().to_string()
        );
        assert_eq!(
            tool_path.as_deref(),
            Some(effective.join(".ryeos/tools/test/run.yaml").as_path())
        );
        let Some(ryeos_engine::contracts::PlanStdin::RuntimeParameters { project_path, .. }) =
            &spec.stdin
        else {
            panic!("fixture must carry runtime parameters");
        };
        assert_eq!(project_path.as_deref(), Some(effective));
    }

    #[test]
    fn private_inputs_refuse_a_project_local_interpreter() {
        let project_root = Path::new("/tmp/live-project");
        let mut plan = portable_direct_plan(project_root);
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } = &mut plan.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        spec.cmd = project_root
            .join(".venv/bin/python")
            .to_string_lossy()
            .into_owned();
        spec.verified_command = None;
        spec.env.insert("RYE_PYTHON".into(), spec.cmd.clone());
        spec.env_sources.insert(
            "RYE_PYTHON".into(),
            ryeos_engine::contracts::RuntimeEnvSource::RuntimeInterpreter,
        );

        let error = prepared_plan(plan)
            .ensure_no_project_local_interpreter(project_root)
            .expect_err("ambient project interpreter must not enter a private input root");
        assert!(
            matches!(
                error.downcast_ref::<ryeos_engine::error::EngineError>(),
                Some(ryeos_engine::error::EngineError::InterpreterNotAdmitted {
                    rule: ryeos_engine::error::InterpreterRule::ProjectInterpreterForPrivateInput,
                    ..
                })
            ),
            "{error:#}"
        );
        assert!(
            error
                .to_string()
                .contains("never runs an interpreter from the live project")
        );
    }

    #[test]
    fn direct_admission_identity_is_stable_across_concrete_project_roots() {
        let first_root = Path::new("/var/lib/ryeos/executions/thread-a/project");
        let second_root = Path::new("/var/lib/ryeos/executions/thread-b/project");
        let mut first = prepared_plan(portable_direct_plan(first_root));
        let mut second = prepared_plan(portable_direct_plan(second_root));

        assert_eq!(
            first.bind_logical_project_root(Some(first_root)).unwrap(),
            Some(PathBuf::from(ADMITTED_DIRECT_PROJECT_ROOT))
        );
        assert_eq!(
            second.bind_logical_project_root(Some(second_root)).unwrap(),
            Some(PathBuf::from(ADMITTED_DIRECT_PROJECT_ROOT))
        );

        let first =
            lillux::canonical_json(&admitted_execution_plan_value(first.execution_plan()).unwrap())
                .unwrap();
        let second = lillux::canonical_json(
            &admitted_execution_plan_value(second.execution_plan()).unwrap(),
        )
        .unwrap();
        assert_eq!(first, second);
        assert!(first.contains(ADMITTED_DIRECT_PROJECT_ROOT));
        assert!(!first.contains(first_root.to_str().unwrap()));
        assert!(!first.contains(second_root.to_str().unwrap()));
    }

    #[test]
    fn persistent_session_plan_identity_is_stable_across_runtime_roots() {
        let admitted = Path::new("/ryeos/persistent-session-workspace");
        let plan = portable_direct_plan(admitted);
        let admitted_bytes = lillux::canonical_json(&serde_json::to_value(&plan).unwrap()).unwrap();
        let admitted_hash = lillux::sha256_hex(admitted_bytes.as_bytes());

        let mut first = plan.clone();
        let mut second = plan;
        relocate_admitted_direct_plan(
            &mut first,
            Some(admitted),
            Some(Path::new("/var/lib/ryeos-a/session")),
        )
        .unwrap();
        relocate_admitted_direct_plan(
            &mut second,
            Some(admitted),
            Some(Path::new("/srv/ryeos-b/session")),
        )
        .unwrap();

        let cwd = |plan: &ExecutionPlan| match &plan.nodes[0] {
            ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } => {
                spec.cwd.clone().unwrap()
            }
            _ => panic!("fixture must dispatch"),
        };
        assert_eq!(cwd(&first), PathBuf::from("/var/lib/ryeos-a/session"));
        assert_eq!(cwd(&second), PathBuf::from("/srv/ryeos-b/session"));
        assert_ne!(cwd(&first), cwd(&second));

        // Runtime relocation is applied to mutable spawn copies. The retained
        // plan/capsule identity remains the single logical-root hash.
        assert_eq!(
            lillux::sha256_hex(
                lillux::canonical_json(
                    &serde_json::to_value(portable_direct_plan(admitted)).unwrap()
                )
                .unwrap()
                .as_bytes()
            ),
            admitted_hash
        );
    }

    #[test]
    fn audit_tool_path_does_not_fragment_admitted_plan_identity() {
        let admitted = Path::new("/ryeos/persistent-session-workspace");
        let mut first = portable_direct_plan(admitted);
        let mut second = first.clone();
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess {
            tool_path: first_path,
            ..
        } = &mut first.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess {
            tool_path: second_path,
            ..
        } = &mut second.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        *first_path = Some(PathBuf::from("/opt/first/.ryeos/workers/example.yaml"));
        *second_path = Some(PathBuf::from("/srv/second/.ryeos/workers/example.yaml"));

        for (plan, root) in [(&mut first, "/opt/first"), (&mut second, "/srv/second")] {
            let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } =
                &mut plan.nodes[0]
            else {
                panic!("fixture must dispatch");
            };
            let command = PathBuf::from(root).join("bin/ryeos-core-tools");
            spec.cmd = command.display().to_string();
            match spec.verified_command.as_mut().unwrap() {
                ryeos_engine::contracts::PlanVerifiedCommand::BundleExecutor { code, .. }
                | ryeos_engine::contracts::PlanVerifiedCommand::CapturedContent { code } => {
                    code.source_path = command;
                }
            }
        }

        let first =
            lillux::canonical_json(&admitted_execution_plan_value(&first).unwrap()).unwrap();
        let second =
            lillux::canonical_json(&admitted_execution_plan_value(&second).unwrap()).unwrap();
        assert_eq!(first, second);
        assert!(!first.contains("/opt/first"));
        assert!(!first.contains("/srv/second"));
    }

    #[test]
    fn admitted_direct_plan_rejects_embedded_untyped_project_paths() {
        let admitted = Path::new("/tmp/admitted-project");
        let mut plan = portable_direct_plan(admitted);
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } = &mut plan.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        spec.args[0] = format!("--script={}/tool.py", admitted.display()).into();

        let error = validate_direct_plan_portability(&plan, Some(admitted)).unwrap_err();
        assert!(
            error.to_string().contains("untyped string"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn admitted_direct_plan_rejects_project_root_outside_runtime_binding() {
        let admitted = Path::new("/tmp/admitted-project");
        let mut plan = portable_direct_plan(admitted);
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } = &mut plan.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        let Some(ryeos_engine::contracts::PlanStdin::RuntimeParameters { parameters, .. }) =
            &mut spec.stdin
        else {
            panic!("fixture must carry runtime parameters");
        };
        parameters["payload"] =
            serde_json::Value::String(format!("read {}/data.json", admitted.display()));

        let error = validate_direct_plan_portability(&plan, Some(admitted)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("outside the project_path binding"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn admitted_direct_plan_rejects_project_root_in_opaque_stdin() {
        let admitted = Path::new("/tmp/admitted-project");
        let mut plan = portable_direct_plan(admitted);
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } = &mut plan.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        spec.stdin = Some(ryeos_engine::contracts::PlanStdin::Opaque {
            data: format!("read {}/data.json", admitted.display()),
        });

        let error = validate_direct_plan_portability(&plan, Some(admitted)).unwrap_err();
        assert!(
            error.to_string().contains("opaque stdin"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn admitted_direct_plan_rejects_parent_components_after_project_prefix() {
        let admitted = Path::new("/tmp/admitted-project");
        let effective = Path::new("/tmp/materialized-project");
        let mut plan = portable_direct_plan(admitted);
        let ryeos_engine::contracts::PlanNode::DispatchSubprocess {
            spec, tool_path, ..
        } = &mut plan.nodes[0]
        else {
            panic!("fixture must dispatch");
        };
        spec.args[0] = format!("{}/../outside", admitted.display()).into();
        *tool_path = Some(admitted.join("../outside.yaml"));

        let error =
            relocate_admitted_direct_plan(&mut plan, Some(admitted), Some(effective)).unwrap_err();
        assert!(
            error.to_string().contains("escapes its project root"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn admitted_direct_plan_rejects_filesystem_root_relocation() {
        let mut plan = portable_direct_plan(Path::new("/"));
        let error = relocate_admitted_direct_plan(
            &mut plan,
            Some(Path::new("/")),
            Some(Path::new("/tmp/materialized-project")),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("absolute and normalized"),
            "unexpected error: {error:#}"
        );
    }
}

#[cfg(test)]
mod captured_verifier_admission_tests {
    use super::admit_captured_compatible_callback as admit;
    use ryeos_engine::protocols::ProtocolDescriptor;

    fn protocol(name: &str) -> ProtocolDescriptor {
        let path = ryeos_engine::test_support::workspace_root()
            .join("bundles/core/.ryeos/protocols/ryeos/core")
            .join(name);
        serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn the_shipped_contained_verifier_protocol_is_admitted_to_captured_execution() {
        let tool: serde_json::Value = serde_yaml::from_str(
            &std::fs::read_to_string(ryeos_engine::test_support::workspace_root().join(
                "bundles/codex/.ryeos/tools/codex/qualification/consumer-runtime-verifier.yaml",
            ))
            .unwrap(),
        )
        .unwrap();
        assert!(tool.get("filesystem_authority").is_none());
        assert!(tool.get("execution_protocol").is_none());
        assert_eq!(
            tool["execution_protocols"],
            serde_json::json!([
                "protocol:ryeos/core/qualification_consumer_callback_contained",
                "protocol:ryeos/core/qualification_consumer_callback_trusted",
            ])
        );
        let contained = protocol("qualification_consumer_callback_contained.yaml");
        assert_eq!(
            contained
                .holding
                .as_ref()
                .map(|holding| holding.filesystem_authority),
            Some(ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::CapturedExecution)
        );
        admit(&contained).unwrap();
        // The trusted holding runs the verifier under node policy, so it declares no captured-compatible class.
        assert!(admit(&protocol("qualification_consumer_callback_trusted.yaml")).is_err());
        // A callback protocol that declares no captured-compatible class stays refused.
        assert!(admit(&protocol("qualification_scoped_callback.yaml")).is_err());
        assert!(admit(&protocol("tool_callback.yaml")).is_err());
    }
}

#[cfg(test)]
mod plan_outline_tests {
    use super::redacted_plan_outline;
    use serde_json::json;

    #[test]
    fn an_outline_names_every_path_and_shows_no_value() {
        let plan = json!({"nodes":[{"spec":{"cmd":"/secret/path/bin","env":{"TOKEN":"hunter2"},"args":["a","b"]}}]});
        let outline = redacted_plan_outline(&plan);
        assert!(outline.contains("/nodes/0/spec/env/TOKEN="));
        assert!(outline.contains("/nodes/0/spec/args/1="));
        assert!(!outline.contains("hunter2"));
        assert!(!outline.contains("/secret/path"));
    }

    #[test]
    fn a_leaf_digest_is_keyed_so_it_cannot_be_matched_offline() {
        let outline = redacted_plan_outline(&json!({"env": {"TOKEN": "hunter2"}}));
        let unkeyed = lillux::sha256_hex(json!("hunter2").to_string().as_bytes());
        assert!(!outline.contains(&unkeyed[..12]));
        // The same plan outlines identically within the process.
        assert_eq!(
            outline,
            redacted_plan_outline(&json!({"env": {"TOKEN": "hunter2"}}))
        );
    }

    #[test]
    fn two_outlines_differ_exactly_where_two_plans_differ() {
        let first = json!({"cmd":"/a","cwd":"/work","env":{"X":"1"}});
        let second = json!({"cmd":"/a","cwd":"/other","env":{"X":"1"}});
        let (first, second) = (
            redacted_plan_outline(&first),
            redacted_plan_outline(&second),
        );
        let differing: Vec<_> = first
            .lines()
            .filter(|line| !second.lines().any(|other| other == *line))
            .collect();
        assert_eq!(differing.len(), 1);
        assert!(differing[0].starts_with("/cwd="));
    }
}
