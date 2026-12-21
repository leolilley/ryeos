//! Redemption of one admitted adjacent-source closure for execution.
//!
//! This module never consults live item roots. It verifies the retained
//! binding and manifest, materializes only their CAS blobs, and binds the
//! result at the execution coordinate selected by the consuming launch contract.
//! Authored source location is identity, not authority to modify the project.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use anyhow::Context as _;

pub(crate) struct BoundSourceClosure {
    mounts: Vec<ryeos_engine::isolation::IsolationReadOnlyMountAuthority>,
    /// Project-relative destination of the isolation mount when the closure
    /// is placed in the project namespace; absent for every other delivery.
    project_mount: Option<String>,
    sealed_identity_env: String,
    execution_entry_path: PathBuf,
    execution_root: PathBuf,
    members: std::collections::BTreeSet<String>,
    source_directory: lillux::PinnedDirectory,
    custody_cache_root: lillux::PinnedDirectory,
    private_workspace_identity: Option<lillux::secure_fs::PinnedDirectoryIdentity>,
    records: ryeos_state::source_verification::VerifiedAdmittedSourceRecords,
    _leases: Vec<std::fs::File>,
}

/// Descriptor-bound delivery of the existing B-owned source closure. The
/// source materialization lease must outlive execution or an acknowledged exact
/// private copy into the guest. Merely adopting its directory descriptor does
/// not stop cache retirement from unlinking children. This does not create a
/// new source product or execution grant.
pub(crate) struct ExternalSourceDelivery {
    pub records: ryeos_state::source_verification::VerifiedAdmittedSourceRecords,
    pub input: ryeos_external_execution_contract::GuestMountInput,
    pub directory: lillux::InheritedDescriptorAuthority,
    pub content_records: [lillux::InheritedDescriptorAuthority; 2],
    pub lifeline: BoundSourceClosure,
}

pub(crate) fn bind_external_source(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
) -> anyhow::Result<Option<ExternalSourceDelivery>> {
    capsule.validate()?;
    let expected = ryeos_state::objects::AdmittedLaunchCapsule::source_projection_in_program(
        &capsule.exact_program,
    )?;
    let actual = resolution
        .composed
        .derived
        .get(ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY)
        .map(ryeos_state::objects::EffectiveSourceClosureProjection::from_value)
        .transpose()?;
    anyhow::ensure!(
        actual == expected,
        "external source resolution differs from the retained launch capsule"
    );
    bind_external_source_bytes(state, resolution, expected.as_ref())
}

/// Shared CAS redemption and descriptor construction after the caller's
/// independent capsule provenance check.
fn bind_external_source_bytes(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    expected: Option<&ryeos_state::objects::EffectiveSourceClosureProjection>,
) -> anyhow::Result<Option<ExternalSourceDelivery>> {
    use ryeos_external_execution_contract::{
        GuestMountAccess, GuestMountContentAuthority, GuestMountInput, GuestMountKind,
        GuestMountRole,
    };
    validate_external_mount_separation(state, resolution, SourceMountPlacement::ExecutionRuntime)?;
    let Some(bound) = bind_source(
        state,
        resolution,
        Path::new("/workspace"),
        SourceMountPlacement::ExecutionRuntime,
        None,
    )?
    else {
        anyhow::ensure!(expected.is_none(), "retained external source was not bound");
        return Ok(None);
    };
    let records = bound.records.clone();
    records.validate_projection(
        expected.ok_or_else(|| anyhow::anyhow!("external source lacks admitted authority"))?,
    )?;
    let binding_bytes = lillux::canonical_json(&records.binding().to_value()?)?;
    let manifest_bytes = lillux::canonical_json(&records.manifest().to_value()?)?;
    let binding = lillux::sealed_memfd(c"external-source-binding", binding_bytes.as_bytes())
        .map_err(anyhow::Error::msg)?;
    let manifest = lillux::sealed_memfd(c"external-source-manifest", manifest_bytes.as_bytes())
        .map_err(anyhow::Error::msg)?;
    let directory = bound.source_directory.inherited_descriptor_authority()?;
    let input = GuestMountInput {
        role: GuestMountRole::Source,
        authority_id: records.binding_hash().to_owned(),
        descriptor: directory
            .inherited_descriptor()
            .map_err(anyhow::Error::msg)?,
        destination: records
            .runtime_destination()
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("external source destination is not UTF-8"))?
            .to_owned(),
        kind: GuestMountKind::Directory,
        access: GuestMountAccess::ReadOnly,
        normalized_mode: None,
        bytes: records.manifest().totals.total_bytes,
        content_authority: GuestMountContentAuthority::SourceClosure {
            binding_hash: records.binding_hash().to_owned(),
            binding_descriptor: binding.inherited_descriptor().map_err(anyhow::Error::msg)?,
            binding_bytes: binding_bytes.len() as u64,
            manifest_hash: records.content_manifest_hash().to_owned(),
            manifest_descriptor: manifest
                .inherited_descriptor()
                .map_err(anyhow::Error::msg)?,
            manifest_bytes: manifest_bytes.len() as u64,
        },
    };
    Ok(Some(ExternalSourceDelivery {
        records,
        input,
        directory,
        content_records: [binding, manifest],
        lifeline: bound,
    }))
}

impl BoundSourceClosure {
    /// Mark the project-namespace source mount as a declared overlay
    /// placeholder when the executor's single derivation produced it. An
    /// empty derivation (no project mount, no copy-on-write base, or a
    /// destination already present in the base) declares nothing. A derived
    /// path that is not this binding's own mount is refused before anything
    /// is sent.
    fn declare_mount_placeholders(&mut self, derived: &[String]) -> anyhow::Result<()> {
        if derived.is_empty() {
            return Ok(());
        }
        let Some(relative) = self.project_mount.clone() else {
            anyhow::bail!("a mount placeholder was derived for a source bound outside the project");
        };
        super::require_derived_mount_placeholders(std::slice::from_ref(&relative), derived, None)?;
        anyhow::ensure!(
            derived.len() == 1,
            "one source binding derives at most one mount placeholder"
        );
        let [mount] = self.mounts.as_mut_slice() else {
            anyhow::bail!("project source closure must bind exactly one isolation mount");
        };
        *mount = mount.clone().declare_overlay_placeholder(relative)?;
        Ok(())
    }

    fn member_path(&self, relative: &str) -> anyhow::Result<String> {
        ryeos_engine::runtime::validate_source_member_path(relative)?;
        anyhow::ensure!(
            self.members.contains(relative),
            "source member is absent from the admitted file manifest: {relative}"
        );
        anyhow::ensure!(
            self.source_directory
                .open_pinned_regular_descendant(Path::new(relative), false)?
                .is_some(),
            "admitted source member is not a retained regular file: {relative}"
        );
        self.execution_root
            .join(relative)
            .to_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow::anyhow!("source member execution coordinate is not UTF-8"))
    }
    pub(crate) fn mounts(&self) -> &[ryeos_engine::isolation::IsolationReadOnlyMountAuthority] {
        &self.mounts
    }

    pub(crate) fn sealed_identity_env(&self) -> &str {
        &self.sealed_identity_env
    }

    /// Workload-namespace coordinate, not a daemon-readable pathname. The
    /// mount need not exist in the daemon's namespace before process launch.
    pub(crate) fn execution_entry_path(&self) -> &Path {
        &self.execution_entry_path
    }

    /// Identity of the actual private copy destination; not a cleanup grant.
    pub(crate) fn private_workspace_identity(
        &self,
    ) -> Option<&lillux::secure_fs::PinnedDirectoryIdentity> {
        self.private_workspace_identity.as_ref()
    }

    pub(crate) fn custody_records(
        &self,
    ) -> (
        &ryeos_state::source_verification::VerifiedAdmittedSourceRecords,
        &lillux::PinnedDirectory,
    ) {
        (&self.records, &self.custody_cache_root)
    }

    /// Exact verified materialization retained by this binding and its lease.
    /// Daemon-side reads use this authority, never the workload coordinate.
    pub(crate) fn source_directory(&self) -> &lillux::PinnedDirectory {
        &self.source_directory
    }
}

pub(crate) fn bind_prepared_source_members(
    plan: &mut ryeos_app::thread_lifecycle::PreparedItemPlan,
    source: Option<&BoundSourceClosure>,
) -> anyhow::Result<()> {
    plan.bind_source_members(|relative| {
        source
            .ok_or_else(|| {
                anyhow::anyhow!("source member argument has no admitted source closure")
            })?
            .member_path(relative)
    })
}

pub(crate) fn direct_source_placement(
    plan: &ryeos_app::thread_lifecycle::PreparedItemPlan,
    enforced: bool,
) -> SourceMountPlacement {
    source_member_placement(plan.consumes_source_members(), enforced)
}

fn source_member_placement(consumes_members: bool, enforced: bool) -> SourceMountPlacement {
    if enforced && consumes_members {
        SourceMountPlacement::ExecutionRuntime
    } else {
        SourceMountPlacement::Project
    }
}

/// Fold-back must exclude only content actually shadowing the project. Replay
/// uses the symbolic admitted plan, never the already-lowered spawn arguments.
pub(crate) fn capsule_source_placement(
    closure: &ryeos_state::objects::AdmittedExecutionClosure,
    enforced: bool,
) -> anyhow::Result<SourceMountPlacement> {
    let ryeos_state::objects::AdmittedExecutionClosure::DirectItemExecutor {
        execution_plan, ..
    } = closure
    else {
        return Ok(SourceMountPlacement::Project);
    };
    let plan: ryeos_engine::contracts::ExecutionPlan =
        serde_json::from_value(execution_plan.clone())?;
    let consumes_members = plan.nodes.iter().any(|node| match node {
        ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. } => {
            spec.args.iter().any(|arg| {
                matches!(
                    arg,
                    ryeos_engine::contracts::PlanArgument::AdmittedSourceMember { .. }
                )
            })
        }
        _ => false,
    });
    // A host-direct plan ran under its per-launch disabled-shape view.
    Ok(source_member_placement(
        consumes_members,
        enforced && !plan.execution_posture.is_host_direct(),
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceMountPlacement {
    /// Direct source loaders retain their admitted logical project namespace.
    Project,
    /// Typed-entry consumers need code, not a shadow in the user's project.
    ExecutionRuntime,
}

impl SourceMountPlacement {
    fn destination(self, workspace: &Path, relative: &str) -> anyhow::Result<PathBuf> {
        ryeos_state::objects::validate_canonical_project_relative_path(relative)?;
        Ok(self.mount_root().root(Some(workspace))?.join(relative))
    }

    fn mount_root(self) -> ryeos_state::objects::ExternalContentMountRoot {
        match self {
            Self::Project => ryeos_state::objects::ExternalContentMountRoot::Project,
            Self::ExecutionRuntime => {
                ryeos_state::objects::ExternalContentMountRoot::ExecutionRuntime
            }
        }
    }

    fn relative_mount(
        self,
        binding: &ryeos_state::objects::EffectiveSourceBinding,
    ) -> anyhow::Result<String> {
        match self {
            Self::Project => logical_mount(binding),
            // This is a namespace partition within the existing execution
            // runtime, not another content authority or a configurable host
            // path. The complete binding, not a workload name, owns the leaf.
            Self::ExecutionRuntime => Ok(format!("source-closures/{}", binding.digest()?)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BindingMode {
    IsolationMount(SourceMountPlacement),
    PrivateWorkspace,
}

pub(crate) fn admitted_source_mount(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> anyhow::Result<Option<String>> {
    let authority = super::pinned_state_authority(state)?;
    let cas = authority.cas_store()?;
    let Some((binding, _manifest, _projection)) = retained_source_records(&cas, resolution)? else {
        return Ok(None);
    };
    let mount = logical_mount(&binding)?;
    super::external_content::require_mount_within_quarantine_cap(&mount)?;
    Ok(Some(mount))
}

/// Compare destinations within the selected mount root. Runtime source does
/// not shadow project code, even if their authored relative names coincide.
pub(crate) fn validate_external_mount_separation(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    placement: SourceMountPlacement,
) -> anyhow::Result<()> {
    let authority = super::pinned_state_authority(state)?;
    let cas = authority.cas_store()?;
    let Some((binding, _, _)) = retained_source_records(&cas, resolution)? else {
        return Ok(());
    };
    let source = placement.relative_mount(&binding)?;
    let source = Path::new(&source);
    let Some(value) = resolution
        .composed
        .derived
        .get(ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY)
    else {
        return Ok(());
    };
    let realized =
        ryeos_engine::external_realization::RealizedExternalContentSet::from_value(value)?;
    for entry in realized
        .iter()
        .filter(|entry| entry.mount_root == placement.mount_root())
    {
        super::external_content::require_mount_within_quarantine_cap(&entry.mount)?;
        let external = Path::new(&entry.mount);
        if mount_destinations_overlap(source, external) {
            anyhow::bail!("admitted source and external realization destinations overlap");
        }
    }
    Ok(())
}

/// The Q root carries these two accepted projections separately. Check their
/// exact runtime destinations without constructing a live ResolutionOutput.
pub(crate) fn validate_retained_qualification_mount_separation(
    state: &ryeos_app::state::AppState,
    source: &ryeos_state::objects::EffectiveSourceClosureProjection,
    realizations: &ryeos_state::objects::ExternalContentRealizationSet,
) -> anyhow::Result<()> {
    realizations.validate()?;
    let authority = super::pinned_state_authority(state)?;
    let cas = authority.cas_store()?;
    let (binding, _) = retained_source_records_for_projection(&cas, source)?;
    let source = SourceMountPlacement::Project.relative_mount(&binding)?;
    let source = Path::new(&source);
    for realization in realizations.iter() {
        if mount_destinations_overlap(source, Path::new(&realization.mount)) {
            anyhow::bail!("qualification Worker source and realization destinations overlap");
        }
    }
    // Private descriptor delivery collapses both logical roots into one
    // physical directory. Cross-root aliases must refuse before copying.
    let entries: Vec<_> = realizations.iter().collect();
    for (index, left) in entries.iter().enumerate() {
        for right in &entries[index + 1..] {
            if mount_destinations_overlap(Path::new(&left.mount), Path::new(&right.mount)) {
                anyhow::bail!("qualification private realization destinations overlap");
            }
        }
    }
    Ok(())
}

fn mount_destinations_overlap(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

/// `base_snapshot` is the pinned generation a copy-on-write project lower was
/// materialized from, when the launch runs in one; it decides whether the
/// project-placed mount is a declared placeholder.
pub(crate) fn bind_source(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    workspace: &Path,
    placement: SourceMountPlacement,
    base_snapshot: Option<&str>,
) -> anyhow::Result<Option<BoundSourceClosure>> {
    let Some(mut bound) = bind_source_with(
        state,
        resolution,
        workspace,
        BindingMode::IsolationMount(placement),
        None,
    )?
    else {
        return Ok(None);
    };
    let derived = super::declared_mount_placeholders(state, resolution, placement, base_snapshot)?;
    bound.declare_mount_placeholders(&derived)?;
    Ok(Some(bound))
}

/// Redeem the source projection held by an authenticated qualification root.
/// The caller owns its accepted-root/profile join; this function only verifies
/// the exact retained CAS binding and materializes its immutable source bytes.
pub(crate) fn bind_retained_qualification_source(
    state: &ryeos_app::state::AppState,
    projection: &ryeos_state::objects::EffectiveSourceClosureProjection,
    workspace: &Path,
    budget: &super::external_content::PrivateMaterializationBudget,
) -> anyhow::Result<BoundSourceClosure> {
    bind_source_projection_with(
        state,
        projection,
        workspace,
        BindingMode::PrivateWorkspace,
        Some(budget),
    )
}

/// Redeem the same retained Q source as a read-only execution-runtime mount
/// for an enforced local Worker, outside its writable workspace.
pub(crate) fn bind_retained_qualification_source_isolated(
    state: &ryeos_app::state::AppState,
    projection: &ryeos_state::objects::EffectiveSourceClosureProjection,
    workspace: &Path,
) -> anyhow::Result<BoundSourceClosure> {
    bind_source_projection_with(
        state,
        projection,
        workspace,
        BindingMode::IsolationMount(SourceMountPlacement::ExecutionRuntime),
        None,
    )
}

pub(crate) fn bind_source_in_private_workspace_with_budget(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    workspace: &Path,
    budget: &super::external_content::PrivateMaterializationBudget,
) -> anyhow::Result<Option<BoundSourceClosure>> {
    bind_source_with(
        state,
        resolution,
        workspace,
        BindingMode::PrivateWorkspace,
        Some(budget),
    )
}

fn bind_source_with(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    workspace: &Path,
    mode: BindingMode,
    budget: Option<&super::external_content::PrivateMaterializationBudget>,
) -> anyhow::Result<Option<BoundSourceClosure>> {
    let Some(value) = resolution
        .composed
        .derived
        .get(ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY)
    else {
        return Ok(None);
    };
    let projection = ryeos_state::objects::EffectiveSourceClosureProjection::from_value(value)?;
    bind_source_projection_with(state, &projection, workspace, mode, budget).map(Some)
}

fn bind_source_projection_with(
    state: &ryeos_app::state::AppState,
    projection: &ryeos_state::objects::EffectiveSourceClosureProjection,
    workspace: &Path,
    mode: BindingMode,
    budget: Option<&super::external_content::PrivateMaterializationBudget>,
) -> anyhow::Result<BoundSourceClosure> {
    let authority = super::pinned_state_authority(state)?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    let (binding, manifest) = retained_source_records_for_projection(&cas, projection)?;
    let records =
        ryeos_state::source_verification::VerifiedAdmittedSourceRecords::from_canonical_bytes(
            &projection.binding_hash,
            &projection.content_manifest_hash,
            lillux::canonical_json(&binding.to_value()?)?.as_bytes(),
            lillux::canonical_json(&manifest.to_value()?)?.as_bytes(),
        )?;
    let placement = match mode {
        BindingMode::IsolationMount(placement) => placement,
        BindingMode::PrivateWorkspace => SourceMountPlacement::Project,
    };
    let mount = placement.relative_mount(&binding)?;
    let entry = logical_entry(&binding)?;
    let identity = serde_json::json!({
        "schema": projection.schema,
        "binding_hash": projection.binding_hash,
        "content_manifest_hash": projection.content_manifest_hash,
        "owner_key": projection.owner_key,
    });
    let sealed_identity_env = lillux::canonical_json(&identity)?;
    if sealed_identity_env.len() > 2048 {
        anyhow::bail!("admitted source identity exceeds its protected environment bound");
    }
    let files = manifest
        .entries
        .iter()
        .map(|entry| {
            let mode = match entry.mode {
                ryeos_state::objects::SourceFileMode::ReadOnly => 0o644,
                ryeos_state::objects::SourceFileMode::Executable => 0o755,
            };
            (
                entry.path.clone(),
                ryeos_state::objects::ProjectFile {
                    blob_hash: entry.blob_hash.clone(),
                    size: entry.size,
                    normalized_mode: mode,
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    let cache = super::cache::MaterializationCache::source_closures(
        state
            .config
            .runtime_state_dir()
            .join("cache/source-closures"),
    );
    let generation = &projection.content_manifest_hash;
    let build = cache.generation_build_lock(generation)?;
    let custody_cache_root = cache.pinned_root()?;
    if cache
        .verify_completion_marker_for_files(&files, generation)
        .is_err()
    {
        // CAS authority and the exact construction token precede the lease;
        // retain current durable pins THROUGH actual descriptor-relative unlink.
        cache.discard_generation_with(generation, &build, |retirement| {
            retire_source_generation(&state.state_store, retirement)
        })?;
        let cache_root = cache.pinned_root()?;
        let staging_name = OsString::from(format!(
            "{generation}.staging.{}.{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let staging = cache_root.create_child(&staging_name, 0o700)?;
        let construction = (|| {
            for (relative, file) in &files {
                let content = cache.ensure_content_file(&cas, file)?;
                let (parent, name) = super::pinned_output_parent(&staging, relative)?;
                content.link_to(&parent, &name)?;
            }
            cache.publish_tree(&cache_root, &staging_name, &staging, generation)
        })();
        if construction.is_err() && staging.ensure_path_binding().is_ok() {
            let _ = staging.remove_contents_recursive().and_then(|()| {
                cache_root
                    .remove_empty_child_if_same(&staging_name, &staging)
                    .map(|receipt| receipt.is_some())
                    .map(|_| ())
            });
        }
        construction?;
    }
    cache.verify_completion_marker_for_files(&files, generation)?;
    let lease = cache.generation_lease(generation)?;
    drop(build);
    let source_path = cache.cache_dir(generation);
    let source = lillux::PinnedDirectory::open(&source_path)?
        .ok_or_else(|| anyhow::anyhow!("admitted source generation disappeared"))?;
    let destination = placement.destination(workspace, &mount)?;
    let mut private_workspace_identity = None;
    let mounts = match mode {
        BindingMode::IsolationMount(placement) => vec![match placement {
            SourceMountPlacement::Project => {
                ryeos_engine::isolation::IsolationReadOnlyMountAuthority::new(
                    source_path,
                    destination.clone(),
                    source.inherited_descriptor_authority()?,
                )
            }
            SourceMountPlacement::ExecutionRuntime => {
                ryeos_engine::isolation::IsolationReadOnlyMountAuthority::new_execution_runtime(
                    source_path,
                    destination.clone(),
                    source.inherited_descriptor_authority()?,
                )
            }
        }],
        BindingMode::PrivateWorkspace => {
            private_workspace_identity = Some(publish_private_source(
                &source,
                workspace,
                &mount,
                &manifest,
                budget
                    .ok_or_else(|| anyhow::anyhow!("private source binding has no copy budget"))?,
            )?);
            Vec::new()
        }
    };
    authority.ensure_guard(&guard)?;
    let project_mount =
        (mode == BindingMode::IsolationMount(SourceMountPlacement::Project)).then(|| mount.clone());
    Ok(BoundSourceClosure {
        mounts,
        project_mount,
        sealed_identity_env,
        execution_entry_path: destination.join(entry),
        execution_root: destination,
        members: manifest
            .entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect(),
        source_directory: source,
        custody_cache_root,
        private_workspace_identity,
        records,
        _leases: vec![lease],
    })
}

fn retained_source_records(
    cas: &lillux::CasStore,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> anyhow::Result<
    Option<(
        ryeos_state::objects::EffectiveSourceBinding,
        ryeos_state::objects::SourceClosureManifest,
        ryeos_state::objects::EffectiveSourceClosureProjection,
    )>,
> {
    let Some(value) = resolution
        .composed
        .derived
        .get(ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY)
    else {
        return Ok(None);
    };
    let projection = ryeos_state::objects::EffectiveSourceClosureProjection::from_value(value)?;
    let (binding, manifest) = retained_source_records_for_projection(cas, &projection)?;
    Ok(Some((binding, manifest, projection)))
}

fn retained_source_records_for_projection(
    cas: &lillux::CasStore,
    projection: &ryeos_state::objects::EffectiveSourceClosureProjection,
) -> anyhow::Result<(
    ryeos_state::objects::EffectiveSourceBinding,
    ryeos_state::objects::SourceClosureManifest,
)> {
    projection.validate()?;
    let binding_value = cas
        .get_object(&projection.binding_hash)?
        .ok_or_else(|| anyhow::anyhow!("admitted source binding is missing"))?;
    let manifest_value = cas
        .get_object(&projection.content_manifest_hash)?
        .ok_or_else(|| anyhow::anyhow!("admitted source manifest is missing"))?;
    let records =
        ryeos_state::source_verification::VerifiedAdmittedSourceRecords::from_canonical_bytes(
            &projection.binding_hash,
            &projection.content_manifest_hash,
            lillux::canonical_json(&binding_value)?.as_bytes(),
            lillux::canonical_json(&manifest_value)?.as_bytes(),
        )?;
    records.validate_projection(projection)?;
    Ok((records.binding().clone(), records.manifest().clone()))
}

fn logical_mount(binding: &ryeos_state::objects::EffectiveSourceBinding) -> anyhow::Result<String> {
    ryeos_state::source_verification::logical_project_mount(binding)
}

fn logical_entry(binding: &ryeos_state::objects::EffectiveSourceBinding) -> anyhow::Result<&str> {
    Ok(ryeos_state::source_verification::logical_entry(binding))
}

fn publish_private_source(
    source: &lillux::PinnedDirectory,
    workspace: &Path,
    mount: &str,
    manifest: &ryeos_state::objects::SourceClosureManifest,
    budget: &super::external_content::PrivateMaterializationBudget,
) -> anyhow::Result<lillux::secure_fs::PinnedDirectoryIdentity> {
    let workspace = lillux::PinnedDirectory::open(workspace)?
        .ok_or_else(|| anyhow::anyhow!("private source workspace is absent"))?;
    let (parent_path, name) = Path::new(mount)
        .parent()
        .zip(Path::new(mount).file_name())
        .ok_or_else(|| anyhow::anyhow!("source mount has no parent or name"))?;
    let mut parent = workspace.try_clone()?;
    for component in parent_path.components() {
        let std::path::Component::Normal(component) = component else {
            anyhow::bail!("source mount is not normalized");
        };
        parent = parent.open_or_create_child(component, 0o700)?;
    }
    if let Some(existing) = parent.open_entry(name, false)? {
        match existing {
            lillux::PinnedDirectoryEntry::Directory(directory) => {
                directory.remove_contents_recursive()?;
                if !parent
                    .remove_empty_child_if_same(name, &directory)
                    .map(|receipt| receipt.is_some())?
                {
                    anyhow::bail!("private source shadow remained non-empty");
                }
            }
            lillux::PinnedDirectoryEntry::Regular(file) => {
                parent.remove_if_same(name, &file)?;
            }
        }
    }
    let target = parent.create_child(name, 0o700)?;
    for entry in &manifest.entries {
        let (output, filename) = super::pinned_output_parent(&target, &entry.path)?;
        let mode = match entry.mode {
            // The CAS materializer accepts the same normalized regular-file
            // modes used by project capture. Enforced execution remounts this
            // tree read-only; disabled execution receives an independent
            // daemon-private copy, so child writes cannot mutate retained CAS
            // bytes or any live project tree.
            ryeos_state::objects::SourceFileMode::ReadOnly => 0o644,
            ryeos_state::objects::SourceFileMode::Executable => 0o755,
        };
        let (source_parent, source_name) = open_source_parent(source, &entry.path)?;
        let source_file = source_parent
            .open_regular(&source_name, false)?
            .ok_or_else(|| anyhow::anyhow!("admitted source cache file disappeared"))?;
        budget
            .materialize_regular(&output, &filename, &source_file, entry.size, mode)
            .with_context(|| format!("materialize admitted source file {}", entry.path))?;
    }
    target.sync_tree()?;
    ryeos_state::source_verification::verify_admitted_source_tree(&target, manifest)?;
    workspace.ensure_path_binding()?;
    workspace.identity()
}

fn open_source_parent(
    root: &lillux::PinnedDirectory,
    relative: &str,
) -> anyhow::Result<(lillux::PinnedDirectory, OsString)> {
    let mut components = relative.split('/').peekable();
    let mut parent = root.try_clone()?;
    while let Some(component) = components.next() {
        if components.peek().is_none() {
            return Ok((parent, OsString::from(component)));
        }
        parent = parent
            .open_child_directory(OsStr::new(component))?
            .ok_or_else(|| anyhow::anyhow!("admitted source cache directory disappeared"))?;
    }
    anyhow::bail!("admitted source path is empty")
}

/// The actual unlink stays inside current namespace pin authority. This checks
/// retention only; it grants neither source admission nor process release.
pub(super) fn retire_source_generation(
    state_store: &ryeos_app::state_store::StateStore,
    retirement: super::cache::GenerationRetirement<'_>,
) -> anyhow::Result<()> {
    let authority = state_store.pinned_state_authority()?;
    let runtime = authority.runtime_directory();
    runtime.ensure_path_binding()?;
    let cache = runtime
        .open_child_directory(OsStr::new("cache"))?
        .ok_or_else(|| anyhow::anyhow!("protected source cache namespace is missing"))?;
    let expected = cache
        .open_child_directory(OsStr::new("source-closures"))?
        .ok_or_else(|| anyhow::anyhow!("protected source cache root is missing"))?;
    retirement.require_root(&expected)?;
    state_store.with_process_resource_materialization_pins(|pins| {
        use ryeos_app::runtime_db::process_resource_custody::{
            ProcessMaterializationCache, ProcessMaterializationCustody,
        };
        if retirement.kind() != super::cache::MaterializationCacheKind::SourceClosure {
            anyhow::bail!("source repair received a different cache domain");
        }
        if pins.contains(&ProcessMaterializationCustody {
            cache: ProcessMaterializationCache::SourceClosure,
            manifest_hash: retirement.generation().to_owned(),
        }) {
            anyhow::bail!("admitted source repair refused a retained generation");
        }
        retirement.remove()
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) mod external_delivery;

    fn directory_binding() -> ryeos_state::objects::EffectiveSourceBinding {
        ryeos_state::objects::EffectiveSourceBinding {
            schema: ryeos_state::objects::EFFECTIVE_SOURCE_BINDING_SCHEMA,
            kind: ryeos_state::objects::EFFECTIVE_SOURCE_BINDING_KIND.to_owned(),
            owner: ryeos_state::objects::SourceOwnerIdentity {
                canonical_ref: "tool:ryeos/development/authoring-environment-production/runtime"
                    .to_owned(),
                item_kind: "tool".to_owned(),
                source_space: ryeos_state::objects::SourceSpaceIdentity::Bundle,
                source_root: ryeos_state::objects::SourceRootIdentity::Bundle {
                    name: "knowledge".to_owned(),
                },
                root_source_content_digest: "a".repeat(64),
                root_raw_content_digest: "b".repeat(64),
                signer_fingerprint: "c".repeat(64),
                logical_item_key: "ryeos/development/authoring-environment-production/runtime"
                    .to_owned(),
            },
            kind_ceiling: ryeos_state::objects::SignedKindSourceCeiling {
                schema_ref: "kind:tool".to_owned(),
                source_content_digest: "d".repeat(64),
                raw_content_digest: "e".repeat(64),
                signer_fingerprint: "f".repeat(64),
                signature_header: "signed".to_owned(),
                schema_body: "kind: tool\n".to_owned(),
                schema_document: serde_json::json!({"location": {"directory": "tools"}}),
                normalized_declaration: serde_json::json!({}),
                root_kind_format: serde_json::json!({}),
                root_signature_envelope: serde_json::json!({}),
            },
            content_manifest_hash: "1".repeat(64),
            testimony: ryeos_state::objects::SourceTestimonyProof::OwnerSignedFiles {
                signer_fingerprint: "c".repeat(64),
                file_count: 1,
                entries_digest: "2".repeat(64),
            },
            execution_policy: ryeos_state::objects::SourceExecutionPolicyIdentity::Executor {
                declarer_ref: "tool:ryeos/core/runtimes/python/function".to_owned(),
                signer_fingerprint: "3".repeat(64),
                source_content_digest: "4".repeat(64),
                raw_content_digest: "5".repeat(64),
                policy_digest: "6".repeat(64),
                chain_digest: "7".repeat(64),
            },
            logical_binding: ryeos_state::objects::SourceLogicalBinding::ToolDirectory {
                loader_roots: vec![ryeos_state::objects::SourceLoaderRoot::ItemDirectory],
                root: "ryeos/development/authoring-environment-production".to_owned(),
                root_entry: "runtime.yaml".to_owned(),
            },
        }
    }

    #[test]
    fn directory_source_redeems_at_its_exact_authored_coordinate() {
        let binding = directory_binding();
        assert_eq!(
            logical_mount(&binding).unwrap(),
            ".ryeos/tools/ryeos/development/authoring-environment-production"
        );
        assert_eq!(logical_entry(&binding).unwrap(), "runtime.yaml");
        assert_ne!(logical_mount(&binding).unwrap(), ".ryeos/tools/ryeos");
    }

    #[test]
    fn runtime_source_coordinate_does_not_require_or_modify_project_namespace() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("edited.rs"), b"candidate edits").unwrap();
        let relative = format!("source-closures/{}", "a".repeat(64));
        let runtime = SourceMountPlacement::ExecutionRuntime
            .destination(workspace.path(), &relative)
            .unwrap();
        assert_eq!(
            runtime,
            Path::new(ryeos_state::objects::EXECUTION_RUNTIME_REALIZATIONS_ROOT).join(&relative)
        );
        assert!(!runtime.starts_with(workspace.path()));
        assert!(!workspace.path().join(".ryeos").exists());
        assert_eq!(std::fs::read_dir(workspace.path()).unwrap().count(), 1);
        assert_eq!(
            std::fs::read(workspace.path().join("edited.rs")).unwrap(),
            b"candidate edits"
        );
        assert!(mount_destinations_overlap(
            &runtime,
            &runtime.join("nested")
        ));
        assert!(mount_destinations_overlap(
            &runtime,
            runtime.parent().unwrap()
        ));
        assert!(!mount_destinations_overlap(
            &runtime,
            &workspace.path().join(&relative)
        ));
        assert_eq!(
            SourceMountPlacement::Project
                .destination(workspace.path(), ".ryeos/tools/example")
                .unwrap(),
            workspace.path().join(".ryeos/tools/example")
        );
        for placement in [
            SourceMountPlacement::Project,
            SourceMountPlacement::ExecutionRuntime,
        ] {
            assert!(
                placement
                    .destination(workspace.path(), "../escape")
                    .is_err()
            );
            assert!(
                placement
                    .destination(workspace.path(), "/absolute")
                    .is_err()
            );
        }
    }

    #[test]
    fn source_member_retained_closure_has_no_project_shadow() {
        use ryeos_state::objects::{AdmittedDirectCommandClosure, AdmittedExecutionClosure};
        let mut closure = AdmittedExecutionClosure::DirectItemExecutor {
            execution_plan: serde_json::json!({
                "plan_id":"test", "root_executor_id":"@subprocess", "root_ref":"tool:test/run", "item_kind":"tool",
                "nodes":[{"node_type":"dispatch_subprocess", "id":"spawn", "spec":{
                    "cmd":"/python", "args":[{"kind":"admitted_source_member", "relative_path":"lib/run.py"}]
                }, "executor_chain":[]}],
                "entrypoint":"spawn", "capabilities":{"requires_model":false,"requires_subprocess":true,"requires_network":false,"custom":[]},
                "materialization_requirements":[], "network_authority_ceiling":"node_policy", "filesystem_authority_ceiling":"node_policy",
                "target_requirement":null, "endpoint_requirement":{"kind":"local"}, "external_endpoint_binding":null, "subprocess_limits":null, "resource_authority_ceiling":"node_policy", "cache_key":"test", "executor_authorities":[]
            }),
            protocol_descriptor_document: String::new(),
            command: AdmittedDirectCommandClosure::NodePolicy,
            admitted_project_root: Some("/project".into()),
            recording_depths: Vec::new(),
        };
        let retained: AdmittedExecutionClosure =
            serde_json::from_value(serde_json::to_value(&closure).unwrap()).unwrap();
        assert_eq!(
            capsule_source_placement(&retained, true).unwrap(),
            SourceMountPlacement::ExecutionRuntime
        );
        assert_eq!(
            capsule_source_placement(&retained, false).unwrap(),
            SourceMountPlacement::Project
        );
        if let AdmittedExecutionClosure::DirectItemExecutor { execution_plan, .. } = &mut closure {
            execution_plan["nodes"][0]["spec"]["args"] =
                serde_json::json!([{"kind":"literal","value":".ryeos/tools/test/run.py"}]);
        }
        assert_eq!(
            capsule_source_placement(&closure, true).unwrap(),
            SourceMountPlacement::Project
        );
    }

    #[test]
    fn source_member_placement_matches_actual_delivery() {
        assert_eq!(
            source_member_placement(true, true),
            SourceMountPlacement::ExecutionRuntime
        );
        assert_eq!(
            source_member_placement(true, false),
            SourceMountPlacement::Project
        );
        assert_eq!(
            source_member_placement(false, true),
            SourceMountPlacement::Project
        );
        assert_eq!(
            source_member_placement(false, false),
            SourceMountPlacement::Project
        );
    }

    #[test]
    fn bound_source_keeps_daemon_authority_separate_from_execution_coordinate() {
        let cache = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(cache.path().join("baseline.toml"), b"captured = true\n").unwrap();
        let (records, _) = external_delivery::source_records();
        std::fs::write(cache.path().join("unlisted.py"), b"not admitted").unwrap();
        std::fs::create_dir(cache.path().join("directory")).unwrap();
        std::os::unix::fs::symlink("baseline.toml", cache.path().join("alias")).unwrap();
        let bound = BoundSourceClosure {
            mounts: Vec::new(),
            project_mount: None,
            sealed_identity_env: "{}".to_owned(),
            execution_entry_path: workspace.path().join("not-mounted/profile.json"),
            execution_root: workspace.path().join("not-mounted"),
            members: ["baseline.toml", "directory", "alias"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            source_directory: lillux::PinnedDirectory::open(cache.path())
                .unwrap()
                .unwrap(),
            custody_cache_root: lillux::PinnedDirectory::open(cache.path())
                .unwrap()
                .unwrap(),
            private_workspace_identity: None,
            records,
            _leases: Vec::new(),
        };
        assert!(!bound.execution_entry_path().parent().unwrap().exists());
        assert_eq!(
            bound.member_path("baseline.toml").unwrap(),
            workspace
                .path()
                .join("not-mounted/baseline.toml")
                .to_str()
                .unwrap()
        );
        assert!(bound.member_path("missing.py").is_err());
        assert!(bound.member_path("unlisted.py").is_err());
        assert!(bound.member_path("directory").is_err());
        assert!(bound.member_path("alias").is_err());
        assert!(bound.member_path("../baseline.toml").is_err());
        assert!(!workspace.path().join("not-mounted").exists());
        let file = bound
            .source_directory()
            .open_pinned_regular_descendant(Path::new("baseline.toml"), false)
            .unwrap()
            .unwrap();
        assert_eq!(file.read_bounded(64).unwrap(), b"captured = true\n");
        assert!(
            bound
                .source_directory()
                .open_pinned_regular_descendant(Path::new("../baseline.toml"), false)
                .is_err()
        );
    }

    #[test]
    fn launch_and_freeze_derive_the_same_mount_placeholders() {
        use super::super::{derive_mount_placeholders, require_derived_mount_placeholders};
        use ryeos_state::objects::{AdmittedDirectCommandClosure, AdmittedExecutionClosure};
        const SOURCE: &str = ".ryeos/tools/ryeos/core/evaluate";
        let closure = |argument: serde_json::Value| AdmittedExecutionClosure::DirectItemExecutor {
            execution_plan: serde_json::json!({
                "plan_id":"test", "root_executor_id":"@subprocess", "root_ref":"tool:test/run", "item_kind":"tool",
                "nodes":[{"node_type":"dispatch_subprocess", "id":"spawn", "spec":{
                    "cmd":"/python", "args":[argument]
                }, "executor_chain":[]}],
                "entrypoint":"spawn", "capabilities":{"requires_model":false,"requires_subprocess":true,"requires_network":false,"custom":[]},
                "materialization_requirements":[], "network_authority_ceiling":"node_policy", "filesystem_authority_ceiling":"node_policy",
                "target_requirement":null, "endpoint_requirement":{"kind":"local"}, "external_endpoint_binding":null, "subprocess_limits":null, "resource_authority_ceiling":"node_policy", "cache_key":"test", "executor_authorities":[]
            }),
            protocol_descriptor_document: String::new(),
            command: AdmittedDirectCommandClosure::NodePolicy,
            admitted_project_root: Some("/project".into()),
            recording_depths: Vec::new(),
        };
        let source = || -> anyhow::Result<Option<String>> { Ok(Some(SOURCE.to_owned())) };
        let empty_base = || -> anyhow::Result<Option<ryeos_state::objects::ProjectTree>> {
            Ok(Some(base_tree(&[])))
        };
        for (consumes_members, argument) in [
            (
                true,
                serde_json::json!({"kind":"admitted_source_member", "relative_path":"lib/run.py"}),
            ),
            (
                false,
                serde_json::json!({"kind":"literal", "value":".ryeos/tools/test/run.py"}),
            ),
        ] {
            let retained = closure(argument);
            for enforced in [true, false] {
                let launch = derive_mount_placeholders(
                    source_member_placement(consumes_members, enforced),
                    source,
                    empty_base,
                )
                .unwrap();
                let freeze = derive_mount_placeholders(
                    capsule_source_placement(&retained, enforced).unwrap(),
                    source,
                    empty_base,
                )
                .unwrap();
                assert_eq!(launch, freeze, "{consumes_members} {enforced}");
                require_derived_mount_placeholders(&launch, &freeze, Some(freeze.as_slice()))
                    .unwrap();
            }
        }
        assert_eq!(
            derive_mount_placeholders(SourceMountPlacement::Project, source, empty_base).unwrap(),
            vec![SOURCE.to_owned()]
        );
        // Runtime placement never consults the source mount or the base.
        assert!(
            derive_mount_placeholders(
                SourceMountPlacement::ExecutionRuntime,
                || unreachable!("runtime placement has no project placeholder"),
                || unreachable!("runtime placement reads no base generation"),
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            derive_mount_placeholders(
                SourceMountPlacement::Project,
                || Ok(None),
                || unreachable!("no source mount reads no base generation"),
            )
            .unwrap()
            .is_empty()
        );
        // Without a copy-on-write base there is no lower and no placeholder.
        assert!(
            derive_mount_placeholders(SourceMountPlacement::Project, source, || Ok(None))
                .unwrap()
                .is_empty()
        );
    }

    /// A base project tree holding exactly `files` (paths only).
    fn base_tree(files: &[&str]) -> ryeos_state::objects::ProjectTree {
        ryeos_state::objects::ProjectTree {
            files: files
                .iter()
                .map(|path| ((*path).to_owned(), "a".repeat(64)))
                .collect(),
        }
    }

    #[test]
    fn a_project_local_tool_under_a_pinned_graph_declares_nothing_for_its_borrowing_child() {
        use super::super::{derive_mount_placeholders, require_placeholders_within_owner};
        const LOCAL: &str = ".ryeos/tools/echo";
        // The tool's directory is in the base generation the lower came from.
        let base = || -> anyhow::Result<Option<ryeos_state::objects::ProjectTree>> {
            Ok(Some(base_tree(&[
                ".ryeos/graphs/flow.yaml",
                ".ryeos/tools/echo/echo.py",
            ])))
        };
        let child = derive_mount_placeholders(
            SourceMountPlacement::Project,
            || Ok(Some(LOCAL.to_owned())),
            base,
        )
        .unwrap();
        assert!(child.is_empty());
        // The graph owner has no source closure, so its set is empty too, and
        // the borrowing child proceeds exactly as before placeholders existed.
        let owner =
            derive_mount_placeholders(SourceMountPlacement::Project, || Ok(None), base).unwrap();
        assert!(owner.is_empty());
        require_placeholders_within_owner(&child, &owner).unwrap();
        let mut bound = BoundSourceClosure::for_placeholder_tests(LOCAL);
        bound.declare_mount_placeholders(&child).unwrap();
        assert_eq!(bound.mounts()[0].overlay_placeholder(), None);
    }

    #[test]
    fn a_source_mount_over_a_file_in_the_base_is_refused() {
        use super::super::{MountPlaceholderRefusal, derive_mount_placeholders};
        const SOURCE: &str = ".ryeos/tools/ryeos/core/evaluate";
        let derive = |files: &[&str]| {
            let tree = base_tree(files);
            derive_mount_placeholders(
                SourceMountPlacement::Project,
                || Ok(Some(SOURCE.to_owned())),
                || Ok(Some(tree)),
            )
            .unwrap_err()
        };
        let error = derive(&[".ryeos/tools/ryeos"]);
        assert_eq!(
            error.downcast_ref::<MountPlaceholderRefusal>(),
            Some(&MountPlaceholderRefusal::AncestorIsFile {
                path: SOURCE.to_owned(),
                ancestor: ".ryeos/tools/ryeos".to_owned(),
            })
        );
        assert!(error.to_string().contains(SOURCE), "{error}");
        let error = derive(&[SOURCE]);
        assert_eq!(
            error.downcast_ref::<MountPlaceholderRefusal>(),
            Some(&MountPlaceholderRefusal::LeafNotDirectory(
                SOURCE.to_owned()
            ))
        );
        assert!(error.to_string().contains(SOURCE), "{error}");
    }

    #[test]
    fn the_derivation_follows_the_pinned_base_generation_not_the_live_tree() {
        use super::super::{derive_mount_placeholders, load_base_project_tree};
        use ryeos_state::objects::{ProjectSnapshot, ProjectTree};
        const SOURCE: &str = ".ryeos/tools/ryeos/core/evaluate";
        let temporary = tempfile::tempdir().unwrap();
        let state = ryeos_app::test_support::TestState::open(
            temporary.path(),
            std::sync::Arc::new(ryeos_state::TrustStore::new()),
        )
        .unwrap();
        let authority = state.pinned_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let mut stage = authority
            .require_recovery()
            .unwrap()
            .begin_staged_cas_roots_admitted(&guard, "placeholder-base-test")
            .unwrap();
        let cas = authority.cas_store().unwrap();
        let mut store_generation = |tree: ProjectTree| {
            let project_tree_hash = stage
                .store_object_admitted(&guard, &cas, &tree.to_value())
                .unwrap();
            let snapshot = ProjectSnapshot {
                project_tree_hash,
                effective_policy_hash: "b".repeat(64),
                message: None,
                parent_hashes: Vec::new(),
                created_at: "2026-11-30T00:00:00Z".to_owned(),
                source: "placeholder-base-test".to_owned(),
                restored_from: None,
            };
            stage
                .store_object_admitted(&guard, &cas, &snapshot.to_value())
                .unwrap()
        };
        let without = store_generation(base_tree(&["README.md"]));
        let with = store_generation(base_tree(&[
            ".ryeos/tools/ryeos/core/evaluate/tool.py",
            "README.md",
        ]));
        let derive = |snapshot: &str| {
            derive_mount_placeholders(
                SourceMountPlacement::Project,
                || Ok(Some(SOURCE.to_owned())),
                || load_base_project_tree(&cas, snapshot).map(Some),
            )
            .unwrap()
        };
        // The live tree has the directory, the pinned generation does not:
        // the result follows the generation and declares the placeholder.
        let live = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(live.path().join(SOURCE)).unwrap();
        std::fs::write(live.path().join(SOURCE).join("tool.py"), b"live").unwrap();
        assert_eq!(derive(&without), vec![SOURCE.to_owned()]);
        // The reverse: the generation has it, the live tree does not.
        std::fs::remove_dir_all(live.path().join(".ryeos")).unwrap();
        assert!(derive(&with).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_bundle_tool_absent_from_the_base_is_declared_and_filtered_at_freeze() {
        use super::super::derive_mount_placeholders;
        use std::os::fd::AsRawFd as _;
        const SOURCE: &str = ".ryeos/tools/ryeos/core/evaluate";
        let derived = derive_mount_placeholders(
            SourceMountPlacement::Project,
            || Ok(Some(SOURCE.to_owned())),
            || Ok(Some(base_tree(&[".ryeos/config.yaml"]))),
        )
        .unwrap();
        assert_eq!(derived, vec![SOURCE.to_owned()]);
        let mut bound = BoundSourceClosure::for_placeholder_tests(SOURCE);
        bound.declare_mount_placeholders(&derived).unwrap();
        assert_eq!(bound.mounts()[0].overlay_placeholder(), Some(SOURCE));

        // The lower matches the base; launch created the chain in the upper
        // through the view, and the run wrote one real file elsewhere.
        let lower_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(lower_dir.path().join(".ryeos")).unwrap();
        std::fs::write(lower_dir.path().join(".ryeos/config.yaml"), b"base").unwrap();
        let state_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(state_dir.path().join("upper").join(SOURCE)).unwrap();
        std::fs::write(state_dir.path().join("upper/result.txt"), b"real").unwrap();
        std::fs::create_dir_all(state_dir.path().join("work")).unwrap();
        let lower = lillux::PinnedDirectory::open(lower_dir.path())
            .unwrap()
            .unwrap();
        let backend = lillux::PinnedDirectory::open(state_dir.path())
            .unwrap()
            .unwrap();
        let project_fd = lower.try_clone_descriptor().unwrap();
        let state_fd = backend.try_clone_descriptor().unwrap();
        let observation = lillux::operate_linux_overlay_workspace(
            project_fd.as_raw_fd() as u32,
            state_fd.as_raw_fd() as u32,
            lillux::LinuxOverlayWorkspaceOperation::Observe,
            16,
            &derived,
        )
        .unwrap();
        assert_eq!(
            observation
                .mutations
                .iter()
                .map(|mutation| mutation.path.as_str())
                .collect::<Vec<_>>(),
            vec!["result.txt"]
        );
    }

    #[test]
    fn an_underived_mount_placeholder_is_refused_before_sending() {
        use super::super::{MountPlaceholderRefusal, require_derived_mount_placeholders};
        const SOURCE: &str = ".ryeos/tools/ryeos/core/evaluate";
        let derived = vec![SOURCE.to_owned()];
        assert_eq!(
            require_derived_mount_placeholders(&[".ryeos/tools/other".to_owned()], &derived, None),
            Err(MountPlaceholderRefusal::NotDerived(
                ".ryeos/tools/other".to_owned()
            ))
        );
        assert_eq!(
            require_derived_mount_placeholders(&["../outside".to_owned()], &derived, None),
            Err(MountPlaceholderRefusal::NotCanonical(
                "../outside".to_owned()
            ))
        );
        assert_eq!(
            require_derived_mount_placeholders(&derived, &derived, Some(&[][..])),
            Err(MountPlaceholderRefusal::OutsideShadowPaths(
                SOURCE.to_owned()
            ))
        );
        require_derived_mount_placeholders(&[], &derived, Some(&[][..])).unwrap();

        let cache = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let (records, _) = external_delivery::source_records();
        let source_directory = lillux::PinnedDirectory::open(cache.path())
            .unwrap()
            .unwrap();
        let mount = ryeos_engine::isolation::IsolationReadOnlyMountAuthority::new(
            cache.path().to_path_buf(),
            workspace.path().join(SOURCE),
            source_directory.inherited_descriptor_authority().unwrap(),
        );
        let mut bound = BoundSourceClosure {
            mounts: vec![mount],
            project_mount: Some(SOURCE.to_owned()),
            sealed_identity_env: "{}".to_owned(),
            execution_entry_path: workspace.path().join(SOURCE).join("tool.py"),
            execution_root: workspace.path().join(SOURCE),
            members: std::collections::BTreeSet::new(),
            source_directory,
            custody_cache_root: lillux::PinnedDirectory::open(cache.path())
                .unwrap()
                .unwrap(),
            private_workspace_identity: None,
            records,
            _leases: Vec::new(),
        };
        // A project mount the derivation did not produce is refused and the
        // mount stays undeclared.
        let error = bound
            .declare_mount_placeholders(&[".ryeos/tools/other".to_owned()])
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<MountPlaceholderRefusal>(),
            Some(&MountPlaceholderRefusal::NotDerived(SOURCE.to_owned()))
        );
        assert_eq!(bound.mounts()[0].overlay_placeholder(), None);
        bound.declare_mount_placeholders(&derived).unwrap();
        assert_eq!(bound.mounts()[0].overlay_placeholder(), Some(SOURCE));
        // Nothing is declared for a closure delivered outside the project.
        bound.project_mount = None;
        bound.mounts = Vec::new();
        bound.declare_mount_placeholders(&[]).unwrap();
    }

    impl BoundSourceClosure {
        /// A project-placed binding with one real mount at `relative`.
        fn for_placeholder_tests(relative: &str) -> Self {
            let cache = tempfile::tempdir().unwrap().keep();
            let workspace = tempfile::tempdir().unwrap().keep();
            let (records, _) = external_delivery::source_records();
            let source_directory = lillux::PinnedDirectory::open(&cache).unwrap().unwrap();
            let mount = ryeos_engine::isolation::IsolationReadOnlyMountAuthority::new(
                cache.clone(),
                workspace.join(relative),
                source_directory.inherited_descriptor_authority().unwrap(),
            );
            Self {
                mounts: vec![mount],
                project_mount: Some(relative.to_owned()),
                sealed_identity_env: "{}".to_owned(),
                execution_entry_path: workspace.join(relative).join("tool.py"),
                execution_root: workspace.join(relative),
                members: std::collections::BTreeSet::new(),
                source_directory,
                custody_cache_root: lillux::PinnedDirectory::open(&cache).unwrap().unwrap(),
                private_workspace_identity: None,
                records,
                _leases: Vec::new(),
            }
        }
    }

    fn declared_project_mount(
        relative: &str,
    ) -> ryeos_engine::isolation::IsolationReadOnlyMountAuthority {
        let source = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let directory = lillux::PinnedDirectory::open(source.path())
            .unwrap()
            .unwrap();
        ryeos_engine::isolation::IsolationReadOnlyMountAuthority::new(
            source.path().to_path_buf(),
            workspace.path().join(relative),
            directory.inherited_descriptor_authority().unwrap(),
        )
        .declare_overlay_placeholder(relative.to_owned())
        .unwrap()
    }

    #[test]
    fn a_borrowing_child_within_its_owner_set_proceeds() {
        use super::super::{declared_overlay_placeholders, require_placeholders_within_owner};
        const SOURCE: &str = ".ryeos/tools/ryeos/core/evaluate";
        let child = declared_overlay_placeholders(&[declared_project_mount(SOURCE)]);
        assert_eq!(child, vec![SOURCE.to_owned()]);
        require_placeholders_within_owner(&child, &[SOURCE.to_owned()]).unwrap();
        require_placeholders_within_owner(
            &child,
            &[".ryeos/tools/other".to_owned(), SOURCE.to_owned()],
        )
        .unwrap();
        // A child that declares nothing borrows any owner's view.
        require_placeholders_within_owner(&[], &[]).unwrap();
    }

    #[test]
    fn a_borrowing_child_outside_its_owner_set_is_refused() {
        use super::super::{
            MountPlaceholderRefusal, declared_overlay_placeholders,
            require_placeholders_within_owner,
        };
        const SOURCE: &str = ".ryeos/tools/ryeos/core/evaluate";
        const EXTRA: &str = ".ryeos/tools/echo";
        let child = declared_overlay_placeholders(&[
            declared_project_mount(SOURCE),
            declared_project_mount(EXTRA),
        ]);
        // One placeholder outside the owner's set refuses the whole launch,
        // naming it; the two sets are never merged.
        assert_eq!(
            require_placeholders_within_owner(&child, &[SOURCE.to_owned()]),
            Err(MountPlaceholderRefusal::OutsideWorkspaceOwner(
                EXTRA.to_owned()
            ))
        );
        assert_eq!(
            require_placeholders_within_owner(&child, &[]),
            Err(MountPlaceholderRefusal::OutsideWorkspaceOwner(
                EXTRA.to_owned()
            ))
        );
        let error = anyhow::Error::from(
            require_placeholders_within_owner(&child, &[SOURCE.to_owned()]).unwrap_err(),
        );
        assert!(error.to_string().contains(EXTRA), "{error}");
    }

    /// `declare_overlay_placeholder` is public only because the executor
    /// crate calls it across the crate graph. Pin its production callers to
    /// exactly the signed source-closure binding, so no other path can turn a
    /// mount into a backend-created placeholder.
    #[test]
    fn overlay_placeholder_declaration_has_one_production_caller() {
        fn visit(directory: &Path, files: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("");
                if path.is_dir() {
                    if name != "target" && !name.starts_with('.') {
                        visit(&path, files);
                    }
                } else if name.ends_with(".rs") {
                    files.push(path);
                }
            }
        }
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let crates = crates.canonicalize().unwrap();
        let mut files = Vec::new();
        visit(&crates, &mut files);
        let needle = format!(".{}(", "declare_overlay_placeholder");
        let mut callers = Vec::new();
        for path in files {
            let source = std::fs::read_to_string(&path).unwrap();
            // Production code only: stop at the first test module. Whole
            // integration-test files are scanned, which only widens the pin.
            let production = source.split("#[cfg(test)]").next().unwrap_or("");
            let count = production.matches(&needle).count();
            if count > 0 {
                callers.push((
                    path.strip_prefix(&crates)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    count,
                ));
            }
        }
        callers.sort();
        assert_eq!(
            callers,
            vec![(
                "engine/ryeos-executor/src/execution/source_closure.rs".to_owned(),
                1
            )]
        );
    }

    #[test]
    fn source_and_external_mounts_refuse_exact_or_nested_overlap() {
        let source = Path::new(".ryeos/tools/arc");
        assert!(mount_destinations_overlap(
            source,
            Path::new(".ryeos/tools/arc")
        ));
        assert!(mount_destinations_overlap(
            source,
            Path::new(".ryeos/tools/arc/vendor")
        ));
        assert!(mount_destinations_overlap(
            source,
            Path::new(".ryeos/tools")
        ));
        assert!(!mount_destinations_overlap(
            source,
            Path::new("vendor/simulator")
        ));
    }

    #[test]
    fn private_source_shadow_contains_only_retained_cas_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let cas_root = dir.path().join("cas");
        let source_cache = dir.path().join("source-cache");
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(&cas_root).unwrap();
        std::fs::create_dir_all(source_cache.join("lib")).unwrap();
        std::fs::write(source_cache.join("solve.py"), b"sealed solve").unwrap();
        std::fs::write(source_cache.join("lib/helper.py"), b"sealed helper").unwrap();
        std::fs::create_dir_all(workspace.join(".ryeos/tools/arc")).unwrap();
        std::fs::write(workspace.join(".ryeos/tools/arc/solve.py"), b"live").unwrap();
        std::fs::write(workspace.join(".ryeos/tools/arc/ambient.py"), b"ambient").unwrap();
        let cas = lillux::CasStore::new(cas_root);
        let solve = cas.store_blob(b"sealed solve").unwrap();
        let helper = cas.store_blob(b"sealed helper").unwrap();
        let manifest = ryeos_state::objects::SourceClosureManifest::new(
            vec![ryeos_state::objects::LogicalSourceRoot {
                id: "source".to_owned(),
            }],
            vec![
                ryeos_state::objects::SourceClosureFile {
                    root: "source".to_owned(),
                    path: "solve.py".to_owned(),
                    blob_hash: solve,
                    size: 12,
                    mode: ryeos_state::objects::SourceFileMode::ReadOnly,
                },
                ryeos_state::objects::SourceClosureFile {
                    root: "source".to_owned(),
                    path: "lib/helper.py".to_owned(),
                    blob_hash: helper,
                    size: 13,
                    mode: ryeos_state::objects::SourceFileMode::ReadOnly,
                },
            ],
        )
        .unwrap();

        let source_cache = lillux::PinnedDirectory::open(&source_cache)
            .unwrap()
            .unwrap();
        let budget = super::super::external_content::PrivateMaterializationBudget::new(u64::MAX);
        publish_private_source(
            &source_cache,
            &workspace,
            ".ryeos/tools/arc",
            &manifest,
            &budget,
        )
        .unwrap();

        assert_eq!(
            std::fs::read(workspace.join(".ryeos/tools/arc/solve.py")).unwrap(),
            b"sealed solve"
        );
        assert_eq!(
            std::fs::read(workspace.join(".ryeos/tools/arc/lib/helper.py")).unwrap(),
            b"sealed helper"
        );
        assert!(!workspace.join(".ryeos/tools/arc/ambient.py").exists());
    }
}
