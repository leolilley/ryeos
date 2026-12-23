//! Verification and read-only binding of admitted external realizations.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Seek as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use ryeos_engine::external_content::ExternalContentKind;
use ryeos_engine::external_realization::RealizedExternalContentSet;

fn realization_mount_authority(
    root: ryeos_state::objects::ExternalContentMountRoot,
    source_path: PathBuf,
    destination: PathBuf,
    source: lillux::InheritedDescriptorAuthority,
) -> ryeos_engine::isolation::IsolationReadOnlyMountAuthority {
    use ryeos_engine::isolation::IsolationReadOnlyMountAuthority;
    match root {
        ryeos_state::objects::ExternalContentMountRoot::Project => {
            IsolationReadOnlyMountAuthority::new(source_path, destination, source)
        }
        ryeos_state::objects::ExternalContentMountRoot::ExecutionRuntime => {
            IsolationReadOnlyMountAuthority::new_execution_runtime(source_path, destination, source)
        }
    }
}

/// A lease kept alive for a spawned process: an open cache-generation
/// descriptor, or a large-object store lock that is closed in every fork
/// child and released only when this value drops.
pub(crate) enum RetainedLease {
    Generation {
        _descriptor: fs::File,
    },
    LargeObject {
        _lock: lillux::locks::ForkClosedLockFile,
    },
}

/// One realization's way into a launch, as the node reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExternalBindingRow {
    pub(crate) how: &'static str,
    pub(crate) id: String,
    pub(crate) manifest_hash: String,
    pub(crate) kind: String,
    pub(crate) mount_root: String,
    pub(crate) mount: String,
    pub(crate) total_bytes: u64,
}

/// Descriptor-pinned materializations and their exact cache-generation
/// leases. This value must live until the spawned process exits.
pub(crate) struct BoundExternalRealizations {
    binding_mode: ExternalRealizationBinding,
    mounts: Vec<ryeos_engine::isolation::IsolationReadOnlyMountAuthority>,
    /// Exact materialization descriptors retained independently for external
    /// guest transfer. They are kept in the same canonical order as
    /// `realized`; local mount wrappers are not reopened or unwrapped.
    guest_sources: Vec<lillux::InheritedDescriptorAuthority>,
    realized: RealizedExternalContentSet,
    /// Original cache parents returned by each materialization, in set order.
    /// A reference file realization has no cache generation, so its slot is
    /// empty: nothing of it lives in the cache to retain.
    custody_generations: Vec<Option<(lillux::PinnedDirectory, lillux::PinnedDirectory)>>,
    /// Reference file realizations handed to the trusted workload as their
    /// own inherited descriptor (only the retained-reference binding), by
    /// realization id. Each is a readable descriptor of the exact file the
    /// store leased, so the workload runs the registered inode itself.
    retained_descriptors: BTreeMap<String, lillux::InheritedDescriptorAuthority>,
    private_workspace_identity: Option<lillux::secure_fs::PinnedDirectoryIdentity>,
    /// Canonical JSON of the sealed realization set, injected into the spawn
    /// env (`RYEOS_EXTERNAL_REALIZATIONS`) so a runtime can reference the
    /// identity it executes under without re-observing any content.
    sealed_set_env: String,
    /// Node-owned runtime view that holds every entry at `<root>/<mount>`;
    /// present only for the private-runtime-view binding.
    runtime_view_root: Option<PathBuf>,
    _leases: Vec<RetainedLease>,
}

// Count admission precedes decoding, quadratic canonical-set validation, and
// descriptor work. Empty production inventories retain their existing None
// behavior; a complete-set association itself must be nonempty.
fn require_isolation_realization_count(count: usize) -> anyhow::Result<()> {
    anyhow::ensure!(
        count <= ryeos_isolation_protocol::MAX_MOUNTS,
        "isolation realization count exceeds MAX_MOUNTS"
    );
    Ok(())
}

fn require_isolation_realization_value_count(value: &serde_json::Value) -> anyhow::Result<()> {
    let entries = value
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("isolation realization inventory must be an array"))?;
    require_isolation_realization_count(entries.len())
}

impl BoundExternalRealizations {
    /// Project the same complete, generation-pinned materialization into the
    /// data-only GPU loader contract. The projection borrows both each
    /// realization and its positional descriptor from this retained owner.
    pub(crate) fn project_gpu_loader_roots<'a>(
        source: &'a std::sync::Arc<Self>,
        expected: &RealizedExternalContentSet,
        project_path: &'a Path,
    ) -> anyhow::Result<ryeos_gpu_loader_owner_contract::BorrowedGpuLoaderRealizationRoots<'a>>
    {
        Self::associate_complete_set(source, expected, project_path)?;
        ryeos_gpu_loader_owner_contract::BorrowedGpuLoaderRealizationRoots::from_retained_parts(
            &source.realized,
            &source.guest_sources,
        )
    }

    /// Borrow the same complete isolation-mounted owner after positional
    /// consistency and current descriptor-relative generation checks. The
    /// expected set and project coordinate are consistency data, not authority.
    pub(crate) fn associate_complete_set<'a>(
        source: &'a std::sync::Arc<Self>,
        expected: &RealizedExternalContentSet,
        project_path: &'a Path,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            source.binding_mode == ExternalRealizationBinding::IsolationMounts
                && source.private_workspace_identity.is_none(),
            "external association requires isolation-mounted realizations"
        );
        let count = source.realized.iter().len();
        let expected_count = expected.iter().len();
        require_isolation_realization_count(count)?;
        require_isolation_realization_count(expected_count)?;
        anyhow::ensure!(
            count != 0 && expected_count != 0,
            "external association requires nonempty complete sets"
        );
        anyhow::ensure!(
            count == expected_count
                && source.custody_generations.len() == count
                && source.guest_sources.len() == count
                && source.mounts.len() == count,
            "external association complete-set cardinality differs"
        );
        source.realized.validate()?;
        expected.validate()?;
        anyhow::ensure!(
            &source.realized == expected,
            "external association requires exact complete ordered set equality"
        );
        for (index, entry) in source.realized.iter().enumerate() {
            // Validate workload coordinates without opening daemon source paths.
            entry
                .mount_root
                .destination(Some(project_path), &entry.mount)?;
            let Some((cache, generation)) = &source.custody_generations[index] else {
                // A reference file realization is mounted straight from the
                // file the store leased, so there is no generation to rejoin;
                // the readable descriptor must still be that same file.
                anyhow::ensure!(
                    entry.kind == ExternalContentKind::File
                        && source.guest_sources[index].mount_entry_kind()?
                            == lillux::secure_fs::OpenMountEntryKind::Regular,
                    "external association reference realization is not a regular file"
                );
                continue;
            };
            cache.ensure_path_binding()?;
            generation.ensure_path_binding()?;
            // Descriptor-only pins have no pathname obligation: this named
            // child check is mandatory even when ensure_path_binding is a no-op.
            let named = cache
                .open_child_directory(OsStr::new(&entry.manifest_hash))?
                .ok_or_else(|| anyhow::anyhow!("external association named generation missing"))?;
            anyhow::ensure!(
                named.is_same_directory(generation)?,
                "external association named generation identity differs"
            );
            let guest = &source.guest_sources[index];
            match entry.kind {
                ExternalContentKind::Tree => {
                    anyhow::ensure!(
                        guest.directory_identity()? == generation.identity()?,
                        "external association tree descriptor identity differs"
                    );
                }
                ExternalContentKind::File => {
                    let current = generation
                        .open_inherited_regular(
                            OsStr::new(ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH),
                            false,
                        )?
                        .ok_or_else(|| {
                            anyhow::anyhow!("external association content file missing")
                        })?;
                    anyhow::ensure!(
                        current.file_identity()? == guest.file_identity()?,
                        "external association file descriptor identity differs"
                    );
                }
            }
            // These are observations, not an immutable-tree/loader guarantee.
            cache.ensure_path_binding()?;
            generation.ensure_path_binding()?;
            anyhow::ensure!(
                named.is_same_directory(generation)?,
                "external association retained generation identity changed"
            );
        }
        Ok(())
    }

    /// Retention inputs only; these records never grant spawn or cleanup.
    pub(crate) fn custody_records(
        &self,
    ) -> (
        &RealizedExternalContentSet,
        &[Option<(lillux::PinnedDirectory, lillux::PinnedDirectory)>],
    ) {
        (&self.realized, &self.custody_generations)
    }

    pub(crate) fn private_workspace_identity(
        &self,
    ) -> Option<&lillux::secure_fs::PinnedDirectoryIdentity> {
        self.private_workspace_identity.as_ref()
    }

    pub(crate) fn project_mount_targets(
        &self,
    ) -> impl Iterator<Item = (&str, ExternalContentKind)> {
        self.realized
            .iter()
            .filter(|entry| {
                entry.mount_root == ryeos_state::objects::ExternalContentMountRoot::Project
            })
            .map(|entry| (entry.mount.as_str(), entry.kind))
    }

    pub(crate) fn mounts(&self) -> &[ryeos_engine::isolation::IsolationReadOnlyMountAuthority] {
        &self.mounts
    }

    /// How each realization of this launch reached the process, one row per
    /// realization in set order: mounted read-only from its cache generation,
    /// mounted from the reference file the store holds, retained as a
    /// reference descriptor, or copied into a private root.
    pub(crate) fn binding_rows(&self) -> Vec<ExternalBindingRow> {
        self.realized
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let from_generation = self
                    .custody_generations
                    .get(index)
                    .is_some_and(Option::is_some);
                let how = match (self.binding_mode, from_generation) {
                    (ExternalRealizationBinding::IsolationMounts, true) => {
                        "mounted_from_cache_generation"
                    }
                    (ExternalRealizationBinding::IsolationMounts, false) => {
                        "mounted_from_reference_file"
                    }
                    (ExternalRealizationBinding::RetainedReferences, false) => {
                        "retained_reference_descriptor"
                    }
                    (ExternalRealizationBinding::PrivateWorkspace, _) => "copied_into_private_root",
                    (
                        ExternalRealizationBinding::PrivateRuntimeView
                        | ExternalRealizationBinding::RetainedReferences,
                        _,
                    ) => "copied_into_private_runtime_view",
                };
                ExternalBindingRow {
                    how,
                    id: entry.id.clone(),
                    manifest_hash: entry.manifest_hash.clone(),
                    kind: format!("{:?}", entry.kind),
                    mount_root: format!("{:?}", entry.mount_root),
                    mount: entry.mount.clone(),
                    total_bytes: entry.total_bytes,
                }
            })
            .collect()
    }

    /// The node's own line for each realization of a launch: how it reached
    /// the process, so a reader of the node log sees a mount or a copy and
    /// does not infer it from the absence of copied bytes.
    pub(crate) fn emit_binding_metrics(&self, thread_id: &str) {
        for row in self.binding_rows() {
            tracing::info!(
                target: "ryeos.metrics",
                operation = "external_realization_binding",
                thread_id,
                binding = row.how,
                realization = %row.id,
                manifest_hash = %row.manifest_hash,
                kind = %row.kind,
                mount_root = %row.mount_root,
                mount = %row.mount,
                total_bytes = row.total_bytes,
                "external realization binding"
            );
        }
    }

    pub(crate) fn sealed_set_env(&self) -> &str {
        &self.sealed_set_env
    }

    /// How the consumer locates the realized roots: a node-owned private view
    /// is addressed through `RYEOS_EXTERNAL_ROOT`, every other binding uses the
    /// fixed logical namespace.
    pub(crate) fn delivery(&self) -> ryeos_state::objects::ExternalRealizationDelivery {
        match self.binding_mode {
            ExternalRealizationBinding::PrivateRuntimeView
            | ExternalRealizationBinding::RetainedReferences => {
                ryeos_state::objects::ExternalRealizationDelivery::PrivateDescriptorRoot
            }
            _ => ryeos_state::objects::ExternalRealizationDelivery::FixedNamespace,
        }
    }

    /// Spawn environment naming a private runtime view and its delivery. Empty
    /// for every binding that is addressed through the fixed namespace.
    pub(crate) fn delivery_env_bindings(
        &self,
    ) -> anyhow::Result<Vec<ryeos_app::env_contract::EnvBinding>> {
        let Some(root) = self.runtime_view_root() else {
            return Ok(Vec::new());
        };
        let root = root
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("private runtime view root is not valid UTF-8"))?;
        Ok(vec![
            ryeos_app::env_contract::EnvBinding::new(
                "RYEOS_EXTERNAL_ROOT",
                root,
                ryeos_app::env_contract::EnvSourceDetail::EnginePlanEnv,
            ),
            ryeos_app::env_contract::EnvBinding::new(
                "RYEOS_EXTERNAL_DELIVERY",
                serde_json::to_string(&self.delivery())?,
                ryeos_app::env_contract::EnvSourceDetail::EnginePlanEnv,
            ),
        ])
    }

    /// Absolute path of the private runtime view, when this binding used one.
    pub(crate) fn runtime_view_root(&self) -> Option<&Path> {
        self.runtime_view_root.as_deref()
    }

    /// Descriptor delivery document for the reference file realizations this
    /// binding hands over as their own inherited descriptor, or `None` when
    /// every realization sits in the runtime view. It names each file by
    /// realization id and descriptor number, so the trusted workload adopts
    /// exactly the descriptors [`Self::retained_descriptors`] keeps open.
    pub(crate) fn descriptor_delivery_env(&self) -> anyhow::Result<Option<String>> {
        if self.retained_descriptors.is_empty() {
            return Ok(None);
        }
        let mut coordinates = BTreeMap::new();
        for (id, authority) in &self.retained_descriptors {
            coordinates.insert(
                id.clone(),
                authority
                    .inherited_descriptor()
                    .map_err(anyhow::Error::msg)?,
            );
        }
        let document = ryeos_state::objects::ExternalRealizationDescriptors::new(coordinates)?;
        Ok(Some(lillux::canonical_json(&serde_json::to_value(
            document,
        )?)?))
    }

    /// The descriptors the spawn must inherit so the document from
    /// [`Self::descriptor_delivery_env`] is true in the child. They share
    /// ownership with this binding; the lease that keeps each file leased
    /// stays here.
    pub(crate) fn retained_descriptors(&self) -> Vec<lillux::InheritedDescriptorAuthority> {
        self.retained_descriptors.values().cloned().collect()
    }

    /// Bind a pre-admitted command coordinate to the exact materialized tree
    /// that this launch will mount. The realization set and mount vector are
    /// built in the same canonical order below; all portable identity remains
    /// in the caller's retained command closure.
    pub(crate) fn bind_realization_member_command(
        &self,
        isolation: &ryeos_engine::isolation::IsolationRuntime,
        realization_id: &str,
        manifest_hash: &str,
        mount_root: ryeos_state::objects::ExternalContentMountRoot,
        mount: &str,
        relative_path: &Path,
        executable_blob_hash: &str,
    ) -> anyhow::Result<ryeos_engine::isolation::IsolationAdmittedCommand> {
        let index = self
            .realized
            .iter()
            .position(|entry| entry.id == realization_id)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "realization command `{realization_id}` is absent from the materialized set"
                )
            })?;
        let realized = self
            .realized
            .iter()
            .nth(index)
            .expect("realization index came from the same retained set");
        if realized.manifest_hash != manifest_hash
            || realized.mount_root != mount_root
            || realized.mount != mount
            || realized.kind != ryeos_state::objects::ExternalContentKind::Tree
            || realized.mode != ryeos_state::objects::ExternalContentMode::Pinned
        {
            anyhow::bail!(
                "materialized realization `{realization_id}` contradicts its admitted command coordinate"
            );
        }
        let authority = self.mounts.get(index).ok_or_else(|| {
            anyhow::anyhow!("realization-member command requires an enforced read-only tree mount")
        })?;
        Ok(isolation
            .bind_admitted_realization_member_command(
                authority,
                relative_path,
                executable_blob_hash,
            )?
            .into())
    }

    /// Promote a signed producer recipe's member without accepting mount
    /// coordinates from the callback, recipe, or serialized environment.
    /// The retained realization set is the sole source of those coordinates.
    pub(crate) fn bind_recipe_member_command(
        &self,
        isolation: &ryeos_engine::isolation::IsolationRuntime,
        realization_id: &str,
        manifest_hash: &str,
        relative_path: &Path,
        executable_sha256: &str,
    ) -> anyhow::Result<ryeos_engine::isolation::IsolationAdmittedCommand> {
        let realized = self
            .realized
            .iter()
            .find(|entry| entry.id == realization_id)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "producer realization `{realization_id}` is absent from the retained set"
                )
            })?;
        self.bind_realization_member_command(
            isolation,
            realization_id,
            manifest_hash,
            realized.mount_root,
            &realized.mount,
            relative_path,
            executable_sha256,
        )
    }

    pub(crate) fn into_spawn_parts(
        self,
    ) -> (
        Vec<ryeos_engine::isolation::IsolationReadOnlyMountAuthority>,
        String,
        Vec<RetainedLease>,
    ) {
        (self.mounts, self.sealed_set_env, self._leases)
    }

    pub(crate) fn into_external_guest_parts(
        self,
    ) -> (
        RealizedExternalContentSet,
        Vec<lillux::InheritedDescriptorAuthority>,
        Vec<RetainedLease>,
    ) {
        (self.realized, self.guest_sources, self._leases)
    }
}

/// Complete the target-local half of a realization-member command admission.
/// The app-owned plan retains the portable coordinate; this executor-owned
/// bridge may only select from the exact materialization already prepared for
/// the same spawn. It introduces no new lookup, cache, or command authority.
pub(crate) fn bind_prepared_realization_command(
    plan: &mut ryeos_app::thread_lifecycle::PreparedItemPlan,
    external: Option<&BoundExternalRealizations>,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
) -> anyhow::Result<()> {
    let admitted = {
        let Some(command) = plan.realization_command() else {
            return Ok(());
        };
        let external = external.ok_or_else(|| {
            anyhow::anyhow!("realization-member command has no materialized realization set")
        })?;
        external.bind_realization_member_command(
            isolation,
            command.realization_id(),
            command.manifest_hash(),
            command.mount_root(),
            command.mount(),
            command.relative_path(),
            command.executable_blob_hash(),
        )?
    };
    plan.bind_realization_command_authority(admitted)
}

/// Operational ceiling for the materialization cache as a whole. Redeemability
/// never depends on this cache — an evicted generation re-materializes from
/// CAS, whose blobs are capsule-protected — so the budget is free to be
/// modest. Live generations are lease-protected and never counted against
/// eviction eligibility.
const MAX_EXTERNAL_MATERIALIZATION_CACHE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// A crashed build's staging directory is torn down once clearly abandoned.
/// A live staging is always younger than this: a build publishes or cleans
/// up within one materialization call.
const STALE_STAGING_MAX_AGE: lillux::time::Duration =
    lillux::time::Duration::from_secs(24 * 60 * 60);

struct ExternalMaterializationCache {
    root: PathBuf,
}

/// A one-shot descriptor unlink offered only while both generation locks are
/// held. A pin callback may preserve it; worker hashes cannot construct it.
enum ExternalRepairAuthority<'a> {
    Protected(&'a ryeos_app::state_store::StateStore),
    /// Output restoration has CAS authority but no current process pin owner.
    /// It may use a valid generation or build an absent one; it may not delete.
    PreserveOnly,
    #[cfg(test)]
    LeaseOnlyStorageTest,
}

struct ExternalGenerationRetirement<'a> {
    root: &'a lillux::PinnedDirectory,
    directory: &'a lillux::PinnedDirectory,
    generation: &'a str,
}

impl ExternalGenerationRetirement<'_> {
    fn remove(self) -> anyhow::Result<bool> {
        self.root.ensure_path_binding()?;
        self.directory.remove_contents_recursive()?;
        self.root
            .remove_empty_child_if_same(OsStr::new(self.generation), self.directory)
            .map(|receipt| receipt.is_some())
    }
}

struct MaterializedExternalGeneration {
    cache_root: lillux::PinnedDirectory,
    root: lillux::PinnedDirectory,
    source_path: PathBuf,
    source: lillux::InheritedDescriptorAuthority,
    leases: Vec<RetainedLease>,
}

impl MaterializedExternalGeneration {
    /// Guest transport and verification need readable file bytes, while the
    /// local mount source deliberately retains an O_PATH authority. Derive the
    /// readable handle from the held generation and rejoin its exact inode;
    /// never reopen the diagnostic source_path or replace the generation lease.
    fn guest_source(
        &self,
        kind: ExternalContentKind,
    ) -> anyhow::Result<lillux::InheritedDescriptorAuthority> {
        match kind {
            ExternalContentKind::Tree => Ok(self.source.clone()),
            ExternalContentKind::File => {
                let expected = self.source.file_identity()?;
                let readable = self
                    .root
                    .open_inherited_regular(
                        OsStr::new(ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH),
                        false,
                    )?
                    .ok_or_else(|| {
                        anyhow::anyhow!("guest file realization lost its retained content entry")
                    })?;
                anyhow::ensure!(
                    readable.file_identity()? == expected
                        && self.source.file_identity()? == expected,
                    "guest file realization changed its exact materialized file identity"
                );
                Ok(readable)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExternalRealizationBinding {
    /// The isolation adapter installs descriptor-pinned, read-only mounts.
    IsolationMounts,
    /// Disabled isolation has no mount namespace. A daemon-owned, otherwise
    /// empty workspace receives a private exact copy before the process is
    /// born. This preserves realization identity without writing into a live
    /// project or exposing the shared materialization cache to the child.
    PrivateWorkspace,
    /// A daemon-owned runtime view receives every logical mount root. The
    /// trusted structured-session bridge resolves these copies through
    /// retained descriptors rather than claiming a read-only namespace.
    PrivateRuntimeView,
    /// A private runtime view like [`Self::PrivateRuntimeView`], except that a
    /// file realization held by reference in an import root the node proved
    /// immutable is not copied into it. The premise of a private copy is that
    /// the workload could change shared bytes; for such a file that is false
    /// by measurement, so the trusted bridge receives a retained descriptor
    /// of the leased file itself. Realizations the store owns are copied into
    /// the view exactly as under `PrivateRuntimeView`.
    RetainedReferences,
}

static PRIVATE_MATERIALIZATION_COPY_LIMIT: AtomicU64 = AtomicU64::new(0);

/// Arm the node-owned aggregate allowance used only when descriptor reflinks
/// are unavailable while constructing one private admitted-input root.
pub fn arm_private_materialization_copy_limit(limit: u64) -> anyhow::Result<()> {
    if limit == 0 {
        anyhow::bail!("private materialization copy limit must be greater than zero");
    }
    PRIVATE_MATERIALIZATION_COPY_LIMIT.store(limit, Ordering::Release);
    Ok(())
}

#[derive(Debug)]
pub(crate) struct PrivateMaterializationBudget {
    state: Mutex<PrivateMaterializationState>,
}

#[derive(Debug)]
struct PrivateMaterializationState {
    copy_limit_bytes: u64,
    remaining_copy_bytes: u64,
    copied_files: u64,
    copied_bytes: u64,
    reflinked_files: u64,
    materialization_micros: u64,
}

impl PrivateMaterializationBudget {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            state: Mutex::new(PrivateMaterializationState {
                copy_limit_bytes: limit,
                remaining_copy_bytes: limit,
                copied_files: 0,
                copied_bytes: 0,
                reflinked_files: 0,
                materialization_micros: 0,
            }),
        }
    }

    pub(crate) fn materialize_regular(
        &self,
        target_parent: &lillux::PinnedDirectory,
        target_name: &OsStr,
        source: &fs::File,
        expected_size: u64,
        mode: u32,
    ) -> anyhow::Result<()> {
        let started = lillux::time::MonotonicTimer::start();
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("private materialization copy budget lock is poisoned"))?;
        let outcome = target_parent.materialize_private_regular_child(
            target_name,
            source,
            expected_size,
            mode,
            &mut state.remaining_copy_bytes,
        )?;
        match outcome {
            lillux::secure_fs::PrivateFileMaterialization::Reflink => {
                state.reflinked_files = state.reflinked_files.saturating_add(1);
            }
            lillux::secure_fs::PrivateFileMaterialization::Copied => {
                state.copied_files = state.copied_files.saturating_add(1);
                state.copied_bytes = state.copied_bytes.saturating_add(expected_size);
            }
        }
        state.materialization_micros = state
            .materialization_micros
            .saturating_add(started.elapsed_micros());
        Ok(())
    }

    pub(crate) fn emit_metrics(&self, thread_id: &str) -> anyhow::Result<()> {
        let state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("private materialization copy budget lock is poisoned"))?;
        tracing::info!(
            target: "ryeos.metrics",
            operation = "private_input_materialization",
            thread_id,
            reflinked_files = state.reflinked_files,
            copied_files = state.copied_files,
            copied_bytes = state.copied_bytes,
            copy_limit_bytes = state.copy_limit_bytes,
            copy_remaining_bytes = state.remaining_copy_bytes,
            materialization_micros = state.materialization_micros,
            "private input materialization summary"
        );
        Ok(())
    }
}

pub(crate) fn private_materialization_budget() -> anyhow::Result<PrivateMaterializationBudget> {
    let limit = PRIVATE_MATERIALIZATION_COPY_LIMIT.load(Ordering::Acquire);
    if limit == 0 {
        anyhow::bail!("node private materialization copy limit is not armed");
    }
    Ok(PrivateMaterializationBudget::new(limit))
}

impl ExternalMaterializationCache {
    fn from_runtime_state_root(runtime_state_root: &Path) -> Self {
        Self {
            root: runtime_state_root.join("external-content-cache"),
        }
    }

    #[cfg(test)]
    fn materialize(
        &self,
        cas: &lillux::CasStore,
        closure: &ryeos_state::VerifiedExternalContentClosure,
        kind: ExternalContentKind,
    ) -> anyhow::Result<MaterializedExternalGeneration> {
        self.materialize_with(
            cas,
            closure,
            kind,
            ExternalRepairAuthority::LeaseOnlyStorageTest,
        )
    }

    fn materialize_with(
        &self,
        cas: &lillux::CasStore,
        closure: &ryeos_state::VerifiedExternalContentClosure,
        kind: ExternalContentKind,
        repair: ExternalRepairAuthority<'_>,
    ) -> anyhow::Result<MaterializedExternalGeneration> {
        let manifest_hash = closure.manifest_hash();
        let root = lillux::PinnedDirectory::open_or_create(&self.root)?;
        let locks = root.open_or_create_child(OsStr::new(".locks"), 0o700)?;
        let lease = lillux::try_retain_fork_sensitive_descriptors()?;
        let lock = locks
            .open_pinned_regular_create(OsStr::new(manifest_hash), true, false, 0o600)?
            .into_fork_closed_lock(&lease);
        drop(lease);
        lock.lock_exclusive()?;

        let generation = match root.open_child_directory(OsStr::new(manifest_hash))? {
            Some(existing) => match verify_materialized_tree(&existing, closure.manifest()) {
                Ok(()) => existing,
                Err(error) => {
                    tracing::warn!(
                        manifest_hash,
                        %error,
                        "discarding invalid external-content materialization"
                    );
                    Self::repair_generation(&root, &existing, manifest_hash, repair)?;
                    self.build_generation(cas, &root, closure)?
                }
            },
            None => self.build_generation(cas, &root, closure)?,
        };
        verify_materialized_tree(&generation, closure.manifest())?;

        let leases = root.open_or_create_child(OsStr::new(".leases"), 0o700)?;
        let lease =
            leases.open_pinned_regular_create(OsStr::new(manifest_hash), true, false, 0o600)?;
        lease.lock_shared()?;
        // Recency signal for the sweep: every use refreshes the lease file's
        // modification time. Best-effort — eviction order is a policy, not a
        // correctness input.
        let _ = lease.refresh_modification_time();
        // Retain a clone of the exact open file description as the process
        // lifeline. Lillux owns the shared-lock mechanics and its release.
        let lease_lifeline = lease.try_clone_descriptor()?;

        let (source_path, source) = match kind {
            ExternalContentKind::Tree => (
                generation.path().to_path_buf(),
                generation.inherited_descriptor_authority()?,
            ),
            ExternalContentKind::File => {
                let name = OsStr::new(ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH);
                let source = generation
                    .open_inherited_mount_entry(name)?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "file realization {manifest_hash} has no materialized content entry"
                        )
                    })?;
                (generation.path().join(name), source)
            }
        };
        drop(lock);
        Ok(MaterializedExternalGeneration {
            cache_root: root,
            root: generation,
            source_path,
            source,
            leases: vec![RetainedLease::Generation {
                _descriptor: lease_lifeline,
            }],
        })
    }

    #[cfg(test)]
    fn materialize_large(
        &self,
        cas: &lillux::CasStore,
        store: &ryeos_state::LargeObjectStore,
        manifest_hash: &str,
        manifest: &ryeos_state::objects::ExternalLargeContentManifestObject,
        kind: ExternalContentKind,
    ) -> anyhow::Result<MaterializedExternalGeneration> {
        self.materialize_large_with(
            cas,
            store,
            manifest_hash,
            manifest,
            kind,
            ExternalRepairAuthority::LeaseOnlyStorageTest,
        )
    }

    fn materialize_large_with(
        &self,
        cas: &lillux::CasStore,
        store: &ryeos_state::LargeObjectStore,
        manifest_hash: &str,
        manifest: &ryeos_state::objects::ExternalLargeContentManifestObject,
        kind: ExternalContentKind,
        repair: ExternalRepairAuthority<'_>,
    ) -> anyhow::Result<MaterializedExternalGeneration> {
        let mut large_sources = BTreeMap::new();
        for entry in &manifest.entries {
            let Some(file_sha256) = entry.file_sha256.as_deref() else {
                continue;
            };
            let executable = large_entry_is_executable(entry);
            let key = (file_sha256.to_owned(), executable);
            if large_sources.contains_key(&key) {
                continue;
            }
            let size = entry.size.expect("validated large file has a size");
            let leased = if executable {
                store.lease_executable_object(file_sha256, size)?
            } else {
                store.lease_object(file_sha256, size)?
            };
            large_sources.insert(key, leased);
        }

        let root = lillux::PinnedDirectory::open_or_create(&self.root)?;
        let locks = root.open_or_create_child(OsStr::new(".locks"), 0o700)?;
        let lease = lillux::try_retain_fork_sensitive_descriptors()?;
        let lock = locks
            .open_pinned_regular_create(OsStr::new(manifest_hash), true, false, 0o600)?
            .into_fork_closed_lock(&lease);
        drop(lease);
        lock.lock_exclusive()?;

        let generation = match root.open_child_directory(OsStr::new(manifest_hash))? {
            Some(existing) => {
                match verify_large_materialized_tree(
                    &existing,
                    manifest,
                    LargeMaterializationVerification::SharedObjects(&large_sources),
                ) {
                    Ok(()) => existing,
                    Err(error) => {
                        tracing::warn!(
                            manifest_hash,
                            %error,
                            "discarding invalid large-content materialization"
                        );
                        Self::repair_generation(&root, &existing, manifest_hash, repair)?;
                        self.build_large_generation(
                            cas,
                            store,
                            &root,
                            manifest_hash,
                            manifest,
                            &large_sources,
                        )?
                    }
                }
            }
            None => self.build_large_generation(
                cas,
                store,
                &root,
                manifest_hash,
                manifest,
                &large_sources,
            )?,
        };
        verify_large_materialized_tree(
            &generation,
            manifest,
            LargeMaterializationVerification::SharedObjects(&large_sources),
        )?;

        let leases = root.open_or_create_child(OsStr::new(".leases"), 0o700)?;
        let generation_lease =
            leases.open_pinned_regular_create(OsStr::new(manifest_hash), true, false, 0o600)?;
        generation_lease.lock_shared()?;
        let _ = generation_lease.refresh_modification_time();
        let generation_lease_lifeline = generation_lease.try_clone_descriptor()?;

        let (source_path, source) = match kind {
            ExternalContentKind::Tree => (
                generation.path().to_path_buf(),
                generation.inherited_descriptor_authority()?,
            ),
            ExternalContentKind::File => {
                let name = OsStr::new(ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH);
                let source = generation
                    .open_inherited_mount_entry(name)?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "file realization {manifest_hash} has no materialized content entry"
                        )
                    })?;
                (generation.path().join(name), source)
            }
        };
        let mut retained_leases = Vec::with_capacity(large_sources.len() + 1);
        retained_leases.push(RetainedLease::Generation {
            _descriptor: generation_lease_lifeline,
        });
        for leased in large_sources.into_values() {
            let (_, _, lease) = leased.into_parts();
            retained_leases.push(RetainedLease::LargeObject { _lock: lease });
        }
        drop(lock);
        Ok(MaterializedExternalGeneration {
            cache_root: root,
            root: generation,
            source_path,
            source,
            leases: retained_leases,
        })
    }

    fn build_large_generation(
        &self,
        cas: &lillux::CasStore,
        store: &ryeos_state::LargeObjectStore,
        root: &lillux::PinnedDirectory,
        manifest_hash: &str,
        manifest: &ryeos_state::objects::ExternalLargeContentManifestObject,
        large_sources: &LargeSources,
    ) -> anyhow::Result<lillux::PinnedDirectory> {
        let (staging_name, staging) =
            root.create_unique_child(&format!(".{manifest_hash}.staging"), 0o700)?;
        let result = (|| {
            for entry in &manifest.entries {
                let (parent, name) = ensure_materialization_parent(&staging, &entry.path)?;
                match entry.kind {
                    ryeos_state::objects::ExternalContentManifestEntryKind::Dir => {
                        parent.create_child(&name, 0o755)?;
                    }
                    ryeos_state::objects::ExternalContentManifestEntryKind::File => {
                        let mode = entry.mode.expect("validated file entry has a mode");
                        if let Some(blob_hash) = entry.blob_hash.as_deref() {
                            let written = cas
                                .materialize_blob_to_new_regular(blob_hash, &parent, &name, mode)?;
                            if Some(written) != entry.size {
                                anyhow::bail!(
                                    "materialized large-tree CAS file {} has the wrong size",
                                    entry.path
                                );
                            }
                        } else {
                            let file_sha256 = entry
                                .file_sha256
                                .as_deref()
                                .expect("validated file has one storage tier");
                            let executable = large_entry_is_executable(entry);
                            let leased = large_sources
                                .get(&(file_sha256.to_owned(), executable))
                                .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "large-content object {file_sha256} lost its launch lease"
                                )
                            })?;
                            if leased.is_reference() {
                                // The bytes live in an import root the store does not
                                // own, so the generation holds its own copy of them
                                // (reflinked when the filesystem allows) at the
                                // manifest's mode, verified by digest below.
                                let size = entry.size.expect("validated large file has a size");
                                let mut copy_allowance = size;
                                parent.materialize_private_regular_child(
                                    &name,
                                    leased.file(),
                                    size,
                                    mode,
                                    &mut copy_allowance,
                                )?;
                            } else if executable {
                                store.link_executable_object_into(
                                    file_sha256,
                                    &parent,
                                    &name,
                                    leased.file(),
                                )?;
                            } else {
                                store.link_object_into(
                                    file_sha256,
                                    &parent,
                                    &name,
                                    leased.file(),
                                )?;
                            }
                        }
                    }
                    ryeos_state::objects::ExternalContentManifestEntryKind::Symlink => {
                        let target = large_symlink_target_bytes(entry)?;
                        parent.create_symlink(&name, &target)?;
                    }
                }
            }
            verify_large_materialized_tree(
                &staging,
                manifest,
                LargeMaterializationVerification::SharedObjects(large_sources),
            )?;
            root.rename_child_directory_noreplace(
                &staging_name,
                OsStr::new(manifest_hash),
                &staging,
            )?;
            root.open_child_directory(OsStr::new(manifest_hash))?
                .ok_or_else(|| anyhow::anyhow!("published large-content generation disappeared"))
        })();
        if result.is_err() {
            let _ = staging.remove_contents_recursive();
            let _ = root
                .remove_empty_child_if_same(&staging_name, &staging)
                .map(|receipt| receipt.is_some());
        }
        result
    }

    fn build_generation(
        &self,
        cas: &lillux::CasStore,
        root: &lillux::PinnedDirectory,
        closure: &ryeos_state::VerifiedExternalContentClosure,
    ) -> anyhow::Result<lillux::PinnedDirectory> {
        let manifest_hash = closure.manifest_hash();
        let (staging_name, staging) =
            root.create_unique_child(&format!(".{manifest_hash}.staging"), 0o700)?;
        let result = (|| {
            for entry in &closure.manifest().entries {
                let (parent, name) = ensure_materialization_parent(&staging, &entry.path)?;
                match entry.kind {
                    ryeos_state::objects::ExternalContentManifestEntryKind::Dir => {
                        parent.create_child(&name, 0o755)?;
                    }
                    ryeos_state::objects::ExternalContentManifestEntryKind::File => {
                        let written = cas.materialize_blob_to_new_regular(
                            entry
                                .blob_hash
                                .as_deref()
                                .expect("validated file entry has a blob hash"),
                            &parent,
                            &name,
                            entry.mode.expect("validated file entry has a mode"),
                        )?;
                        if Some(written) != entry.size {
                            anyhow::bail!(
                                "materialized external file {} has size {written}, expected {:?}",
                                entry.path,
                                entry.size
                            );
                        }
                    }
                    ryeos_state::objects::ExternalContentManifestEntryKind::Symlink => {
                        let target = symlink_target_bytes(entry)?;
                        parent.create_symlink(&name, &target)?;
                    }
                }
            }
            verify_materialized_tree(&staging, closure.manifest())?;
            root.rename_child_directory_noreplace(
                &staging_name,
                OsStr::new(manifest_hash),
                &staging,
            )?;
            root.open_child_directory(OsStr::new(manifest_hash))?
                .ok_or_else(|| anyhow::anyhow!("published external-content generation disappeared"))
        })();
        if result.is_err() {
            let _ = staging.remove_contents_recursive();
            let _ = root
                .remove_empty_child_if_same(&staging_name, &staging)
                .map(|receipt| receipt.is_some());
        }
        result
    }

    /// Called only beneath the ORIGINAL held construction lock. Never
    /// reacquire that flock. Take an exclusive lease before consulting pins.
    fn repair_generation(
        root: &lillux::PinnedDirectory,
        directory: &lillux::PinnedDirectory,
        generation: &str,
        authority: ExternalRepairAuthority<'_>,
    ) -> anyhow::Result<()> {
        let leases = root.open_or_create_child(OsStr::new(".leases"), 0o700)?;
        let lease =
            leases.open_pinned_regular_create(OsStr::new(generation), true, false, 0o600)?;
        if !lease.try_lock_exclusive()? {
            anyhow::bail!("external-content repair refused a leased generation");
        }
        let operation = ExternalGenerationRetirement {
            root,
            directory,
            generation,
        };
        let removed = match authority {
            ExternalRepairAuthority::Protected(store) => Self::retire_protected(store, operation)?,
            ExternalRepairAuthority::PreserveOnly => {
                anyhow::bail!("external-content repair requires current process pin authority")
            }
            #[cfg(test)]
            ExternalRepairAuthority::LeaseOnlyStorageTest => operation.remove()?,
        };
        if !removed {
            anyhow::bail!("external-content repair refused a retained or changed generation");
        }
        Ok(())
    }

    fn retire_protected(
        store: &ryeos_app::state_store::StateStore,
        operation: ExternalGenerationRetirement<'_>,
    ) -> anyhow::Result<bool> {
        let authority = store.pinned_state_authority()?;
        let runtime = authority.runtime_directory();
        runtime.ensure_path_binding()?;
        let expected = runtime
            .open_child_directory(OsStr::new("external-content-cache"))?
            .ok_or_else(|| anyhow::anyhow!("protected external cache namespace is missing"))?;
        expected.ensure_path_binding()?;
        operation.root.ensure_path_binding()?;
        if operation.root.identity()? != expected.identity()? {
            anyhow::bail!("external retirement belongs to a different runtime namespace");
        }
        store.with_process_resource_materialization_pins(|pins| {
            use ryeos_app::runtime_db::process_resource_custody::{
                ProcessMaterializationCache, ProcessMaterializationCustody,
            };
            if pins.contains(&ProcessMaterializationCustody {
                cache: ProcessMaterializationCache::ExternalContent,
                manifest_hash: operation.generation.to_owned(),
            }) {
                return Ok(false);
            }
            operation.remove()
        })
    }

    fn sweep(&self, state_store: &ryeos_app::state_store::StateStore) -> anyhow::Result<()> {
        self.sweep_to_budget_protected(MAX_EXTERNAL_MATERIALIZATION_CACHE_BYTES, state_store)
    }

    fn sweep_to_budget_protected(
        &self,
        budget: u64,
        state_store: &ryeos_app::state_store::StateStore,
    ) -> anyhow::Result<()> {
        self.sweep_to_budget_with(budget, |retirement| {
            Self::retire_protected(state_store, retirement)
        })
    }

    #[cfg(test)]
    fn sweep_to_budget(&self, budget: u64) -> anyhow::Result<()> {
        self.sweep_to_budget_with(budget, |operation| operation.remove())
    }

    /// Best-effort, lease-respecting sweep back under the given byte budget.
    ///
    /// A generation is reclaimable only when the sweep wins BOTH its build
    /// lock and its lease file exclusively without blocking. `materialize`
    /// acquires the shared lease before releasing the build lock, so a live
    /// user can never lose both races. Eviction is operational, never a
    /// correctness event: a later bind re-materializes from CAS.
    fn sweep_to_budget_with(
        &self,
        budget: u64,
        mut retire: impl FnMut(ExternalGenerationRetirement<'_>) -> anyhow::Result<bool>,
    ) -> anyhow::Result<()> {
        let Some(root) = lillux::PinnedDirectory::open(&self.root)? else {
            return Ok(());
        };
        let locks = root.open_or_create_child(OsStr::new(".locks"), 0o700)?;
        let leases = root.open_or_create_child(OsStr::new(".leases"), 0o700)?;
        let mut generations = Vec::new();
        let mut total_bytes = 0u64;
        for entry in root.entries_no_follow()? {
            if entry.entry_type != lillux::PinnedEntryType::Directory {
                continue;
            }
            let Some(name) = entry.name.to_str().map(str::to_owned) else {
                continue;
            };
            if name == ".locks" || name == ".leases" {
                continue;
            }
            let Some(directory) = root.open_child_directory(OsStr::new(&name))? else {
                continue;
            };
            if name.starts_with('.') {
                let abandoned = directory
                    .modification_age()?
                    .is_some_and(|age| age > STALE_STAGING_MAX_AGE);
                if abandoned {
                    directory.remove_contents_recursive()?;
                    let _ = root
                        .remove_empty_child_if_same(OsStr::new(&name), &directory)
                        .map(|receipt| receipt.is_some());
                }
                continue;
            }
            let bytes = directory_content_bytes(&directory)?;
            let recency = match leases.open_pinned_regular(OsStr::new(&name), false)? {
                Some(file) => file.modification_time()?,
                None => None,
            };
            total_bytes = total_bytes.saturating_add(bytes);
            generations.push((name, bytes, recency));
        }
        if total_bytes <= budget {
            return Ok(());
        }
        // Oldest first; a generation with no lease record sorts oldest.
        generations.sort_by_key(|(_, _, recency)| *recency);
        for (name, bytes, _) in generations {
            if total_bytes <= budget {
                break;
            }
            let lock = locks.open_pinned_regular_create(OsStr::new(&name), true, false, 0o600)?;
            if !lock.try_lock_exclusive()? {
                continue;
            }
            let lease = leases.open_pinned_regular_create(OsStr::new(&name), true, false, 0o600)?;
            if !lease.try_lock_exclusive()? {
                drop(lease);
                drop(lock);
                continue;
            }
            let Some(directory) = root.open_child_directory(OsStr::new(&name))? else {
                continue;
            };
            if retire(ExternalGenerationRetirement {
                root: &root,
                directory: &directory,
                generation: &name,
            })? {
                total_bytes = total_bytes.saturating_sub(bytes);
                tracing::info!(
                    manifest_hash = %name,
                    bytes,
                    "evicted external-content materialization"
                );
            }
            drop(lease);
            drop(lock);
        }
        Ok(())
    }
}

/// Sum of regular-file bytes under one materialized generation, walked
/// descriptor-relative. Symlink targets and directory entries are noise at
/// this granularity.
fn directory_content_bytes(directory: &lillux::PinnedDirectory) -> anyhow::Result<u64> {
    let mut total = 0u64;
    for entry in directory.entries_no_follow()? {
        match entry.entry_type {
            lillux::PinnedEntryType::Directory => {
                if let Some(child) = directory.open_child_directory(&entry.name)? {
                    total = total.saturating_add(directory_content_bytes(&child)?);
                }
            }
            lillux::PinnedEntryType::Regular => {
                if let Some(file) = directory.open_regular(&entry.name, false)? {
                    total = total.saturating_add(file.metadata()?.len());
                }
            }
            _ => {}
        }
    }
    Ok(total)
}

fn open_materialization_parent(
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
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "verified external materialization lost directory component `{component}`"
                )
            })?;
    }
    anyhow::bail!("external materialization path is empty")
}

fn copy_open_regular_to_new(
    source: &fs::File,
    target_parent: &lillux::PinnedDirectory,
    target_name: &OsStr,
    expected_size: u64,
    mode: u32,
    budget: &PrivateMaterializationBudget,
) -> anyhow::Result<()> {
    budget.materialize_regular(target_parent, target_name, source, expected_size, mode)?;
    Ok(())
}

fn copy_materialized_tree(
    source: &lillux::PinnedDirectory,
    target: &lillux::PinnedDirectory,
    manifest: &ryeos_state::objects::ExternalContentManifestObject,
    budget: &PrivateMaterializationBudget,
) -> anyhow::Result<()> {
    for entry in &manifest.entries {
        let (target_parent, target_name) = ensure_materialization_parent(target, &entry.path)?;
        match entry.kind {
            ryeos_state::objects::ExternalContentManifestEntryKind::Dir => {
                target_parent.create_child(&target_name, 0o755)?;
            }
            ryeos_state::objects::ExternalContentManifestEntryKind::File => {
                let (source_parent, source_name) =
                    open_materialization_parent(source, &entry.path)?;
                let source_file = source_parent
                    .open_regular(&source_name, false)?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "verified external materialization lost file {}",
                            entry.path
                        )
                    })?;
                copy_open_regular_to_new(
                    &source_file,
                    &target_parent,
                    &target_name,
                    entry.size.expect("validated file entry has a size"),
                    entry.mode.expect("validated file entry has a mode"),
                    budget,
                )?;
            }
            ryeos_state::objects::ExternalContentManifestEntryKind::Symlink => {
                let (source_parent, source_name) =
                    open_materialization_parent(source, &entry.path)?;
                let target_bytes = source_parent
                    .read_symlink_target(
                        &source_name,
                        ryeos_state::objects::MAX_SYMLINK_TARGET_BYTES as usize,
                    )?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "verified external materialization lost symlink {}",
                            entry.path
                        )
                    })?;
                target_parent.create_symlink(&target_name, &target_bytes)?;
            }
        }
    }
    Ok(())
}

fn copy_large_materialized_tree(
    source: &lillux::PinnedDirectory,
    target: &lillux::PinnedDirectory,
    manifest: &ryeos_state::objects::ExternalLargeContentManifestObject,
    budget: &PrivateMaterializationBudget,
) -> anyhow::Result<()> {
    for entry in &manifest.entries {
        let (target_parent, target_name) = ensure_materialization_parent(target, &entry.path)?;
        match entry.kind {
            ryeos_state::objects::ExternalContentManifestEntryKind::Dir => {
                target_parent.create_child(&target_name, 0o755)?;
            }
            ryeos_state::objects::ExternalContentManifestEntryKind::File => {
                let (source_parent, source_name) =
                    open_materialization_parent(source, &entry.path)?;
                let source_file = source_parent
                    .open_regular(&source_name, false)?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "verified large-content materialization lost file {}",
                            entry.path
                        )
                    })?;
                copy_open_regular_to_new(
                    &source_file,
                    &target_parent,
                    &target_name,
                    entry.size.expect("validated file entry has a size"),
                    entry.mode.expect("validated file entry has a mode"),
                    budget,
                )?;
            }
            ryeos_state::objects::ExternalContentManifestEntryKind::Symlink => {
                let (source_parent, source_name) =
                    open_materialization_parent(source, &entry.path)?;
                let target_bytes = source_parent
                    .read_symlink_target(
                        &source_name,
                        ryeos_state::objects::MAX_SYMLINK_TARGET_BYTES as usize,
                    )?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "verified large-content materialization lost symlink {}",
                            entry.path
                        )
                    })?;
                target_parent.create_symlink(&target_name, &target_bytes)?;
            }
        }
    }
    Ok(())
}

fn verify_open_regular_exact(
    file: &mut fs::File,
    expected_size: u64,
    expected_mode: u32,
    expected_digest: &str,
) -> anyhow::Result<()> {
    file.rewind()?;
    let (digest, metadata) = lillux::digest_open_regular_file_stable_exact(file, expected_size)?;
    if digest != expected_digest
        || lillux::normalized_portable_regular_mode(&metadata)? != expected_mode
    {
        anyhow::bail!("private external realization file contradicts its admitted manifest");
    }
    Ok(())
}

fn publish_private_generation<P, V, E>(
    workspace: &lillux::PinnedDirectory,
    mount: &str,
    kind: ExternalContentKind,
    populate: P,
    verify: V,
    verify_existing: E,
) -> anyhow::Result<()>
where
    P: FnOnce(&lillux::PinnedDirectory) -> anyhow::Result<()>,
    V: FnOnce(&lillux::PinnedDirectory) -> anyhow::Result<()>,
    E: Fn(&mut lillux::PinnedDirectoryEntry) -> anyhow::Result<()>,
{
    let (parent, mount_name) = ensure_materialization_parent(workspace, mount)?;
    let mut existing = parent.open_entry(&mount_name, false)?;
    if existing
        .as_mut()
        .is_some_and(|entry| verify_existing(entry).is_ok())
    {
        return Ok(());
    }
    let (staging_name, staging) = parent.create_unique_child(".external-realization", 0o700)?;
    let mut published = false;
    let result = (|| {
        populate(&staging)?;
        verify(&staging)?;
        if let Some(existing) = existing.as_mut() {
            // The destination belongs to this admitted realization. A pinned
            // project copy may already contain live-source or runtime-created
            // bytes at that path; those bytes are not part of the admitted
            // identity and must never remain visible as an ambient fallback.
            // Recheck after staging so a concurrent exact publisher wins
            // without being replaced.
            if verify_existing(existing).is_ok() {
                staging.remove_contents_recursive()?;
                if !parent
                    .remove_empty_child_if_same(&staging_name, &staging)
                    .map(|receipt| receipt.is_some())?
                {
                    anyhow::bail!(
                        "unused external realization staging directory remained non-empty"
                    );
                }
                return Ok(());
            }
            match existing {
                lillux::PinnedDirectoryEntry::Directory(directory) => {
                    directory.remove_contents_recursive()?;
                    if !parent
                        .remove_empty_child_if_same(&mount_name, directory)
                        .map(|receipt| receipt.is_some())?
                    {
                        anyhow::bail!(
                            "private external realization destination remained non-empty: {}",
                            parent.path().join(&mount_name).display()
                        );
                    }
                }
                lillux::PinnedDirectoryEntry::Regular(file) => {
                    parent.remove_if_same(&mount_name, file)?;
                }
            }
        }
        match kind {
            ExternalContentKind::Tree => {
                parent.rename_child_directory_noreplace(&staging_name, &mount_name, &staging)?;
                published = true;
            }
            ExternalContentKind::File => {
                let content_name =
                    OsStr::new(ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH);
                let content = staging.open_regular(content_name, false)?.ok_or_else(|| {
                    anyhow::anyhow!("verified file realization lost its content entry")
                })?;
                if !parent.publish_regular_link_from(
                    &mount_name,
                    &staging,
                    content_name,
                    &content,
                )? {
                    anyhow::bail!(
                        "private external realization destination already exists: {}",
                        parent.path().join(&mount_name).display()
                    );
                }
                published = true;
                if !parent
                    .remove_empty_child_if_same(&staging_name, &staging)
                    .map(|receipt| receipt.is_some())?
                {
                    anyhow::bail!("file realization staging directory remained non-empty");
                }
            }
        }
        Ok(())
    })();
    if result.is_err() && !published {
        let _ = staging.remove_contents_recursive();
        let _ = parent
            .remove_empty_child_if_same(&staging_name, &staging)
            .map(|receipt| receipt.is_some());
    }
    result
}

/// Verify and materialize the exact realization set committed by the
/// finalized program being spawned. No locator or live project path is
/// consulted for source bytes. A borrowed child arrives here with its own
/// finalized resolution; the parent contributes workspace/lineage provenance,
/// not an alternate prepared-launch realization set.
/// A launch whose content has no operator binding, or whose project has no
/// identity a project-product binding could match, is refused with its own
/// code and the exact command that cures it, not as an internal failure.
pub(crate) fn classify_content_binding_refusal(
    error: &anyhow::Error,
) -> Option<crate::dispatch_error::DispatchError> {
    use super::launch_refusal::LaunchPreparationRefusal;
    use ryeos_app::external_content_admission::{
        ExternalContentBindingUnavailable, ExternalContentProjectIdentityAbsent,
    };
    if let Some(absent) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ExternalContentProjectIdentityAbsent>())
    {
        return Some(
            crate::dispatch_error::DispatchError::LaunchContentBindingRefused {
                refusal: LaunchPreparationRefusal::ExternalContentProjectIdentityAbsent,
                message: absent.to_string(),
                binding: None,
            },
        );
    }
    let unavailable = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ExternalContentBindingUnavailable>())?;
    Some(
        crate::dispatch_error::DispatchError::LaunchContentBindingRefused {
            refusal: LaunchPreparationRefusal::ExternalContentBindingUnavailable,
            message: format!(
                "no active operator binding for manifest {} and consumer {}; {}",
                unavailable.manifest_hash,
                unavailable.consumer_ref,
                unavailable.fix()
            ),
            binding: Some(unavailable.consumer_ref.clone()),
        },
    )
}

/// A launch whose content needs a large object that scrub quarantined, or a
/// reference object whose root or file no longer holds, is
/// refused as an operator-correctable resource state, not an internal
/// failure. The message is the store's own, which names the cure. A missing
/// content binding keeps its own code the same way.
pub(crate) fn classify_quarantined_large_object(
    error: &anyhow::Error,
) -> Option<crate::dispatch_error::DispatchError> {
    if let Some(refusal) = classify_content_binding_refusal(error) {
        return Some(refusal);
    }
    if let Some(live) = error.chain().find_map(|cause| {
        cause.downcast_ref::<super::runner::LiveProjectUnavailableToSourcedRuntime>()
    }) {
        return Some(
            crate::dispatch_error::DispatchError::LaunchPolicyForbidden {
                code: super::runner::LIVE_PROJECT_UNAVAILABLE_CODE.to_owned(),
                message: live.message.clone(),
                binding: None,
            },
        );
    }
    if let Some(refused) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ryeos_state::LargeObjectReferenceRefused>())
    {
        return Some(
            crate::dispatch_error::DispatchError::LaunchResourceNotFound {
                code: refused.code.as_str().to_owned(),
                message: refused.to_string(),
                binding: None,
            },
        );
    }
    let quarantined = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ryeos_state::LargeObjectQuarantined>())?;
    Some(
        crate::dispatch_error::DispatchError::LaunchResourceNotFound {
            code: LARGE_OBJECT_QUARANTINED_CODE.to_owned(),
            message: quarantined.to_string(),
            binding: None,
        },
    )
}

pub(crate) use super::launch_refusal::LARGE_OBJECT_QUARANTINED_CODE;

pub(crate) fn bind_external_realizations(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    project_path: &Path,
) -> anyhow::Result<Option<BoundExternalRealizations>> {
    bind_external_realizations_with(
        state,
        resolution,
        project_path,
        ExternalRealizationBinding::IsolationMounts,
        None,
    )
}

/// Redeem every exact retained realization into descriptor authority for an
/// external guest. This is independent of the controller's own isolation
/// mode: no private host-workspace copy may substitute for the guest's signed
/// mount inventory.
pub(crate) fn bind_external_guest_realizations(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> anyhow::Result<Option<BoundExternalRealizations>> {
    bind_external_realizations_with(
        state,
        resolution,
        Path::new("/workspace"),
        ExternalRealizationBinding::IsolationMounts,
        None,
    )
}

/// Materialize the exact retained inventory supplied by an authenticated
/// execution owner. This redeems CAS content and retains generation leases;
/// it does not authenticate a caller-authored set or admit a guest/Worker.
pub(crate) fn bind_retained_external_guest_realizations(
    state: &ryeos_app::state::AppState,
    realized: &ryeos_state::objects::ExternalContentRealizationSet,
) -> anyhow::Result<Option<BoundExternalRealizations>> {
    require_isolation_realization_count(realized.iter().len())?;
    bind_external_realization_set_with(
        state,
        realized.clone(),
        Path::new("/workspace"),
        ExternalRealizationBinding::IsolationMounts,
        None,
    )
}

/// Redeem the same accepted Q realization set for its local Worker. Project
/// mounts target the supplied owned runtime workspace, while fixed runtime
/// mounts keep their signed execution-runtime coordinates.
pub(crate) fn bind_retained_qualification_local_realizations(
    state: &ryeos_app::state::AppState,
    realized: &ryeos_state::objects::ExternalContentRealizationSet,
    workspace: &Path,
    budget: &PrivateMaterializationBudget,
) -> anyhow::Result<Option<BoundExternalRealizations>> {
    bind_external_realization_set_with(
        state,
        realized.clone(),
        workspace,
        ExternalRealizationBinding::PrivateRuntimeView,
        Some(budget),
    )
}

/// Redeem the accepted Q realization set as descriptor-pinned read-only
/// isolation mounts for an enforced local Worker. Project mounts target the
/// Worker's own workspace and fixed runtime mounts keep their signed
/// execution-runtime coordinates; nothing is copied into a host view.
pub(crate) fn bind_retained_qualification_isolated_realizations(
    state: &ryeos_app::state::AppState,
    realized: &ryeos_state::objects::ExternalContentRealizationSet,
    workspace: &Path,
) -> anyhow::Result<Option<BoundExternalRealizations>> {
    require_isolation_realization_count(realized.iter().len())?;
    bind_external_realization_set_with(
        state,
        realized.clone(),
        workspace,
        ExternalRealizationBinding::IsolationMounts,
        None,
    )
}

/// Exact project-relative roots populated from separately admitted external
/// realizations. Native private-copy fold-back excludes these operational
/// shadows so input realizations never become project output bytes.
/// Refuse, when a mount is declared or planned, a destination whose last
/// component is longer than a quarantine name can record: that component is
/// removed or replaced through the quarantine calls later.
pub(crate) fn require_mount_within_quarantine_cap(mount: &str) -> anyhow::Result<()> {
    lillux::atomic_fs::require_name_within_quarantine_cap(Path::new(mount))
        .map_err(|error| error.context(format!("mount `{mount}` cannot be admitted")))
}

pub(crate) fn admitted_realization_mounts(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> anyhow::Result<Vec<String>> {
    let Some(value) = resolution
        .composed
        .derived
        .get(ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY)
    else {
        return Ok(Vec::new());
    };
    let realized = RealizedExternalContentSet::from_value(value)?;
    let mut mounts = realized
        .iter()
        .filter(|entry| entry.mount_root == ryeos_state::objects::ExternalContentMountRoot::Project)
        .map(|entry| entry.mount.clone())
        .collect::<Vec<_>>();
    for mount in &mounts {
        require_mount_within_quarantine_cap(mount)?;
    }
    mounts.sort();
    mounts.dedup();
    Ok(mounts)
}

pub(crate) fn bind_external_realizations_in_private_workspace_with_budget(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    workspace: &Path,
    budget: &PrivateMaterializationBudget,
) -> anyhow::Result<Option<BoundExternalRealizations>> {
    bind_external_realizations_with(
        state,
        resolution,
        workspace,
        ExternalRealizationBinding::PrivateWorkspace,
        Some(budget),
    )
}

/// Like [`bind_external_realizations_in_private_runtime_view_with_budget`],
/// but a file realization held by reference is delivered as its own retained
/// descriptor instead of being copied into the view. Only a consumer that
/// reads the descriptor delivery document may use this binding.
pub(crate) fn bind_external_realizations_in_private_runtime_view_retaining_references(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    runtime_view: &Path,
    budget: &PrivateMaterializationBudget,
) -> anyhow::Result<Option<BoundExternalRealizations>> {
    bind_external_realizations_with(
        state,
        resolution,
        runtime_view,
        ExternalRealizationBinding::RetainedReferences,
        Some(budget),
    )
}

pub(crate) fn bind_external_realizations_in_private_runtime_view_with_budget(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    runtime_view: &Path,
    budget: &PrivateMaterializationBudget,
) -> anyhow::Result<Option<BoundExternalRealizations>> {
    bind_external_realizations_with(
        state,
        resolution,
        runtime_view,
        ExternalRealizationBinding::PrivateRuntimeView,
        Some(budget),
    )
}

/// Fixed runtime roots have no private-project-copy interpretation. Use this
/// same check at preflight and final binding before any materialization work.
pub(crate) fn require_supported_mount_roots(
    roots: impl IntoIterator<Item = ryeos_state::objects::ExternalContentMountRoot>,
    supports_execution_runtime: bool,
) -> anyhow::Result<()> {
    if !supports_execution_runtime
        && roots
            .into_iter()
            .any(|root| root != ryeos_state::objects::ExternalContentMountRoot::Project)
    {
        anyhow::bail!(
            "execution-runtime realizations require enforced isolation or an explicitly trusted private runtime view; no project-copy substitute is permitted"
        );
    }
    Ok(())
}

fn bind_external_realizations_with(
    state: &ryeos_app::state::AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    project_path: &Path,
    binding: ExternalRealizationBinding,
    budget: Option<&PrivateMaterializationBudget>,
) -> anyhow::Result<Option<BoundExternalRealizations>> {
    let Some(value) = resolution
        .composed
        .derived
        .get(ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY)
    else {
        return Ok(None);
    };
    if binding == ExternalRealizationBinding::IsolationMounts {
        require_isolation_realization_value_count(value)?;
    }
    let realized = RealizedExternalContentSet::from_value(value)?;
    bind_external_realization_set_with(state, realized, project_path, binding, budget)
}

/// Lease the one file of a file-shaped large manifest when the store holds it
/// only by reference. `None` means the realization is not such a file (a
/// tree, a bounded file in the content tier, or bytes the store owns), and
/// the caller binds it through a cache generation. A reference whose root or
/// file no longer proves out is refused here by its stable code, exactly as a
/// generation build would refuse it.
fn lease_reference_file(
    store: &ryeos_state::LargeObjectStore,
    kind: ExternalContentKind,
    manifest: &ryeos_state::objects::ExternalLargeContentManifestObject,
) -> anyhow::Result<Option<ryeos_state::LeasedLargeObject>> {
    if kind != ExternalContentKind::File || !manifest.is_file_shaped() {
        return Ok(None);
    }
    let entry = &manifest.entries[0];
    let (Some(file_sha256), Some(size)) = (entry.file_sha256.as_deref(), entry.size) else {
        return Ok(None);
    };
    if store.has_owned_object(file_sha256)? {
        return Ok(None);
    }
    let leased = store.lease_object(file_sha256, size)?;
    Ok(leased.is_reference().then_some(leased))
}

fn bind_external_realization_set_with(
    state: &ryeos_app::state::AppState,
    realized: RealizedExternalContentSet,
    project_path: &Path,
    binding: ExternalRealizationBinding,
    budget: Option<&PrivateMaterializationBudget>,
) -> anyhow::Result<Option<BoundExternalRealizations>> {
    if binding == ExternalRealizationBinding::IsolationMounts {
        require_isolation_realization_count(realized.iter().len())?;
    }
    realized.validate()?;
    if realized.is_empty() {
        return Ok(None);
    }
    require_supported_mount_roots(
        realized.iter().map(|entry| entry.mount_root),
        binding != ExternalRealizationBinding::PrivateWorkspace,
    )?;
    let sealed_set_env = lillux::cas::canonical_json(&realized.to_value()?)?;
    let authority = super::pinned_state_authority(state)?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    let cache =
        ExternalMaterializationCache::from_runtime_state_root(&state.config.runtime_state_dir());
    let private_workspace = match binding {
        ExternalRealizationBinding::IsolationMounts => None,
        ExternalRealizationBinding::PrivateWorkspace
        | ExternalRealizationBinding::PrivateRuntimeView
        | ExternalRealizationBinding::RetainedReferences => {
            Some(lillux::PinnedDirectory::open(project_path)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "private external-realization workspace does not exist: {}",
                    project_path.display()
                )
            })?)
        }
    };
    let private_budget = if private_workspace.is_some() {
        Some(budget.ok_or_else(|| {
            anyhow::anyhow!("private external realization binding has no copy budget")
        })?)
    } else {
        None
    };
    let mut mounts = Vec::with_capacity(realized.iter().len());
    let mut guest_sources = Vec::with_capacity(realized.iter().len());
    let mut leases = Vec::with_capacity(realized.iter().len());
    let mut custody_generations = Vec::with_capacity(realized.iter().len());
    let mut retained_descriptors = BTreeMap::new();
    for entry in realized.iter() {
        if let Some(manifest) =
            ryeos_state::objects::load_if_large_content_manifest(&cas, &entry.manifest_hash)?
        {
            if manifest.entry_count != entry.entry_count
                || manifest.total_bytes != entry.total_bytes
            {
                anyhow::bail!(
                    "external realization `{}` contradicts manifest {} statistics",
                    entry.id,
                    entry.manifest_hash
                );
            }
            if entry.kind == ExternalContentKind::File && !manifest.is_file_shaped() {
                anyhow::bail!(
                    "external realization `{}` is file-shaped but manifest {} is not",
                    entry.id,
                    entry.manifest_hash
                );
            }
            let store = authority.large_object_store()?;
            if binding != ExternalRealizationBinding::PrivateWorkspace
                && binding != ExternalRealizationBinding::PrivateRuntimeView
                && let Some(leased) = lease_reference_file(&store, entry.kind, &manifest)?
            {
                // The bytes are held by reference in a root the node proved
                // it cannot alter, so there is no cache generation to build
                // and nothing to copy: the leased file is the realization.
                match binding {
                    ExternalRealizationBinding::IsolationMounts => {
                        guest_sources.push(
                            lillux::secure_fs::inherited_readable_duplicate_of_open_regular_file(
                                leased.file(),
                            )?,
                        );
                        mounts.push(realization_mount_authority(
                            entry.mount_root,
                            leased.path().to_path_buf(),
                            entry
                                .mount_root
                                .destination(Some(project_path), &entry.mount)?,
                            lillux::secure_fs::inherited_path_pin_of_open_regular_file(
                                leased.file(),
                            )?,
                        ));
                    }
                    ExternalRealizationBinding::RetainedReferences => {
                        retained_descriptors.insert(
                            entry.id.clone(),
                            lillux::secure_fs::inherited_readable_duplicate_of_open_regular_file(
                                leased.file(),
                            )?,
                        );
                    }
                    ExternalRealizationBinding::PrivateWorkspace
                    | ExternalRealizationBinding::PrivateRuntimeView => {
                        unreachable!("private copy bindings never retain a reference")
                    }
                }
                custody_generations.push(None);
                let (_, _, lease) = leased.into_parts();
                leases.push(RetainedLease::LargeObject { _lock: lease });
                continue;
            }
            let generation = cache.materialize_large_with(
                &cas,
                &store,
                &entry.manifest_hash,
                &manifest,
                entry.kind,
                ExternalRepairAuthority::Protected(&state.state_store),
            )?;
            if let Some(workspace) = private_workspace.as_ref() {
                let expected_file = if entry.kind == ExternalContentKind::File {
                    manifest.entries.iter().find(|manifest_entry| {
                        manifest_entry.path
                            == ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH
                    })
                } else {
                    None
                };
                publish_private_generation(
                    workspace,
                    &entry.mount,
                    entry.kind,
                    |staging| {
                        copy_large_materialized_tree(
                            &generation.root,
                            staging,
                            &manifest,
                            private_budget.expect("private binding has a budget"),
                        )
                    },
                    |staging| {
                        verify_large_materialized_tree(
                            staging,
                            &manifest,
                            LargeMaterializationVerification::PrivateDigest,
                        )
                    },
                    |existing| match (entry.kind, existing) {
                        (
                            ExternalContentKind::Tree,
                            lillux::PinnedDirectoryEntry::Directory(directory),
                        ) => verify_large_materialized_tree(
                            directory,
                            &manifest,
                            LargeMaterializationVerification::PrivateDigest,
                        ),
                        (
                            ExternalContentKind::File,
                            lillux::PinnedDirectoryEntry::Regular(file),
                        ) => {
                            let expected = expected_file.ok_or_else(|| {
                                anyhow::anyhow!(
                                    "file-shaped large realization has no canonical file entry"
                                )
                            })?;
                            verify_open_regular_exact(
                                file,
                                expected.size.expect("validated file has a size"),
                                expected.mode.expect("validated file has a mode"),
                                expected
                                    .blob_hash
                                    .as_deref()
                                    .or(expected.file_sha256.as_deref())
                                    .expect("validated file has one content identity"),
                            )
                        }
                        _ => anyhow::bail!(
                            "private external realization destination has the wrong entry type"
                        ),
                    },
                )?;
            } else {
                guest_sources.push(generation.guest_source(entry.kind)?);
                mounts.push(realization_mount_authority(
                    entry.mount_root,
                    generation.source_path,
                    entry
                        .mount_root
                        .destination(Some(project_path), &entry.mount)?,
                    generation.source,
                ));
            }
            custody_generations.push(Some((generation.cache_root, generation.root)));
            leases.extend(generation.leases);
            continue;
        }
        let closure =
            ryeos_state::VerifiedExternalContentClosure::load(&cas, &entry.manifest_hash)?;
        if closure.manifest().entry_count != entry.entry_count
            || closure.manifest().total_bytes != entry.total_bytes
        {
            anyhow::bail!(
                "external realization `{}` contradicts manifest {} statistics",
                entry.id,
                entry.manifest_hash
            );
        }
        let generation = cache.materialize_with(
            &cas,
            &closure,
            entry.kind,
            ExternalRepairAuthority::Protected(&state.state_store),
        )?;
        if let Some(workspace) = private_workspace.as_ref() {
            let expected_file = if entry.kind == ExternalContentKind::File {
                closure.manifest().entries.iter().find(|manifest_entry| {
                    manifest_entry.path
                        == ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH
                })
            } else {
                None
            };
            publish_private_generation(
                workspace,
                &entry.mount,
                entry.kind,
                |staging| {
                    copy_materialized_tree(
                        &generation.root,
                        staging,
                        closure.manifest(),
                        private_budget.expect("private binding has a budget"),
                    )
                },
                |staging| verify_materialized_tree(staging, closure.manifest()),
                |existing| match (entry.kind, existing) {
                    (
                        ExternalContentKind::Tree,
                        lillux::PinnedDirectoryEntry::Directory(directory),
                    ) => verify_materialized_tree(directory, closure.manifest()),
                    (ExternalContentKind::File, lillux::PinnedDirectoryEntry::Regular(file)) => {
                        let expected = expected_file.ok_or_else(|| {
                            anyhow::anyhow!("file-shaped realization has no canonical file entry")
                        })?;
                        verify_open_regular_exact(
                            file,
                            expected.size.expect("validated file has a size"),
                            expected.mode.expect("validated file has a mode"),
                            expected
                                .blob_hash
                                .as_deref()
                                .expect("validated regular file has a blob identity"),
                        )
                    }
                    _ => anyhow::bail!(
                        "private external realization destination has the wrong entry type"
                    ),
                },
            )?;
        } else {
            guest_sources.push(generation.guest_source(entry.kind)?);
            mounts.push(realization_mount_authority(
                entry.mount_root,
                generation.source_path,
                entry
                    .mount_root
                    .destination(Some(project_path), &entry.mount)?,
                generation.source,
            ));
        }
        custody_generations.push(Some((generation.cache_root, generation.root)));
        leases.extend(generation.leases);
    }
    authority.ensure_guard(&guard)?;
    // This launch's generations are lease-protected above, so the sweep can
    // only reclaim idle history. Failure to sweep never fails a launch.
    if let Err(error) = cache.sweep(&state.state_store) {
        tracing::warn!(%error, "external-content materialization sweep failed");
    }
    Ok(Some(BoundExternalRealizations {
        binding_mode: binding,
        mounts,
        guest_sources,
        realized,
        custody_generations,
        retained_descriptors,
        private_workspace_identity: private_workspace
            .as_ref()
            .map(|root| {
                root.ensure_path_binding()?;
                root.identity()
            })
            .transpose()?,
        sealed_set_env,
        runtime_view_root: matches!(
            binding,
            ExternalRealizationBinding::PrivateRuntimeView
                | ExternalRealizationBinding::RetainedReferences
        )
        .then(|| project_path.to_path_buf()),
        _leases: leases,
    }))
}

/// Dependency bytes for plan-build verification, sourced from the sealed
/// realization set the dispatched child will execute under.
///
/// Plan build runs in the daemon, where the runtime's read-only realization
/// mounts do not exist; the live project tree can differ from the sealed
/// content without changing what executes. This source answers exactly like
/// the mounts will: a path under a mount destination resolves to the
/// manifest's CAS blob, a mount-covered path with no manifest entry resolves
/// to nothing, and paths no mount covers stay with their live (or admitted
/// project) bytes.
pub(crate) struct SealedRealizationDependencyBytes {
    authority: ryeos_state::PinnedStateAuthority,
    guard: ryeos_state::CasMutationGuard,
    cas: lillux::CasStore,
    mounts: Vec<SealedRealizationMount>,
}

struct SealedRealizationMount {
    /// Absolute mount destination under the launch's project root.
    destination: PathBuf,
    kind: ExternalContentKind,
    /// Manifest path → exact regular-file bytes and their storage tier.
    files: BTreeMap<String, SealedRealizationFile>,
}

struct SealedRealizationFile {
    content_hash: String,
    size: u64,
    large: bool,
}

enum SealedPathLookup<'a> {
    Uncovered,
    Absent,
    File {
        blob_hash: &'a str,
        size: u64,
        large: bool,
    },
}

/// Resolve one absolute path against the mount table. With nested mounts the
/// most specific destination answers for its subtree, mirroring how mount
/// layering composes at execution.
fn locate_sealed_path<'a>(
    mounts: &'a [SealedRealizationMount],
    absolute_path: &Path,
) -> SealedPathLookup<'a> {
    let mut best: Option<(&SealedRealizationMount, Option<String>)> = None;
    for mount in mounts {
        let key = match mount.kind {
            ExternalContentKind::File => {
                if absolute_path != mount.destination {
                    continue;
                }
                Some(ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH.to_string())
            }
            ExternalContentKind::Tree => match absolute_path.strip_prefix(&mount.destination) {
                // The destination itself is the mounted directory, and a
                // non-UTF-8 relative path can never name a manifest entry;
                // both are covered without sealing a file.
                Ok(relative) if relative.as_os_str().is_empty() => None,
                Ok(relative) => relative.to_str().map(str::to_owned),
                Err(_) => continue,
            },
        };
        if best.as_ref().is_none_or(|(current, _)| {
            mount.destination.as_os_str().len() > current.destination.as_os_str().len()
        }) {
            best = Some((mount, key));
        }
    }
    match best {
        None => SealedPathLookup::Uncovered,
        Some((mount, Some(key))) => match mount.files.get(&key) {
            Some(file) => SealedPathLookup::File {
                blob_hash: file.content_hash.as_str(),
                size: file.size,
                large: file.large,
            },
            None => SealedPathLookup::Absent,
        },
        Some((_, None)) => SealedPathLookup::Absent,
    }
}

impl ryeos_engine::project_content::SealedDependencyBytes for SealedRealizationDependencyBytes {
    fn sealed_bytes(
        &self,
        absolute_path: &Path,
        max_bytes: u64,
    ) -> Result<
        ryeos_engine::project_content::SealedDependencyContent,
        ryeos_engine::error::EngineError,
    > {
        use ryeos_engine::project_content::SealedDependencyContent;
        let internal = |error: anyhow::Error| {
            ryeos_engine::error::EngineError::Internal(format!(
                "sealed realization bytes for {}: {error:#}",
                absolute_path.display()
            ))
        };
        match locate_sealed_path(&self.mounts, absolute_path) {
            SealedPathLookup::Uncovered => Ok(SealedDependencyContent::Uncovered),
            SealedPathLookup::Absent => Ok(SealedDependencyContent::Absent),
            SealedPathLookup::File {
                blob_hash,
                size,
                large,
            } => {
                if size > max_bytes {
                    return Err(internal(anyhow::anyhow!(
                        "sealed dependency is {size} bytes, over the {max_bytes}-byte ceiling"
                    )));
                }
                self.authority.ensure_guard(&self.guard).map_err(internal)?;
                let bytes = if large {
                    // Large objects live in the store, not the CAS; a store
                    // read is hash-verified here because sealed answers are
                    // exact or refused, never trusted-at-rest.
                    (|| -> anyhow::Result<Vec<u8>> {
                        let store = self.authority.large_object_store()?;
                        let leased = store.lease_object(blob_hash, size)?;
                        let mut bytes = Vec::with_capacity(size as usize);
                        use std::io::Read as _;
                        leased
                            .file()
                            .take(max_bytes.saturating_add(1))
                            .read_to_end(&mut bytes)?;
                        if bytes.len() as u64 != size
                            || lillux::cas::sha256_hex(&bytes) != blob_hash
                        {
                            anyhow::bail!(
                                "large object {blob_hash} contradicts its sealed identity"
                            );
                        }
                        Ok(bytes)
                    })()
                    .map_err(internal)?
                } else {
                    ryeos_state::object_closure::load_exact_cas_blob_with_cas(
                        &self.cas, blob_hash, max_bytes,
                    )
                    .map_err(internal)?
                };
                self.authority.ensure_guard(&self.guard).map_err(internal)?;
                Ok(SealedDependencyContent::Sealed(bytes))
            }
        }
    }
}

/// Sealed dependency source for one dispatched child's plan build, or `None`
/// when live bytes are authoritative for this launch.
///
/// A dispatched child may verify plan dependencies against its parent's
/// outer exact-program realization set. Content retained only inside a
/// managed runtime's prepared launch is intentionally not promoted into that
/// outer set: future ordinary children must admit their own environment rather
/// than turning the worker launch preparer into a second child authority.
/// A child with its own declaration is admitted from that declaration during
/// launch finalization. Fail closed on broken lineage: a dispatching parent
/// without an admitted capsule is an error, never an empty inheritance.
pub(crate) fn sealed_dependency_bytes_for_child_dispatch(
    state: &ryeos_app::state::AppState,
    params: &super::runner::ExecutionParams,
    child_resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> anyhow::Result<Option<SealedRealizationDependencyBytes>> {
    let Some(parent_thread_id) = params.parent_thread_id.as_deref() else {
        return Ok(None);
    };
    let Some(admission) = params.resolved.root_admission.as_ref() else {
        return Ok(None);
    };
    let engine = admission.request_engine();
    // `ResolvedExecutionRequest.kind` is the lifecycle profile (`tool_run`,
    // etc.), not the item kind that owns this contract. Use the same
    // child-declaration authority as direct realization commands.
    if ryeos_app::thread_lifecycle::effective_child_external_content_declarations(
        engine,
        child_resolution,
    )?
    .is_some()
    {
        return Ok(None);
    }
    let realized = state
        .state_store
        .admitted_launch_capsule(parent_thread_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "dispatching parent {parent_thread_id} has no authoritative admitted launch capsule"
            )
        })?
        .external_realization_set()?;
    let Some(realized) = realized else {
        return Ok(None);
    };
    if realized.is_empty() {
        return Ok(None);
    }
    let authority = super::pinned_state_authority(state)?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    let project_root = params.provenance.effective_path();
    let mut mounts = Vec::with_capacity(realized.iter().len());
    for entry in realized.iter() {
        if let Some(manifest) =
            ryeos_state::objects::load_if_large_content_manifest(&cas, &entry.manifest_hash)?
        {
            if manifest.entry_count != entry.entry_count
                || manifest.total_bytes != entry.total_bytes
            {
                anyhow::bail!(
                    "external realization `{}` contradicts manifest {} statistics",
                    entry.id,
                    entry.manifest_hash
                );
            }
            let files = manifest
                .entries
                .iter()
                .filter(|entry| {
                    entry.kind == ryeos_state::objects::ExternalContentManifestEntryKind::File
                })
                .map(|entry| {
                    let (content_hash, large) =
                        match (entry.blob_hash.as_ref(), entry.file_sha256.as_ref()) {
                            (Some(hash), None) => (hash.clone(), false),
                            (None, Some(hash)) => (hash.clone(), true),
                            _ => unreachable!("validated large manifest file has one storage tier"),
                        };
                    (
                        entry.path.clone(),
                        SealedRealizationFile {
                            content_hash,
                            size: entry.size.expect("validated file entry has a size"),
                            large,
                        },
                    )
                })
                .collect();
            mounts.push(SealedRealizationMount {
                destination: entry
                    .mount_root
                    .destination(Some(project_root), &entry.mount)?,
                kind: entry.kind,
                files,
            });
            continue;
        }
        let closure =
            ryeos_state::VerifiedExternalContentClosure::load(&cas, &entry.manifest_hash)?;
        if closure.manifest().entry_count != entry.entry_count
            || closure.manifest().total_bytes != entry.total_bytes
        {
            anyhow::bail!(
                "external realization `{}` contradicts manifest {} statistics",
                entry.id,
                entry.manifest_hash
            );
        }
        let files = closure
            .manifest()
            .entries
            .iter()
            .filter(|entry| {
                entry.kind == ryeos_state::objects::ExternalContentManifestEntryKind::File
            })
            .map(|entry| {
                (
                    entry.path.clone(),
                    SealedRealizationFile {
                        content_hash: entry
                            .blob_hash
                            .clone()
                            .expect("validated file entry has a blob hash"),
                        size: entry.size.expect("validated file entry has a size"),
                        large: false,
                    },
                )
            })
            .collect();
        mounts.push(SealedRealizationMount {
            destination: entry
                .mount_root
                .destination(Some(project_root), &entry.mount)?,
            kind: entry.kind,
            files,
        });
    }
    authority.ensure_guard(&guard)?;
    Ok(Some(SealedRealizationDependencyBytes {
        authority,
        guard,
        cas,
        mounts,
    }))
}

pub(crate) fn ensure_materialization_parent(
    root: &lillux::PinnedDirectory,
    relative: &str,
) -> anyhow::Result<(lillux::PinnedDirectory, OsString)> {
    let mut components = relative.split('/').peekable();
    let mut parent = root.try_clone()?;
    while let Some(component) = components.next() {
        if components.peek().is_none() {
            return Ok((parent, OsString::from(component)));
        }
        parent = parent.open_or_create_child(OsStr::new(component), 0o755)?;
    }
    anyhow::bail!("external materialization path is empty")
}

/// Restore one admitted writable output root through the same verified cache
/// and private-copy owner as ordinary realization materialization. The caller
/// has already proved the source partition and the output manifest's admitted
/// policy/bounds. The target must be a newly created, empty output directory.
pub(crate) fn restore_workspace_output_tree(
    authority: &ryeos_state::PinnedStateAuthority,
    guard: &ryeos_state::CasMutationGuard,
    target: &lillux::PinnedDirectory,
    manifest_hash: &str,
    storage: ryeos_state::external_content::products::ProductStorage,
    budget: &PrivateMaterializationBudget,
    process_pin_owner: Option<&ryeos_app::state_store::StateStore>,
) -> anyhow::Result<()> {
    authority.ensure_guard(guard)?;
    if !target.entries_no_follow_bounded(1)?.is_empty() {
        anyhow::bail!("workspace output restoration requires an empty target");
    }
    let cas = authority.cas_store()?;
    let cache =
        ExternalMaterializationCache::from_runtime_state_root(authority.runtime_directory().path());
    // Production callers supply their ORIGINAL controller-owned store. CAS
    // authority alone is sufficient for valid reuse or absent construction,
    // but never waives current pins before deleting a corrupt generation.
    let repair = match process_pin_owner {
        Some(store) => ExternalRepairAuthority::Protected(store),
        None => ExternalRepairAuthority::PreserveOnly,
    };
    match storage {
        ryeos_state::external_content::products::ProductStorage::Content => {
            let closure = ryeos_state::VerifiedExternalContentClosure::load(&cas, manifest_hash)?;
            let generation =
                cache.materialize_with(&cas, &closure, ExternalContentKind::Tree, repair)?;
            copy_materialized_tree(&generation.root, target, closure.manifest(), budget)?;
            verify_materialized_tree(target, closure.manifest())?;
        }
        ryeos_state::external_content::products::ProductStorage::LargeContent => {
            let value = ryeos_state::object_closure::load_exact_cas_object_with_cas(
                &cas,
                manifest_hash,
                ryeos_state::objects::MAX_LARGE_CONTENT_MANIFEST_BYTES as u64,
            )?;
            let manifest =
                ryeos_state::objects::ExternalLargeContentManifestObject::from_value(&value)?;
            let store = authority.large_object_store()?;
            let generation = cache.materialize_large_with(
                &cas,
                &store,
                manifest_hash,
                &manifest,
                ExternalContentKind::Tree,
                repair,
            )?;
            // Large shared objects must never become writable workspace
            // hardlinks. The existing private-copy budget owns reflink/copy.
            copy_large_materialized_tree(&generation.root, target, &manifest, budget)?;
            verify_large_materialized_tree(
                target,
                &manifest,
                LargeMaterializationVerification::PrivateDigest,
            )?;
        }
    }
    target.ensure_path_binding()?;
    authority.runtime_directory().ensure_path_binding()?;
    Ok(())
}

fn symlink_target_bytes(
    entry: &ryeos_state::objects::ExternalContentManifestEntry,
) -> anyhow::Result<Vec<u8>> {
    let target = entry
        .target
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("validated symlink entry {} lost its target", entry.path))?
        .as_bytes()
        .to_vec();
    ryeos_state::objects::validate_internal_symlink_target(&entry.path, &target)?;
    Ok(target)
}

fn large_symlink_target_bytes(
    entry: &ryeos_state::objects::ExternalLargeContentManifestEntry,
) -> anyhow::Result<Vec<u8>> {
    let target = entry
        .target
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("validated symlink entry {} lost its target", entry.path))?
        .as_bytes()
        .to_vec();
    ryeos_state::objects::validate_internal_symlink_target(&entry.path, &target)?;
    Ok(target)
}

/// Leased store inodes for one manifest, keyed by object hash and whether
/// the manifest's mode calls for the executable inode.
type LargeSources = BTreeMap<(String, bool), ryeos_state::LeasedLargeObject>;

/// Manifest modes are normalised to `0644` or `0755`; anything but `0644`
/// takes the store's executable inode.
fn large_entry_is_executable(
    entry: &ryeos_state::objects::ExternalLargeContentManifestEntry,
) -> bool {
    entry.mode != Some(0o644)
}

enum LargeMaterializationVerification<'a> {
    SharedObjects(&'a LargeSources),
    PrivateDigest,
}

fn verify_large_materialized_tree(
    root: &lillux::PinnedDirectory,
    manifest: &ryeos_state::objects::ExternalLargeContentManifestObject,
    verification: LargeMaterializationVerification<'_>,
) -> anyhow::Result<()> {
    let expected = manifest
        .entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect::<BTreeMap<_, _>>();
    let mut observed = Vec::with_capacity(expected.len());
    verify_large_materialized_directory(root, "", &expected, &verification, &mut observed)?;
    observed.sort();
    let expected_paths = expected.keys().copied().collect::<Vec<_>>();
    if observed.iter().map(String::as_str).collect::<Vec<_>>() != expected_paths {
        anyhow::bail!("materialized large-content tree has missing or extra entries");
    }
    Ok(())
}

fn verify_large_materialized_directory(
    directory: &lillux::PinnedDirectory,
    prefix: &str,
    expected: &BTreeMap<&str, &ryeos_state::objects::ExternalLargeContentManifestEntry>,
    verification: &LargeMaterializationVerification<'_>,
    observed: &mut Vec<String>,
) -> anyhow::Result<()> {
    for actual in directory.entries_no_follow()? {
        let name = actual.name.to_str().ok_or_else(|| {
            anyhow::anyhow!("large-content materialization contains a non-UTF-8 filename")
        })?;
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let entry = expected.get(path.as_str()).ok_or_else(|| {
            anyhow::anyhow!("large-content materialization contains unexpected entry {path}")
        })?;
        observed.push(path.clone());
        match entry.kind {
            ryeos_state::objects::ExternalContentManifestEntryKind::Dir => {
                if actual.entry_type != lillux::PinnedEntryType::Directory {
                    anyhow::bail!("large-content materialization entry {path} is not a directory");
                }
                let child = directory
                    .open_child_directory(&actual.name)?
                    .ok_or_else(|| anyhow::anyhow!("materialized directory {path} disappeared"))?;
                verify_large_materialized_directory(
                    &child,
                    &path,
                    expected,
                    verification,
                    observed,
                )?;
            }
            ryeos_state::objects::ExternalContentManifestEntryKind::File => {
                if actual.entry_type != lillux::PinnedEntryType::Regular {
                    anyhow::bail!("large-content materialization entry {path} is not a file");
                }
                let mut file = directory
                    .open_regular(&actual.name, false)?
                    .ok_or_else(|| anyhow::anyhow!("materialized file {path} disappeared"))?;
                let metadata = file.metadata()?;
                let expected_size = entry.size.expect("validated file has a size");
                if metadata.len() != expected_size
                    || Some(lillux::normalized_portable_regular_mode(&metadata)?) != entry.mode
                {
                    anyhow::bail!("materialized large-content file {path} has wrong metadata");
                }
                if let Some(blob_hash) = entry.blob_hash.as_deref() {
                    file.rewind()?;
                    let (digest, _) =
                        lillux::digest_open_regular_file_stable_exact(&file, expected_size)?;
                    if digest != blob_hash {
                        anyhow::bail!("materialized CAS file {path} contradicts its manifest");
                    }
                } else {
                    let file_sha256 = entry
                        .file_sha256
                        .as_deref()
                        .expect("validated file has one storage tier");
                    let leased_source = match verification {
                        LargeMaterializationVerification::SharedObjects(large_sources) => Some(
                            large_sources
                                .get(&(file_sha256.to_owned(), large_entry_is_executable(entry)))
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "large-content file {path} lost its source lease"
                                    )
                                })?,
                        ),
                        _ => None,
                    };
                    // A store-owned object is hard-linked, so the generation file
                    // must be the leased inode; a reference object is copied, so
                    // its generation file is verified by digest instead.
                    if let Some(source) = leased_source.filter(|source| !source.is_reference()) {
                        if !lillux::same_open_file_identity(&file, source.file())? {
                            anyhow::bail!(
                                "materialized large-content file {path} is not the leased object"
                            );
                        }
                    } else {
                        file.rewind()?;
                        let (digest, _) =
                            lillux::digest_open_regular_file_stable_exact(&file, expected_size)?;
                        if digest != file_sha256 {
                            anyhow::bail!(
                                "materialized executable {path} contradicts its large object"
                            );
                        }
                    }
                }
            }
            ryeos_state::objects::ExternalContentManifestEntryKind::Symlink => {
                if actual.entry_type != lillux::PinnedEntryType::Symlink {
                    anyhow::bail!("large-content materialization entry {path} is not a symlink");
                }
                let target = directory
                    .read_symlink_target(
                        &actual.name,
                        ryeos_state::objects::MAX_SYMLINK_TARGET_BYTES as usize,
                    )?
                    .ok_or_else(|| anyhow::anyhow!("materialized symlink {path} disappeared"))?;
                if target != large_symlink_target_bytes(entry)? {
                    anyhow::bail!("materialized symlink {path} contradicts its manifest");
                }
            }
        }
    }
    Ok(())
}

fn verify_materialized_tree(
    root: &lillux::PinnedDirectory,
    manifest: &ryeos_state::objects::ExternalContentManifestObject,
) -> anyhow::Result<()> {
    let expected = manifest
        .entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect::<BTreeMap<_, _>>();
    let mut observed = Vec::with_capacity(expected.len());
    verify_materialized_directory(root, "", &expected, &mut observed)?;
    observed.sort();
    let expected_paths = expected.keys().copied().collect::<Vec<_>>();
    if observed.iter().map(String::as_str).collect::<Vec<_>>() != expected_paths {
        anyhow::bail!("materialized external-content tree has missing or extra entries");
    }
    Ok(())
}

fn verify_materialized_directory(
    directory: &lillux::PinnedDirectory,
    prefix: &str,
    expected: &BTreeMap<&str, &ryeos_state::objects::ExternalContentManifestEntry>,
    observed: &mut Vec<String>,
) -> anyhow::Result<()> {
    for actual in directory.entries_no_follow()? {
        let name = actual.name.to_str().ok_or_else(|| {
            anyhow::anyhow!("external materialization contains a non-UTF-8 filename")
        })?;
        let path = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        let entry = expected.get(path.as_str()).ok_or_else(|| {
            anyhow::anyhow!("external materialization contains unexpected entry {path}")
        })?;
        observed.push(path.clone());
        match entry.kind {
            ryeos_state::objects::ExternalContentManifestEntryKind::Dir => {
                if actual.entry_type != lillux::PinnedEntryType::Directory {
                    anyhow::bail!("external materialization entry {path} is not a directory");
                }
                let child = directory
                    .open_child_directory(&actual.name)?
                    .ok_or_else(|| anyhow::anyhow!("materialized directory {path} disappeared"))?;
                verify_materialized_directory(&child, &path, expected, observed)?;
            }
            ryeos_state::objects::ExternalContentManifestEntryKind::File => {
                if actual.entry_type != lillux::PinnedEntryType::Regular {
                    anyhow::bail!("external materialization entry {path} is not a regular file");
                }
                let mut file = directory
                    .open_regular(&actual.name, false)?
                    .ok_or_else(|| anyhow::anyhow!("materialized file {path} disappeared"))?;
                file.rewind()?;
                let (digest, metadata) = lillux::digest_open_regular_file_stable_exact(
                    &file,
                    entry.size.expect("validated file entry has a size"),
                )?;
                if Some(digest.as_str()) != entry.blob_hash.as_deref()
                    || Some(lillux::normalized_portable_regular_mode(&metadata)?) != entry.mode
                {
                    anyhow::bail!("materialized external file {path} contradicts its manifest");
                }
            }
            ryeos_state::objects::ExternalContentManifestEntryKind::Symlink => {
                if actual.entry_type != lillux::PinnedEntryType::Symlink {
                    anyhow::bail!("external materialization entry {path} is not a symlink");
                }
                let actual_target = directory
                    .read_symlink_target(
                        &actual.name,
                        ryeos_state::objects::MAX_SYMLINK_TARGET_BYTES as usize,
                    )?
                    .ok_or_else(|| anyhow::anyhow!("materialized symlink {path} disappeared"))?;
                if actual_target != symlink_target_bytes(entry)? {
                    anyhow::bail!("materialized symlink {path} contradicts its manifest");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_name_cap_is_enforced_when_the_mount_is_planned() {
        let cap = lillux::QUARANTINE_ORIGINAL_NAME_MAX;
        require_mount_within_quarantine_cap(&format!("a/{}", "x".repeat(cap))).unwrap();
        let over = format!("a/{}", "x".repeat(cap + 1));
        let err = require_mount_within_quarantine_cap(&over).unwrap_err();
        let typed = err
            .downcast_ref::<lillux::atomic_fs::NameOverQuarantineCap>()
            .unwrap();
        assert_eq!(typed.cap, cap);
        assert_eq!(typed.path, Path::new(&over));
        assert!(format!("{err:#}").contains(&over));
    }

    #[test]
    fn prepared_content_mount_support_preserves_private_project_execution() {
        use ryeos_state::objects::ExternalContentMountRoot::{ExecutionRuntime, Project};
        require_supported_mount_roots([Project], false).unwrap();
        require_supported_mount_roots([], false).unwrap();
        require_supported_mount_roots([Project, ExecutionRuntime], true).unwrap();
        assert!(require_supported_mount_roots([ExecutionRuntime], false).is_err());
        assert!(require_supported_mount_roots([Project, ExecutionRuntime], false).is_err());
    }

    fn tree_mount(destination: &str, files: &[(&str, u64)]) -> SealedRealizationMount {
        SealedRealizationMount {
            destination: PathBuf::from(destination),
            kind: ExternalContentKind::Tree,
            files: files
                .iter()
                .map(|(path, size)| {
                    (
                        (*path).to_owned(),
                        SealedRealizationFile {
                            content_hash: format!("hash-{path}"),
                            size: *size,
                            large: false,
                        },
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn sealed_path_lookup_answers_like_the_mount_table() {
        let mounts = vec![
            tree_mount(
                "/workspace/content/lib",
                &[("bfs.py", 10), ("deep/util.py", 20)],
            ),
            SealedRealizationMount {
                destination: PathBuf::from("/workspace/content/entry.py"),
                kind: ExternalContentKind::File,
                files: BTreeMap::from([(
                    ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH.to_owned(),
                    SealedRealizationFile {
                        content_hash: "hash-file".to_owned(),
                        size: 5,
                        large: false,
                    },
                )]),
            },
        ];
        assert!(matches!(
            locate_sealed_path(&mounts, Path::new("/workspace/content/lib/bfs.py")),
            SealedPathLookup::File {
                blob_hash: "hash-bfs.py",
                size: 10,
                large: false
            }
        ));
        assert!(matches!(
            locate_sealed_path(&mounts, Path::new("/workspace/content/lib/deep/util.py")),
            SealedPathLookup::File {
                blob_hash: "hash-deep/util.py",
                size: 20,
                large: false
            }
        ));
        // A file-kind realization answers for exactly its mount path.
        assert!(matches!(
            locate_sealed_path(&mounts, Path::new("/workspace/content/entry.py")),
            SealedPathLookup::File {
                blob_hash: "hash-file",
                size: 5,
                large: false
            }
        ));
        // Covered but unsealed paths are absent at execution, never live.
        assert!(matches!(
            locate_sealed_path(&mounts, Path::new("/workspace/content/lib/scratch.py")),
            SealedPathLookup::Absent
        ));
        // Outside every mount, live bytes stay authoritative.
        assert!(matches!(
            locate_sealed_path(&mounts, Path::new("/workspace/content/evidence.py")),
            SealedPathLookup::Uncovered
        ));
        // A lexical prefix that is not a path-component prefix is uncovered.
        assert!(matches!(
            locate_sealed_path(&mounts, Path::new("/workspace/content/libx.py")),
            SealedPathLookup::Uncovered
        ));
    }

    #[test]
    fn nested_mounts_resolve_to_the_most_specific_destination() {
        let mounts = vec![
            tree_mount("/workspace/content", &[("lib/bfs.py", 1), ("run.py", 2)]),
            tree_mount("/workspace/content/lib", &[("other.py", 3)]),
        ];
        // The inner mount owns its subtree: bfs.py is sealed only in the
        // outer manifest, so under the inner mount it does not exist.
        assert!(matches!(
            locate_sealed_path(&mounts, Path::new("/workspace/content/lib/bfs.py")),
            SealedPathLookup::Absent
        ));
        assert!(matches!(
            locate_sealed_path(&mounts, Path::new("/workspace/content/lib/other.py")),
            SealedPathLookup::File {
                blob_hash: "hash-other.py",
                size: 3,
                large: false
            }
        ));
        assert!(matches!(
            locate_sealed_path(&mounts, Path::new("/workspace/content/run.py")),
            SealedPathLookup::File {
                blob_hash: "hash-run.py",
                size: 2,
                large: false
            }
        ));
    }

    // ── Materialization cache and sweep ─────────────────────────────────

    fn temp_cas() -> (tempfile::TempDir, lillux::CasStore) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cas");
        std::fs::create_dir_all(&root).unwrap();
        (dir, lillux::CasStore::new(root))
    }

    fn store_tree_closure(
        cas: &lillux::CasStore,
        files: &[(&str, &[u8])],
    ) -> ryeos_state::VerifiedExternalContentClosure {
        let mut entries = files
            .iter()
            .map(
                |(path, bytes)| ryeos_state::objects::ExternalContentManifestEntry {
                    path: (*path).to_string(),
                    kind: ryeos_state::objects::ExternalContentManifestEntryKind::File,
                    mode: Some(0o644),
                    blob_hash: Some(cas.store_blob(bytes).unwrap()),
                    size: Some(bytes.len() as u64),
                    target: None,
                },
            )
            .collect::<Vec<_>>();
        entries.sort_by(|left, right| left.path.cmp(&right.path));
        let manifest = ryeos_state::objects::ExternalContentManifestObject {
            schema: ryeos_state::objects::EXTERNAL_CONTENT_TREE_SCHEMA.to_string(),
            kind: ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND.to_string(),
            entry_count: entries.len(),
            total_bytes: entries.iter().filter_map(|entry| entry.size).sum(),
            entries,
        };
        let hash = cas
            .store_object(&serde_json::to_value(&manifest).unwrap())
            .unwrap();
        ryeos_state::VerifiedExternalContentClosure::load(cas, &hash).unwrap()
    }

    #[test]
    fn materialize_builds_verifies_and_heals_the_generation() {
        let (dir, cas) = temp_cas();
        let app_root = dir.path().join("app");
        std::fs::create_dir_all(&app_root).unwrap();
        let cache = ExternalMaterializationCache::from_runtime_state_root(&app_root);
        let closure =
            store_tree_closure(&cas, &[("alpha.txt", b"alpha"), ("omega.txt", b"omega!")]);

        let generation = cache
            .materialize(&cas, &closure, ExternalContentKind::Tree)
            .unwrap();
        let root = generation.source_path.clone();
        assert_eq!(std::fs::read(root.join("alpha.txt")).unwrap(), b"alpha");
        assert_eq!(std::fs::read(root.join("omega.txt")).unwrap(), b"omega!");
        drop(generation);

        // A generation that no longer matches its manifest must be discarded
        // and rebuilt, never served: the tree on disk is a cache, and the
        // manifest is the identity.
        std::fs::write(root.join("alpha.txt"), b"corrupted").unwrap();
        let healed = cache
            .materialize(&cas, &closure, ExternalContentKind::Tree)
            .unwrap();
        assert_eq!(
            std::fs::read(healed.source_path.join("alpha.txt")).unwrap(),
            b"alpha"
        );
    }

    #[test]
    fn private_workspace_receives_an_exact_independent_tree() {
        let (dir, cas) = temp_cas();
        let app_root = dir.path().join("app");
        let workspace_path = dir.path().join("workspace");
        std::fs::create_dir_all(&app_root).unwrap();
        std::fs::create_dir_all(&workspace_path).unwrap();
        let cache = ExternalMaterializationCache::from_runtime_state_root(&app_root);
        let closure = store_tree_closure(&cas, &[("value.txt", b"sealed")]);
        let generation = cache
            .materialize(&cas, &closure, ExternalContentKind::Tree)
            .unwrap();
        let workspace = lillux::PinnedDirectory::open(&workspace_path)
            .unwrap()
            .unwrap();
        let budget = PrivateMaterializationBudget::new(u64::MAX);

        publish_private_generation(
            &workspace,
            "runtime/content",
            ExternalContentKind::Tree,
            |staging| {
                copy_materialized_tree(&generation.root, staging, closure.manifest(), &budget)
            },
            |staging| verify_materialized_tree(staging, closure.manifest()),
            |existing| match existing {
                lillux::PinnedDirectoryEntry::Directory(directory) => {
                    verify_materialized_tree(directory, closure.manifest())
                }
                lillux::PinnedDirectoryEntry::Regular(_) => {
                    anyhow::bail!("tree realization destination is a regular file")
                }
            },
        )
        .unwrap();

        let private_file = workspace_path.join("runtime/content/value.txt");
        let cached_file = generation.source_path.join("value.txt");
        assert_eq!(std::fs::read(&private_file).unwrap(), b"sealed");
        publish_private_generation(
            &workspace,
            "runtime/content",
            ExternalContentKind::Tree,
            |staging| {
                copy_materialized_tree(&generation.root, staging, closure.manifest(), &budget)
            },
            |staging| verify_materialized_tree(staging, closure.manifest()),
            |existing| match existing {
                lillux::PinnedDirectoryEntry::Directory(directory) => {
                    verify_materialized_tree(directory, closure.manifest())
                }
                lillux::PinnedDirectoryEntry::Regular(_) => {
                    anyhow::bail!("tree realization destination is a regular file")
                }
            },
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_ne!(
                std::fs::metadata(&private_file).unwrap().ino(),
                std::fs::metadata(&cached_file).unwrap().ino()
            );
        }
        std::fs::write(&private_file, b"private mutation").unwrap();
        std::fs::create_dir_all(workspace_path.join("runtime/content/__pycache__")).unwrap();
        std::fs::write(
            workspace_path.join("runtime/content/__pycache__/module.pyc"),
            b"ambient bytecode",
        )
        .unwrap();
        assert_eq!(std::fs::read(cached_file).unwrap(), b"sealed");
        publish_private_generation(
            &workspace,
            "runtime/content",
            ExternalContentKind::Tree,
            |staging| {
                copy_materialized_tree(&generation.root, staging, closure.manifest(), &budget)
            },
            |staging| verify_materialized_tree(staging, closure.manifest()),
            |existing| match existing {
                lillux::PinnedDirectoryEntry::Directory(directory) => {
                    verify_materialized_tree(directory, closure.manifest())
                }
                lillux::PinnedDirectoryEntry::Regular(_) => {
                    anyhow::bail!("tree realization destination is a regular file")
                }
            },
        )
        .unwrap();
        assert_eq!(std::fs::read(&private_file).unwrap(), b"sealed");
        assert!(
            !workspace_path.join("runtime/content/__pycache__").exists(),
            "excluded or runtime-created paths must not remain visible beside an exact realization"
        );
    }

    #[test]
    #[cfg(unix)]
    fn large_executable_generations_share_the_stores_executable_inode() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let (dir, cas) = temp_cas();
        let runtime_root = dir.path().join("state");
        let runtime = lillux::PinnedDirectory::open_or_create(&runtime_root).unwrap();
        let store = ryeos_state::LargeObjectStore::open_or_create_under(&runtime).unwrap();
        let source_path = dir.path().join("tool.bin");
        let tool_bytes = b"large-executable-payload-with-several-chunks";
        std::fs::write(&source_path, tool_bytes).unwrap();
        let source = std::fs::File::open(&source_path).unwrap();
        let source_identity = ryeos_state::PinnedLargeObjectSourceIdentity {
            file: lillux::pinned_regular_file_identity(&source).unwrap(),
            size: source.metadata().unwrap().len(),
        };
        let ingested = store
            .ingest_open_regular(source, source_identity, "bin/tool", None)
            .unwrap();
        let manifest_at = |directory: &str, mode: u32| {
            let mut entries = vec![
                ryeos_state::objects::ExternalLargeContentManifestEntry {
                    path: directory.to_owned(),
                    kind: ryeos_state::objects::ExternalContentManifestEntryKind::Dir,
                    mode: None,
                    blob_hash: None,
                    file_sha256: None,
                    size: None,
                    chunk_size: None,
                    chunk_hashes: Vec::new(),
                    target: None,
                },
                ryeos_state::objects::ExternalLargeContentManifestEntry {
                    path: format!("{directory}/tool"),
                    kind: ryeos_state::objects::ExternalContentManifestEntryKind::File,
                    mode: Some(mode),
                    blob_hash: None,
                    file_sha256: Some(ingested.file_sha256.clone()),
                    size: Some(ingested.size),
                    chunk_size: Some(ingested.chunk_size),
                    chunk_hashes: ingested.chunk_hashes.clone(),
                    target: None,
                },
            ];
            entries.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));
            let manifest = ryeos_state::objects::ExternalLargeContentManifestObject {
                schema: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA.to_owned(),
                kind: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND.to_owned(),
                entry_count: entries.len(),
                total_bytes: ingested.size,
                entries,
            };
            manifest.validate().unwrap();
            manifest
        };
        let cache = ExternalMaterializationCache::from_runtime_state_root(&runtime_root);
        let mut materialized = Vec::new();
        for (directory, mode) in [("bin", 0o755), ("tools", 0o755), ("data", 0o644)] {
            let manifest = manifest_at(directory, mode);
            let manifest_hash = cas.store_object(&manifest.to_value().unwrap()).unwrap();
            let generation = cache
                .materialize_large(
                    &cas,
                    &store,
                    &manifest_hash,
                    &manifest,
                    ExternalContentKind::Tree,
                )
                .unwrap();
            materialized.push(
                std::fs::metadata(generation.source_path.join(directory).join("tool")).unwrap(),
            );
        }
        let primary = store
            .lease_object(&ingested.file_sha256, ingested.size)
            .unwrap()
            .file()
            .metadata()
            .unwrap();
        // Two executable generations: one inode, no per-generation copy.
        assert_eq!(materialized[0].ino(), materialized[1].ino());
        assert_ne!(materialized[0].ino(), primary.ino());
        assert_eq!(materialized[0].permissions().mode() & 0o777, 0o555);
        // The 0644 path still links the primary inode.
        assert_eq!(materialized[2].ino(), primary.ino());
        assert_eq!(materialized[2].permissions().mode() & 0o777, 0o444);
    }

    #[test]
    fn large_tree_materialization_preserves_modes_links_and_large_inodes() {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;
        let (dir, cas) = temp_cas();
        let runtime_root = dir.path().join("state");
        let runtime = lillux::PinnedDirectory::open_or_create(&runtime_root).unwrap();
        let store = ryeos_state::LargeObjectStore::open_or_create_under(&runtime).unwrap();
        let source_path = dir.path().join("large-source.bin");
        let large_bytes = b"large-object-payload-with-several-chunks";
        std::fs::write(&source_path, large_bytes).unwrap();
        let source = std::fs::File::open(&source_path).unwrap();
        let metadata = source.metadata().unwrap();
        let source_identity = ryeos_state::PinnedLargeObjectSourceIdentity {
            file: lillux::pinned_regular_file_identity(&source).unwrap(),
            size: metadata.len(),
        };
        let ingested = store
            .ingest_open_regular(source, source_identity, "lib/payload.so", None)
            .unwrap();
        let driver_bytes = b"#!/bin/sh\nexit 0\n";
        let driver = cas.store_blob(driver_bytes).unwrap();
        let mut entries = vec![
            ryeos_state::objects::ExternalLargeContentManifestEntry {
                path: "bin".to_owned(),
                kind: ryeos_state::objects::ExternalContentManifestEntryKind::Dir,
                mode: None,
                blob_hash: None,
                file_sha256: None,
                size: None,
                chunk_size: None,
                chunk_hashes: Vec::new(),
                target: None,
            },
            ryeos_state::objects::ExternalLargeContentManifestEntry {
                path: "bin/driver".to_owned(),
                kind: ryeos_state::objects::ExternalContentManifestEntryKind::File,
                mode: Some(0o755),
                blob_hash: Some(driver),
                file_sha256: None,
                size: Some(driver_bytes.len() as u64),
                chunk_size: None,
                chunk_hashes: Vec::new(),
                target: None,
            },
            ryeos_state::objects::ExternalLargeContentManifestEntry {
                path: "lib".to_owned(),
                kind: ryeos_state::objects::ExternalContentManifestEntryKind::Dir,
                mode: None,
                blob_hash: None,
                file_sha256: None,
                size: None,
                chunk_size: None,
                chunk_hashes: Vec::new(),
                target: None,
            },
            ryeos_state::objects::ExternalLargeContentManifestEntry {
                path: "lib/payload.so".to_owned(),
                kind: ryeos_state::objects::ExternalContentManifestEntryKind::File,
                mode: Some(0o644),
                blob_hash: None,
                file_sha256: Some(ingested.file_sha256.clone()),
                size: Some(ingested.size),
                chunk_size: Some(ingested.chunk_size),
                chunk_hashes: ingested.chunk_hashes.clone(),
                target: None,
            },
            ryeos_state::objects::ExternalLargeContentManifestEntry {
                path: "lib/payload.so.1".to_owned(),
                kind: ryeos_state::objects::ExternalContentManifestEntryKind::Symlink,
                mode: None,
                blob_hash: None,
                file_sha256: None,
                size: None,
                chunk_size: None,
                chunk_hashes: Vec::new(),
                target: Some("payload.so".to_owned()),
            },
        ];
        entries.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));
        let manifest = ryeos_state::objects::ExternalLargeContentManifestObject {
            schema: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA.to_owned(),
            kind: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND.to_owned(),
            entry_count: entries.len(),
            total_bytes: ingested.size + driver_bytes.len() as u64,
            entries,
        };
        manifest.validate().unwrap();
        let manifest_hash = cas.store_object(&manifest.to_value().unwrap()).unwrap();
        let cache = ExternalMaterializationCache::from_runtime_state_root(&runtime_root);
        let generation = cache
            .materialize_large(
                &cas,
                &store,
                &manifest_hash,
                &manifest,
                ExternalContentKind::Tree,
            )
            .unwrap();
        let root = generation.source_path.clone();
        assert_eq!(
            std::fs::read(root.join("lib/payload.so")).unwrap(),
            large_bytes
        );
        assert_eq!(
            std::fs::read_link(root.join("lib/payload.so.1")).unwrap(),
            PathBuf::from("payload.so")
        );
        assert_eq!(
            lillux::normalized_portable_regular_mode(
                &std::fs::metadata(root.join("bin/driver")).unwrap()
            )
            .unwrap(),
            0o755
        );
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(root.join("lib/payload.so"))
                .unwrap()
                .ino(),
            store
                .lease_object(&ingested.file_sha256, ingested.size)
                .unwrap()
                .file()
                .metadata()
                .unwrap()
                .ino()
        );

        let private_path = dir.path().join("private");
        std::fs::create_dir_all(&private_path).unwrap();
        let private = lillux::PinnedDirectory::open(&private_path)
            .unwrap()
            .unwrap();
        let budget = PrivateMaterializationBudget::new(u64::MAX);
        publish_private_generation(
            &private,
            "model",
            ExternalContentKind::Tree,
            |staging| copy_large_materialized_tree(&generation.root, staging, &manifest, &budget),
            |staging| {
                verify_large_materialized_tree(
                    staging,
                    &manifest,
                    LargeMaterializationVerification::PrivateDigest,
                )
            },
            |existing| match existing {
                lillux::PinnedDirectoryEntry::Directory(directory) => {
                    verify_large_materialized_tree(
                        directory,
                        &manifest,
                        LargeMaterializationVerification::PrivateDigest,
                    )
                }
                lillux::PinnedDirectoryEntry::Regular(_) => {
                    anyhow::bail!("tree realization destination is a regular file")
                }
            },
        )
        .unwrap();
        assert_eq!(
            std::fs::read(private_path.join("model/lib/payload.so")).unwrap(),
            large_bytes
        );
        #[cfg(unix)]
        assert_ne!(
            std::fs::metadata(private_path.join("model/lib/payload.so"))
                .unwrap()
                .ino(),
            std::fs::metadata(root.join("lib/payload.so"))
                .unwrap()
                .ino()
        );
    }

    #[test]
    fn content_binding_refusals_keep_their_codes_through_context() {
        let project: ryeos_state::project_identity::ProjectIdentity =
            format!("pid:v1:{}/alpha", "a".repeat(64)).parse().unwrap();
        let unavailable = anyhow::Error::new(
            ryeos_app::external_content_admission::ExternalContentBindingUnavailable {
                manifest_hash: "b".repeat(64),
                consumer_ref: project.to_string(),
                project: Some(project.clone()),
            },
        )
        .context("admit external realizations")
        .context("finalize direct program");
        match classify_quarantined_large_object(&unavailable) {
            Some(
                refused @ crate::dispatch_error::DispatchError::LaunchContentBindingRefused {
                    ..
                },
            ) => {
                assert_eq!(refused.code(), "external_content_binding_unavailable");
                assert_eq!(refused.http_status(), axum::http::StatusCode::NOT_FOUND);
                assert!(
                    refused.to_string().contains("--project-identity"),
                    "{refused}"
                );
                // The typed refusal survives the projection, for a fire's record.
                assert_eq!(
                    super::super::launch_refusal::LaunchPreparationRefusal::of(
                        &anyhow::Error::new(refused).context("dispatch scheduled item")
                    ),
                    Some(
                        super::super::launch_refusal::LaunchPreparationRefusal::ExternalContentBindingUnavailable
                    )
                );
            }
            other => panic!("unexpected classification: {other:?}"),
        }
        let absent = anyhow::Error::new(
            ryeos_app::external_content_admission::ExternalContentProjectIdentityAbsent {
                consumer_ref: "tool:project/build".to_owned(),
                reason: ryeos_state::project_identity::LogicalProjectAbsence::NotStated,
            },
        )
        .context("finalize direct program");
        match classify_quarantined_large_object(&absent) {
            Some(
                refused @ crate::dispatch_error::DispatchError::LaunchContentBindingRefused {
                    ..
                },
            ) => {
                assert_eq!(refused.code(), "external_content_project_identity_absent");
            }
            other => panic!("unexpected classification: {other:?}"),
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_quarantined_large_object_refuses_typed_until_clean_bytes_rebuild_the_generation() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let (dir, cas) = temp_cas();
        let runtime_root = dir.path().join("state");
        let runtime = lillux::PinnedDirectory::open_or_create(&runtime_root).unwrap();
        let store = ryeos_state::LargeObjectStore::open_or_create_under(&runtime).unwrap();
        let large_bytes = b"model-weights-that-scrub-will-find-rotten".to_vec();
        let ingest = |name: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, &large_bytes).unwrap();
            let source = std::fs::File::open(&path).unwrap();
            let source_identity = ryeos_state::PinnedLargeObjectSourceIdentity {
                file: lillux::pinned_regular_file_identity(&source).unwrap(),
                size: source.metadata().unwrap().len(),
            };
            store
                .ingest_open_regular(source, source_identity, "payload", None)
                .unwrap()
        };
        let ingested = ingest("first-source.bin");
        let manifest = ryeos_state::objects::ExternalLargeContentManifestObject {
            schema: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA.to_owned(),
            kind: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND.to_owned(),
            entry_count: 1,
            total_bytes: ingested.size,
            entries: vec![ryeos_state::objects::ExternalLargeContentManifestEntry {
                path: "payload".to_owned(),
                kind: ryeos_state::objects::ExternalContentManifestEntryKind::File,
                mode: Some(0o644),
                blob_hash: None,
                file_sha256: Some(ingested.file_sha256.clone()),
                size: Some(ingested.size),
                chunk_size: Some(ingested.chunk_size),
                chunk_hashes: ingested.chunk_hashes.clone(),
                target: None,
            }],
        };
        manifest.validate().unwrap();
        let manifest_hash = cas.store_object(&manifest.to_value().unwrap()).unwrap();
        let cache = ExternalMaterializationCache::from_runtime_state_root(&runtime_root);
        let first = cache
            .materialize_large(
                &cas,
                &store,
                &manifest_hash,
                &manifest,
                ExternalContentKind::Tree,
            )
            .unwrap();
        let first_inode = std::fs::metadata(first.source_path.join("payload"))
            .unwrap()
            .ino();
        drop(first);

        // Rot one byte of the store object in place. The generation entry is
        // a hard link to the same inode, so it rots too.
        let object_path = runtime_root
            .join("large-objects/objects")
            .join(&ingested.file_sha256);
        std::fs::set_permissions(&object_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut rotten = std::fs::read(&object_path).unwrap();
        rotten[4] ^= 0xff;
        std::fs::write(&object_path, &rotten).unwrap();
        assert_eq!(
            store.scrub_all().unwrap().quarantined,
            vec![ingested.file_sha256.clone()]
        );

        let error = cache
            .materialize_large(
                &cas,
                &store,
                &manifest_hash,
                &manifest,
                ExternalContentKind::Tree,
            )
            .err()
            .expect("a quarantined object cannot be materialized");
        match classify_quarantined_large_object(&error) {
            Some(crate::dispatch_error::DispatchError::LaunchResourceNotFound {
                code,
                message,
                binding,
            }) => {
                assert_eq!(code, LARGE_OBJECT_QUARANTINED_CODE);
                assert!(message.contains(&ingested.file_sha256), "{message}");
                assert!(message.contains("purge-quarantine"), "{message}");
                assert!(binding.is_none());
            }
            other => panic!("expected a typed quarantine refusal, got {other:?} for {error:#}"),
        }
        assert!(classify_quarantined_large_object(&anyhow::anyhow!("other")).is_none());

        let reingested = ingest("second-source.bin");
        assert_eq!(reingested.file_sha256, ingested.file_sha256);
        assert!(!reingested.deduplicated);
        let rebuilt = cache
            .materialize_large(
                &cas,
                &store,
                &manifest_hash,
                &manifest,
                ExternalContentKind::Tree,
            )
            .unwrap();
        let payload = rebuilt.source_path.join("payload");
        assert_eq!(std::fs::read(&payload).unwrap(), large_bytes);
        let rebuilt_inode = std::fs::metadata(&payload).unwrap().ino();
        assert_ne!(rebuilt_inode, first_inode);
        assert_eq!(
            rebuilt_inode,
            store
                .lease_object(&ingested.file_sha256, ingested.size)
                .unwrap()
                .file()
                .metadata()
                .unwrap()
                .ino()
        );
    }

    #[test]
    fn a_file_realization_materializes_its_content_entry() {
        let (dir, cas) = temp_cas();
        let app_root = dir.path().join("app");
        std::fs::create_dir_all(&app_root).unwrap();
        let cache = ExternalMaterializationCache::from_runtime_state_root(&app_root);
        let closure = store_tree_closure(
            &cas,
            &[(
                ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH,
                b"payload",
            )],
        );

        let generation = cache
            .materialize(&cas, &closure, ExternalContentKind::File)
            .unwrap();
        assert!(
            generation
                .source_path
                .ends_with(ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH)
        );
        assert_eq!(std::fs::read(&generation.source_path).unwrap(), b"payload");
    }

    #[test]
    fn private_file_realization_publishes_at_the_mount_path() {
        let (dir, cas) = temp_cas();
        let app_root = dir.path().join("app");
        let workspace_path = dir.path().join("workspace");
        std::fs::create_dir_all(&app_root).unwrap();
        std::fs::create_dir_all(&workspace_path).unwrap();
        let cache = ExternalMaterializationCache::from_runtime_state_root(&app_root);
        let closure = store_tree_closure(
            &cas,
            &[(
                ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH,
                b"payload",
            )],
        );
        let generation = cache
            .materialize(&cas, &closure, ExternalContentKind::File)
            .unwrap();
        let workspace = lillux::PinnedDirectory::open(&workspace_path)
            .unwrap()
            .unwrap();
        let budget = PrivateMaterializationBudget::new(u64::MAX);

        publish_private_generation(
            &workspace,
            "config/model.bin",
            ExternalContentKind::File,
            |staging| {
                copy_materialized_tree(&generation.root, staging, closure.manifest(), &budget)
            },
            |staging| verify_materialized_tree(staging, closure.manifest()),
            |existing| match existing {
                lillux::PinnedDirectoryEntry::Regular(file) => {
                    let expected = closure
                        .manifest()
                        .entries
                        .iter()
                        .find(|entry| {
                            entry.path
                                == ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH
                        })
                        .unwrap();
                    verify_open_regular_exact(
                        file,
                        expected.size.unwrap(),
                        expected.mode.unwrap(),
                        expected.blob_hash.as_deref().unwrap(),
                    )
                }
                lillux::PinnedDirectoryEntry::Directory(_) => {
                    anyhow::bail!("file realization destination is a directory")
                }
            },
        )
        .unwrap();

        assert_eq!(
            std::fs::read(workspace_path.join("config/model.bin")).unwrap(),
            b"payload"
        );
        assert!(!workspace_path.join("config/model.bin/content").exists());
        publish_private_generation(
            &workspace,
            "config/model.bin",
            ExternalContentKind::File,
            |staging| {
                copy_materialized_tree(&generation.root, staging, closure.manifest(), &budget)
            },
            |staging| verify_materialized_tree(staging, closure.manifest()),
            |existing| match existing {
                lillux::PinnedDirectoryEntry::Regular(file) => {
                    let expected = closure
                        .manifest()
                        .entries
                        .iter()
                        .find(|entry| {
                            entry.path
                                == ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH
                        })
                        .unwrap();
                    verify_open_regular_exact(
                        file,
                        expected.size.unwrap(),
                        expected.mode.unwrap(),
                        expected.blob_hash.as_deref().unwrap(),
                    )
                }
                lillux::PinnedDirectoryEntry::Directory(_) => {
                    anyhow::bail!("file realization destination is a directory")
                }
            },
        )
        .unwrap();

        std::fs::write(workspace_path.join("config/model.bin"), b"mutated").unwrap();
        publish_private_generation(
            &workspace,
            "config/model.bin",
            ExternalContentKind::File,
            |staging| {
                copy_materialized_tree(&generation.root, staging, closure.manifest(), &budget)
            },
            |staging| verify_materialized_tree(staging, closure.manifest()),
            |existing| match existing {
                lillux::PinnedDirectoryEntry::Regular(file) => {
                    let expected = closure
                        .manifest()
                        .entries
                        .iter()
                        .find(|entry| {
                            entry.path
                                == ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH
                        })
                        .unwrap();
                    verify_open_regular_exact(
                        file,
                        expected.size.unwrap(),
                        expected.mode.unwrap(),
                        expected.blob_hash.as_deref().unwrap(),
                    )
                }
                lillux::PinnedDirectoryEntry::Directory(_) => {
                    anyhow::bail!("file realization destination is a directory")
                }
            },
        )
        .unwrap();
        assert_eq!(
            std::fs::read(workspace_path.join("config/model.bin")).unwrap(),
            b"payload"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn guest_file_redemption_rejects_replaced_entry_without_changing_mount_authority() {
        let (dir, cas) = temp_cas();
        let cache = ExternalMaterializationCache::from_runtime_state_root(dir.path());
        let closure = store_tree_closure(&cas, &[("content", b"retained")]);
        let generation = cache
            .materialize(&cas, &closure, ExternalContentKind::File)
            .unwrap();
        let mount_identity = generation.source.file_identity().unwrap();
        let guest = generation.guest_source(ExternalContentKind::File).unwrap();
        assert_eq!(guest.file_identity().unwrap(), mount_identity);
        assert_eq!(
            guest.read_regular_file_stable_bounded(8).unwrap().0,
            b"retained"
        );
        // Harness-only mutation keeps the old descriptor alive while changing
        // its parent's content name. Redemption must refuse that substitution.
        std::fs::rename(
            generation.root.path().join("content"),
            generation.root.path().join("old-content"),
        )
        .unwrap();
        std::fs::write(generation.root.path().join("content"), b"retained").unwrap();
        assert!(generation.guest_source(ExternalContentKind::File).is_err());
        assert!(generation.source.same_file_identity(&guest).unwrap());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn prepared_guest_file_products_keep_real_generation_leases_for_both_tiers() {
        use ryeos_external_execution_contract::{
            GuestMountContentAuthority, GuestProductManifestKind,
        };
        use ryeos_state::objects::{
            ExternalContentMode, ExternalContentMountRoot, ExternalContentRealization,
            ExternalContentRealizationSet,
        };
        for large in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let (_state_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
            let authority = state.state_store.pinned_state_authority().unwrap();
            let cas = authority.cas_store().unwrap();
            let ordinary = store_tree_closure(&cas, &[("content", b"retained")]);
            let mut manifest = serde_json::to_value(ordinary.manifest()).unwrap();
            if large {
                manifest["schema"] =
                    serde_json::json!(ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA);
                manifest["kind"] =
                    serde_json::json!(ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND);
            }
            let hash = cas.store_object(&manifest).unwrap();
            let realization = ExternalContentRealization {
                id: "runtime".into(),
                kind: ryeos_state::objects::ExternalContentKind::File,
                mode: ExternalContentMode::Pinned,
                manifest_hash: hash.clone(),
                entry_count: 1,
                total_bytes: 8,
                mount_root: ExternalContentMountRoot::Project,
                mount: "vendor/runtime".into(),
            };
            let invocation = serde_json::to_value(
                ryeos_app::thread_lifecycle::SealedRootExecutionRequest::storage_test_fixture(),
            )
            .unwrap();
            let mut resolution: ryeos_engine::resolution::ResolutionOutput =
                serde_json::from_value(invocation["resolution_output"].clone()).unwrap();
            resolution.composed.derived.insert(
                ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY.into(),
                ExternalContentRealizationSet::new(vec![realization.clone()])
                    .unwrap()
                    .to_value()
                    .unwrap(),
            );
            let prepared = super::super::external_guest_inputs::prepare_product_inputs(
                &state,
                &resolution,
                Path::new("/workspace"),
                None,
            )
            .unwrap();
            let retained = super::super::external_guest_inputs::prepare_retained_product_inputs(
                &state,
                &ExternalContentRealizationSet::new(vec![realization]).unwrap(),
                Path::new("/workspace"),
                None,
            )
            .unwrap();
            assert_eq!(retained.destinations, prepared.destinations);
            assert_eq!(
                retained.inputs[0].authority_id,
                prepared.inputs[0].authority_id
            );
            assert_eq!(retained.inputs[0].bytes, prepared.inputs[0].bytes);
            assert!(!retained.leases.is_empty());
            assert_eq!(
                retained.authorities[0]
                    .read_regular_file_stable_bounded(8)
                    .unwrap()
                    .0,
                b"retained"
            );
            drop(retained);
            let [input] = prepared.inputs.as_slice() else {
                panic!("expected one product")
            };
            let GuestMountContentAuthority::ProductManifest {
                manifest_kind,
                manifest_hash,
                manifest_bytes,
                ..
            } = &input.content_authority
            else {
                panic!("lost product manifest")
            };
            assert_eq!(
                *manifest_kind,
                if large {
                    GuestProductManifestKind::LargeContent
                } else {
                    GuestProductManifestKind::Content
                }
            );
            let source = &prepared.authorities[0];
            assert_eq!(
                source.read_regular_file_stable_bounded(8).unwrap().0,
                b"retained"
            );
            ryeos_state::external_content::realization_verification::verify_staged_external_realization(
                source, &prepared.manifest_authorities[0],
                if large { ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND } else { ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND },
                manifest_hash, *manifest_bytes, ryeos_state::objects::ExternalContentKind::File, 8,
            ).unwrap();
            let descriptor = source.clone();
            let cache = ExternalMaterializationCache::from_runtime_state_root(
                &state.config.runtime_state_dir(),
            );
            let path = cache.root.join(&hash);
            cache.sweep_to_budget(0).unwrap();
            assert!(
                path.exists(),
                "prepared input lost its exact generation lease"
            );
            drop(prepared);
            cache.sweep_to_budget(0).unwrap();
            assert!(
                !path.exists(),
                "descriptor alone must not act as a generation lease"
            );
            // The removed file remains readable by its exact descriptor, but
            // that cannot substitute for preserving the full generation tree.
            assert_eq!(
                descriptor.read_regular_file_stable_bounded(8).unwrap().0,
                b"retained"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resource_pin_blocks_zero_budget_sweep_after_restart() {
        use super::super::cache::tests::{open_custody_store, storage_pin};
        use ryeos_app::runtime_db::process_resource_custody::ProcessMaterializationCache;
        let (dir, cas) = temp_cas();
        let app = dir.path().join("app");
        let cache =
            ExternalMaterializationCache::from_runtime_state_root(&app.join(".ryeos/state"));
        let closure = store_tree_closure(&cas, &[("runtime", b"retained runtime")]);
        let generation = cache
            .materialize(&cas, &closure, ExternalContentKind::Tree)
            .unwrap();
        let path = generation.source_path.clone();
        let hash = path.file_name().unwrap().to_str().unwrap();
        let store = open_custody_store(&app);
        store
            .reserve_process_resource_launch(&storage_pin(
                &app,
                ProcessMaterializationCache::ExternalContent,
                hash,
            ))
            .unwrap();
        drop(generation);
        drop(store);
        let store = open_custody_store(&app);
        cache.sweep_to_budget_protected(0, &store).unwrap();
        assert_eq!(fs::read(path.join("runtime")).unwrap(), b"retained runtime");
        // Deletion also fails closed if current pin authority is unavailable.
        assert!(
            cache
                .sweep_to_budget_with(0, |_| anyhow::bail!("pin read failed"))
                .is_err()
        );
        assert!(path.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn external_repair_refuses_live_or_durable_custody_for_both_tiers() {
        use super::super::cache::tests::{open_custody_store, storage_pin};
        use ryeos_app::runtime_db::process_resource_custody::ProcessMaterializationCache;
        for large in [false, true] {
            let (dir, cas) = temp_cas();
            let app = dir.path().join("app");
            let store = open_custody_store(&app);
            let authority = store.pinned_state_authority().unwrap();
            let cache = ExternalMaterializationCache::from_runtime_state_root(
                authority.runtime_directory().path(),
            );
            let small = store_tree_closure(&cas, &[("payload", b"small runtime")]);
            let large_store = authority.large_object_store().unwrap();
            let input = dir.path().join("large-input");
            fs::write(&input, b"storage-only large runtime").unwrap();
            let file = fs::File::open(&input).unwrap();
            let metadata = file.metadata().unwrap();
            let source_identity = ryeos_state::PinnedLargeObjectSourceIdentity {
                file: lillux::pinned_regular_file_identity(&file).unwrap(),
                size: metadata.len(),
            };
            let ingested = large_store
                .ingest_open_regular(file, source_identity, "payload", None)
                .unwrap();
            let manifest = ryeos_state::objects::ExternalLargeContentManifestObject {
                schema: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA.to_owned(),
                kind: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND.to_owned(),
                entry_count: 1,
                total_bytes: ingested.size,
                entries: vec![ryeos_state::objects::ExternalLargeContentManifestEntry {
                    path: "payload".to_owned(),
                    kind: ryeos_state::objects::ExternalContentManifestEntryKind::File,
                    mode: Some(0o644),
                    blob_hash: None,
                    file_sha256: Some(ingested.file_sha256),
                    size: Some(ingested.size),
                    chunk_size: Some(ingested.chunk_size),
                    chunk_hashes: ingested.chunk_hashes,
                    target: None,
                }],
            };
            manifest.validate().unwrap();
            let large_hash = cas.store_object(&manifest.to_value().unwrap()).unwrap();
            let hash = if large {
                large_hash.as_str()
            } else {
                small.manifest_hash()
            };
            let bind = |store: &ryeos_app::state_store::StateStore| {
                if large {
                    cache.materialize_large_with(
                        &cas,
                        &large_store,
                        hash,
                        &manifest,
                        ExternalContentKind::Tree,
                        ExternalRepairAuthority::Protected(store),
                    )
                } else {
                    cache.materialize_with(
                        &cas,
                        &small,
                        ExternalContentKind::Tree,
                        ExternalRepairAuthority::Protected(store),
                    )
                }
            };
            let generation = bind(&store).unwrap();
            let path = generation.source_path.clone();
            // Add drift without mutating a CAS/shared-large hardlink.
            fs::write(path.join("unexpected"), b"drift").unwrap();
            assert!(
                bind(&store).is_err(),
                "live lease bypassed for tier {large}"
            );
            assert!(path.join("unexpected").exists());
            drop(generation);
            store
                .reserve_process_resource_launch(&storage_pin(
                    &app,
                    ProcessMaterializationCache::ExternalContent,
                    hash,
                ))
                .unwrap();
            drop(store);
            let store = open_custody_store(&app);
            assert!(
                bind(&store).is_err(),
                "durable pin bypassed for tier {large}"
            );
            assert!(path.join("unexpected").exists());
            assert!(path.join("payload").exists());
            // An unrelated empty pin namespace cannot authorize this repair or
            // sweep. It has a cache root so absence alone cannot explain refusal.
            // One Store is live per process: the owner closes first, and its
            // durable pin stays behind in its own namespace only.
            store.close().unwrap();
            let other_app = dir.path().join("other-app");
            let other = open_custody_store(&other_app);
            let other_cache = ExternalMaterializationCache::from_runtime_state_root(
                &other_app.join(".ryeos/state"),
            );
            lillux::PinnedDirectory::open_or_create(&other_cache.root).unwrap();
            assert!(bind(&other).is_err());
            assert!(cache.sweep_to_budget_protected(0, &other).is_err());
            assert!(path.join("unexpected").exists());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restoration_repairs_only_idle_unpinned_same_owner_generations() {
        use super::super::cache::tests::{open_custody_store, storage_pin};
        use ryeos_app::runtime_db::process_resource_custody::ProcessMaterializationCache;
        use ryeos_state::external_content::products::ProductStorage;
        use std::os::unix::fs::MetadataExt as _;
        for storage in [ProductStorage::Content, ProductStorage::LargeContent] {
            let dir = tempfile::tempdir().unwrap();
            let app = dir.path().join("app");
            // One Store is live per process. The pinned authority outlives
            // each Store owner, and no Store opens while a CAS guard is held.
            let owner = open_custody_store(&app);
            let authority = owner.pinned_state_authority().unwrap();
            let other_app = dir.path().join("other-app");
            let other_cache = ExternalMaterializationCache::from_runtime_state_root(
                &other_app.join(".ryeos/state"),
            );
            lillux::PinnedDirectory::open_or_create(&other_cache.root).unwrap();
            let guard = authority.acquire_shared_guard().unwrap();
            let cas = authority.cas_store().unwrap();
            let small = store_tree_closure(&cas, &[("payload", b"small runtime")]);
            let large_store = authority.large_object_store().unwrap();
            let input = dir.path().join("large-input");
            let large_bytes = b"storage-only large runtime";
            fs::write(&input, large_bytes).unwrap();
            let file = fs::File::open(&input).unwrap();
            let metadata = file.metadata().unwrap();
            let source_identity = ryeos_state::PinnedLargeObjectSourceIdentity {
                file: lillux::pinned_regular_file_identity(&file).unwrap(),
                size: metadata.len(),
            };
            let ingested = large_store
                .ingest_open_regular(file, source_identity, "payload", None)
                .unwrap();
            let manifest = ryeos_state::objects::ExternalLargeContentManifestObject {
                schema: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA.to_owned(),
                kind: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND.to_owned(),
                entry_count: 1,
                total_bytes: ingested.size,
                entries: vec![ryeos_state::objects::ExternalLargeContentManifestEntry {
                    path: "payload".to_owned(),
                    kind: ryeos_state::objects::ExternalContentManifestEntryKind::File,
                    mode: Some(0o644),
                    blob_hash: None,
                    file_sha256: Some(ingested.file_sha256),
                    size: Some(ingested.size),
                    chunk_size: Some(ingested.chunk_size),
                    chunk_hashes: ingested.chunk_hashes,
                    target: None,
                }],
            };
            manifest.validate().unwrap();
            let large_hash = cas.store_object(&manifest.to_value().unwrap()).unwrap();
            let hash = match storage {
                ProductStorage::Content => small.manifest_hash(),
                ProductStorage::LargeContent => &large_hash,
            };
            let cache = ExternalMaterializationCache::from_runtime_state_root(
                authority.runtime_directory().path(),
            );
            let generation = match storage {
                ProductStorage::Content => cache
                    .materialize_with(
                        &cas,
                        &small,
                        ExternalContentKind::Tree,
                        ExternalRepairAuthority::Protected(&owner),
                    )
                    .unwrap(),
                ProductStorage::LargeContent => cache
                    .materialize_large_with(
                        &cas,
                        &large_store,
                        hash,
                        &manifest,
                        ExternalContentKind::Tree,
                        ExternalRepairAuthority::Protected(&owner),
                    )
                    .unwrap(),
            };
            let path = generation.source_path.clone();
            fs::write(path.join("unexpected"), b"drift").unwrap();
            let target =
                lillux::PinnedDirectory::open_or_create(&dir.path().join("output")).unwrap();
            let budget = PrivateMaterializationBudget::new(4096);
            let restore =
                |guard: &ryeos_state::CasMutationGuard,
                 store: Option<&ryeos_app::state_store::StateStore>| {
                    restore_workspace_output_tree(
                        &authority, guard, &target, hash, storage, &budget, store,
                    )
                };
            assert!(
                restore(&guard, Some(&owner)).is_err(),
                "live generation must not be repaired"
            );
            assert!(target.entries_no_follow().unwrap().is_empty());
            drop(generation);
            assert!(
                restore(&guard, None).is_err(),
                "CAS authority alone must not authorize deletion"
            );
            // The idle, unpinned generation is offered to an unrelated empty
            // pin namespace while the owner is closed.
            drop(guard);
            owner.close().unwrap();
            let other = open_custody_store(&other_app);
            let guard = authority.acquire_shared_guard().unwrap();
            assert!(restore(&guard, Some(&other)).is_err());
            drop(guard);
            other.close().unwrap();
            assert!(path.join("unexpected").exists());
            assert!(target.entries_no_follow().unwrap().is_empty());
            let owner = open_custody_store(&app);
            let guard = authority.acquire_shared_guard().unwrap();
            restore(&guard, Some(&owner)).unwrap();
            let expected: &[u8] = match storage {
                ProductStorage::Content => b"small runtime",
                ProductStorage::LargeContent => large_bytes,
            };
            assert_eq!(fs::read(target.path().join("payload")).unwrap(), expected);
            assert!(!path.join("unexpected").exists());
            assert_ne!(
                fs::metadata(path.join("payload")).unwrap().ino(),
                fs::metadata(target.path().join("payload")).unwrap().ino()
            );
            // Durable retention still wins after the successful restore's
            // temporary lease drops. Do not clear custody to manufacture a pass.
            owner
                .reserve_process_resource_launch(&storage_pin(
                    &app,
                    ProcessMaterializationCache::ExternalContent,
                    hash,
                ))
                .unwrap();
            fs::write(path.join("unexpected"), b"retained drift").unwrap();
            let second =
                lillux::PinnedDirectory::open_or_create(&dir.path().join("second-output")).unwrap();
            assert!(
                restore_workspace_output_tree(
                    &authority,
                    &guard,
                    &second,
                    hash,
                    storage,
                    &budget,
                    Some(&owner)
                )
                .is_err()
            );
            assert!(second.entries_no_follow().unwrap().is_empty());
            assert!(path.join("unexpected").exists());
        }
    }

    #[test]
    fn sweep_reclaims_only_unleased_generations() {
        let (dir, cas) = temp_cas();
        let app_root = dir.path().join("app");
        std::fs::create_dir_all(&app_root).unwrap();
        let cache = ExternalMaterializationCache::from_runtime_state_root(&app_root);
        let first = store_tree_closure(&cas, &[("one.txt", b"generation one")]);
        let second = store_tree_closure(&cas, &[("two.txt", b"generation two")]);

        let idle = cache
            .materialize(&cas, &first, ExternalContentKind::Tree)
            .unwrap();
        let idle_root = idle.source_path.clone();
        let live = cache
            .materialize(&cas, &second, ExternalContentKind::Tree)
            .unwrap();
        let live_root = live.source_path.clone();
        drop(idle);

        // A zero budget makes everything reclaimable, but the held lease
        // must still protect its generation.
        cache.sweep_to_budget(0).unwrap();
        assert!(!idle_root.exists());
        assert!(live_root.exists());

        drop(live);
        cache.sweep_to_budget(0).unwrap();
        assert!(!live_root.exists());
    }

    // Source-only association controls: actual State/CAS and original binder
    // owners, never a manufactured verified product or original admission.
    #[cfg(target_os = "linux")]
    fn association_inventory(
        state: &ryeos_app::state::AppState,
        large: bool,
    ) -> RealizedExternalContentSet {
        use ryeos_state::objects::{
            ExternalContentMode, ExternalContentMountRoot, ExternalContentRealization,
            ExternalContentRealizationSet,
        };
        let authority = state.state_store.pinned_state_authority().unwrap();
        let cas = authority.cas_store().unwrap();
        let mut entries = Vec::new();
        for (id, path, bytes, kind, mount_root, mount) in [
            (
                "a-tree",
                "alpha.txt",
                b"alpha".as_slice(),
                ExternalContentKind::Tree,
                ExternalContentMountRoot::Project,
                "vendor/tree",
            ),
            (
                "b-tree-alias",
                "alpha.txt",
                b"alpha".as_slice(),
                ExternalContentKind::Tree,
                ExternalContentMountRoot::ExecutionRuntime,
                "tree-alias",
            ),
            (
                "c-file",
                "content",
                b"retained".as_slice(),
                ExternalContentKind::File,
                ExternalContentMountRoot::Project,
                "vendor/file",
            ),
        ] {
            let closure = store_tree_closure(&cas, &[(path, bytes)]);
            let mut manifest = serde_json::to_value(closure.manifest()).unwrap();
            if large {
                manifest["schema"] =
                    serde_json::json!(ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA);
                manifest["kind"] =
                    serde_json::json!(ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND);
            }
            entries.push(ExternalContentRealization {
                id: id.into(),
                kind,
                mode: ExternalContentMode::Pinned,
                manifest_hash: cas.store_object(&manifest).unwrap(),
                entry_count: 1,
                total_bytes: bytes.len() as u64,
                mount_root,
                mount: mount.into(),
            });
        }
        ExternalContentRealizationSet::new(entries).unwrap()
    }

    #[cfg(target_os = "linux")]
    fn association_owner(
        state: &ryeos_app::state::AppState,
        set: &RealizedExternalContentSet,
    ) -> std::sync::Arc<BoundExternalRealizations> {
        std::sync::Arc::new(
            bind_retained_external_guest_realizations(state, set)
                .unwrap()
                .unwrap(),
        )
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn association_refuses_incomplete_changed_and_noncanonical_expected_sets() {
        let root = tempfile::tempdir().unwrap();
        let (_state_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let set = association_inventory(&state, false);
        let owner = association_owner(&state, &set);
        let original = set.to_value().unwrap();
        for variant in 0..7 {
            let mut value = original.clone();
            let rows = value.as_array_mut().unwrap();
            match variant {
                0 => {
                    rows.pop();
                }
                1 => {
                    let mut extra = rows[2].clone();
                    extra["id"] = serde_json::json!("d-extra");
                    extra["mount"] = serde_json::json!("vendor/extra");
                    rows.push(extra);
                }
                2 => {
                    rows[0]["mount"] = serde_json::json!("vendor/changed");
                }
                3 => {
                    rows.swap(0, 1);
                }
                4 => {
                    rows[0]["manifest_hash"] = rows[2]["manifest_hash"].clone();
                }
                5 => {
                    rows[0]["mode"] = serde_json::json!("captured");
                }
                6 => {
                    rows[0]["mount_root"] = serde_json::json!("execution_runtime");
                }
                _ => unreachable!(),
            }
            // Decode typed consistency DATA without repairing/sorting invalid
            // order. Association itself must reject it before accepting a view.
            let expected: RealizedExternalContentSet = serde_json::from_value(value).unwrap();
            assert!(
                BoundExternalRealizations::associate_complete_set(
                    &owner,
                    &expected,
                    Path::new("/workspace")
                )
                .is_err()
            );
        }
        assert!(
            BoundExternalRealizations::associate_complete_set(
                &owner,
                &RealizedExternalContentSet::default(),
                Path::new("/workspace")
            )
            .is_err()
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn association_refuses_private_delivery_modes_from_actual_binders() {
        for binding in [
            ExternalRealizationBinding::PrivateWorkspace,
            ExternalRealizationBinding::PrivateRuntimeView,
            ExternalRealizationBinding::RetainedReferences,
        ] {
            let root = tempfile::tempdir().unwrap();
            let (_state_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
            let set = association_inventory(&state, false);
            let project_only = ryeos_state::objects::ExternalContentRealizationSet::new(
                set.iter()
                    .filter(|entry| {
                        entry.mount_root == ryeos_state::objects::ExternalContentMountRoot::Project
                    })
                    .cloned()
                    .collect(),
            )
            .unwrap();
            let workspace = tempfile::tempdir().unwrap();
            let budget = PrivateMaterializationBudget::new(1024 * 1024);
            let owner = std::sync::Arc::new(
                bind_external_realization_set_with(
                    &state,
                    project_only.clone(),
                    workspace.path(),
                    binding,
                    Some(&budget),
                )
                .unwrap()
                .unwrap(),
            );
            assert!(
                BoundExternalRealizations::associate_complete_set(
                    &owner,
                    &project_only,
                    workspace.path()
                )
                .is_err()
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn association_refuses_parallel_cardinality_order_and_descriptor_class_changes() {
        let root = tempfile::tempdir().unwrap();
        let (_state_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let set = association_inventory(&state, false);
        for variant in 0..8 {
            let mut owner = association_owner(&state, &set);
            let bound = std::sync::Arc::get_mut(&mut owner).unwrap();
            match variant {
                0 => {
                    bound.mounts.pop();
                }
                1 => {
                    bound.guest_sources.pop();
                }
                2 => {
                    bound.custody_generations.pop();
                }
                3 => {
                    bound.guest_sources.swap(0, 2);
                }
                4 => {
                    bound.custody_generations.swap(0, 2);
                }
                5 => {
                    bound.guest_sources[2] = bound.guest_sources[0].clone();
                }
                6 => {
                    let mut value = bound.realized.to_value().unwrap();
                    value.as_array_mut().unwrap().swap(0, 1);
                    bound.realized = serde_json::from_value(value).unwrap();
                }
                7 => {
                    bound.realized = RealizedExternalContentSet::default();
                }
                _ => unreachable!(),
            }
            assert!(
                BoundExternalRealizations::associate_complete_set(
                    &owner,
                    &set,
                    Path::new("/workspace")
                )
                .is_err()
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn association_refuses_missing_or_replaced_named_generation_retaining_original() {
        let root = tempfile::tempdir().unwrap();
        let (_state_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let set = association_inventory(&state, false);
        let owner = association_owner(&state, &set);
        let cache = ExternalMaterializationCache::from_runtime_state_root(
            &state.config.runtime_state_dir(),
        );
        let hash = &set.iter().next().unwrap().manifest_hash;
        let named = cache.root.join(hash);
        let moved = cache.root.join("association-fixture-moved");
        fs::rename(&named, &moved).unwrap();
        assert!(
            BoundExternalRealizations::associate_complete_set(
                &owner,
                &set,
                Path::new("/workspace")
            )
            .is_err()
        );
        fs::create_dir(&named).unwrap();
        assert!(
            BoundExternalRealizations::associate_complete_set(
                &owner,
                &set,
                Path::new("/workspace")
            )
            .is_err()
        );
        let original = owner.custody_generations[0]
            .as_ref()
            .unwrap()
            .1
            .open_inherited_regular(OsStr::new("alpha.txt"), false)
            .unwrap()
            .unwrap();
        assert_eq!(
            original.read_regular_file_stable_bounded(5).unwrap().0,
            b"alpha"
        );
        // Only the replacement directory created by this fixture is removed.
        fs::remove_dir(&named).unwrap();
        fs::rename(&moved, &named).unwrap();
        assert!(
            BoundExternalRealizations::associate_complete_set(
                &owner,
                &set,
                Path::new("/workspace")
            )
            .is_ok()
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn association_refuses_replaced_file_content_retaining_original_readable_inode() {
        for large in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let (_state_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
            let set = association_inventory(&state, large);
            let owner = association_owner(&state, &set);
            let cache = ExternalMaterializationCache::from_runtime_state_root(
                &state.config.runtime_state_dir(),
            );
            let hash = &set.iter().nth(2).unwrap().manifest_hash;
            let content = cache.root.join(hash).join("content");
            let moved = content.with_file_name("association-fixture-original");
            fs::rename(&content, &moved).unwrap();
            fs::write(&content, b"retained").unwrap();
            assert!(
                BoundExternalRealizations::associate_complete_set(
                    &owner,
                    &set,
                    Path::new("/workspace")
                )
                .is_err()
            );
            assert_eq!(
                owner.guest_sources[2]
                    .read_regular_file_stable_bounded(8)
                    .unwrap()
                    .0,
                b"retained"
            );
            fs::remove_file(&content).unwrap();
            fs::rename(&moved, &content).unwrap();
            assert!(
                BoundExternalRealizations::associate_complete_set(
                    &owner,
                    &set,
                    Path::new("/workspace")
                )
                .is_ok()
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn association_borrow_retains_actual_owner_leases_without_descriptor_substitution() {
        for large in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let (_state_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
            let set = association_inventory(&state, large);
            let owner = association_owner(&state, &set);
            let file_descriptor = owner.guest_sources[2].clone();
            let cache = ExternalMaterializationCache::from_runtime_state_root(
                &state.config.runtime_state_dir(),
            );
            {
                BoundExternalRealizations::associate_complete_set(
                    &owner,
                    &set,
                    Path::new("/workspace"),
                )
                .unwrap();
                cache.sweep_to_budget(0).unwrap();
                assert_eq!(set.iter().count(), 3);
                for entry in set.iter() {
                    assert!(cache.root.join(&entry.manifest_hash).exists());
                }
            }
            drop(owner);
            cache.sweep_to_budget(0).unwrap();
            for entry in set.iter() {
                assert!(!cache.root.join(&entry.manifest_hash).exists());
            }
            assert_eq!(
                file_descriptor
                    .read_regular_file_stable_bounded(8)
                    .unwrap()
                    .0,
                b"retained"
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn isolation_realization_count_guards_precede_decode_validate_and_retained_clone() {
        assert!(require_isolation_realization_count(0).is_ok());
        assert!(require_isolation_realization_count(4096).is_ok());
        assert!(require_isolation_realization_count(4097).is_err());
        let invalid_rows = serde_json::Value::Array(vec![serde_json::Value::Null; 4097]);
        assert!(
            require_isolation_realization_value_count(&invalid_rows)
                .unwrap_err()
                .to_string()
                .contains("MAX_MOUNTS")
        );
        let root = tempfile::tempdir().unwrap();
        let (_state_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let invocation = serde_json::to_value(
            ryeos_app::thread_lifecycle::SealedRootExecutionRequest::storage_test_fixture(),
        )
        .unwrap();
        let mut resolution: ryeos_engine::resolution::ResolutionOutput =
            serde_json::from_value(invocation["resolution_output"].clone()).unwrap();
        resolution.composed.derived.insert(
            ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY.into(),
            invalid_rows,
        );
        let error = bind_external_guest_realizations(&state, &resolution)
            .err()
            .unwrap();
        assert!(error.to_string().contains("MAX_MOUNTS"));
        // Typed DATA only, no 4096 materializations and no canonical validation
        // during construction. Duplicates would fail canonical validation if
        // the isolation count guard did not run first.
        let set = association_inventory(&state, false);
        let row = serde_json::to_value(set.iter().next().unwrap()).unwrap();
        let excessive: RealizedExternalContentSet =
            serde_json::from_value(serde_json::Value::Array(vec![row; 4097])).unwrap();
        let error = bind_retained_external_guest_realizations(&state, &excessive)
            .err()
            .unwrap();
        assert!(error.to_string().contains("MAX_MOUNTS"));
        let error = bind_external_realization_set_with(
            &state,
            excessive.clone(),
            Path::new("/workspace"),
            ExternalRealizationBinding::IsolationMounts,
            None,
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("MAX_MOUNTS"));
        let owner = association_owner(&state, &set);
        let error = BoundExternalRealizations::associate_complete_set(
            &owner,
            &excessive,
            Path::new("/workspace"),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("MAX_MOUNTS"));
        let mut owner = owner;
        std::sync::Arc::get_mut(&mut owner).unwrap().realized = excessive;
        let error = BoundExternalRealizations::associate_complete_set(
            &owner,
            &set,
            Path::new("/workspace"),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("MAX_MOUNTS"));
        assert!(
            bind_external_realization_set_with(
                &state,
                RealizedExternalContentSet::default(),
                Path::new("/workspace"),
                ExternalRealizationBinding::IsolationMounts,
                None
            )
            .unwrap()
            .is_none()
        );
    }
    // ---- reference file realizations: bound without a copy ----

    /// Vouches for one directory, named `image`, as a usable reference root.
    struct ImageRoot(PathBuf);

    impl ryeos_state::ReferenceRoots for ImageRoot {
        fn open_root(
            &self,
            name: &str,
        ) -> Result<ryeos_state::ReferenceRoot, ryeos_state::ReferenceRootRefusal> {
            let refuse = |detail: String| ryeos_state::ReferenceRootRefusal {
                code: ryeos_state::ReferenceRefusalCode::RootUnproven,
                detail,
            };
            if name != "image" {
                return Err(refuse(format!("root `{name}` is unknown")));
            }
            let directory = lillux::PinnedDirectory::open(&self.0)
                .map_err(|error| refuse(error.to_string()))?
                .ok_or_else(|| refuse("root is absent".to_owned()))?;
            let identity = directory
                .identity()
                .map_err(|error| refuse(error.to_string()))?;
            Ok(ryeos_state::ReferenceRoot {
                directory,
                identity,
            })
        }
    }

    /// One large file realization over `source_root/<relative>`: held by
    /// reference when `by_reference`, else copied into the store.
    #[cfg(target_os = "linux")]
    fn large_file_realization(
        state: &ryeos_app::state::AppState,
        source_root: &Path,
        relative: &str,
        by_reference: bool,
    ) -> (RealizedExternalContentSet, PathBuf) {
        use ryeos_state::objects::{
            ExternalContentMode, ExternalContentMountRoot, ExternalContentRealization,
            ExternalContentRealizationSet, ExternalLargeContentManifestEntry,
            ExternalLargeContentManifestObject,
        };
        ryeos_state::install_reference_roots(std::sync::Arc::new(ImageRoot(
            source_root.to_path_buf(),
        )));
        let authority = state.state_store.pinned_state_authority().unwrap();
        let cas = authority.cas_store().unwrap();
        let store = authority.large_object_store().unwrap();
        let path = source_root.join(relative);
        let file = fs::File::open(&path).unwrap();
        let identity = ryeos_state::PinnedLargeObjectSourceIdentity {
            file: lillux::pinned_regular_file_identity(&file).unwrap(),
            size: file.metadata().unwrap().len(),
        };
        let ingested = if by_reference {
            store
                .register_reference(
                    file,
                    identity,
                    ryeos_state::ReferenceSource {
                        root_name: "image",
                        root_identity: lillux::PinnedDirectory::open(source_root)
                            .unwrap()
                            .unwrap()
                            .identity()
                            .unwrap(),
                        relative_path: relative,
                    },
                    None,
                )
                .unwrap()
        } else {
            store
                .ingest_open_regular(file, identity, relative, None)
                .unwrap()
        };
        let manifest = ExternalLargeContentManifestObject {
            schema: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA.to_owned(),
            kind: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND.to_owned(),
            entries: vec![ExternalLargeContentManifestEntry {
                path: ryeos_engine::external_content::FILE_REALIZATION_ENTRY_PATH.to_owned(),
                kind: ryeos_state::objects::ExternalContentManifestEntryKind::File,
                mode: Some(0o755),
                blob_hash: None,
                file_sha256: Some(ingested.file_sha256.clone()),
                size: Some(ingested.size),
                chunk_size: Some(ingested.chunk_size),
                chunk_hashes: ingested.chunk_hashes.clone(),
                target: None,
            }],
            entry_count: 1,
            total_bytes: ingested.size,
        };
        let manifest_hash = cas.store_object(&manifest.to_value().unwrap()).unwrap();
        let set = ExternalContentRealizationSet::new(vec![ExternalContentRealization {
            id: "harness".into(),
            kind: ExternalContentKind::File,
            mode: ExternalContentMode::Pinned,
            manifest_hash,
            entry_count: 1,
            total_bytes: ingested.size,
            mount_root: ExternalContentMountRoot::Project,
            mount: "bin/harness".into(),
        }])
        .unwrap();
        (set, path)
    }

    #[cfg(target_os = "linux")]
    fn write_executable(path: &Path, bytes: &[u8]) {
        use std::os::unix::fs::PermissionsExt as _;
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Names of the entries below `dir`, recursively, as relative paths.
    #[cfg(target_os = "linux")]
    fn tree_entries(dir: &Path) -> Vec<String> {
        fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                out.push(path.strip_prefix(base).unwrap().display().to_string());
                if path.is_dir() {
                    walk(base, &path, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(dir, dir, &mut out);
        out.sort();
        out
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_reference_executable_is_bound_without_a_copy_in_the_runtime_view() {
        use std::os::unix::fs::MetadataExt as _;
        let root = tempfile::tempdir().unwrap();
        let (_state_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let image = tempfile::tempdir().unwrap();
        write_executable(&image.path().join("harness"), &[7u8; 4096]);
        let (set, source) = large_file_realization(&state, image.path(), "harness", true);
        let view = tempfile::tempdir().unwrap();
        let budget = PrivateMaterializationBudget::new(1024 * 1024);
        let bound = bind_external_realization_set_with(
            &state,
            set.clone(),
            view.path(),
            ExternalRealizationBinding::RetainedReferences,
            Some(&budget),
        )
        .unwrap()
        .unwrap();

        // Nothing was copied into the view, and no cache generation exists.
        assert!(tree_entries(view.path()).is_empty());
        let cache = ExternalMaterializationCache::from_runtime_state_root(
            &state.config.runtime_state_dir(),
        );
        let manifest_hash = &set.iter().next().unwrap().manifest_hash;
        assert!(!cache.root.join(manifest_hash).exists());
        assert!(bound.custody_generations.iter().all(Option::is_none));
        {
            let state = budget.state.lock().unwrap();
            assert_eq!((state.copied_files, state.reflinked_files), (0, 0));
        }

        // The retained descriptor is the registered inode itself.
        let delivered = bound.retained_descriptors();
        assert_eq!(delivered.len(), 1);
        assert_eq!(
            fs::metadata(delivered[0].path()).unwrap().ino(),
            fs::metadata(&source).unwrap().ino()
        );
        let document = bound.descriptor_delivery_env().unwrap().unwrap();
        let decoded =
            ryeos_state::objects::ExternalRealizationDescriptors::decode(&document, &set).unwrap();
        assert_eq!(
            decoded.realizations["harness"],
            delivered[0].inherited_descriptor().unwrap()
        );
    }

    /// Collects the events one closure emits, as their fields rendered to text.
    #[derive(Clone, Default)]
    struct EventCapture(std::sync::Arc<std::sync::Mutex<Vec<BTreeMap<String, String>>>>);

    struct FieldCollector<'a>(&'a mut BTreeMap<String, String>);

    impl tracing::field::Visit for FieldCollector<'_> {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_owned(), value.to_owned());
        }
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name().to_owned(), format!("{value:?}"));
        }
    }

    impl tracing::Subscriber for EventCapture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut fields = BTreeMap::new();
            event.record(&mut FieldCollector(&mut fields));
            fields.insert("target".into(), event.metadata().target().to_owned());
            self.0.lock().unwrap().push(fields);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn each_binding_reports_how_its_realization_reached_the_process() {
        let root = tempfile::tempdir().unwrap();
        let (_state_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let image = tempfile::tempdir().unwrap();
        // Different bytes: the store keys content by hash, so a reference to
        // bytes it already owns would resolve to the owned copy.
        write_executable(&image.path().join("harness"), &[5u8; 4096]);
        write_executable(&image.path().join("harness-ref"), &[6u8; 4096]);
        let (owned, _) = large_file_realization(&state, image.path(), "harness", false);
        let (referenced, _) = large_file_realization(&state, image.path(), "harness-ref", true);
        let expected = owned.iter().next().unwrap().clone();
        for (set, binding, how) in [
            (
                &owned,
                ExternalRealizationBinding::IsolationMounts,
                "mounted_from_cache_generation",
            ),
            (
                &referenced,
                ExternalRealizationBinding::IsolationMounts,
                "mounted_from_reference_file",
            ),
            (
                &referenced,
                ExternalRealizationBinding::RetainedReferences,
                "retained_reference_descriptor",
            ),
            (
                &owned,
                ExternalRealizationBinding::RetainedReferences,
                "copied_into_private_runtime_view",
            ),
            (
                &owned,
                ExternalRealizationBinding::PrivateRuntimeView,
                "copied_into_private_runtime_view",
            ),
            (
                &owned,
                ExternalRealizationBinding::PrivateWorkspace,
                "copied_into_private_root",
            ),
        ] {
            let view = tempfile::tempdir().unwrap();
            let budget = PrivateMaterializationBudget::new(1024 * 1024);
            let bound = bind_external_realization_set_with(
                &state,
                set.clone(),
                view.path(),
                binding,
                Some(&budget),
            )
            .unwrap()
            .unwrap();
            let rows = bound.binding_rows();
            assert_eq!(rows.len(), 1, "{binding:?}");
            assert_eq!(rows[0].how, how, "{binding:?}");
            assert_eq!(rows[0].id, expected.id);
            assert_eq!(rows[0].mount, expected.mount);
            assert_eq!(rows[0].total_bytes, expected.total_bytes);
            assert_eq!(
                rows[0].manifest_hash,
                set.iter().next().unwrap().manifest_hash
            );
            let capture = EventCapture::default();
            tracing::subscriber::with_default(capture.clone(), || {
                bound.emit_binding_metrics("T-test");
            });
            let events = capture.0.lock().unwrap();
            assert_eq!(events.len(), 1, "{binding:?}");
            let event = &events[0];
            assert_eq!(event["target"], "ryeos.metrics");
            assert_eq!(event["operation"], "external_realization_binding");
            assert_eq!(event["thread_id"], "T-test");
            assert_eq!(event["binding"], how);
            assert_eq!(event["mount"], expected.mount);
            assert_eq!(event["total_bytes"], expected.total_bytes.to_string());
            assert_eq!(event["manifest_hash"], rows[0].manifest_hash);
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn an_owned_executable_keeps_its_private_copy_with_isolation_disabled() {
        use std::os::unix::fs::MetadataExt as _;
        let root = tempfile::tempdir().unwrap();
        let (_state_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let image = tempfile::tempdir().unwrap();
        write_executable(&image.path().join("harness"), &[9u8; 4096]);
        let (set, source) = large_file_realization(&state, image.path(), "harness", false);
        for binding in [
            ExternalRealizationBinding::PrivateRuntimeView,
            ExternalRealizationBinding::RetainedReferences,
        ] {
            let view = tempfile::tempdir().unwrap();
            let budget = PrivateMaterializationBudget::new(1024 * 1024);
            let bound = bind_external_realization_set_with(
                &state,
                set.clone(),
                view.path(),
                binding,
                Some(&budget),
            )
            .unwrap()
            .unwrap();
            assert!(bound.retained_descriptors().is_empty());
            assert!(bound.descriptor_delivery_env().unwrap().is_none());
            assert!(bound.custody_generations.iter().all(Option::is_some));
            let copy = view.path().join("bin/harness");
            assert_eq!(fs::read(&copy).unwrap(), vec![9u8; 4096]);
            assert_ne!(
                fs::metadata(&copy).unwrap().ino(),
                fs::metadata(&source).unwrap().ino()
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_changed_reference_refuses_the_next_launch_by_its_stable_code() {
        let root = tempfile::tempdir().unwrap();
        let (_state_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let image = tempfile::tempdir().unwrap();
        write_executable(&image.path().join("harness"), &[7u8; 4096]);
        let (set, source) = large_file_realization(&state, image.path(), "harness", true);
        let launch = |view: &Path| {
            let budget = PrivateMaterializationBudget::new(1024 * 1024);
            bind_external_realization_set_with(
                &state,
                set.clone(),
                view,
                ExternalRealizationBinding::RetainedReferences,
                Some(&budget),
            )
        };
        let view = tempfile::tempdir().unwrap();
        assert!(launch(view.path()).unwrap().is_some());

        // One byte changes under the reference (same size, new change time).
        let mut bytes = fs::read(&source).unwrap();
        bytes[0] ^= 1;
        let kept = fs::metadata(&source).unwrap().permissions();
        fs::write(&source, &bytes).unwrap();
        fs::set_permissions(&source, kept).unwrap();
        let error = launch(view.path()).err().unwrap();
        let code = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<ryeos_state::LargeObjectReferenceRefused>())
            .map(|refused| refused.code.as_str());
        assert_eq!(code, Some("reference_file_changed"));
        assert!(tree_entries(view.path()).is_empty());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_reference_file_is_mounted_from_its_own_descriptor_under_isolation() {
        let root = tempfile::tempdir().unwrap();
        let (_state_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let image = tempfile::tempdir().unwrap();
        write_executable(&image.path().join("harness"), &[5u8; 4096]);
        let (set, _) = large_file_realization(&state, image.path(), "harness", true);
        let bound = std::sync::Arc::new(
            bind_retained_external_guest_realizations(&state, &set)
                .unwrap()
                .unwrap(),
        );
        assert_eq!(bound.mounts().len(), 1);
        assert!(bound.custody_generations[0].is_none());
        assert!(bound.retained_descriptors().is_empty());
        BoundExternalRealizations::associate_complete_set(&bound, &set, Path::new("/workspace"))
            .unwrap();
        let cache = ExternalMaterializationCache::from_runtime_state_root(
            &state.config.runtime_state_dir(),
        );
        assert!(
            !cache
                .root
                .join(&set.iter().next().unwrap().manifest_hash)
                .exists()
        );
    }
}
