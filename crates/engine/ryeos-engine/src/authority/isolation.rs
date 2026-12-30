//! Node-owned subprocess isolation policy and its immutable runtime form.
//!
//! Production composition receives the already compiled policy from ryeos's
//! atomic node-policy snapshot. Launch paths share the resolved runtime and
//! never reopen a raw policy pathname at the process boundary.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(test, feature = "test-support"))]
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::canonical_ref::CanonicalRef;
use crate::error::{CommandCaptureStep, EngineError, ExecutableNotPinnedReason};
use crate::trust::TrustStore;
use ryeos_isolation_protocol::{
    AdapterLaunchLifecycle, AdapterLaunchRequest, AdapterWorkspaceRequest,
    AdapterWorkspaceResponse, IsolationAdapterProtocolVersion, IsolationAuthority,
    IsolationAuthorityId, IsolationAuthorityPurpose, IsolationCapability, IsolationDeviceSurface,
    IsolationEnvironment, IsolationFixedParentView, IsolationLoopbackIngress, IsolationMount,
    IsolationMountAccess, IsolationNetwork, IsolationPath, IsolationPidNamespace, IsolationPlan,
    IsolationProjectWorkspace, IsolationTarget, IsolationTargetChannel,
    IsolationTargetSealedPayload, IsolationWorkspaceDescendantMount, MAX_AUTHORITIES,
    WorkspaceLifecycleOperation,
};
use unverified_command::{
    UnverifiedCommandClass, UnverifiedCommandPlace, classify_unverified_command,
    inspect_system_command, not_captured, require_absolute_command, resolve_unverified_command,
    seal_unverified_command_for_disabled,
};

/// Modes a realization-member command may have on disk: a content tree's
/// executable, or the large-object store's shared read-only executable.
const REALIZATION_COMMAND_MODES: [u32; 2] = [0o755, 0o555];

mod authority;
mod backend;
mod generation_scope;
mod inspection;
mod network_inputs;
mod policy;
mod program_record;
mod provenance;
mod sandbox_mount;
mod unverified_command;

use authority::IsolationReadOnlyMountScope;
use sandbox_mount::{WRITABLE_MOUNT_LAYER, sandbox_mount};

pub use authority::{
    BUNDLE_STATE_ISOLATION_DESTINATION, IsolationAdmittedCommand, IsolationBundleStateHome,
    IsolationCommandAuthority, IsolationCommandAuthorityRef, IsolationDescriptorBoundCommand,
    IsolationDescriptorFileIdentity, IsolationFilesystemAuthorityCeiling, IsolationLaunchContext,
    IsolationLiveAccessAuthority, IsolationNetworkAuthorityCeiling,
    IsolationProducerPreparedDirectoryAuthority, IsolationProducerPreparedImmutableFileAuthority,
    IsolationProjectAuthority, IsolationReadOnlyMountAuthority, IsolationRealizationMemberCommand,
    IsolationTargetChannelAuthority, IsolationTargetSealedPayloadAuthority, IsolationVerifiedCode,
    IsolationWritableRuntimeViewMountAuthority, OriginalProductManifestRole,
};
pub use backend::{BackendInspection, ResolvedIsolationBackend, VerifiedIsolationBackendCapture};
pub use generation_scope::VerifiedGeneration;
pub use inspection::{
    CALLBACK_CAPTURED_COMPATIBLE, DescendantContainmentGuarantee, DescendantContainmentReadiness,
    FILESYSTEM_CAPTURED_EXECUTION, GuaranteeHost, ISOLATION_ENFORCED, ISOLATION_PROVIDER,
    IsolationBackendInspection, IsolationBackendStatus, IsolationInspection, JobMemoryBudget,
    JobMemoryCeiling, NODE_POLICY_PROVIDER, PidNamespaceContainmentQualification,
    ProcessControlReadinessReason, ProcessScopeAuthorityStatus, ProcessScopeReadiness,
    ProtocolProcessControlReadiness, SESSIONS_TRUSTED_PROCESS_GROUP, add_pid_namespace_containment,
    provide_scope_guarantee,
};
#[cfg(any(test, feature = "test-support"))]
pub use policy::TEST_ISOLATION_POLICY_RELATIVE_PATH;
pub use policy::{
    AUTHORING_HOST_CLASS, ISOLATION_NAMESPACES, ISOLATION_POLICY_VERSION,
    IsolationEnvironmentPolicy, IsolationFilesystemPolicy, IsolationHostClass, IsolationHostDirect,
    IsolationLimitsPolicy, IsolationLiveProjectPolicy, IsolationMode, IsolationNetworkMode,
    IsolationNetworkPolicy, IsolationNetworkRuntimeFile, IsolationPolicy, IsolationPolicyDocument,
    IsolationProcessScopePolicy, IsolationProgramChange, IsolationSharedFilesystemPolicy,
    MAX_HOST_CLASSES, MAX_PROCESS_SCOPE_CONTROL_TIMEOUT_MS, MEMBER_TOOL_FLOOR,
    floor_requires_outright, member_tool_enforcement_gap, nested_sandbox_from,
    valid_host_class_name,
};
pub use program_record::{ProgramRecord, ProgramRecordState, ProgramRecordUnavailable};
use provenance::redacted_plan_digest;
pub use provenance::{
    AppliedIsolationLaunch, AppliedIsolationLaunchAwaitingAttachment,
    IsolationAdapterProtocolIdentity, IsolationCommandDelivery, IsolationExecutionPosture,
    IsolationHostDirectContainment, IsolationHostDirectGrant, IsolationLaunchProvenance,
    IsolationRequestAwaitingAttachment,
};

const VERIFIED_CODE_ISOLATION_ROOT: &str = "/run/ryeos/verified-code";
const DAEMON_PRIVATE_WORKSPACE_BACKEND_ID: &str = "ryeos-daemon-private-workspace";
const DAEMON_PRIVATE_WORKSPACE_BACKEND_VERSION: &str = "1";
const WORKSPACE_LIFECYCLE_TIMEOUT: lillux::time::Duration = lillux::time::Duration::from_secs(30);
/// Engine-owned handoff from sealed descriptor paths to their verified logical
/// identities. Runtime loaders may use the logical path for import layout and
/// diagnostics, but must read executable bytes only from the descriptor path.
pub const VERIFIED_CODE_MAP_ENV: &str = "RYEOS_VERIFIED_CODE_MAP";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IsolationRuntimeState {
    Disabled,
    Enforced,
}

/// The retained whole-execution containment one launch compiles against. A
/// closed enum is right here: each variant is a mechanism with its own
/// plan contract, not a policy choice.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RetainedContainment<'a> {
    /// Strict process group: the sandbox denies `setsid`/`setpgid`, and the
    /// launcher's group is the only containment.
    Group,
    /// A cgroup scope, with its own nested-sandbox and quiescence authority.
    Cgroup(&'a lillux::ProcessScopeRecovery),
    /// The target's own PID-namespace init, retained by the launcher: every
    /// descendant is contained even after leaving the group. No quiescence.
    PidNamespaceInit,
}

impl<'a> RetainedContainment<'a> {
    fn of(scope: Option<&'a lillux::ProcessScope>) -> Self {
        match scope {
            None => Self::Group,
            Some(scope) if scope.is_pid_namespace_init() => Self::PidNamespaceInit,
            Some(scope) => Self::Cgroup(scope.recovery()),
        }
    }

    fn is_cgroup(self) -> bool {
        matches!(self, Self::Cgroup(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestedLaunchLifecycle {
    Run,
    AwaitAttachment,
}

struct CompiledIsolationLaunch {
    request: lillux::SubprocessRequest,
    provenance: IsolationLaunchProvenance,
    expected_applied_launch: Option<lillux::LinuxSandboxAppliedLaunchCommitments>,
    expected_mount_preparation: Option<lillux::LinuxSandboxMountPreparationCommitments>,
    loopback_transfer: Option<CompiledLoopbackTransfer>,
    original_command_binding: Option<CompiledOriginalCommandBinding>,
}

/// Custody produced only by the actual original held target compiler.
/// No selected GPU role, funding, applied observation or release authority.
pub(crate) struct CompiledOriginalCommandBinding {
    command: IsolationAdmittedCommand,
    realization_tree: Option<lillux::InheritedDescriptorAuthority>,
    target: lillux::LinuxSandboxAppliedLaunchCommitments,
    mounts: lillux::LinuxSandboxMountPreparationCommitments,
    backend: Arc<VerifiedIsolationBackendCapture>,
    original_deadline: lillux::time::MonotonicDeadline,
}

impl CompiledOriginalCommandBinding {
    pub(crate) fn require_same_compilation(
        &self,
        target: &lillux::LinuxSandboxAppliedLaunchCommitments,
        mounts: &lillux::LinuxSandboxMountPreparationCommitments,
        backend: &Arc<VerifiedIsolationBackendCapture>,
    ) -> Result<(), EngineError> {
        if self.target != *target || self.mounts != *mounts || !Arc::ptr_eq(&self.backend, backend)
        {
            return Err(refused(
                "original command custody differs from its compiler return".into(),
            ));
        }
        if self.original_deadline.has_elapsed() {
            return Err(refused(
                "original command custody expired before process contact".into(),
            ));
        }
        let command = match &self.command {
            IsolationAdmittedCommand::DescriptorBound(command) => {
                if self.realization_tree.is_some() {
                    return Err(refused(
                        "standalone command custody carries a foreign tree".into(),
                    ));
                }
                command
            }
            IsolationAdmittedCommand::RealizationMember(command) => {
                let tree = self.realization_tree.as_ref().ok_or_else(|| {
                    refused("original member command custody lost its actual tree".into())
                })?;
                if tree.directory_identity().map_err(|error| {
                    refused(format!("identify retained original command tree: {error}"))
                })? != command.realization_root()
                {
                    return Err(refused(
                        "original member command custody changed tree".into(),
                    ));
                }
                command.command()
            }
        };
        validate_descriptor_bound_command(command)
    }
}

// Called downstream of target preparation with the exact selected mount
// handle. A source identity or public descriptor-bound DTO alone is insufficient.
fn retain_original_prepared_command(
    authority: Option<IsolationCommandAuthorityRef<'_>>,
    prepared_target: &lillux::InheritedDescriptorAuthority,
) -> Result<IsolationAdmittedCommand, EngineError> {
    let (retained, command) = match authority {
        Some(IsolationCommandAuthorityRef::DescriptorBound(command)) => (
            IsolationAdmittedCommand::DescriptorBound(command.clone()),
            command,
        ),
        Some(IsolationCommandAuthorityRef::RealizationMember(member)) => (
            IsolationAdmittedCommand::RealizationMember(member.clone()),
            member.command(),
        ),
        _ => {
            return Err(refused(
                "original held compiler requires an admitted descriptor-backed command".into(),
            ));
        }
    };
    validate_descriptor_bound_command(command)?;
    if !command
        .executable()
        .same_file_identity(prepared_target)
        .map_err(|error| refused(format!("compare original prepared executable: {error}")))?
        || descriptor_file_identity(prepared_target)? != command.file_identity()
    {
        return Err(refused(
            "original command descriptor differs from prepared target".into(),
        ));
    }
    Ok(retained)
}

fn retain_original_prepared_tree(
    command: &IsolationAdmittedCommand,
    mounts: &[IsolationReadOnlyMountAuthority],
) -> Result<Option<lillux::InheritedDescriptorAuthority>, EngineError> {
    let IsolationAdmittedCommand::RealizationMember(member) = command else {
        return Ok(None);
    };
    let mount = mounts
        .iter()
        .find(|mount| {
            matches!(
                mount.scope(),
                IsolationReadOnlyMountScope::ProjectRealization
                    | IsolationReadOnlyMountScope::ExecutionRuntimeRealization
            ) && mount.destination() == member.realization_destination()
        })
        .ok_or_else(|| refused("original command custody lost its prepared tree mount".into()))?;
    if mount
        .source()
        .directory_identity()
        .map_err(|error| refused(format!("identify original prepared command tree: {error}")))?
        != member.realization_root()
    {
        return Err(refused(
            "original prepared command tree binding changed".into(),
        ));
    }
    Ok(Some(mount.source().clone()))
}

struct CompiledLoopbackTransfer {
    receiver: lillux::InheritedDescriptorTransferReceiver,
    request: AdapterLaunchRequest,
}

/// A held launch whose exact one-shot listener must be received before the
/// target can be released. This does not itself qualify the target.
pub struct AppliedIsolationLaunchWithLoopbackIngress {
    request: IsolationRequestAwaitingAttachment,
    transfer: CompiledLoopbackTransfer,
    pub provenance: IsolationLaunchProvenance,
    pub expected_applied_launch: lillux::LinuxSandboxAppliedLaunchCommitments,
    pub expected_mount_preparation: lillux::LinuxSandboxMountPreparationCommitments,
}

pub struct HeldIsolationLaunchWithLoopbackIngress {
    held: lillux::ProcessAwaitingAttachment,
    transfer: CompiledLoopbackTransfer,
}

/// Exact adapter listener packet and checked socket, still short of applied
/// launch or namespace qualification. The receipt can bind the subsequent
/// verifier handoff to this held request without accepting adapter testimony
/// as a substitute for daemon-owned process evidence.
pub struct ValidatedHeldLoopbackListener {
    listener: lillux::loopback::ExactLoopbackListener,
    receipt: ryeos_isolation_protocol::LoopbackListenerTransferReceipt,
}

impl ValidatedHeldLoopbackListener {
    pub fn into_parts(
        self,
    ) -> (
        lillux::loopback::ExactLoopbackListener,
        ryeos_isolation_protocol::LoopbackListenerTransferReceipt,
    ) {
        (self.listener, self.receipt)
    }
}

impl AppliedIsolationLaunchWithLoopbackIngress {
    pub fn require_applied_launch_receipt(mut self) -> Result<Self, EngineError> {
        self.request = self.request.require_applied_launch_receipt()?;
        Ok(self)
    }

    pub fn spawn(self) -> Result<HeldIsolationLaunchWithLoopbackIngress, lillux::SubprocessResult> {
        Ok(HeldIsolationLaunchWithLoopbackIngress {
            held: self.request.spawn()?,
            transfer: self.transfer,
        })
    }
}

impl HeldIsolationLaunchWithLoopbackIngress {
    /// On refusal the exact held process is returned for the durable owner to
    /// abort and reap; neither a silent Drop nor a second launch is allowed.
    pub fn receive_listener(
        self,
        deadline: lillux::time::MonotonicDeadline,
    ) -> Result<
        (
            lillux::ProcessAwaitingAttachment,
            ValidatedHeldLoopbackListener,
        ),
        (EngineError, lillux::ProcessAwaitingAttachment),
    > {
        let Self { held, transfer } = self;
        let result = (|| {
            let bounds = lillux::DescriptorTransferBounds::new(
                ryeos_isolation_protocol::MAX_LOOPBACK_LISTENER_RECEIPT_BYTES,
                1,
            )
            .map_err(|error| refused(format!("bound loopback listener transfer: {error}")))?;
            let packet = transfer
                .receiver
                .receive(bounds, deadline)
                .map_err(|error| refused(format!("receive loopback listener: {error}")))?;
            let (bytes, mut descriptors) = packet.into_parts();
            let receipt = validate_loopback_listener_transfer_receipt(
                &bytes,
                descriptors.len(),
                &transfer.request,
            )?;
            let ingress = transfer
                .request
                .plan
                .loopback_ingress
                .as_ref()
                .ok_or_else(|| {
                    refused("loopback ingress disappeared from sealed request".into())
                })?;
            let address = ingress
                .address
                .parse()
                .map_err(|error| refused(format!("parse sealed loopback address: {error}")))?;
            let listener = lillux::loopback::ExactLoopbackListener::from_transferred(
                descriptors
                    .pop()
                    .ok_or_else(|| refused("loopback listener descriptor missing".into()))?,
                address,
            )
            .map_err(|error| refused(format!("validate transferred loopback listener: {error}")))?;
            Ok(ValidatedHeldLoopbackListener { listener, receipt })
        })();
        match result {
            Ok(listener) => Ok((held, listener)),
            Err(error) => Err((error, held)),
        }
    }
}

/// Higher-level guard that binds a composed runtime to the exact registered
/// bundle generation from which it was built.
pub trait IsolationGenerationLifeline: Send + Sync {
    fn begin_operation(&self) -> Result<Box<dyn Send + Sync>, String>;
    fn ensure_current(&self) -> Result<(), String>;
}

/// A strictly parsed, immutable isolation snapshot shared by process launches.
#[derive(Clone)]
pub struct IsolationRuntime {
    inspection: IsolationInspection,
    state: IsolationRuntimeState,
    /// Canonical host path used for authority and overlap checks.
    app_root: Option<PathBuf>,
    /// Exact app-root directory inode captured while the policy was loaded.
    app_root_authority: Option<Arc<lillux::PinnedDirectory>>,
    /// Exact daemon-owned parent of runtime workspace project directories.
    runtime_workspaces: Option<Arc<lillux::PinnedDirectory>>,
    /// Empty descriptor-pinned directory overlaid on non-bypassable live
    /// project control paths after the project mount.
    /// Node-configured spelling recreated inside the isolation namespace.
    app_root_destination: Option<PathBuf>,
    daemon_socket: Option<PinnedDaemonSocket>,
    verified_artifacts: Option<Arc<VerifiedArtifactStore>>,
    /// Exact daemon-lifetime backend capture used by enforced execution.
    /// Disabled snapshots always carry `None`.
    backend_capture: Option<Arc<ResolvedIsolationBackend>>,
    verified_backend_capture: Option<Arc<VerifiedIsolationBackendCapture>>,
    network_runtime_files: Vec<network_inputs::CapturedNetworkFile>,
    process_scope_provider: Option<Arc<lillux::ProcessScopeProvider>>,
    /// Optional higher-level generation guard retained by standalone
    /// composition roots. Daemon bootstrap owns its guard outside this value.
    _generation_lifeline: Option<Arc<dyn IsolationGenerationLifeline>>,
    /// Non-repeating process-local identity minted for the exact retained
    /// admitted generation. Unlike bundle paths, this changes whenever a new
    /// verified-generation lifeline is installed, even at the same paths.
    registered_generation_identity: Option<u64>,
    generation_node_trust: Option<TrustStore>,
    generation_bundle_roots: Option<Vec<PathBuf>>,
    generation_registered_bundle_roots: Option<Vec<crate::item_resolution::RegisteredBundleRoot>>,
    /// Present only on a per-launch view made by
    /// [`IsolationRuntime::host_direct_launch`]: the operator grant under
    /// which this one launch runs on the host. The node's shared runtime
    /// never carries it.
    host_direct: Option<Arc<IsolationHostDirectGrant>>,
    /// The daemon's record of the programs it has launched (see
    /// [`ProgramRecord`]). Present on every runtime a node launches under;
    /// the explicit policy-free authoring boundary has none and checks
    /// nothing.
    program_record: Arc<std::sync::OnceLock<Arc<dyn ProgramRecord>>>,
}

/// Kind-neutral evidence for one daemon-owned workspace lifecycle transition.
///
/// Enforced execution derives this only from a fully validated signed-adapter
/// response. Native execution produces the same engine contract directly and
/// therefore never fabricates an adapter-protocol value whose invariants do
/// not apply to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceLifecycleEvidence {
    pub operation: WorkspaceLifecycleOperation,
    pub workspace_id: String,
    pub launch_owner: String,
    pub backend_id: String,
    pub backend_version: String,
    pub pinned_root_identities: BTreeMap<String, String>,
    pub mount_identity: Option<String>,
    pub mutations: Vec<ryeos_isolation_protocol::WorkspaceMutation>,
    pub destroyed: bool,
}

/// Lifecycle evidence paired with the exact adapter-declared content
/// directory inspected during freeze. Fold-back consumes this value directly
/// so it cannot reopen backend-private state after the freeze boundary.
pub struct PinnedWorkspaceLifecycleResult {
    pub evidence: WorkspaceLifecycleEvidence,
    pub mutation_content: Option<lillux::PinnedDirectory>,
    /// Present exactly for Create. The explicit disabled mode is not a missing
    /// enforced view; callers must install this outcome before publishing Ready.
    pub created_view: Option<CreatedWorkspaceView>,
}

/// Operational result of the selected workspace backend. Only the explicitly
/// disabled isolation runtime may produce Disabled; every enforced adapter
/// must transfer its exact directory authority. This is not portable content.
#[derive(Debug)]
pub enum CreatedWorkspaceView {
    Disabled,
    Descriptor(lillux::InheritedDescriptorAuthority),
}

/// One descriptor-relative workspace adapter invocation. Keeping the durable
/// identity and canonical project in one value prevents lifecycle call sites
/// from manufacturing isolation-backend paths.
#[derive(Debug, Clone, Copy)]
pub struct WorkspaceLifecycleInvocation<'a> {
    pub operation: WorkspaceLifecycleOperation,
    pub workspace_id: &'a str,
    pub launch_owner: &'a str,
    pub base_snapshot: &'a str,
    pub project_path: &'a Path,
    /// Exact accepted creation identity. Absent for Create or proved cleanup
    /// of a construction which never reached a bound view; required for freeze.
    pub mount_identity: Option<&'a str>,
    /// Project-relative mount placeholders the launch declared beneath the
    /// workspace view. Only FreezeAndDiff carries any; the backend filters
    /// exactly these from the captured diff.
    pub declared_placeholders: &'a [String],
}

impl std::fmt::Debug for IsolationRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IsolationRuntime")
            .field("inspection", &self.inspection)
            .field("state", &self.state)
            .field("app_root", &self.app_root)
            .field("has_backend_capture", &self.backend_capture.is_some())
            .field(
                "retains_registered_generation",
                &self._generation_lifeline.is_some(),
            )
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod retained_scratch_view_tests {
    use super::*;

    #[test]
    fn replacement_scratch_cannot_stand_in_for_retained_view() {
        let parent = tempfile::tempdir().unwrap();
        let original = parent.path().join("private");
        let moved = parent.path().join("retained");
        std::fs::create_dir(&original).unwrap();
        let pinned = lillux::PinnedDirectory::open(&original).unwrap().unwrap();
        let view = pinned.inherited_descriptor_authority().unwrap();
        require_retained_scratch_view_matches(&pinned, &view, &original).unwrap();
        std::fs::rename(&original, &moved).unwrap();
        std::fs::create_dir(&original).unwrap();
        let replacement = lillux::PinnedDirectory::open(&original).unwrap().unwrap();
        assert!(require_retained_scratch_view_matches(&replacement, &view, &original).is_err());
    }
}

#[derive(Debug, Clone)]
struct PinnedDaemonSocket {
    source: PathBuf,
    destination: PathBuf,
    parent: Arc<lillux::PinnedDirectory>,
    name: std::ffi::OsString,
    entry: lillux::InheritedDescriptorAuthority,
    /// Daemon endpoints a sandboxed launch must never be given: the control
    /// socket, as its configured spelling and its canonical location. No
    /// readable mount may equal or contain any of them.
    withheld: Vec<PathBuf>,
}

#[derive(Debug)]
struct VerifiedArtifactStore {
    root: lillux::PinnedDirectory,
    _generation: lillux::ProcessScopedFlatDirectoryGeneration,
    max_file_bytes: u64,
    max_total_bytes: u64,
    max_files: u64,
    usage: std::sync::Mutex<VerifiedArtifactUsage>,
}

#[derive(Debug)]
struct MaterializedArtifact {
    path: PathBuf,
    handle: lillux::InheritedDescriptorAuthority,
}

#[derive(Debug, Default)]
struct VerifiedArtifactUsage {
    total_bytes: u64,
    files: u64,
    entries: std::collections::HashMap<String, VerifiedArtifactEntry>,
}

#[derive(Debug)]
struct VerifiedArtifactEntry {
    content_hash: String,
    content_len: u64,
    handle: lillux::InheritedDescriptorAuthority,
}

impl VerifiedArtifactStore {
    fn existing(
        &self,
        name: &str,
        expected_hash: &str,
    ) -> Result<Option<MaterializedArtifact>, EngineError> {
        let usage = self
            .usage
            .lock()
            .map_err(|_| refused("verified artifact accounting lock is poisoned".to_string()))?;
        let Some(entry) = usage.entries.get(name) else {
            return Ok(None);
        };
        if entry.content_hash != expected_hash {
            return Err(refused(format!(
                "verified artifact name `{name}` was reused for different content"
            )));
        }
        let handle = entry.handle.clone();
        drop(usage);
        self.validate_existing(name, expected_hash, handle)
            .map(Some)
    }

    fn validate_existing(
        &self,
        name: &str,
        expected_hash: &str,
        handle: lillux::InheritedDescriptorAuthority,
    ) -> Result<MaterializedArtifact, EngineError> {
        let artifact = self.root.path().join(name);
        // Reuse is read-only validation. Re-running chmod here changes ctime
        // and races every concurrent reader; it also repairs permissions that
        // should instead make an already-published artifact fail closed.
        let (content, observation) = handle
            .read_regular_file_stable_bounded(self.max_file_bytes)
            .map_err(|error| refused(format!("read verified artifact: {error}")))?;
        if observation
            .full_permission_mode()
            .map_err(|error| refused(error.to_string()))?
            != 0o500
        {
            return Err(refused(format!(
                "verified artifact {} changed its protected permissions",
                artifact.display()
            )));
        }
        if lillux::cas::sha256_hex(&content) != expected_hash {
            return Err(refused(format!(
                "verified artifact {} failed its content-address check",
                artifact.display()
            )));
        }
        Ok(MaterializedArtifact {
            path: artifact,
            handle,
        })
    }

    fn create(
        app_root: &lillux::PinnedDirectory,
        limits: &IsolationLimitsPolicy,
    ) -> Result<Self, EngineError> {
        let generation = lillux::ProcessScopedFlatDirectoryGeneration::create_relative(
            app_root,
            &[crate::AI_DIR, "state", "cache", "verified-code"],
        )
        .map_err(|error| {
            refused(format!(
                "verified-code generation cannot be created: {error}"
            ))
        })?;
        let root = generation.directory().try_clone().map_err(|error| {
            refused(format!(
                "verified-code generation authority cannot be retained: {error}"
            ))
        })?;
        Ok(Self {
            root,
            _generation: generation,
            max_file_bytes: limits.verified_artifact_file_bytes,
            max_total_bytes: limits.verified_artifact_total_bytes,
            max_files: limits.verified_artifact_files,
            usage: std::sync::Mutex::new(VerifiedArtifactUsage::default()),
        })
    }

    fn read_source(
        &self,
        kind: &str,
        path: &Path,
    ) -> Result<(Vec<u8>, lillux::OpenRegularFileObservation), EngineError> {
        read_regular_file_bytes_limited(kind, path, self.max_file_bytes)
    }

    fn materialize(
        &self,
        name: &str,
        expected_hash: &str,
        content: &[u8],
    ) -> Result<MaterializedArtifact, EngineError> {
        let mut components = Path::new(name).components();
        if !matches!(components.next(), Some(std::path::Component::Normal(_)))
            || components.next().is_some()
        {
            return Err(refused(format!(
                "verified artifact name `{name}` is not one safe path component"
            )));
        }
        let content_len = u64::try_from(content.len()).map_err(|_| {
            refused(format!(
                "verified artifact `{name}` size cannot be represented"
            ))
        })?;
        if content_len > self.max_file_bytes {
            return Err(refused(format!(
                "verified artifact `{name}` is {content_len} bytes, exceeding per-file limit {}",
                self.max_file_bytes
            )));
        }
        let actual_hash = lillux::cas::sha256_hex(content);
        if actual_hash != expected_hash {
            return Err(refused(format!(
                "verified artifact `{name}` content hash mismatch (expected {expected_hash}, got {actual_hash})"
            )));
        }

        let mut usage = self
            .usage
            .lock()
            .map_err(|_| refused("verified artifact accounting lock is poisoned".to_string()))?;
        let artifact = self.root.path().join(name);
        if let Some(entry) = usage.entries.get(name) {
            if entry.content_hash != expected_hash || entry.content_len != content_len {
                return Err(refused(format!(
                    "verified artifact name `{name}` was reused for different content"
                )));
            }
            let handle = entry.handle.clone();
            drop(usage);
            return self.validate_existing(name, expected_hash, handle);
        }

        let next_files = usage
            .files
            .checked_add(1)
            .ok_or_else(|| refused("verified artifact file accounting overflowed".to_string()))?;
        let next_total = usage
            .total_bytes
            .checked_add(content_len)
            .ok_or_else(|| refused("verified artifact byte accounting overflowed".to_string()))?;
        if next_files > self.max_files {
            return Err(refused(format!(
                "verified artifact store would exceed file limit {}",
                self.max_files
            )));
        }
        if next_total > self.max_total_bytes {
            return Err(refused(format!(
                "verified artifact store would exceed total-byte limit {}",
                self.max_total_bytes
            )));
        }

        let file = match self
            .root
            .open_inherited_regular(name.as_ref(), false)
            .map_err(|error| refused(format!("verified artifact cannot be opened: {error}")))?
        {
            Some(file) => {
                let (existing, _) = file
                    .read_regular_file_stable_bounded(self.max_file_bytes)
                    .map_err(|error| refused(format!("read verified artifact: {error}")))?;
                if existing != content || lillux::cas::sha256_hex(&existing) != expected_hash {
                    return Err(refused(format!(
                        "verified artifact {} exists with unexpected content",
                        artifact.display()
                    )));
                }
                file
            }
            None => match self
                .root
                .atomic_create_regular(name.as_ref(), content, 0o500, crate::ENGINE_TEMP_PURPOSE)
                .map_err(|error| {
                    refused(format!(
                        "verified artifact {} cannot be written: {error}",
                        artifact.display()
                    ))
                })? {
                Some(writable_file) => {
                    // The creation descriptor is open for writing. Executing
                    // it through `/proc/self/fd` would fail with ETXTBSY, so
                    // close it and pin the published inode read-only.
                    drop(writable_file);
                    self.root
                        .open_inherited_regular(name.as_ref(), false)
                        .map_err(|error| {
                            refused(format!(
                                "verified artifact cannot be reopened read-only: {error}"
                            ))
                        })?
                        .ok_or_else(|| {
                            refused(format!(
                                "verified artifact {} disappeared after publication",
                                artifact.display()
                            ))
                        })?
                }
                None => {
                    let file = self
                        .root
                        .open_inherited_regular(name.as_ref(), false)
                        .map_err(|error| {
                            refused(format!("verified artifact cannot be opened: {error}"))
                        })?
                        .ok_or_else(|| {
                            refused(format!(
                                "verified artifact {} disappeared",
                                artifact.display()
                            ))
                        })?;
                    let (existing, _) = file
                        .read_regular_file_stable_bounded(self.max_file_bytes)
                        .map_err(|error| refused(format!("read verified artifact: {error}")))?;
                    if existing != content || lillux::cas::sha256_hex(&existing) != expected_hash {
                        return Err(refused(format!(
                            "verified artifact {} exists with unexpected content",
                            artifact.display()
                        )));
                    }
                    file
                }
            },
        };
        protect_verified_artifact(&file, &artifact)?;
        let (captured, _) = file
            .read_regular_file_stable_bounded(self.max_file_bytes)
            .map_err(|error| refused(format!("read verified artifact: {error}")))?;
        if lillux::cas::sha256_hex(&captured) != expected_hash {
            return Err(refused(format!(
                "verified artifact {} failed its content-address check",
                artifact.display()
            )));
        }
        usage.files = next_files;
        usage.total_bytes = next_total;
        let handle = file;
        usage.entries.insert(
            name.to_string(),
            VerifiedArtifactEntry {
                content_hash: expected_hash.to_string(),
                content_len,
                handle: handle.clone(),
            },
        );
        Ok(MaterializedArtifact {
            path: artifact,
            handle,
        })
    }
}

fn protect_verified_artifact(
    file: &lillux::InheritedDescriptorAuthority,
    path: &Path,
) -> Result<(), EngineError> {
    file.set_regular_file_mode(0o500).map_err(|error| {
        refused(format!(
            "verified artifact {} cannot be protected: {error}",
            path.display()
        ))
    })
}

fn open_or_create_relative_directory(
    root: &lillux::PinnedDirectory,
    components: &[&str],
    mode: u32,
    kind: &str,
) -> Result<lillux::PinnedDirectory, EngineError> {
    let mut current = root
        .try_clone()
        .map_err(|error| refused(format!("{kind} authority cannot be cloned: {error}")))?;
    for component in components {
        current = current
            .open_or_create_child(component.as_ref(), mode)
            .map_err(|error| refused(format!("{kind} cannot open `{component}`: {error}")))?;
    }
    Ok(current)
}

fn open_relative_directory(
    root: &lillux::PinnedDirectory,
    components: &[&str],
    kind: &str,
) -> Result<lillux::PinnedDirectory, EngineError> {
    let mut current = root
        .try_clone()
        .map_err(|error| refused(format!("{kind} authority cannot be cloned: {error}")))?;
    for component in components {
        current = current
            .open_child_directory(component.as_ref())
            .map_err(|error| refused(format!("{kind} cannot open `{component}`: {error}")))?
            .ok_or_else(|| refused(format!("{kind} component `{component}` is missing")))?;
    }
    Ok(current)
}

/// Provenance of the writable project root presented to one launch.
#[derive(Debug, Clone)]
struct ReadableMount {
    source: PathBuf,
    destination: PathBuf,
    source_handle: lillux::InheritedDescriptorAuthority,
    layer: u32,
}

impl PartialEq for ReadableMount {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
            && self.destination == other.destination
            && self.layer == other.layer
    }
}

impl Eq for ReadableMount {}

#[derive(Debug, Clone)]
struct PreparedVerifiedCode {
    original: PathBuf,
    canonical_source: PathBuf,
    mirror: Option<ReadableMount>,
    artifact: ReadableMount,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WritableMountAuthority {
    Policy,
    DaemonCheckpoint,
    DaemonStateRoot,
    BundleStateHome,
}

#[derive(Debug, Clone)]
struct WritableMount {
    source: PathBuf,
    destination: PathBuf,
    authority: WritableMountAuthority,
    source_handle: lillux::InheritedDescriptorAuthority,
}

#[cfg(any(test, feature = "test-support"))]
struct LoadedIsolationPolicy {
    policy: IsolationPolicy,
    source: PathBuf,
    digest: String,
    runtime_app_root: PathBuf,
    app_root_authority: lillux::PinnedDirectory,
}

struct IsolationRuntimeResolution {
    policy: IsolationPolicy,
    source: Option<PathBuf>,
    digest: Option<String>,
    app_root: Option<PathBuf>,
    app_root_authority: Option<Arc<lillux::PinnedDirectory>>,
    app_root_destination: Option<PathBuf>,
    daemon_socket: Option<PinnedDaemonSocket>,
    backend: Option<Arc<ResolvedIsolationBackend>>,
    /// An already-open, host-associated Lillux provider. Signed node policy
    /// selects only semantic scope requirements; it never transports native
    /// delegation configuration into the engine.
    process_scope_provider: Option<Arc<lillux::ProcessScopeProvider>>,
    /// Digest of the complete protected host-runtime binding. Presence is
    /// distinct from signed policy selecting and qualifying the provider.
    process_scope_authority_digest: Option<String>,
    /// The envelope and per-job ceiling the host runtime binding names; the
    /// delegation's own memory.max decides whether the ceiling applies.
    job_memory_budget: Option<JobMemoryBudget>,
    scope_admission: ProcessScopeAdmission,
}

/// Prospective definition validators use enforced ordinary subprocesses, but
/// are not a node controller and cannot qualify or allocate its process scopes.
/// This is an explicit construction boundary, never a retry after host refusal.
#[derive(Clone, Copy)]
enum ProcessScopeAdmission {
    Execution,
    DefinitionValidation,
}

#[derive(Clone, Copy)]
struct CodeNamespace<'a> {
    project_destination: &'a Path,
    canonical_project: &'a Path,
    bundle_roots: &'a [PathBuf],
    /// False when the live project is served through a fixed-parent view:
    /// mirroring the whole project root as readable code authority would
    /// reintroduce the paths the view withholds.
    project_mirror: bool,
}

#[derive(Clone, Copy)]
struct MountNamespace<'a> {
    project_destination: &'a Path,
    canonical_project: &'a Path,
    cwd_destination: &'a Path,
    canonical_cwd: &'a Path,
}

struct WritableMountResolution<'a> {
    namespace: MountNamespace<'a>,
    checkpoint_destination: Option<&'a Path>,
    canonical_checkpoint_dir: Option<&'a Path>,
    checkpoint_source_handle: Option<&'a lillux::InheritedDescriptorAuthority>,
    project_source_handle: Option<&'a lillux::InheritedDescriptorAuthority>,
}

struct ReadableMountResolution<'a> {
    namespace: MountNamespace<'a>,
    project_source_handle: Option<&'a lillux::InheritedDescriptorAuthority>,
    app_root: Option<&'a Path>,
    app_root_authority: Option<&'a lillux::PinnedDirectory>,
    app_root_destination: Option<&'a Path>,
    daemon_socket: Option<&'a PinnedDaemonSocket>,
    requested_daemon_socket: Option<&'a Path>,
    bundle_roots: &'a [PathBuf],
    verified_code_mounts: &'a [ReadableMount],
}

struct WritableMountValidation<'a> {
    app_root: Option<&'a Path>,
    daemon_socket: Option<&'a Path>,
    canonical_project: &'a Path,
    project_authority: IsolationProjectAuthority,
    runtime_workspace_authorized: bool,
    canonical_checkpoint_dir: Option<&'a Path>,
    canonical_state_root: Option<&'a Path>,
    canonical_bundle_state_home: Option<&'a Path>,
}

struct PreparedProjectWorkspace {
    workspace_id: String,
    view: lillux::InheritedDescriptorAuthority,
}

fn validate_workspace_view_context(
    state: IsolationRuntimeState,
    project: IsolationProjectAuthority,
    view: Option<&lillux::InheritedDescriptorAuthority>,
) -> Result<(), EngineError> {
    if state == IsolationRuntimeState::Enforced
        && project == IsolationProjectAuthority::RuntimeWorkspace
        && view.is_none()
    {
        return Err(refused("enforced runtime workspace launch requires its exact retained view; lower/state reconstruction is not launch authority".to_string()));
    }
    if view.is_some()
        && !(state == IsolationRuntimeState::Enforced
            && matches!(
                project,
                IsolationProjectAuthority::RuntimeWorkspace
                    | IsolationProjectAuthority::EphemeralScratch
            ))
    {
        return Err(refused(
            "nonworkspace or explicitly disabled launch cannot carry a retained workspace view"
                .to_string(),
        ));
    }
    Ok(())
}

fn require_retained_scratch_view_matches(
    expected: &lillux::PinnedDirectory,
    view: &lillux::InheritedDescriptorAuthority,
    diagnostic_path: &Path,
) -> Result<(), EngineError> {
    let retained = view
        .try_clone_pinned_directory(diagnostic_path.to_path_buf())
        .map_err(|error| {
            refused(format!(
                "retained projectless scratch view cannot be opened: {error}"
            ))
        })?;
    if !expected.is_same_directory(&retained).map_err(|error| {
        refused(format!(
            "retained projectless scratch identity cannot be compared: {error}"
        ))
    })? {
        return Err(refused(
            "projectless scratch differs from its retained pinned view".to_string(),
        ));
    }
    Ok(())
}

fn open_backend_relative_directory(
    root: &lillux::PinnedDirectory,
    relative: &str,
) -> anyhow::Result<lillux::PinnedDirectory> {
    let mut current = root.try_clone()?;
    for component in relative.split('/') {
        current = current
            .open_child_directory(std::ffi::OsStr::new(component))?
            .ok_or_else(|| {
                anyhow::anyhow!("adapter-declared backend directory disappeared: {relative}")
            })?;
    }
    Ok(current)
}

/// Why a scope could not be allocated.
#[derive(Debug)]
pub enum ScopeAllocationRefusal {
    /// The delegation holds as many scopes as its descendant budget allows;
    /// one ending frees a slot, so a caller may wait.
    NoCapacity(EngineError),
    /// Any other refusal; waiting would not change it.
    Other(EngineError),
}

impl ScopeAllocationRefusal {
    pub fn into_error(self) -> EngineError {
        match self {
            Self::NoCapacity(error) | Self::Other(error) => error,
        }
    }
}

impl From<EngineError> for ScopeAllocationRefusal {
    fn from(error: EngineError) -> Self {
        Self::Other(error)
    }
}

impl IsolationRuntime {
    fn verify_runtime_workspace_layout(
        &self,
        workspace_id: &str,
        project: &lillux::PinnedDirectory,
        backend_state: Option<&lillux::PinnedDirectory>,
    ) -> Result<(), EngineError> {
        let workspaces = self.runtime_workspaces.as_deref().ok_or_else(|| {
            refused("runtime workspace root authority is unavailable".to_string())
        })?;
        let workspace = workspaces
            .open_child_directory(std::ffi::OsStr::new(workspace_id))
            .map_err(|error| refused(format!("runtime workspace cannot be opened: {error}")))?
            .ok_or_else(|| refused("runtime workspace disappeared".to_string()))?;
        let expected_names = if backend_state.is_some() {
            [
                crate::execution_workspace::PROJECT_DIR,
                crate::execution_workspace::BACKEND_STATE_DIR,
            ]
            .as_slice()
        } else {
            [crate::execution_workspace::PROJECT_DIR].as_slice()
        };
        let entries = workspace
            .entries_no_follow_bounded(3)
            .map_err(|error| refused(format!("inventory runtime workspace: {error}")))?;
        if entries.len() != expected_names.len()
            || entries.iter().any(|entry| {
                entry.entry_type != lillux::PinnedEntryType::Directory
                    || !expected_names
                        .iter()
                        .any(|expected| entry.name == std::ffi::OsStr::new(expected))
            })
        {
            return Err(refused(
                "runtime workspace contains entries outside its admitted generic layout"
                    .to_string(),
            ));
        }
        let expected_project = workspace
            .open_child_directory(std::ffi::OsStr::new(
                crate::execution_workspace::PROJECT_DIR,
            ))
            .map_err(|error| {
                refused(format!(
                    "runtime workspace project cannot be opened: {error}"
                ))
            })?
            .ok_or_else(|| refused("runtime workspace project disappeared".to_string()))?;
        if !expected_project
            .is_same_directory(project)
            .map_err(|error| {
                refused(format!(
                    "runtime workspace project identity cannot be compared: {error}"
                ))
            })?
        {
            return Err(refused(
                "runtime workspace project does not match its daemon-owned authority".to_string(),
            ));
        }
        if let Some(observed) = backend_state {
            let expected = workspace
                .open_child_directory(std::ffi::OsStr::new(
                    crate::execution_workspace::BACKEND_STATE_DIR,
                ))
                .map_err(|error| {
                    refused(format!(
                        "runtime workspace backend state cannot be opened: {error}"
                    ))
                })?
                .ok_or_else(|| {
                    refused("runtime workspace backend state disappeared".to_string())
                })?;
            if !expected.is_same_directory(observed).map_err(|error| {
                refused(format!(
                    "runtime workspace backend-state identity cannot be compared: {error}"
                ))
            })? {
                return Err(refused(
                    "runtime workspace backend state does not match its daemon-owned authority"
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Exact signed backend identity captured for workspace lifecycle calls.
    /// Callers persist this before the adapter is invoked so crash recovery is
    /// fenced to the same implementation and build.
    pub fn workspace_backend_identity(&self) -> Result<(&str, &str), EngineError> {
        match self.backend_capture.as_ref() {
            Some(backend) => {
                backend.inspected_capabilities()?;
                Ok((&backend.declaration.id, &backend.adapter_build))
            }
            None if self.state == IsolationRuntimeState::Disabled => Ok((
                DAEMON_PRIVATE_WORKSPACE_BACKEND_ID,
                DAEMON_PRIVATE_WORKSPACE_BACKEND_VERSION,
            )),
            None => Err(refused(
                "durable workspace backend identity is unavailable".to_string(),
            )),
        }
    }

    /// Invoke the exact signed adapter captured at daemon composition for a
    /// project-workspace lifecycle operation. This is the sole boundary where
    /// backend-native overlay representation is interpreted.
    pub fn workspace_lifecycle(
        &self,
        invocation: WorkspaceLifecycleInvocation<'_>,
    ) -> Result<WorkspaceLifecycleEvidence, EngineError> {
        self.workspace_lifecycle_pinned(invocation)
            .map(|result| result.evidence)
    }

    /// Invoke the workspace adapter and retain its exact declared mutation
    /// content root. This is mandatory for FreezeAndDiff consumers that ingest
    /// returned mutation evidence without interpreting backend-private layout.
    pub fn workspace_lifecycle_pinned(
        &self,
        invocation: WorkspaceLifecycleInvocation<'_>,
    ) -> Result<PinnedWorkspaceLifecycleResult, EngineError> {
        if invocation.operation == WorkspaceLifecycleOperation::Create {
            return Err(refused(
                "workspace creation requires retained view and durable creator attachment"
                    .to_string(),
            ));
        }
        self.workspace_lifecycle_pinned_with_creator(invocation, None)
    }

    /// Construct the selected backend's view using the existing held-process
    /// owner. The callback must durably bind the exact creator's pidfd-derived
    /// identity to the constructing workspace before allowing release. A failed
    /// callback aborts/reaps the held creator; a later failure preserves that
    /// recorded identity for reconciliation. No process-global view registry.
    pub fn create_workspace(
        &self,
        invocation: WorkspaceLifecycleInvocation<'_>,
        attach_creator: &dyn Fn(&lillux::ProcessAwaitingAttachment) -> Result<(), String>,
    ) -> Result<PinnedWorkspaceLifecycleResult, EngineError> {
        if invocation.operation != WorkspaceLifecycleOperation::Create {
            return Err(refused(
                "workspace creation received another operation".to_string(),
            ));
        }
        self.workspace_lifecycle_pinned_with_creator(invocation, Some(attach_creator))
    }

    fn workspace_lifecycle_pinned_with_creator(
        &self,
        invocation: WorkspaceLifecycleInvocation<'_>,
        attach_creator: Option<&dyn Fn(&lillux::ProcessAwaitingAttachment) -> Result<(), String>>,
    ) -> Result<PinnedWorkspaceLifecycleResult, EngineError> {
        let deadline = lillux::time::MonotonicDeadline::after(WORKSPACE_LIFECYCLE_TIMEOUT);
        let WorkspaceLifecycleInvocation {
            operation,
            workspace_id,
            launch_owner,
            base_snapshot,
            project_path,
            mount_identity,
            declared_placeholders,
        } = invocation;
        if (operation == WorkspaceLifecycleOperation::Create && mount_identity.is_some())
            || (operation == WorkspaceLifecycleOperation::FreezeAndDiff && mount_identity.is_none())
        {
            return Err(refused(
                "workspace lifecycle received an invalid view identity coordinate".to_string(),
            ));
        }
        #[cfg(not(unix))]
        {
            let _ = (
                operation,
                workspace_id,
                launch_owner,
                base_snapshot,
                project_path,
                mount_identity,
                declared_placeholders,
                attach_creator,
                deadline,
            );
            return Err(refused(
                "workspace lifecycle requires inherited Unix descriptors".to_string(),
            ));
        }
        #[cfg(unix)]
        {
            if self.state == IsolationRuntimeState::Disabled {
                // Explicit disabled isolation uses complete project recapture
                // at the caller. Freeze verifies its retained roots/identity;
                // it does not manufacture a second Create incarnation or claim
                // adapter delta evidence.
                let project_root = lillux::PinnedDirectory::open(project_path)
                    .map_err(|error| refused(format!("pin workspace project: {error}")))?
                    .ok_or_else(|| refused("workspace project is missing".to_string()))?;
                self.verify_runtime_workspace_layout(workspace_id, &project_root, None)?;
                let root_identity =
                    |label: &str, root: &lillux::PinnedDirectory| -> Result<String, EngineError> {
                        root.identity()
                            .and_then(|identity| identity.canonical_text())
                            .map_err(|error| {
                                refused(format!("inspect workspace {label} identity: {error}"))
                            })
                    };
                let pinned_root_identities = BTreeMap::from([(
                    "project".to_string(),
                    root_identity("project", &project_root)?,
                )]);
                let mount_identity = match operation {
                    WorkspaceLifecycleOperation::Create => Some(lillux::sha256_hex(
                        lillux::canonical_json(&serde_json::json!({
                            "workspace_id": workspace_id,
                            "launch_owner": launch_owner,
                            "base_snapshot": base_snapshot,
                            "backend_id": DAEMON_PRIVATE_WORKSPACE_BACKEND_ID,
                            "backend_version": DAEMON_PRIVATE_WORKSPACE_BACKEND_VERSION,
                            "pinned_root_identities": pinned_root_identities,
                        }))
                        .map_err(|error| refused(format!("encode workspace identity: {error}")))?
                        .as_bytes(),
                    )),
                    _ => mount_identity.map(str::to_owned),
                };
                let evidence = WorkspaceLifecycleEvidence {
                    operation,
                    workspace_id: workspace_id.to_string(),
                    launch_owner: launch_owner.to_string(),
                    backend_id: DAEMON_PRIVATE_WORKSPACE_BACKEND_ID.to_string(),
                    backend_version: DAEMON_PRIVATE_WORKSPACE_BACKEND_VERSION.to_string(),
                    pinned_root_identities,
                    mount_identity,
                    mutations: Vec::new(),
                    destroyed: operation == WorkspaceLifecycleOperation::Destroy,
                };
                return Ok(PinnedWorkspaceLifecycleResult {
                    evidence,
                    mutation_content: None,
                    created_view: (operation == WorkspaceLifecycleOperation::Create)
                        .then_some(CreatedWorkspaceView::Disabled),
                });
            }

            let backend = self.backend_capture.as_ref().ok_or_else(|| {
                refused(
                    "durable workspace requires an enforced signed isolation backend".to_string(),
                )
            })?;
            for capability in [
                ryeos_isolation_protocol::IsolationCapability::FilesystemProjectWorkspaceCow,
                ryeos_isolation_protocol::IsolationCapability::FilesystemWorkspaceDelta,
            ] {
                if !backend.inspected_capabilities()?.contains(&capability) {
                    return Err(refused(format!(
                        "isolation backend lacks required workspace capability {capability:?}"
                    )));
                }
            }
            let project_root = lillux::PinnedDirectory::open(project_path)
                .map_err(|error| refused(format!("pin workspace project: {error}")))?
                .ok_or_else(|| refused("workspace project is missing".to_string()))?;
            let workspace_root = self
                .runtime_workspaces
                .as_deref()
                .ok_or_else(|| {
                    refused("runtime workspace root authority is unavailable".to_string())
                })?
                .open_child_directory(std::ffi::OsStr::new(workspace_id))
                .map_err(|error| refused(format!("runtime workspace cannot be opened: {error}")))?
                .ok_or_else(|| refused("runtime workspace disappeared".to_string()))?;
            let backend_state_root = if operation == WorkspaceLifecycleOperation::Create {
                workspace_root
                    .open_or_create_child(
                        std::ffi::OsStr::new(crate::execution_workspace::BACKEND_STATE_DIR),
                        0o700,
                    )
                    .map_err(|error| {
                        refused(format!("create opaque workspace backend state: {error}"))
                    })?
            } else {
                workspace_root
                    .open_child_directory(std::ffi::OsStr::new(
                        crate::execution_workspace::BACKEND_STATE_DIR,
                    ))
                    .map_err(|error| {
                        refused(format!("open opaque workspace backend state: {error}"))
                    })?
                    .ok_or_else(|| refused("workspace backend state is missing".to_string()))?
            };
            self.verify_runtime_workspace_layout(
                workspace_id,
                &project_root,
                Some(&backend_state_root),
            )?;
            let project = project_root
                .inherited_descriptor_authority()
                .map_err(|error| refused(format!("clone workspace project: {error}")))?;
            let backend_state = backend_state_root
                .inherited_descriptor_authority()
                .map_err(|error| refused(format!("clone workspace backend state: {error}")))?;
            let authorities = vec![
                IsolationAuthority {
                    id: IsolationAuthorityId::new("workspace-project")
                        .map_err(|error| refused(error.to_string()))?,
                    inherited_fd: project.inherited_descriptor().map_err(|error| {
                        refused(format!("inspect workspace project descriptor: {error}"))
                    })?,
                    purpose: IsolationAuthorityPurpose::WorkspaceProject,
                },
                IsolationAuthority {
                    id: IsolationAuthorityId::new("workspace-backend-state")
                        .map_err(|error| refused(error.to_string()))?,
                    inherited_fd: backend_state.inherited_descriptor().map_err(|error| {
                        refused(format!("inspect workspace state descriptor: {error}"))
                    })?,
                    purpose: IsolationAuthorityPurpose::WorkspaceBackendState,
                },
            ];
            let (mut transfer_receiver, mut transfer_child) = if operation
                == WorkspaceLifecycleOperation::Create
            {
                let (receiver, child) = lillux::inherited_descriptor_transfer_pair()
                    .map_err(|error| refused(format!("create workspace view channel: {error}")))?;
                (Some(receiver), Some(child))
            } else {
                (None, None)
            };
            let request = AdapterWorkspaceRequest {
                protocol: IsolationAdapterProtocolVersion::Current,
                operation,
                workspace_id: workspace_id.to_string(),
                launch_owner: launch_owner.to_string(),
                base_snapshot: base_snapshot.to_string(),
                authorities,
                transfer_fd: transfer_child
                    .as_ref()
                    .map(|child| child.inherited_descriptor())
                    .transpose()
                    .map_err(|error| refused(format!("inspect workspace view channel: {error}")))?,
                mount_identity: mount_identity.map(str::to_owned),
                declared_placeholders: declared_placeholders.to_vec(),
            };
            request
                .validate()
                .map_err(|error| refused(format!("invalid workspace request: {error}")))?;
            let request_bytes = serde_json::to_vec(&request)
                .map_err(|error| refused(format!("serialize workspace request: {error}")))?;
            if request_bytes.len() > ryeos_isolation_protocol::MAX_REQUEST_BYTES {
                return Err(refused(
                    "workspace lifecycle request exceeds protocol limit".to_string(),
                ));
            }
            let request_handle =
                lillux::sealed_memfd(c"ryeos-workspace-request", &request_bytes)
                    .map_err(|error| refused(format!("seal workspace request: {error}")))?;
            let operation_result = (|| {
                let mut launch_request = lillux::SubprocessRequest {
                    cmd: backend.adapter_handle.path().to_string_lossy().into_owned(),
                    argv0: None,
                    args: vec![
                        "workspace".to_string(),
                        request_handle
                            .inherited_descriptor()
                            .map_err(|error| {
                                refused(format!("inspect workspace request descriptor: {error}"))
                            })?
                            .to_string(),
                    ],
                    cwd: Some("/".to_string()),
                    envs: Vec::new(),
                    stdin_data: None,
                    timeout: deadline.remaining().as_secs_f64(),
                    limits: Some(lillux::SubprocessLimits {
                        max_open_files: Some(32),
                        max_stdout_bytes: Some(
                            ryeos_isolation_protocol::MAX_WORKSPACE_RESPONSE_BYTES as u64,
                        ),
                        max_stderr_bytes: Some(64 * 1024),
                        ..lillux::SubprocessLimits::default()
                    }),
                    inherited_fds: vec![
                        backend.adapter_handle.clone(),
                        project,
                        backend_state,
                        request_handle,
                    ],
                    inherited_fd_mappings: Vec::new(),
                    supervised_status: None,
                };
                // Zero disables the generic subprocess timeout. Expiry must refuse
                // instead of accidentally turning this bounded control call into
                // an unbounded adapter process.
                if deadline.has_elapsed() || launch_request.timeout <= 0.0 {
                    return Err(refused(
                        "workspace lifecycle deadline expired before launch".to_string(),
                    ));
                }
                if let Some(child) = &transfer_child {
                    child.retain_for_child(&mut launch_request.inherited_fds);
                }
                let result = if let Some(attach_creator) = attach_creator {
                    let held =
                        lillux::spawn_awaiting_attachment(launch_request).map_err(|error| {
                            refused(format!("hold workspace creator: {}", error.stderr))
                        })?;
                    // On callback failure the linear held owner synchronously
                    // aborts/reaps. Before release its exact identity is durable;
                    // a daemon crash cannot leave an untracked filesystem creator.
                    attach_creator(&held)
                        .map_err(|error| refused(format!("attach workspace creator: {error}")))?;
                    held.release_after_attachment()
                        .map_err(|error| refused(format!("release workspace creator: {error}")))?
                        .wait()
                } else {
                    lillux::run(launch_request)
                };
                // Do not keep the peer artificially alive while receiving. The
                // caller's original deadline covers both creator wait and receive.
                drop(transfer_child.take());
                if !result.success {
                    if let Some(refusal) = decode_workspace_placeholder_refusal(&result.stdout)? {
                        return Err(refusal);
                    }
                    return Err(refused(format!(
                        "workspace lifecycle adapter failed: {}",
                        result.stderr.trim()
                    )));
                }
                let response: AdapterWorkspaceResponse =
                    ryeos_isolation_protocol::from_json_str_strict(&result.stdout)
                        .map_err(|error| refused(format!("decode workspace response: {error}")))?;
                response
                    .validate_for(&request)
                    .map_err(|error| refused(format!("validate workspace response: {error}")))?;
                if response.backend_id != backend.declaration.id
                    || response.backend_version != backend.adapter_build
                {
                    return Err(refused(
                        "workspace lifecycle response changed the captured backend identity"
                            .to_string(),
                    ));
                }
                let root_identity =
                    |label: &str, root: &lillux::PinnedDirectory| -> Result<String, EngineError> {
                        root.identity()
                            .and_then(|identity| identity.canonical_text())
                            .map_err(|error| {
                                refused(format!("inspect workspace {label} identity: {error}"))
                            })
                    };
                let observed_roots = BTreeMap::from([
                    (
                        "project".to_string(),
                        root_identity("project", &project_root)?,
                    ),
                    (
                        "backend_state".to_string(),
                        root_identity("backend state", &backend_state_root)?,
                    ),
                ]);
                if response.pinned_root_identities != observed_roots {
                    return Err(refused(
                        "workspace adapter changed or misstated its pinned root identities"
                            .to_string(),
                    ));
                }
                let created_view = if let Some(receiver) = transfer_receiver.take() {
                    let bounds = lillux::DescriptorTransferBounds::new(
                        ryeos_isolation_protocol::MAX_WORKSPACE_VIEW_RECEIPT_BYTES,
                        1,
                    )
                    .map_err(|error| refused(format!("bound workspace view receipt: {error}")))?;
                    let packet = receiver
                        .receive(bounds, deadline)
                        .map_err(|error| refused(format!("receive workspace view: {error}")))?;
                    let (bytes, mut descriptors) = packet.into_parts();
                    validate_workspace_view_receipt(
                        &bytes,
                        descriptors.len(),
                        &request,
                        &response,
                    )?;
                    let view = descriptors
                        .pop()
                        .ok_or_else(|| refused("workspace view descriptor is missing".to_string()))?
                        .for_child()
                        .map_err(|error| refused(format!("retain workspace view: {error}")))?;
                    let observed_view = view.directory_identity().map_err(|error| {
                        refused(format!("inspect workspace view directory: {error}"))
                    })?;
                    let observed_digest = workspace_transfer_value_digest(
                        serde_json::to_value(observed_view).map_err(|error| {
                            refused(format!("encode workspace descriptor identity: {error}"))
                        })?,
                    )?;
                    if response.view_descriptor_identity.as_deref()
                        != Some(observed_digest.as_str())
                    {
                        return Err(refused(
                            "workspace view differs from its received descriptor".to_string(),
                        ));
                    }
                    let mount_digest = workspace_transfer_value_digest(
                        response.mount_identity_value(&request).map_err(|error| {
                            refused(format!("compile workspace view identity: {error}"))
                        })?,
                    )?;
                    if response.mount_identity.as_deref() != Some(mount_digest.as_str()) {
                        return Err(refused(
                            "workspace view changed its construction incarnation".to_string(),
                        ));
                    }
                    Some(CreatedWorkspaceView::Descriptor(view))
                } else {
                    None
                };
                let mutation_content = response
                    .mutation_content_root
                    .as_deref()
                    .map(|relative| {
                        open_backend_relative_directory(&backend_state_root, relative).map_err(
                            |error| {
                                refused(format!(
                                    "pin adapter-declared mutation content root: {error}"
                                ))
                            },
                        )
                    })
                    .transpose()?;
                let evidence = WorkspaceLifecycleEvidence {
                    operation: response.operation,
                    workspace_id: response.workspace_id,
                    launch_owner: response.launch_owner,
                    backend_id: response.backend_id,
                    backend_version: response.backend_version,
                    pinned_root_identities: response.pinned_root_identities,
                    mount_identity: response.mount_identity,
                    mutations: response.mutations,
                    destroyed: response.destroyed,
                };
                drop(project_root);
                Ok(PinnedWorkspaceLifecycleResult {
                    evidence,
                    mutation_content,
                    created_view,
                })
            })();
            drop(transfer_child);
            drop(transfer_receiver);
            if operation_result.is_err() && operation == WorkspaceLifecycleOperation::Create {
                // Completed drops may have queued SCM_RIGHTS or received-view
                // closes behind an unrelated fork. Settle those on the EXISTING
                // barrier, not with a new registry or an empty-slot assumption.
                // Even successful settlement is not durable creation evidence;
                // callers retain construction ownership on every error.
                if let Err(error) = lillux::retain_fork_sensitive_descriptors_until(deadline) {
                    return Err(refused(format!(
                        "workspace creation failed and transport closure remains unproved: {error}; {}",
                        operation_result.err().expect("checked creation failure")
                    )));
                }
            }
            operation_result
        }
    }

    /// Load the node-owned policy from its fixed path and resolve its runtime.
    ///
    /// Missing files, malformed YAML, unknown fields, and unsupported versions
    /// are errors in both modes. Enforced mode validates and captures the
    /// configured backend before this value is returned. Disabled mode never
    /// resolves, validates, or probes the configured backend.
    #[cfg(any(test, feature = "test-support"))]
    pub fn load(app_root: &Path) -> Result<Self, EngineError> {
        Self::load_with_backend(app_root, None)
    }

    /// Securely read and fully validate the fixed node policy without
    /// resolving or executing its selected backend. Prospective composition
    /// uses this before selecting any privileged bundle artifact.
    #[cfg(any(test, feature = "test-support"))]
    pub fn load_policy(app_root: &Path) -> Result<IsolationPolicy, EngineError> {
        let loaded = load_policy_source(app_root)?;
        Self::validate_policy(&loaded.policy)?;
        Ok(loaded.policy)
    }

    /// Validate an operator-authored policy before it is atomically installed
    /// at the fixed node-owned path. Backend resolution remains a prospective
    /// node-generation operation and is intentionally not performed here.
    pub fn validate_policy(policy: &IsolationPolicy) -> Result<(), EngineError> {
        if policy.version != ISOLATION_POLICY_VERSION {
            return Err(refused(format!(
                "unsupported node isolation policy version {} (expected {})",
                policy.version, ISOLATION_POLICY_VERSION
            )));
        }
        if !valid_host_class_name(&policy.host_class) {
            return Err(refused(format!(
                "isolation host class {:?} is not a canonical name",
                policy.host_class
            )));
        }
        validate_policy_semantics(policy)?;
        // The nested sandbox is one permission with two signed halves: the
        // floor requires `isolation:namespaces` outright, and the proc
        // ceiling is `pid_namespace_nested`. Either half alone is refused so
        // the permission can be read from either.
        let nested_proc = policy.filesystem.proc_filesystem
            == ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespaceNested;
        let namespaces_required =
            floor_requires_outright(&policy.requires_capabilities, ISOLATION_NAMESPACES);
        if nested_proc && !namespaces_required {
            return Err(refused(format!(
                "pid_namespace_nested proc requires {ISOLATION_NAMESPACES} in isolation \
                 requires_capabilities"
            )));
        }
        if namespaces_required && !nested_proc {
            return Err(refused(format!(
                "{ISOLATION_NAMESPACES} in isolation requires_capabilities requires \
                 pid_namespace_nested proc"
            )));
        }
        if policy.nested_sandbox() {
            if !matches!(
                policy.process_scopes,
                IsolationProcessScopePolicy::Required { .. }
            ) {
                return Err(refused(
                    "nested sandbox policy requires required process scopes".to_owned(),
                ));
            }
            if policy.mode != IsolationMode::Enforce {
                return Err(refused(
                    "nested sandbox policy requires enforced isolation".to_owned(),
                ));
            }
        }
        if let IsolationProcessScopePolicy::Required { control_timeout_ms } = &policy.process_scopes
            && *control_timeout_ms == 0
        {
            return Err(refused(
                "required process scopes require a positive control deadline".to_owned(),
            ));
        }
        if let IsolationProcessScopePolicy::Required { control_timeout_ms } = &policy.process_scopes
            && *control_timeout_ms > MAX_PROCESS_SCOPE_CONTROL_TIMEOUT_MS
        {
            return Err(EngineError::IsolationPolicyValueAboveMaximum {
                field: "process_scopes.control_timeout_ms",
                value_ms: *control_timeout_ms,
                maximum_ms: MAX_PROCESS_SCOPE_CONTROL_TIMEOUT_MS,
            });
        }
        if policy.mode == IsolationMode::Enforce {
            validate_enforced_limits(&policy.limits)?;
        }
        Ok(())
    }

    /// Validate a signed policy document: every host class it declares
    /// must be canonically named and, combined with the shared policy, be
    /// a valid runtime policy on its own. Whether the document may declare
    /// more than one class is its holder's rule, not checked here.
    pub fn validate_policy_document(document: &IsolationPolicyDocument) -> Result<(), EngineError> {
        if document.version != ISOLATION_POLICY_VERSION {
            return Err(refused(format!(
                "unsupported node isolation policy version {} (expected {})",
                document.version, ISOLATION_POLICY_VERSION
            )));
        }
        if document.host_classes.is_empty() || document.host_classes.len() > MAX_HOST_CLASSES {
            return Err(refused(format!(
                "isolation policy must declare between 1 and {MAX_HOST_CLASSES} host classes"
            )));
        }
        for name in document.host_classes.keys() {
            let selected = document
                .narrowed(name)
                .and_then(IsolationPolicyDocument::into_selected_policy)
                .map_err(refused)?;
            Self::validate_policy(&selected).map_err(|error| match error {
                EngineError::IsolationPolicyRefused { reason } => {
                    refused(format!("isolation host class `{name}`: {reason}"))
                }
                other => other,
            })?;
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn load_with_backend(
        app_root: &Path,
        backend: Option<Arc<ResolvedIsolationBackend>>,
    ) -> Result<Self, EngineError> {
        Self::load_inner(app_root, None, backend)
    }

    /// Load the daemon snapshot and retain the exact configured callback
    /// socket inode for every launch that is allowed callback IPC.
    #[cfg(any(test, feature = "test-support"))]
    pub fn load_for_daemon(
        app_root: &Path,
        daemon_socket: &Path,
        backend: Option<Arc<ResolvedIsolationBackend>>,
    ) -> Result<Self, EngineError> {
        validate_namespace_destination("daemon socket", daemon_socket)?;
        let socket_parent = daemon_socket.parent().ok_or_else(|| {
            refused(format!(
                "daemon socket path has no parent: {}",
                daemon_socket.display()
            ))
        })?;
        let canonical_parent = canonicalize_launch_path("daemon socket parent", socket_parent)?;
        let socket_name = daemon_socket.file_name().ok_or_else(|| {
            refused(format!(
                "daemon socket path has no file name: {}",
                daemon_socket.display()
            ))
        })?;
        let parent = lillux::PinnedDirectory::open(&canonical_parent)
            .map_err(|error| refused(format!("daemon socket parent cannot be pinned: {error}")))?
            .ok_or_else(|| refused("daemon socket parent disappeared".to_string()))?;
        let entry = parent
            .open_inherited_mount_entry(socket_name)
            .map_err(|error| refused(format!("daemon socket cannot be pinned: {error}")))?
            .ok_or_else(|| {
                refused("daemon socket disappeared before isolation load".to_string())
            })?;
        if entry
            .mount_entry_kind()
            .map_err(|error| refused(format!("daemon socket cannot be inspected: {error}")))?
            != lillux::OpenMountEntryKind::UnixSocket
        {
            return Err(refused(format!(
                "daemon socket {} is not a Unix socket",
                daemon_socket.display()
            )));
        }
        let socket = PinnedDaemonSocket {
            source: canonical_parent.join(socket_name),
            destination: daemon_socket.to_path_buf(),
            parent: Arc::new(parent),
            name: socket_name.to_os_string(),
            entry,
            withheld: Vec::new(),
        };
        Self::load_inner(app_root, Some(socket), backend)
    }

    /// Resolve an already-compiled node-signed isolation policy. The caller
    /// supplies the policy-generation source coordinate and digest; this
    /// function retains the exact app-root authority but never reopens a
    /// parallel raw policy pathname.
    pub fn resolve_compiled_policy(
        app_root: &Path,
        policy: IsolationPolicy,
        source: PathBuf,
        digest: String,
        backend: Option<Arc<ResolvedIsolationBackend>>,
    ) -> Result<Self, EngineError> {
        Self::resolve_compiled_policy_inner(
            app_root,
            policy,
            source,
            digest,
            None,
            backend,
            None,
            None,
            None,
            ProcessScopeAdmission::Execution,
        )
    }

    /// Enforced prospective definition validation, not execution admission.
    /// Retains the exact signed policy and adapter checks without opening or
    /// probing the controller's scope facility from an installer/CLI process.
    /// The resulting snapshot advertises no scope capabilities and refuses
    /// scope allocation. Daemon execution must resolve its own full generation.
    pub fn resolve_compiled_policy_for_definition_validation(
        app_root: &Path,
        policy: IsolationPolicy,
        source: PathBuf,
        digest: String,
        backend: Option<Arc<ResolvedIsolationBackend>>,
    ) -> Result<Self, EngineError> {
        Self::resolve_compiled_policy_inner(
            app_root,
            policy,
            source,
            digest,
            None,
            backend,
            None,
            None,
            None,
            ProcessScopeAdmission::DefinitionValidation,
        )
    }

    /// Daemon form of [`Self::resolve_compiled_policy`] retaining the exact
    /// callback socket authority in the same runtime snapshot.
    pub fn resolve_compiled_policy_for_daemon(
        app_root: &Path,
        daemon_socket: &Path,
        withheld_control_socket: Option<&Path>,
        policy: IsolationPolicy,
        source: PathBuf,
        digest: String,
        backend: Option<Arc<ResolvedIsolationBackend>>,
        process_scope_provider: Option<Arc<lillux::ProcessScopeProvider>>,
        process_scope_authority_digest: Option<String>,
        job_memory_budget: Option<JobMemoryBudget>,
    ) -> Result<Self, EngineError> {
        validate_namespace_destination("daemon socket", daemon_socket)?;
        let socket_parent = daemon_socket.parent().ok_or_else(|| {
            refused(format!(
                "daemon socket path has no parent: {}",
                daemon_socket.display()
            ))
        })?;
        let canonical_parent = canonicalize_launch_path("daemon socket parent", socket_parent)?;
        let socket_name = daemon_socket.file_name().ok_or_else(|| {
            refused(format!(
                "daemon socket path has no file name: {}",
                daemon_socket.display()
            ))
        })?;
        let parent = lillux::PinnedDirectory::open(&canonical_parent)
            .map_err(|error| refused(format!("daemon socket parent cannot be pinned: {error}")))?
            .ok_or_else(|| refused("daemon socket parent disappeared".to_string()))?;
        let entry = parent
            .open_inherited_mount_entry(socket_name)
            .map_err(|error| refused(format!("daemon socket cannot be pinned: {error}")))?
            .ok_or_else(|| {
                refused("daemon socket disappeared before isolation load".to_string())
            })?;
        if entry
            .mount_entry_kind()
            .map_err(|error| refused(format!("daemon socket cannot be inspected: {error}")))?
            != lillux::OpenMountEntryKind::UnixSocket
        {
            return Err(refused(format!(
                "daemon socket {} is not a Unix socket",
                daemon_socket.display()
            )));
        }
        let socket = PinnedDaemonSocket {
            source: canonical_parent.join(socket_name),
            destination: daemon_socket.to_path_buf(),
            parent: Arc::new(parent),
            name: socket_name.to_os_string(),
            entry,
            withheld: withheld_control_socket
                .map(withheld_endpoint_spellings)
                .transpose()?
                .unwrap_or_default(),
        };
        Self::resolve_compiled_policy_inner(
            app_root,
            policy,
            source,
            digest,
            Some(socket),
            backend,
            process_scope_provider,
            process_scope_authority_digest,
            job_memory_budget,
            ProcessScopeAdmission::Execution,
        )
    }

    fn resolve_compiled_policy_inner(
        app_root: &Path,
        policy: IsolationPolicy,
        source: PathBuf,
        digest: String,
        daemon_socket: Option<PinnedDaemonSocket>,
        backend: Option<Arc<ResolvedIsolationBackend>>,
        process_scope_provider: Option<Arc<lillux::ProcessScopeProvider>>,
        process_scope_authority_digest: Option<String>,
        job_memory_budget: Option<JobMemoryBudget>,
        scope_admission: ProcessScopeAdmission,
    ) -> Result<Self, EngineError> {
        Self::validate_policy(&policy)?;
        validate_namespace_destination("app root", app_root)?;
        let runtime_app_root = canonicalize_context_mount("app root", app_root)?;
        let app_root_authority = lillux::PinnedDirectory::open(&runtime_app_root)
            .map_err(|error| refused(format!("app root cannot be pinned: {error}")))?
            .ok_or_else(|| refused("app root disappeared while loading isolation policy".into()))?;
        Self::resolve(IsolationRuntimeResolution {
            policy,
            source: Some(source),
            digest: Some(digest),
            app_root: Some(runtime_app_root),
            app_root_authority: Some(Arc::new(app_root_authority)),
            app_root_destination: Some(app_root.to_path_buf()),
            daemon_socket,
            backend,
            process_scope_provider,
            process_scope_authority_digest,
            job_memory_budget,
            scope_admission,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    fn load_inner(
        app_root: &Path,
        daemon_socket: Option<PinnedDaemonSocket>,
        backend: Option<Arc<ResolvedIsolationBackend>>,
    ) -> Result<Self, EngineError> {
        let loaded = load_policy_source(app_root)?;
        Self::resolve(IsolationRuntimeResolution {
            policy: loaded.policy,
            source: Some(loaded.source),
            digest: Some(loaded.digest),
            app_root: Some(loaded.runtime_app_root),
            app_root_authority: Some(Arc::new(loaded.app_root_authority)),
            app_root_destination: Some(app_root.to_path_buf()),
            daemon_socket,
            backend,
            process_scope_provider: None,
            process_scope_authority_digest: None,
            job_memory_budget: None,
            scope_admission: ProcessScopeAdmission::Execution,
        })
    }

    pub fn source(&self) -> Option<&Path> {
        self.inspection.source.as_deref()
    }

    pub fn version(&self) -> u32 {
        self.inspection.version
    }

    pub fn mode(&self) -> IsolationMode {
        self.inspection.mode
    }

    pub fn digest(&self) -> Option<&str> {
        self.inspection.digest.as_deref()
    }

    /// The limits every job scope receives on this node: the per-job memory
    /// ceiling and the envelope's task ceiling. None where no ceiling applies.
    pub fn job_scope_limits(&self) -> Option<lillux::ProcessScopeResourceLimits> {
        match &self.inspection.job_memory_ceiling {
            JobMemoryCeiling::Applied {
                bytes,
                maximum_processes,
                ..
            } => Some(lillux::ProcessScopeResourceLimits {
                maximum_memory_bytes: *bytes,
                maximum_processes: *maximum_processes,
            }),
            JobMemoryCeiling::Absent { .. } => None,
        }
    }

    pub fn inspection(&self) -> &IsolationInspection {
        &self.inspection
    }

    /// Node-owned control budget, distinct from a workload request deadline.
    pub fn process_scope_control_timeout(&self) -> Result<lillux::time::Duration, EngineError> {
        self.ensure_registered_generation_current()?;
        for entry in &self.inspection.requires_capabilities {
            let [name] = entry.names() else {
                continue;
            };
            let Some(capability) = lillux::ProcessScopeCapability::from_capability_name(name)
            else {
                continue;
            };
            if !self
                .inspection
                .process_scope_capabilities
                .contains(&capability)
            {
                return Err(refused(format!(
                    "node policy requires {name}, but the process-scope provider has not qualified it"
                )));
            }
        }
        match &self.inspection.process_scopes {
            IsolationProcessScopePolicy::Required {
                control_timeout_ms, ..
            } => Ok(lillux::time::Duration::from_millis(*control_timeout_ms)),
            IsolationProcessScopePolicy::Unconfigured {} => Err(refused(
                "this execution requires a configured node process-scope provider".to_owned(),
            )),
        }
    }

    /// Admit a concrete retained containment against the node's qualified
    /// guarantees. A cgroup scope must come from this runtime's admitted
    /// provider generation; a PID-namespace init needs the node's passed
    /// qualification probe. Neither is inferred from configuration alone.
    fn validate_retained_scope(&self, scope: &lillux::ProcessScope) -> Result<(), EngineError> {
        if scope.is_pid_namespace_init() {
            if !self
                .inspection
                .process_scope_readiness
                .descendant_containment
                .pid_namespace
                .qualified
            {
                return Err(refused(
                    "PID-namespace descendant containment is not qualified on this node".to_owned(),
                ));
            }
            return Ok(());
        }
        let timeout = self.process_scope_control_timeout()?;
        let provider = self.process_scope_provider.as_ref().ok_or_else(|| {
            refused("retained scope has no admitted provider generation".to_owned())
        })?;
        provider.validate_scope(scope).map_err(refused)?;
        if scope.recovery().control_timeout() != timeout {
            return Err(refused(
                "retained process scope differs from the admitted control budget".to_owned(),
            ));
        }
        Ok(())
    }

    /// Prepare the allocation intent without creating a kernel resource.
    /// The existing launch owner must commit this before allocation, then
    /// bind the exact result before spawn and attach the held child before
    /// release. Unavailable authority never selects a group-only fallback.
    pub fn plan_process_scope(
        &self,
        allocation: &str,
    ) -> Result<lillux::ProcessScopeAllocation, EngineError> {
        self.ensure_registered_generation_current()?;
        let timeout = self.process_scope_control_timeout()?;
        let provider = self
            .process_scope_provider
            .as_ref()
            .ok_or_else(|| refused("node process-scope qualification is unavailable".to_owned()))?;
        let planned = provider
            .plan_allocation(allocation, timeout)
            .map_err(refused)?;
        self.ensure_registered_generation_current()?;
        Ok(planned)
    }

    /// The node's open process-scope provider, when it has one.
    pub fn process_scope_provider(&self) -> Option<&Arc<lillux::ProcessScopeProvider>> {
        self.process_scope_provider.as_ref()
    }

    pub fn allocate_process_scope(
        &self,
        allocation: &lillux::ProcessScopeAllocation,
    ) -> Result<lillux::ProcessScope, EngineError> {
        self.allocate_process_scope_classified(allocation)
            .map_err(ScopeAllocationRefusal::into_error)
    }

    /// `allocate_process_scope`, with the one refusal a caller may wait out
    /// (the delegation holds no more scopes) told apart from the rest.
    pub fn allocate_process_scope_classified(
        &self,
        allocation: &lillux::ProcessScopeAllocation,
    ) -> Result<lillux::ProcessScope, ScopeAllocationRefusal> {
        self.ensure_registered_generation_current()?;
        let timeout = self.process_scope_control_timeout()?;
        let provider = self
            .process_scope_provider
            .as_ref()
            .ok_or_else(|| refused("node process-scope qualification is unavailable".to_owned()))?;
        let scope = provider
            .allocate_classified(allocation)
            .map_err(|error| match error {
                lillux::ProcessScopeAllocateError::NoCapacity(message) => {
                    ScopeAllocationRefusal::NoCapacity(refused(message))
                }
                lillux::ProcessScopeAllocateError::Refused(message) => {
                    ScopeAllocationRefusal::Other(refused(message))
                }
            })?;
        if let Err(error) = self.ensure_registered_generation_current() {
            let retirement = provider.retire(scope.recovery(), timeout);
            return Err(refused(format!(
                "process-scope reservation lost its generation: {error}; retirement: {retirement:?}; recovery: {:?}",
                scope.recovery()
            ))
            .into());
        }
        Ok(scope)
    }

    /// Return the exact node isolation class retained by this runtime without
    /// compiling or starting a process. Cross-node placement preflight uses
    /// this as a target promise; the concrete launch later adds its redacted
    /// plan digest under the same retained generation.
    pub fn admission_class_provenance(&self) -> Result<IsolationLaunchProvenance, EngineError> {
        self.ensure_registered_generation_current()?;
        let provenance = self.launch_provenance(None);
        self.ensure_registered_generation_current()?;
        Ok(provenance)
    }

    /// Retain same-backend actual executable capture facts exactly once.
    /// This is not node admission, a generation witness or native evidence.
    pub fn retain_verified_backend_capture(
        mut self,
        capture: Arc<VerifiedIsolationBackendCapture>,
    ) -> Result<Self, EngineError> {
        if self.verified_backend_capture.is_some() {
            return Err(refused(
                "verified backend captures cannot be replaced".into(),
            ));
        }
        let backend = self.backend_capture.as_ref().ok_or_else(|| {
            refused("verified backend capture requires this runtime's retained backend".into())
        })?;
        capture.require_same_backend(backend)?;
        self.verified_backend_capture = Some(capture);
        Ok(self)
    }

    /// Borrow retained capture facts only. Protected consumers must separately
    /// bind actual node trust/generation and their original selected launch.
    pub fn verified_backend_capture(&self) -> Option<&Arc<VerifiedIsolationBackendCapture>> {
        self.verified_backend_capture.as_ref()
    }

    pub fn retain_registered_generation(
        mut self,
        lifeline: Arc<dyn IsolationGenerationLifeline>,
        node_trust: TrustStore,
        bundle_roots: Vec<crate::item_resolution::RegisteredBundleRoot>,
    ) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_REGISTERED_GENERATION_IDENTITY: AtomicU64 = AtomicU64::new(1);
        self._generation_lifeline = Some(lifeline);
        self.registered_generation_identity =
            Some(NEXT_REGISTERED_GENERATION_IDENTITY.fetch_add(1, Ordering::Relaxed));
        self.generation_node_trust = Some(node_trust);
        self.generation_bundle_roots = Some(
            bundle_roots
                .iter()
                .map(|root| root.canonical_root.clone())
                .collect(),
        );
        self.generation_registered_bundle_roots = Some(bundle_roots);
        self
    }

    /// Exact process-local identity of the retained admitted bundle
    /// generation. Cache entries may use this only while also retaining the
    /// generation operation guard.
    pub fn registered_generation_identity(&self) -> Option<u64> {
        self.registered_generation_identity
    }

    pub fn registered_generation_node_trust(&self) -> Option<&TrustStore> {
        self.generation_node_trust.as_ref()
    }

    pub fn registered_generation_bundle_roots(&self) -> Option<&[PathBuf]> {
        self.generation_bundle_roots.as_deref()
    }

    pub fn registered_generation_roots(
        &self,
    ) -> Option<&[crate::item_resolution::RegisteredBundleRoot]> {
        self.generation_registered_bundle_roots.as_deref()
    }

    /// Verify every installed bundle of the retained generation now. This
    /// always verifies, also inside a guarded operation: every caller that is
    /// about to launch a workload, allocate a resource or commit a write keeps
    /// its own real check immediately before that effect.
    pub fn ensure_registered_generation_current(&self) -> Result<(), EngineError> {
        match &self._generation_lifeline {
            Some(lifeline) => {
                let started = std::time::Instant::now();
                let outcome = lifeline.ensure_current();
                crate::work_tally::GENERATION_VERIFICATIONS.record(started.elapsed());
                outcome.map_err(|reason| EngineError::IsolationPolicyRefused {
                    reason: format!("registered bundle generation changed: {reason}"),
                })
            }
            None => Ok(()),
        }
    }

    /// Verification point of work that commits nothing: it only produces a
    /// value which the enclosing guarded operation refuses if its
    /// after-verification fails.
    ///
    /// Inside a [`Self::with_verified_generation`] operation for this same
    /// generation on the calling thread, the operation's own before and after
    /// verification covers this point and nothing is re-verified. Everywhere
    /// else this verifies every installed bundle now.
    ///
    /// The only callers are the launch of a handler subprocess
    /// ([`Self::apply_handler_launch`]) and, through
    /// [`Self::with_verified_generation`], a nested guarded operation.
    pub(crate) fn ensure_registered_generation_current_unless_covered(
        &self,
    ) -> Result<(), EngineError> {
        if self
            .registered_generation_identity
            .is_some_and(generation_scope::is_covered)
        {
            return Ok(());
        }
        self.ensure_registered_generation_current()
    }

    /// Run `operation` against the retained bundle generation, verified once
    /// before and once after. A failed after-verification refuses the
    /// operation's result.
    ///
    /// The token passed to `operation` names the verified generation. While
    /// `operation` runs, a nested guarded operation and a handler subprocess
    /// launch for that generation on the calling thread are covered by this
    /// operation's two verifications. Every other verification point still
    /// verifies for itself.
    /// Nested inside an operation for the same generation, this adds no
    /// verification of its own; the outermost operation's after-verification
    /// still runs and still refuses its result.
    pub fn with_verified_generation<T, E>(
        &self,
        operation: impl FnOnce(&VerifiedGeneration) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<EngineError>,
    {
        match (
            &self._generation_lifeline,
            self.registered_generation_identity,
        ) {
            (Some(_), Some(identity)) => generation_scope::run_verified(
                identity,
                || self.ensure_registered_generation_current().map_err(E::from),
                operation,
            ),
            // A lifeline is always retained together with its identity; an
            // unidentified one could not be matched by any enclosed
            // verification point, so nothing is ever covered for it.
            (Some(_), None) => {
                self.ensure_registered_generation_current()
                    .map_err(E::from)?;
                let value = generation_scope::run_unregistered(operation)?;
                self.ensure_registered_generation_current()
                    .map_err(E::from)?;
                Ok(value)
            }
            (None, _) => generation_scope::run_unregistered(operation),
        }
    }

    pub fn begin_registered_generation_operation(
        &self,
    ) -> Result<Option<Box<dyn Send + Sync>>, EngineError> {
        self._generation_lifeline
            .as_ref()
            .map(|lifeline| {
                lifeline
                    .begin_operation()
                    .map_err(|reason| EngineError::IsolationPolicyRefused {
                        reason: format!("cannot guard registered bundle generation: {reason}"),
                    })
            })
            .transpose()
    }

    pub fn is_enforced(&self) -> bool {
        self.state == IsolationRuntimeState::Enforced
    }

    /// Attach the daemon's record of launched programs, over which every
    /// launch of a program with no admitted content identity is checked. The
    /// record is shared by every copy of this runtime, and the first one
    /// attached stays: a second attach is refused.
    pub fn attach_program_record(&self, record: Arc<dyn ProgramRecord>) -> Result<(), EngineError> {
        self.program_record
            .set(record)
            .map_err(|_| refused("a program record is already attached to this runtime".to_owned()))
    }

    /// This runtime with `record` attached, for a runtime built in one
    /// expression.
    #[must_use]
    pub fn with_program_record(self, record: Arc<dyn ProgramRecord>) -> Self {
        let _ = self.program_record.set(record);
        self
    }

    /// Check the bytes of a program about to run, hashed to `digest`,
    /// against the record, as the host class's `on_program_change` says.
    /// A runtime with no record (the authoring boundary) checks nothing.
    fn check_program_record(&self, program: &Path, digest: &str) -> Result<(), EngineError> {
        match self.program_record.get() {
            Some(record) => program_record::check_program(
                record.as_ref(),
                self.inspection.on_program_change,
                program,
                digest,
            ),
            None => Ok(()),
        }
    }

    /// A command classified onto the system runtime surface, settled for
    /// the record of launched programs, by one function for both isolation
    /// modes. A file only root can change is hashed from the descriptor it
    /// was opened on and checked against the record, then runs from its
    /// resolved path. A file anyone else can change is treated as any other
    /// command with no admitted identity: captured, and only the copy runs.
    fn settle_system_command(
        &self,
        class: UnverifiedCommandClass,
        canonical: &Path,
    ) -> Result<UnverifiedCommandClass, EngineError> {
        if class != UnverifiedCommandClass::SystemSurface {
            return Ok(class);
        }
        match inspect_system_command(
            canonical,
            self.inspection.limits.verified_artifact_file_bytes,
        )? {
            unverified_command::SystemCommand::Fixed { digest } => {
                self.check_program_record(canonical, &digest)?;
                Ok(UnverifiedCommandClass::SystemSurface)
            }
            unverified_command::SystemCommand::TooLarge => {
                tracing::warn!(
                    command = %canonical.display(),
                    "system command is larger than the per-file ceiling; it runs from its resolved path and is not recorded"
                );
                Ok(UnverifiedCommandClass::SystemSurface)
            }
            unverified_command::SystemCommand::Changeable => Ok(UnverifiedCommandClass::Captured),
        }
    }

    /// The per-launch view under which one operator-granted host-authority
    /// launch runs on the host.
    ///
    /// The view keeps this generation's identity, limits, verified-artifact
    /// store and process-scope provider, and compiles every launch with the
    /// disabled-isolation semantics: no adapter, exact-digest command and
    /// source delivery through retained descriptors, the node's output caps,
    /// and cgroup containment when the grant requires a scope. Ordinary
    /// launches keep the node's shared runtime; only the launch holding this
    /// view is affected. The lane must offer host-direct execution: an
    /// `unavailable` lane refuses whatever the grant says.
    pub fn host_direct_launch(&self, grant: IsolationHostDirectGrant) -> Result<Self, EngineError> {
        if self.inspection.host_direct != IsolationHostDirect::OperatorGranted {
            return Err(refused(format!(
                "host_access_lane_unavailable: host class `{}` says host_direct: {}",
                self.inspection.host_class,
                self.inspection.host_direct.as_str()
            )));
        }
        if self.host_direct.is_some() {
            return Err(refused(
                "a host-direct launch view cannot be derived from another".to_owned(),
            ));
        }
        if grant.containment == IsolationHostDirectContainment::Scope
            && self.process_scope_provider.is_none()
        {
            return Err(refused(format!(
                "host_access_containment_unavailable: grant `{}` requires a process scope, but host class `{}` has no qualified scope provider (process_scopes: {:?})",
                grant.grant_id, self.inspection.host_class, self.inspection.process_scopes
            )));
        }
        let mut runtime = self.clone();
        runtime.state = IsolationRuntimeState::Disabled;
        runtime.backend_capture = None;
        runtime.verified_backend_capture = None;
        runtime.host_direct = Some(Arc::new(grant));
        Ok(runtime)
    }

    /// The operator grant of a per-launch host-direct view; `None` on the
    /// node's shared runtime and every confined launch.
    pub fn host_direct_grant(&self) -> Option<&IsolationHostDirectGrant> {
        self.host_direct.as_deref()
    }

    /// The guarantees this node reports for variant selection, graded by the
    /// same function the signed capability report uses.
    pub fn reported_guarantees(&self) -> lillux::process_control::HostCapabilities {
        self.inspection
            .reported_guarantees(self.is_enforced(), &GuaranteeHost::observe())
    }

    /// The node's signed capability floor. A mechanism proof graded below
    /// measured is admitted for selection only where this floor names it and
    /// accepts the grade.
    pub fn capability_floor(&self) -> &[lillux::process_control::CapabilityRequirement] {
        &self.inspection.requires_capabilities
    }

    /// Whether this runtime can enforce an isolated-network launch ceiling.
    /// This is an OS-enforcement fact, not an effect-class or worker-kind
    /// policy decision.
    pub fn enforces_isolated_network(&self) -> bool {
        self.is_enforced()
            && self.inspection.backend.status == IsolationBackendStatus::Available
            && self
                .inspection
                .backend
                .effective_capabilities
                .contains(&ryeos_isolation_protocol::IsolationCapability::NetworkIsolated)
    }

    /// Capture the exact executable selected by a fully compiled direct plan.
    /// Project-local regular files are read through the retained live-project
    /// descriptor; virtualenv symlinks may resolve only onto the authorized
    /// system runtime surface. The returned identity is suitable for sealing
    /// into the plan before durable thread birth.
    pub fn capture_verified_command(
        &self,
        command: &Path,
        project_root: Option<&Path>,
        live_access: Option<&IsolationLiveAccessAuthority>,
    ) -> Result<IsolationVerifiedCode, EngineError> {
        require_absolute_command(command)?;
        if command.components().enumerate().any(|(index, component)| {
            !matches!(
                (index, component),
                (0, std::path::Component::RootDir) | (_, std::path::Component::Normal(_))
            )
        }) {
            return Err(refused(format!(
                "captured command path is not lexically normalized: {}",
                command.display()
            )));
        }
        let max_file_bytes = self.inspection.limits.verified_artifact_file_bytes;
        let canonical_project = project_root
            .map(|root| canonicalize_context_mount("project", root))
            .transpose()?;
        let canonical_command = canonicalize_context_mount("command", command)?;
        let origin = command_origin(command, canonical_project.as_deref(), &canonical_command);

        let lexical_project_command = canonical_project
            .as_ref()
            .is_some_and(|project| command.starts_with(project));
        let (content, metadata) = if lexical_project_command {
            let canonical_project = canonical_project
                .as_ref()
                .expect("project command classification requires a project root");
            let opened_root = match live_access {
                Some(IsolationLiveAccessAuthority::DescriptorRootedFixedParents { .. }) => None,
                Some(IsolationLiveAccessAuthority::UnconfinedHost { .. }) | None => Some(
                    lillux::PinnedDirectory::open(canonical_project)
                        .map_err(|error| {
                            refused(format!(
                                "live project root cannot be pinned for command capture: {error}"
                            ))
                        })?
                        .ok_or_else(|| {
                            refused(
                                "live project root disappeared during command capture".to_string(),
                            )
                        })?,
                ),
            };
            let root = match live_access {
                Some(IsolationLiveAccessAuthority::DescriptorRootedFixedParents {
                    root, ..
                }) => root.as_ref(),
                Some(IsolationLiveAccessAuthority::UnconfinedHost { .. }) | None => opened_root
                    .as_ref()
                    .expect("unconfined capture opened a project descriptor"),
            };
            if root.path() != canonical_project {
                return Err(refused(format!(
                    "live project descriptor root {} does not match captured command project {}",
                    root.path().display(),
                    canonical_project.display()
                )));
            }
            root.ensure_path_binding().map_err(|error| {
                refused(format!(
                    "live project path binding changed before command capture: {error}"
                ))
            })?;
            let captured = if canonical_command.starts_with(canonical_project) {
                if command != canonical_command {
                    return Err(refused(format!(
                        "project-local command symlink is not descriptor-rooted: {}",
                        command.display()
                    )));
                }
                let relative = canonical_command
                    .strip_prefix(canonical_project)
                    .map_err(|_| {
                        refused(format!(
                            "project command escaped its descriptor root: {}",
                            canonical_command.display()
                        ))
                    })?;
                read_descriptor_relative_regular_file_limited(root, relative, max_file_bytes)
                    .map_err(|error| not_captured(CommandCaptureStep::Read, error.to_string()))?
            } else {
                if origin == CommandOrigin::NotAdmitted {
                    return Err(interpreter_not_admitted(command, &canonical_command));
                }
                read_regular_file_bytes_limited(
                    "captured command",
                    &canonical_command,
                    max_file_bytes,
                )
                .map_err(|error| not_captured(CommandCaptureStep::Read, error.to_string()))?
            };
            root.ensure_path_binding().map_err(|error| {
                refused(format!(
                    "live project path binding changed during command capture: {error}"
                ))
            })?;
            captured
        } else {
            if origin == CommandOrigin::NotAdmitted {
                return Err(interpreter_not_admitted(command, &canonical_command));
            }
            read_regular_file_bytes_limited("captured command", &canonical_command, max_file_bytes)
                .map_err(|error| not_captured(CommandCaptureStep::Read, error.to_string()))?
        };

        if !metadata.is_executable().map_err(|error| {
            refused(format!(
                "captured command mode cannot be inspected: {error}"
            ))
        })? {
            return Err(refused(format!(
                "captured command {} is not executable",
                canonical_command.display()
            )));
        }
        let content_hash = lillux::cas::sha256_hex(&content);
        let observed = canonicalize_context_mount("command", command)?;
        if observed != canonical_command {
            return Err(refused(format!(
                "command {} changed filesystem identity while its bytes were captured",
                command.display()
            )));
        }
        if lexical_project_command {
            let root = lillux::PinnedDirectory::open(
                canonical_project
                    .as_ref()
                    .expect("project command classification requires a project root"),
            )
            .map_err(|error| {
                refused(format!(
                    "live project root cannot be repinned after command capture: {error}"
                ))
            })?
            .ok_or_else(|| {
                refused("live project root disappeared after command capture".to_string())
            })?;
            root.ensure_path_binding().map_err(|error| {
                refused(format!(
                    "live project path binding changed after command capture: {error}"
                ))
            })?;
        }
        Ok(IsolationVerifiedCode {
            source_path: canonical_command,
            content_hash,
        })
    }

    /// Bind an admitted content identity to bytes opened from content-addressed
    /// storage.
    ///
    /// CAS blobs are deliberately non-executable. Read and hash the exact open
    /// descriptor, then copy those bytes into a sealed executable memfd. The
    /// returned authority therefore retains executable bytes without changing
    /// global CAS permissions or reopening a mutable pathname.
    pub fn bind_admitted_verified_command(
        &self,
        identity: IsolationVerifiedCode,
        source: std::fs::File,
    ) -> Result<IsolationDescriptorBoundCommand, EngineError> {
        if !identity.source_path.is_absolute()
            || identity
                .source_path
                .components()
                .enumerate()
                .any(|(index, component)| {
                    !matches!(
                        (index, component),
                        (0, std::path::Component::RootDir) | (_, std::path::Component::Normal(_))
                    )
                })
        {
            return Err(not_pinned(
                ExecutableNotPinnedReason::InvalidSourcePath,
                format!(
                    "admitted command source path must be absolute and normalized: {}",
                    identity.source_path.display()
                ),
            ));
        }
        if identity.content_hash.len() != 64
            || !identity
                .content_hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(not_pinned(
                ExecutableNotPinnedReason::InvalidDigest,
                format!(
                    "admitted command has invalid SHA-256 digest `{}`",
                    identity.content_hash
                ),
            ));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = source;
            return Err(refused(
                "admitted content-addressed commands require Linux executable memfd sealing"
                    .to_string(),
            ));
        }
        #[cfg(target_os = "linux")]
        let executable = {
            let source = source;
            let before =
                lillux::require_effective_user_owned_regular(&source).map_err(|error| {
                    refused(format!("admitted command source is not protected: {error}"))
                })?;
            let max_bytes = self.inspection.limits.verified_artifact_file_bytes;
            if before.size() > max_bytes {
                return Err(refused(format!(
                    "admitted command source {} is {} bytes, exceeding configured per-file limit {max_bytes}",
                    identity.source_path.display(),
                    before.size(),
                )));
            }
            let observation = lillux::observe_open_regular_file(&source)
                .map_err(|error| refused(format!("observe admitted command source: {error}")))?;
            let content =
                lillux::read_open_regular_file_stable_bounded(&source, &observation, max_bytes)
                    .map_err(|error| {
                        refused(format!(
                            "read admitted command source {}: {error}",
                            identity.source_path.display()
                        ))
                    })?;
            let observed_hash = lillux::cas::sha256_hex(&content);
            if observed_hash != identity.content_hash {
                return Err(not_pinned(
                    ExecutableNotPinnedReason::ContentMismatch,
                    format!(
                        "admitted command source {} failed its content check (expected {}, got {observed_hash})",
                        identity.source_path.display(),
                        identity.content_hash,
                    ),
                ));
            }
            lillux::sealed_executable_memfd(c"ryeos-admitted-command", &content)
                .map_err(|error| refused(format!("seal admitted command executable: {error}")))?
        };
        let file_identity = descriptor_file_identity(&executable)?;
        let command = IsolationDescriptorBoundCommand::new(identity, executable, file_identity);
        validate_descriptor_bound_command(&command)?;
        Ok(command)
    }

    /// Promote one exact member of an already-pinned realization tree to the
    /// executable overlay used by an enforced launch. The tree descriptor is
    /// retained separately as the sibling-layout authority; every path
    /// component for the selected member is opened through Lillux without
    /// following links.
    pub fn bind_admitted_realization_member_command(
        &self,
        mount: &IsolationReadOnlyMountAuthority,
        relative_path: &Path,
        expected_hash: &str,
    ) -> Result<IsolationRealizationMemberCommand, EngineError> {
        if !self.is_enforced() {
            return Err(refused(
                "realization-member commands require enforced descriptor-mounted isolation"
                    .to_string(),
            ));
        }
        if !matches!(
            mount.scope(),
            IsolationReadOnlyMountScope::ProjectRealization
                | IsolationReadOnlyMountScope::ExecutionRuntimeRealization
        ) {
            return Err(refused(
                "realization-member command does not name an admitted content realization"
                    .to_string(),
            ));
        }
        if relative_path.components().count() == 0
            || relative_path
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            return Err(refused(format!(
                "realization-member command path is not normalized: {}",
                relative_path.display()
            )));
        }
        if expected_hash.len() != 64
            || !expected_hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(not_pinned(
                ExecutableNotPinnedReason::InvalidDigest,
                format!("realization-member command has invalid SHA-256 digest `{expected_hash}`"),
            ));
        }
        let root = mount.source();
        let member = root
            .open_regular_descendant(relative_path)
            .map_err(|error| refused(format!("open realization command member: {error}")))?
            .ok_or_else(|| refused("realization command member disappeared".to_string()))?;
        let observed = member
            .regular_file_observation()
            .map_err(|error| refused(format!("observe realization command member: {error}")))?;
        let size = observed.size();
        let max_bytes = self.inspection.limits.verified_artifact_file_bytes;
        if size > max_bytes {
            return Err(refused(format!(
                "realization command member is {size} bytes, exceeding configured per-file limit {max_bytes}"
            )));
        }
        let mode = observed.full_permission_mode().map_err(|error| {
            refused(format!("inspect realization command member mode: {error}"))
        })?;
        // A content tree keeps an executable at 0o755; the large-object
        // store publishes one shared read-only inode at 0o555. The full mode
        // is read, set-id and sticky bits included, so any other mode (a
        // write bit for group or other, setuid, setgid, sticky, partial
        // execute) is refused. The content hash below is checked either way.
        if !REALIZATION_COMMAND_MODES.contains(&mode) {
            return Err(refused(format!(
                "realization command member mode is {mode:#o}, expected 0o755 or 0o555"
            )));
        }
        let observed_hash = member
            .digest_regular_file_stable_exact(&observed)
            .map_err(|error| refused(format!("digest realization command member: {error}")))?;
        if observed_hash != expected_hash {
            return Err(not_pinned(
                ExecutableNotPinnedReason::ContentMismatch,
                format!(
                    "realization command member failed its content check (expected {expected_hash}, got {observed_hash})"
                ),
            ));
        }
        let executable = member;
        let file_identity = descriptor_file_identity(&executable)?;
        let identity = IsolationVerifiedCode {
            source_path: mount.destination().join(relative_path),
            content_hash: expected_hash.to_owned(),
        };
        let command = IsolationDescriptorBoundCommand::new(identity, executable, file_identity);
        validate_descriptor_bound_command(&command)?;
        Ok(IsolationRealizationMemberCommand::new(
            command,
            root.directory_identity()
                .map_err(|error| refused(format!("identify realization root: {error}")))?,
            mount.destination().to_path_buf(),
        ))
    }

    /// Maximum size the current node policy permits for one verified command.
    ///
    /// This is a read-only projection of the isolation authority. A caller
    /// promoting an already admitted large object into ordinary CAS can use it
    /// to refuse an oversized executable before doing that copy; final
    /// descriptor binding still repeats the check against the exact open file.
    pub fn verified_command_file_bytes(&self) -> u64 {
        self.inspection.limits.verified_artifact_file_bytes
    }

    /// Apply this immutable policy snapshot to one executable request.
    pub fn apply(
        &self,
        request: lillux::SubprocessRequest,
        context: IsolationLaunchContext<'_>,
    ) -> Result<lillux::SubprocessRequest, EngineError> {
        self.apply_with_provenance(request, context).map(|applied| {
            tracing::debug!(
                isolation = ?applied.provenance,
                "compiled isolation launch provenance"
            );
            applied.request
        })
    }

    /// Apply this immutable policy snapshot to the launch of one handler
    /// subprocess: a parser, composer, validator or evidence projector.
    ///
    /// A handler is launched by its exact verified executable digest, sees
    /// installed bundle roots read-only, is given no writable mount, and
    /// returns only a value. Launching one commits nothing. Inside a guarded
    /// operation for this generation its result is refused together with the
    /// operation's when the after-verification fails, so the launch does not
    /// verify the generation again there. Outside a guarded operation it
    /// verifies before and after, as every other launch does.
    pub(crate) fn apply_handler_launch(
        &self,
        request: lillux::SubprocessRequest,
        context: IsolationLaunchContext<'_>,
    ) -> Result<lillux::SubprocessRequest, EngineError> {
        self.ensure_registered_generation_current_unless_covered()?;
        let applied = self.apply_with_provenance_current(
            request,
            context,
            RequestedLaunchLifecycle::Run,
            RetainedContainment::Group,
            None,
            None,
            None,
        )?;
        self.ensure_registered_generation_current_unless_covered()?;
        tracing::debug!(
            isolation = ?applied.provenance,
            "compiled isolation launch provenance"
        );
        Ok(applied.request)
    }

    pub fn apply_with_provenance(
        &self,
        request: lillux::SubprocessRequest,
        context: IsolationLaunchContext<'_>,
    ) -> Result<AppliedIsolationLaunch, EngineError> {
        self.ensure_registered_generation_current()?;
        let applied = self.apply_with_provenance_current(
            request,
            context,
            RequestedLaunchLifecycle::Run,
            RetainedContainment::Group,
            None,
            None,
            None,
        )?;
        self.ensure_registered_generation_current()?;
        Ok(AppliedIsolationLaunch {
            request: applied.request,
            provenance: applied.provenance,
        })
    }

    /// Compile a launch that must be durably attached before target execution.
    ///
    /// Even when isolation is disabled, the distinct return type preserves the
    /// attachment requirement for Lillux's direct-process implementation.
    pub fn apply_awaiting_attachment(
        &self,
        request: lillux::SubprocessRequest,
        context: IsolationLaunchContext<'_>,
    ) -> Result<IsolationRequestAwaitingAttachment, EngineError> {
        self.apply_awaiting_attachment_with_provenance(request, context)
            .map(|applied| applied.request)
    }

    pub fn apply_awaiting_attachment_with_provenance(
        &self,
        request: lillux::SubprocessRequest,
        context: IsolationLaunchContext<'_>,
    ) -> Result<AppliedIsolationLaunchAwaitingAttachment, EngineError> {
        self.apply_awaiting_attachment_in_scope_with_provenance(request, context, None)
    }

    /// The existing owner has durably bound this scope before calling. Keep
    /// it in the typed result so plan compilation and spawn cannot disagree
    /// about the lifetime authority; configured support alone is insufficient.
    pub fn apply_awaiting_attachment_in_scope_with_provenance(
        &self,
        request: lillux::SubprocessRequest,
        context: IsolationLaunchContext<'_>,
        scope: Option<lillux::ProcessScope>,
    ) -> Result<AppliedIsolationLaunchAwaitingAttachment, EngineError> {
        self.ensure_registered_generation_current()?;
        if let Some(scope) = scope.as_ref() {
            self.validate_retained_scope(scope)?;
        }
        let applied = self.apply_with_provenance_current(
            request,
            context,
            RequestedLaunchLifecycle::AwaitAttachment,
            RetainedContainment::of(scope.as_ref()),
            None,
            None,
            None,
        )?;
        self.ensure_registered_generation_current()?;
        Ok(AppliedIsolationLaunchAwaitingAttachment {
            request: IsolationRequestAwaitingAttachment::new(applied.request, scope),
            provenance: applied.provenance,
            expected_applied_launch: applied.expected_applied_launch,
            expected_mount_preparation: applied.expected_mount_preparation,
            original_command_binding: None,
        })
    }

    /// Compile one held launch with an already observed, node-selected device
    /// set. The descriptor set is not filesystem authority and cannot be
    /// synthesized from request environment or project content.
    pub fn apply_awaiting_attachment_in_scope_with_devices(
        &self,
        request: lillux::SubprocessRequest,
        context: IsolationLaunchContext<'_>,
        scope: Option<lillux::ProcessScope>,
        devices: &lillux::CharacterDeviceSet,
    ) -> Result<AppliedIsolationLaunchAwaitingAttachment, EngineError> {
        self.ensure_registered_generation_current()?;
        if let Some(scope) = scope.as_ref() {
            self.validate_retained_scope(scope)?;
        }
        let applied = self.apply_with_provenance_current(
            request,
            context,
            RequestedLaunchLifecycle::AwaitAttachment,
            RetainedContainment::of(scope.as_ref()),
            Some(devices),
            None,
            None,
        )?;
        self.ensure_registered_generation_current()?;
        Ok(AppliedIsolationLaunchAwaitingAttachment {
            request: IsolationRequestAwaitingAttachment::new(applied.request, scope),
            provenance: applied.provenance,
            expected_applied_launch: applied.expected_applied_launch,
            expected_mount_preparation: applied.expected_mount_preparation,
            original_command_binding: None,
        })
    }

    /// Compile the same held unscoped request with the original owner-supplied
    /// sealed local window and existing node-selected device descriptors.
    /// This generic compiler grants no financial/node/device/Runtime release
    /// authority. The caller must consume its SAME retained original funded
    /// owner; missing qualified admission remains refusal, never null fallback.
    pub fn apply_awaiting_attachment_with_original_namespace_occupancy(
        &self,
        request: lillux::SubprocessRequest,
        context: IsolationLaunchContext<'_>,
        devices: &lillux::CharacterDeviceSet,
        original_window: lillux::time::OriginalNamespaceOccupancyHandoff,
    ) -> Result<AppliedIsolationLaunchAwaitingAttachment, EngineError> {
        let original_deadline = original_window.original_deadline();
        if original_deadline.has_elapsed() {
            return Err(refused(
                "original backend capture deadline expired before compilation".into(),
            ));
        }
        self.ensure_registered_generation_current()?;
        let capture = self.verified_backend_capture.as_ref().ok_or_else(|| {
            refused("selected original compiler lacks actual retained backend captures".into())
        })?;
        let backend = self.backend_capture.as_ref().ok_or_else(|| {
            refused("selected original compiler lacks its same retained backend".into())
        })?;
        capture.require_same_backend(backend)?;
        if original_deadline.has_elapsed() {
            return Err(refused(
                "original backend capture deadline expired before selected translation".into(),
            ));
        }
        let applied = self.apply_with_provenance_current(
            request,
            context,
            RequestedLaunchLifecycle::AwaitAttachment,
            RetainedContainment::Group,
            Some(devices),
            None,
            Some(original_window),
        )?;
        self.ensure_registered_generation_current()?;
        capture.require_same_backend(backend)?;
        if original_deadline.has_elapsed() {
            return Err(refused(
                "original backend capture deadline expired during compilation".into(),
            ));
        }
        let binding = applied
            .original_command_binding
            .as_ref()
            .ok_or_else(|| refused("original compiler omitted prepared command custody".into()))?;
        binding.require_same_compilation(
            applied
                .expected_applied_launch
                .as_ref()
                .ok_or_else(|| refused("original compiler omitted target commitments".into()))?,
            applied
                .expected_mount_preparation
                .as_ref()
                .ok_or_else(|| refused("original compiler omitted mount commitments".into()))?,
            capture,
        )?;
        Ok(AppliedIsolationLaunchAwaitingAttachment {
            request: IsolationRequestAwaitingAttachment::new_with_original_backend_capture(
                applied.request,
                Arc::clone(capture),
            ),
            provenance: applied.provenance,
            expected_applied_launch: applied.expected_applied_launch,
            expected_mount_preparation: applied.expected_mount_preparation,
            original_command_binding: applied.original_command_binding,
        })
    }

    /// Compile an exact held scoped target with isolated-loopback ingress.
    /// This generic compiler does not authenticate the ingress choice: the
    /// caller must derive it from retained signed authority before invoking
    /// this API. It never reads an endpoint from target parameters.
    pub fn apply_awaiting_attachment_in_scope_with_loopback_ingress(
        &self,
        request: lillux::SubprocessRequest,
        context: IsolationLaunchContext<'_>,
        scope: lillux::ProcessScope,
        ingress: &IsolationLoopbackIngress,
    ) -> Result<AppliedIsolationLaunchWithLoopbackIngress, EngineError> {
        self.ensure_registered_generation_current()?;
        ingress
            .validate()
            .map_err(|error| refused(error.to_string()))?;
        self.validate_retained_scope(&scope)?;
        let applied = self.apply_with_provenance_current(
            request,
            context,
            RequestedLaunchLifecycle::AwaitAttachment,
            RetainedContainment::of(Some(&scope)),
            None,
            Some(ingress),
            None,
        )?;
        self.ensure_registered_generation_current()?;
        Ok(AppliedIsolationLaunchWithLoopbackIngress {
            request: IsolationRequestAwaitingAttachment::new(applied.request, Some(scope)),
            transfer: applied
                .loopback_transfer
                .ok_or_else(|| refused("compiled loopback transfer is absent".into()))?,
            provenance: applied.provenance,
            expected_applied_launch: applied
                .expected_applied_launch
                .ok_or_else(|| refused("compiled applied launch commitments are absent".into()))?,
            expected_mount_preparation: applied.expected_mount_preparation.ok_or_else(|| {
                refused("compiled mount preparation commitments are absent".into())
            })?,
        })
    }

    fn apply_with_provenance_current(
        &self,
        request: lillux::SubprocessRequest,
        context: IsolationLaunchContext<'_>,
        lifecycle: RequestedLaunchLifecycle,
        containment: RetainedContainment<'_>,
        selected_devices: Option<&lillux::CharacterDeviceSet>,
        loopback_ingress: Option<&IsolationLoopbackIngress>,
        original_occupancy: Option<lillux::time::OriginalNamespaceOccupancyHandoff>,
    ) -> Result<CompiledIsolationLaunch, EngineError> {
        // Keep this seam backend-neutral. The engine may compile only the
        // signed generic isolation policy/protocol and retain exact descriptor
        // carriers. Namespace, mount, descriptor, process, and host-path
        // mechanics belong to Lillux; never add a backend-specific branch or
        // an ambient-path fallback here.
        if context.filesystem_authority_ceiling
            == IsolationFilesystemAuthorityCeiling::CapturedInputs
        {
            return Err(refused(
                "captured inputs workspace view is not supported by this local isolation compiler"
                    .into(),
            ));
        }
        if original_occupancy.is_some()
            && (self.state == IsolationRuntimeState::Disabled
                || lifecycle != RequestedLaunchLifecycle::AwaitAttachment
                || containment != RetainedContainment::Group
                || loopback_ingress.is_some())
        {
            return Err(refused("original occupancy cannot downgrade held enforced launch, acquire local scope or use an unrelated loopback transfer".into()));
        }
        validate_workspace_view_context(
            self.state,
            context.project_authority,
            context.workspace_view,
        )?;
        if self.state == IsolationRuntimeState::Disabled && selected_devices.is_some() {
            return Err(refused(
                "exact character-device grants require enforced isolation".to_owned(),
            ));
        }
        if self.state == IsolationRuntimeState::Disabled && loopback_ingress.is_some() {
            return Err(refused(
                "isolated loopback ingress requires enforced isolation".into(),
            ));
        }
        let verified_command_authority = context
            .verified_command
            .map(|authority| authority.authority());
        if original_occupancy.is_some()
            && !matches!(
                verified_command_authority,
                Some(IsolationCommandAuthorityRef::DescriptorBound(_))
                    | Some(IsolationCommandAuthorityRef::RealizationMember(_))
            )
        {
            return Err(refused(
                "original held compiler cannot use a data-only command fallback".into(),
            ));
        }
        if request.argv0.is_some() {
            return Err(refused(
                "caller-supplied subprocess argv[0] is not admitted by isolation policy"
                    .to_string(),
            ));
        }
        if !request.timeout.is_finite() || request.timeout < 0.0 {
            return Err(refused(format!(
                "invalid subprocess timeout {}",
                request.timeout
            )));
        }
        if !context.target_channels.is_empty() && request.stdin_data.is_some() {
            return Err(refused(
                "typed target-channel launches cannot also carry target stdin".to_string(),
            ));
        }
        if context.target_channels.len() > MAX_AUTHORITIES {
            return Err(refused("too many typed target channels".to_string()));
        }
        let mut previous_target_fd = None;
        let mut channel_environment = BTreeSet::new();
        let mut inherited_descriptors = BTreeSet::new();
        for channel in context.target_channels {
            if previous_target_fd.is_some_and(|previous| previous >= channel.target_fd()) {
                return Err(refused(
                    "typed target channels must be strictly sorted by target descriptor"
                        .to_string(),
                ));
            }
            previous_target_fd = Some(channel.target_fd());
            if !channel_environment.insert(channel.env_name()) {
                return Err(refused(format!(
                    "duplicate protected target-channel environment variable {}",
                    channel.env_name()
                )));
            }
            let inherited_descriptor = channel
                .inherited_descriptor()
                .map_err(|error| refused(format!("inspect typed target channel: {error}")))?;
            if !inherited_descriptors.insert(inherited_descriptor) {
                return Err(refused(
                    "typed target channels alias one inherited descriptor".to_string(),
                ));
            }
        }
        if context.target_sealed_payloads.len() > MAX_AUTHORITIES {
            return Err(refused("too many typed target sealed payloads".to_string()));
        }
        let mut previous_payload_fd = None;
        for payload in context.target_sealed_payloads {
            if previous_payload_fd.is_some_and(|previous| previous >= payload.target_fd()) {
                return Err(refused(
                    "typed target sealed payloads must be strictly sorted by target descriptor"
                        .to_string(),
                ));
            }
            previous_payload_fd = Some(payload.target_fd());
            if context
                .target_channels
                .iter()
                .any(|channel| channel.target_fd() == payload.target_fd())
            {
                return Err(refused(
                    "a target descriptor is claimed by both a channel and a sealed payload"
                        .to_string(),
                ));
            }
            if !channel_environment.insert(payload.env_name()) {
                return Err(refused(format!(
                    "duplicate protected target environment variable {}",
                    payload.env_name()
                )));
            }
            let inherited_descriptor = payload.inherited_descriptor().map_err(|error| {
                refused(format!("inspect typed target sealed payload: {error}"))
            })?;
            if !inherited_descriptors.insert(inherited_descriptor) {
                return Err(refused(
                    "typed target sealed payloads alias one inherited descriptor".to_string(),
                ));
            }
        }
        if self.state == IsolationRuntimeState::Enforced
            && context.filesystem_authority_ceiling
                == IsolationFilesystemAuthorityCeiling::CapturedExecution
        {
            let admits_verified_code = self
                .inspection
                .filesystem
                .readable
                .iter()
                .any(|entry| entry == "{verified_code}");
            let admits_project = self
                .inspection
                .filesystem
                .writable
                .iter()
                .any(|entry| entry == "{project}")
                || (context.project_authority == IsolationProjectAuthority::ReadOnly
                    && self
                        .inspection
                        .filesystem
                        .readable
                        .iter()
                        .any(|entry| entry == "{project}"));
            if !admits_verified_code || !admits_project {
                return Err(refused(format!(
                    "captured execution requires node ceilings for {{verified_code}} readable and {{project}} access compatible with launch authority; node policy requested readable {:?}, writable {:?}",
                    self.inspection.filesystem.readable, self.inspection.filesystem.writable
                )));
            }
            // An explicit state_root is not ambient node policy. The common
            // state-root path below requires one strict node-state child,
            // pins its descriptor and mounts only that exact directory. Do
            // not erase this grant or treat it as blanket node-state access.
            if context.live_access.is_some()
                || context.checkpoint_dir.is_some()
                || context.checkpoint_authority.is_some()
                || (context.daemon_socket_path.is_some() && !context.captured_callback_socket)
                || !context.bundle_roots.is_empty()
            {
                return Err(refused(
                    "captured execution context carries ambient filesystem authority".to_string(),
                ));
            }
        }
        match (context.project_authority, context.live_access) {
            (IsolationProjectAuthority::External, None) => {
                return Err(refused(
                    "external live project authority requires an explicit filesystem confinement"
                        .to_string(),
                ));
            }
            (
                IsolationProjectAuthority::RuntimeWorkspace
                | IsolationProjectAuthority::EphemeralScratch,
                Some(_),
            ) => {
                return Err(refused(
                    "runtime workspace and projectless scratch authority cannot carry live filesystem authority"
                        .to_string(),
                ));
            }
            _ => {}
        }
        if self.state == IsolationRuntimeState::Disabled {
            if !context.producer_prepared_mounts.is_empty() {
                return Err(refused(
                    "scoped producer prepared directories require enforced isolation".to_string(),
                ));
            }
            if context.filesystem_authority_ceiling
                == IsolationFilesystemAuthorityCeiling::CapturedExecution
                || context.network_authority_ceiling == IsolationNetworkAuthorityCeiling::Isolated
            {
                return Err(refused(
                    "captured filesystem or isolated network authority requires enforced isolation"
                        .to_string(),
                ));
            }
            if !context.external_read_only_mounts.is_empty() {
                return Err(refused(
                    "descriptor-pinned read-only mounts require an enforced isolation backend; disabled launches must receive any admitted realization through a daemon-owned private workspace"
                        .to_string(),
                ));
            }
            if !context.writable_runtime_view_mounts.is_empty() {
                return Err(refused(
                    "descriptor-pinned writable runtime views require an enforced isolation backend"
                        .to_string(),
                ));
            }
            if lifecycle == RequestedLaunchLifecycle::AwaitAttachment
                && request.supervised_status.is_some()
            {
                return Err(refused(
                    "disabled isolation attachment launches require Lillux's native direct boundary and cannot carry caller-supplied supervision"
                        .to_string(),
                ));
            }
            if let Some(authority) = context.live_access {
                match authority {
                    IsolationLiveAccessAuthority::DescriptorRootedFixedParents { .. } => {
                        return Err(refused(
                            "descriptor-rooted live project authority requires enforced isolation"
                                .to_string(),
                        ));
                    }
                    IsolationLiveAccessAuthority::UnconfinedHost {
                        authorized_write_namespaces,
                    } => {
                        if authorized_write_namespaces.is_empty() {
                            return Err(refused(
                                "unconfined host live access cannot enforce read-only project authority"
                                    .to_string(),
                            ));
                        }
                        let write_enabled = !authorized_write_namespaces.is_empty();
                        if write_enabled
                            != (context.project_authority == IsolationProjectAuthority::External)
                        {
                            return Err(refused(
                                "unconfined live project write namespaces contradict isolation project authority"
                                    .to_string(),
                            ));
                        }
                    }
                }
            }
            if context.project_authority == IsolationProjectAuthority::RuntimeWorkspace {
                let project = lillux::PinnedDirectory::open(context.project_path)
                    .map_err(|error| refused(format!("pin runtime workspace project: {error}")))?
                    .ok_or_else(|| refused("runtime workspace project is missing".to_string()))?;
                let workspace_root = context.project_path.parent().ok_or_else(|| {
                    refused("runtime workspace project has no workspace root".to_string())
                })?;
                let workspace_id = workspace_root
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| {
                        refused("runtime workspace id is not valid UTF-8".to_string())
                    })?;
                if context
                    .project_path
                    .file_name()
                    .and_then(|name| name.to_str())
                    != Some(crate::execution_workspace::PROJECT_DIR)
                {
                    return Err(refused(
                        "runtime workspace project is not the canonical project child".to_string(),
                    ));
                }
                self.verify_runtime_workspace_layout(workspace_id, &project, None)?;
            }
            if request
                .envs
                .iter()
                .any(|(name, _)| name == VERIFIED_CODE_MAP_ENV)
            {
                return Err(refused(format!(
                    "caller cannot provide protected environment variable {VERIFIED_CODE_MAP_ENV}"
                )));
            }
            // Opt-out disables OS confinement, not daemon-memory
            // safety. Retained output remains bounded by the immutable node
            // policy, with any lower caller limit preserved.
            let mut request = request;
            let mut command_delivery = None;
            // A command with no admitted authority never runs by its path: it
            // resolves first, and either runs from its resolved system-surface
            // file or from a sealed copy of the bytes it named.
            let unverified_command = match verified_command_authority {
                None => {
                    let lexical = PathBuf::from(&request.cmd);
                    require_absolute_command(&lexical)?;
                    let canonical = resolve_unverified_command(&lexical)?;
                    Some((lexical, canonical))
                }
                Some(_) => None,
            };
            let mut unverified_command_sealed = false;
            if !context.verified_code.is_empty() || context.verified_command.is_some() {
                let lexical_command = verified_command_authority
                    .map(|authority| {
                        let admitted = authority.identity();
                        let lexical_command = PathBuf::from(&request.cmd);
                        require_absolute_command(&lexical_command)?;
                        match authority {
                            IsolationCommandAuthorityRef::Revalidate(_) => {
                                let canonical_command =
                                    canonicalize_context_mount("command", &lexical_command)?;
                                let canonical_admitted = canonicalize_context_mount(
                                    "admitted command",
                                    &admitted.source_path,
                                )?;
                                if canonical_command != canonical_admitted {
                                    return Err(refused(format!(
                                        "command {} no longer matches its admitted identity {}",
                                        lexical_command.display(),
                                        admitted.source_path.display()
                                    )));
                                }
                            }
                            IsolationCommandAuthorityRef::DescriptorBound(_) => {
                                if lexical_command != admitted.source_path {
                                    return Err(refused(format!(
                                        "descriptor-bound command {} does not match its admitted lexical identity {}",
                                        lexical_command.display(),
                                        admitted.source_path.display()
                                    )));
                                }
                            }
                            IsolationCommandAuthorityRef::RealizationMember(_) => {
                                return Err(refused(
                                    "realization-member commands require enforced descriptor-mounted isolation"
                                        .to_string(),
                                ));
                            }
                        }
                        Ok(lexical_command)
                    })
                    .transpose()?;

                let mut verified = context.verified_code.iter().collect::<Vec<_>>();
                if let Some(admitted) =
                    verified_command_authority.map(IsolationCommandAuthorityRef::identity)
                    && !verified.contains(&admitted)
                {
                    verified.push(admitted);
                }
                let mut sealed_command = None;
                let mut sealed_code_map = BTreeMap::new();
                for identity in verified {
                    let command_authority = verified_command_authority
                        .filter(|authority| authority.identity() == identity);
                    // A command spelled as verified code runs from that code's
                    // sealed copy.
                    let is_unverified_command =
                        unverified_command
                            .as_ref()
                            .is_some_and(|(lexical, canonical)| {
                                *lexical == identity.source_path
                                    || lillux::canonicalize_existing_path(&identity.source_path)
                                        .is_ok_and(|source| source == *canonical)
                            });
                    let is_command = command_authority.is_some() || is_unverified_command;
                    let descriptor_bound = matches!(
                        command_authority,
                        Some(IsolationCommandAuthorityRef::DescriptorBound(_))
                    );
                    let (canonical_source, handle, delivery) = match command_authority {
                        Some(IsolationCommandAuthorityRef::DescriptorBound(command)) => {
                            self.seal_descriptor_bound_command_for_disabled(command)?
                        }
                        Some(IsolationCommandAuthorityRef::RealizationMember(_)) => {
                            unreachable!(
                                "disabled realization-member command was refused before sealing"
                            )
                        }
                        _ => self.seal_verified_code_for_disabled(identity, is_command)?,
                    };
                    let destination = handle.path().to_path_buf();
                    if descriptor_bound {
                        rewrite_descriptor_bound_code_references(
                            &mut request.args,
                            &mut request.envs,
                            context.verbatim_env_names,
                            &identity.source_path,
                            &destination,
                        )?;
                    } else {
                        rewrite_verified_code_references(
                            &mut request.args,
                            &mut request.envs,
                            context.verbatim_env_names,
                            &identity.source_path,
                            &canonical_source,
                            &destination,
                        )?;
                    }
                    insert_verified_code_handoff_entry(
                        &mut sealed_code_map,
                        &destination,
                        &canonical_source,
                        &identity.content_hash,
                    )?;
                    if is_command && sealed_command.is_none() {
                        sealed_command = Some(destination.to_string_lossy().into_owned());
                        command_delivery = Some(delivery);
                        unverified_command_sealed = is_unverified_command;
                    }
                    request.inherited_fds.push(handle);
                }
                push_verified_code_handoff(&mut request.envs, sealed_code_map)?;
                if let Some(lexical_command) = lexical_command {
                    request.cmd = sealed_command.ok_or_else(|| {
                        refused(
                            "admitted command was not sealed for disabled isolation".to_string(),
                        )
                    })?;
                    request.argv0 = Some(lexical_command.to_string_lossy().into_owned());
                } else if unverified_command_sealed {
                    let sealed = sealed_command.ok_or_else(|| {
                        refused(
                            "verified command was not sealed for disabled isolation".to_string(),
                        )
                    })?;
                    let lexical = std::mem::replace(&mut request.cmd, sealed);
                    request.argv0.get_or_insert(lexical);
                }
            }
            if let Some((lexical, canonical)) = unverified_command
                && !unverified_command_sealed
            {
                let canonical_project = (context.project_authority
                    == IsolationProjectAuthority::RuntimeWorkspace)
                    .then(|| canonicalize_context_mount("project", context.project_path))
                    .transpose()?;
                let class = classify_unverified_command(&UnverifiedCommandPlace {
                    lexical: &lexical,
                    canonical: &canonical,
                    app_root: self.app_root.as_deref(),
                    app_root_destination: self.app_root_destination.as_deref(),
                    runtime_workspace_project: canonical_project
                        .as_deref()
                        .map(|canonical_project| (context.project_path, canonical_project)),
                    bundle_roots: context.bundle_roots,
                });
                let class = self.settle_system_command(class, &canonical)?;
                let command = match class {
                    UnverifiedCommandClass::SystemSurface => canonical
                        .to_str()
                        .ok_or_else(|| {
                            refused(format!(
                                "command {} resolves to a path that is not valid UTF-8",
                                lexical.display()
                            ))
                        })?
                        .to_owned(),
                    UnverifiedCommandClass::NodeOrBundle => {
                        return Err(unverified_node_code(&canonical));
                    }
                    UnverifiedCommandClass::Captured => {
                        let (handle, digest) = seal_unverified_command_for_disabled(
                            &lexical,
                            &canonical,
                            self.inspection.limits.verified_artifact_file_bytes,
                        )?;
                        self.check_program_record(&canonical, &digest)?;
                        let command = handle.path().to_string_lossy().into_owned();
                        request.inherited_fds.push(handle);
                        command_delivery = Some(IsolationCommandDelivery::SealedCopy);
                        command
                    }
                };
                if command != request.cmd {
                    let lexical = std::mem::replace(&mut request.cmd, command);
                    request.argv0.get_or_insert(lexical);
                }
            }
            for channel in context.target_channels {
                channel
                    .bind_to_subprocess_request(&mut request)
                    .map_err(|error| refused(format!("bind typed target channel: {error}")))?;
            }
            for payload in context.target_sealed_payloads {
                payload
                    .bind_to_subprocess_request(&mut request)
                    .map_err(|error| {
                        refused(format!("bind typed target sealed payload: {error}"))
                    })?;
            }
            let requested = request.limits.unwrap_or_default();
            request.limits = Some(lillux::SubprocessLimits {
                // `mode: disabled` is an OS-confinement opt-out. Preserve a
                // tighter limit already owned by the caller, but do not install
                // the isolation policy's RLIMIT_NOFILE until enforcement is on.
                max_open_files: requested.max_open_files,
                max_address_space_bytes: requested.max_address_space_bytes,
                max_cpu_seconds: requested.max_cpu_seconds,
                max_processes: requested.max_processes,
                deny_process_creation: requested.deny_process_creation,
                max_stdout_bytes: Some(
                    requested
                        .max_stdout_bytes
                        .map_or(self.inspection.limits.stdout_bytes, |limit| {
                            limit.min(self.inspection.limits.stdout_bytes)
                        }),
                ),
                max_stderr_bytes: Some(
                    requested
                        .max_stderr_bytes
                        .map_or(self.inspection.limits.stderr_bytes, |limit| {
                            limit.min(self.inspection.limits.stderr_bytes)
                        }),
                ),
            });
            let mut provenance = self.launch_provenance(None);
            provenance.command_delivery = command_delivery;
            return Ok(CompiledIsolationLaunch {
                request,
                provenance,
                expected_applied_launch: None,
                expected_mount_preparation: None,
                loopback_transfer: None,
                original_command_binding: None,
            });
        }
        if !request.inherited_fds.is_empty() {
            return Err(refused(
                "enforced isolation launches cannot inherit caller-supplied file descriptors"
                    .to_string(),
            ));
        }
        if !request.inherited_fd_mappings.is_empty() {
            return Err(refused(
                "enforced isolation launches cannot carry precompiled child-descriptor mappings"
                    .to_string(),
            ));
        }
        if request.supervised_status.is_some() {
            return Err(refused(
                "enforced isolation launches cannot inherit caller-supplied process supervision"
                    .to_string(),
            ));
        }

        let _item_ref = CanonicalRef::parse(context.item_ref).map_err(|error| {
            refused(format!(
                "invalid isolation item reference `{}`: {error}",
                context.item_ref
            ))
        })?;
        // Retained in the launch context even though the adapter does not need it
        // in argv. Audit surfaces can attach it without expanding policy input.
        let _thread_id = context.thread_id;
        validate_thread_path_component(context.thread_id)?;

        let lillux::SubprocessRequest {
            cmd,
            argv0: _,
            mut args,
            cwd,
            mut envs,
            stdin_data,
            timeout,
            limits,
            mut inherited_fds,
            inherited_fd_mappings,
            supervised_status,
        } = request;
        debug_assert!(inherited_fd_mappings.is_empty());
        debug_assert!(supervised_status.is_none());
        if envs.iter().any(|(name, _)| name == VERIFIED_CODE_MAP_ENV) {
            return Err(refused(format!(
                "caller cannot provide protected environment variable {VERIFIED_CODE_MAP_ENV}"
            )));
        }

        let project_destination = context.project_path.to_path_buf();
        let cwd_destination = cwd
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| project_destination.clone());
        validate_namespace_destination("project", &project_destination)?;
        validate_namespace_destination("working directory", &cwd_destination)?;
        if let Some(path) = context.state_root {
            validate_namespace_destination("state root", path)?;
        }
        if let Some(path) = context.checkpoint_dir {
            validate_namespace_destination("checkpoint directory", path)?;
        }
        for root in context.bundle_roots {
            validate_namespace_destination("bundle root", root)?;
        }
        if let Some(path) = self.app_root_destination.as_deref() {
            validate_namespace_destination("app root", path)?;
        }
        let canonical_project = canonicalize_context_mount("project", &project_destination)?;
        let mut retained_live_project_handle = None;
        let fixed_parent_views = match context.live_access {
            Some(IsolationLiveAccessAuthority::DescriptorRootedFixedParents {
                root,
                root_identity,
                denied_control_paths,
                authorized_write_namespaces,
            }) => {
                let write_enabled = !authorized_write_namespaces.is_empty();
                if write_enabled
                    != (context.project_authority == IsolationProjectAuthority::External)
                {
                    return Err(refused(
                        "live project write namespaces contradict isolation project authority"
                            .to_string(),
                    ));
                }
                if root.path() != canonical_project {
                    return Err(refused(format!(
                        "live project descriptor root {} does not match requested canonical project {}",
                        root.path().display(),
                        canonical_project.display()
                    )));
                }
                root.ensure_path_binding().map_err(|error| {
                    refused(format!(
                        "live project path binding changed before launch: {error}"
                    ))
                })?;
                let current_identity = root.identity().map_err(|error| {
                    refused(format!(
                        "live project descriptor cannot be inspected: {error}"
                    ))
                })?;
                if current_identity != *root_identity {
                    return Err(refused(format!(
                        "live project descriptor identity changed before launch: {}",
                        root.path().display()
                    )));
                }
                retained_live_project_handle =
                    Some(root.inherited_descriptor_authority().map_err(|error| {
                        refused(format!("live project descriptor cannot be cloned: {error}"))
                    })?);
                let mut previous: Option<&Path> = None;
                let mut destinations = Vec::with_capacity(denied_control_paths.len());
                for relative in denied_control_paths {
                    if relative.is_absolute()
                        || relative
                            .components()
                            .any(|component| !matches!(component, std::path::Component::Normal(_)))
                        || previous.is_some_and(|value| value >= relative.as_path())
                    {
                        return Err(refused(format!(
                            "invalid canonical live control path {}",
                            relative.display()
                        )));
                    }
                    previous = Some(relative);
                    destinations.push(
                        relative
                            .to_str()
                            .ok_or_else(|| refused("live control paths must be UTF-8".to_string()))?
                            .to_owned(),
                    );
                }
                // State owns the protected-path classification. Signed node policy
                // owns construction limits. The kernel receives neither project
                // conventions nor a second authored path list.
                vec![IsolationFixedParentView {
                    destination: IsolationPath::new(
                        project_destination.to_string_lossy().into_owned(),
                    )
                    .map_err(|error| refused(error.to_string()))?,
                    denied_paths: destinations,
                    limits: self.inspection.filesystem.live_project.limits(),
                }]
            }
            Some(IsolationLiveAccessAuthority::UnconfinedHost {
                authorized_write_namespaces: _,
            }) => {
                return Err(refused(
                    "unconfined host live project authority requires disabled isolation"
                        .to_string(),
                ));
            }
            None => Vec::new(),
        };
        // A read-only ceiling is not directory authority. Only the state-issued
        // proof for this exact execution input can expose an immutable project
        // from protected node storage. Do not recognize snapshots by pathname,
        // borrow the definition generation, or widen realization mount scope.
        let immutable_project_handle = if let Some(proof) = context.immutable_project {
            if context.project_authority != IsolationProjectAuthority::ReadOnly
                || context.live_access.is_some()
                || context.workspace_view.is_some()
            {
                return Err(refused(
                    "immutable project proof contradicts launch authority".to_string(),
                ));
            }
            if !proof.owns_path(&canonical_project).map_err(|error| {
                refused(format!(
                    "immutable project binding cannot be checked: {error}"
                ))
            })? {
                return Err(refused(
                    "immutable project proof does not own the execution input".to_string(),
                ));
            }
            Some(proof.verified_mount_descriptor().map_err(|error| {
                refused(format!(
                    "immutable project content changed before launch: {error}"
                ))
            })?)
        } else {
            None
        };
        let retained_read_only_project =
            immutable_project_handle.is_some() || retained_live_project_handle.is_some();
        let prepared_cwd = context
            .producer_prepared_mounts
            .iter()
            .find(|mount| mount.destination() == cwd_destination);
        if prepared_cwd.is_some()
            && self
                .inspection
                .filesystem
                .readable
                .iter()
                .chain(&self.inspection.filesystem.writable)
                .any(|configured| configured == "{cwd}")
        {
            return Err(refused(
                "prepared producer cwd cannot resolve pathname-based {cwd} policy authority"
                    .to_string(),
            ));
        }
        let canonical_cwd = if prepared_cwd.is_some() {
            // The adapter's host-side cwd remains the already-pinned scratch
            // root. Only the sealed target plan uses the mounted destination.
            canonical_project.clone()
        } else {
            canonicalize_context_mount("working directory", &cwd_destination)?
        };
        if !context.producer_prepared_mounts.is_empty() {
            if context.project_authority != IsolationProjectAuthority::EphemeralScratch {
                return Err(refused(
                    "scoped producer prepared directories require projectless scratch authority"
                        .to_string(),
                ));
            }
            let workspace = context.workspace_view.ok_or_else(|| {
                refused("prepared directories lack retained workspace authority".to_string())
            })?;
            for mount in context.producer_prepared_mounts {
                mount
                    .verify_retained_descendant(workspace)
                    .map_err(|error| {
                        refused(format!(
                            "prepared directory is not the retained descendant: {error}"
                        ))
                    })?;
            }
        }
        let mount_namespace = MountNamespace {
            project_destination: &project_destination,
            canonical_project: &canonical_project,
            cwd_destination: &cwd_destination,
            canonical_cwd: &canonical_cwd,
        };
        let (runtime_workspace_authorized, project_source_handle, project_workspace) = if context
            .project_authority
            == IsolationProjectAuthority::RuntimeWorkspace
        {
            let workspaces = self
                .runtime_workspaces
                .as_deref()
                .expect("enforced isolation runtime has pinned workspace authority");
            let workspace_root = canonical_project.parent().ok_or_else(|| {
                refused("runtime workspace project has no workspace root".to_string())
            })?;
            if workspace_root.parent() != Some(workspaces.path())
                || canonical_project.file_name().and_then(|name| name.to_str())
                    != Some(crate::execution_workspace::PROJECT_DIR)
            {
                return Err(refused(format!(
                    "runtime workspace project {} is not a canonical <workspace>/project child of {}",
                    canonical_project.display(),
                    workspaces.path().display()
                )));
            }
            let workspace_name = workspace_root.file_name().ok_or_else(|| {
                refused(format!(
                    "runtime workspace {} has no child name",
                    workspace_root.display()
                ))
            })?;
            let expected_root = workspaces
                .open_child_directory(workspace_name)
                .map_err(|error| refused(format!("runtime workspace cannot be opened: {error}")))?
                .ok_or_else(|| refused("runtime workspace disappeared".to_string()))?;
            let expected = expected_root
                .open_child_directory(std::ffi::OsStr::new(
                    crate::execution_workspace::PROJECT_DIR,
                ))
                .map_err(|error| {
                    refused(format!(
                        "runtime workspace project cannot be opened: {error}"
                    ))
                })?
                .ok_or_else(|| refused("runtime workspace project disappeared".to_string()))?;
            let requested = lillux::PinnedDirectory::open(&canonical_project)
                .map_err(|error| {
                    refused(format!(
                        "requested runtime workspace cannot be pinned: {error}"
                    ))
                })?
                .ok_or_else(|| refused("requested runtime workspace disappeared".to_string()))?;
            if !expected.is_same_directory(&requested).map_err(|error| {
                refused(format!(
                    "runtime workspace identity cannot be compared: {error}"
                ))
            })? {
                return Err(refused(
                    "runtime workspace does not match its pinned named-child authority".to_string(),
                ));
            }
            let handle = expected.inherited_descriptor_authority().map_err(|error| {
                refused(format!(
                    "runtime workspace authority cannot be cloned: {error}"
                ))
            })?;
            let workspace_id = workspace_name
                .to_str()
                .ok_or_else(|| refused("runtime workspace id is not UTF-8".to_string()))?
                .to_string();
            (
                true,
                Some(handle.clone()),
                Some(PreparedProjectWorkspace {
                    workspace_id,
                    view: context
                        .workspace_view
                        .ok_or_else(|| {
                            refused("enforced workspace lacks its retained view".to_string())
                        })?
                        .clone(),
                }),
            )
        } else if context.project_authority == IsolationProjectAuthority::EphemeralScratch {
            let app_root = self.app_root_authority.as_deref().ok_or_else(|| {
                refused("projectless scratch authority requires a pinned app root".to_string())
            })?;
            let execution_root = open_relative_directory(
                app_root,
                &[crate::AI_DIR, "state", "cache", "executions"],
                "projectless execution root",
            )?;
            let scratch_name = canonical_project
                .file_name()
                .ok_or_else(|| refused("projectless scratch path has no child name".to_string()))?;
            if canonical_project.parent() != Some(execution_root.path()) {
                return Err(refused(format!(
                    "projectless scratch {} is not a direct child of {}",
                    canonical_project.display(),
                    execution_root.path().display()
                )));
            }
            let expected = execution_root
                .open_child_directory(scratch_name)
                .map_err(|error| refused(format!("projectless scratch cannot be opened: {error}")))?
                .ok_or_else(|| refused("projectless scratch disappeared".to_string()))?;
            let requested = lillux::PinnedDirectory::open(&canonical_project)
                .map_err(|error| refused(format!("projectless scratch cannot be pinned: {error}")))?
                .ok_or_else(|| refused("projectless scratch disappeared".to_string()))?;
            if !expected.is_same_directory(&requested).map_err(|error| {
                refused(format!(
                    "projectless scratch identity cannot be compared: {error}"
                ))
            })? {
                return Err(refused(
                    "projectless scratch does not match its daemon-owned child authority"
                        .to_string(),
                ));
            }
            if let Some(view) = context.workspace_view {
                require_retained_scratch_view_matches(&expected, view, &canonical_project)?;
            }
            let handle = expected.inherited_descriptor_authority().map_err(|error| {
                refused(format!(
                    "projectless scratch authority cannot be cloned: {error}"
                ))
            })?;
            (true, Some(handle), None)
        } else if let Some(handle) = immutable_project_handle {
            (false, Some(handle), None)
        } else if let Some(handle) = retained_live_project_handle {
            (false, Some(handle), None)
        } else {
            (false, None, None)
        };

        let mut environment_names = std::collections::HashSet::new();
        if let Some((duplicate, _)) = envs
            .iter()
            .find(|(name, _)| !environment_names.insert(name.as_str()))
        {
            return Err(refused(format!(
                "environment variable `{duplicate}` is present more than once"
            )));
        }
        if let Some((name, _)) = envs.iter().find(|(name, value)| {
            name.is_empty() || name.contains('=') || name.contains('\0') || value.contains('\0')
        }) {
            return Err(refused(format!(
                "environment variable `{name}` has an invalid name or value"
            )));
        }
        if let Some((name, _)) = envs.iter().find(|(name, _)| {
            name != "TMPDIR" && !environment_name_allowed(&self.inspection.environment, name)
        }) {
            return Err(refused(format!(
                "environment variable `{name}` is not allowed by node policy"
            )));
        }

        let backend = self
            .backend_capture
            .as_ref()
            .expect("enforced isolation runtime has a captured backend");
        let canonical_state_root = context
            .state_root
            .map(|path| canonicalize_context_mount("state root", path))
            .transpose()?;
        let state_root_source_handle = if let Some(state_root) = canonical_state_root.as_ref() {
            let app_root = self.app_root.as_deref().ok_or_else(|| {
                refused("state-root authority requires a pinned app root".to_string())
            })?;
            let node_state = app_root.join(crate::AI_DIR).join("state");
            if !state_root.starts_with(&node_state) || state_root == &node_state {
                return Err(refused(format!(
                    "state root {} is not one exact daemon-owned child beneath {}",
                    state_root.display(),
                    node_state.display()
                )));
            }
            Some(pin_mount_source("daemon state root", state_root)?)
        } else {
            None
        };
        let bundle_state_home = context
            .bundle_state_home
            .map(|home| {
                resolve_bundle_state_home(
                    home,
                    self.app_root.as_deref().ok_or_else(|| {
                        refused("bundle state home requires a pinned app root".to_string())
                    })?,
                )
            })
            .transpose()?;
        if context.checkpoint_dir.is_some() != context.checkpoint_authority.is_some() {
            return Err(refused(
                "checkpoint path and pinned authority must be supplied together".to_string(),
            ));
        }
        let canonical_checkpoint_dir = context.checkpoint_dir.map(Path::to_path_buf);
        let mut checkpoint_source_handle = None;
        if let Some(checkpoint_dir) = &canonical_checkpoint_dir {
            let expected = self
                .app_root
                .as_deref()
                .expect("enforced isolation runtime has an app root")
                .join("threads")
                .join(context.thread_id)
                .join("checkpoints");
            let app_root_authority = self
                .app_root_authority
                .as_deref()
                .expect("enforced isolation runtime has pinned app-root authority");
            let expected_authority = open_relative_directory(
                app_root_authority,
                &["threads", context.thread_id, "checkpoints"],
                "daemon checkpoint directory",
            )?;
            let requested_authority = context
                .checkpoint_authority
                .expect("checkpoint path/authority presence checked");
            if !expected_authority
                .is_same_directory(requested_authority)
                .map_err(|error| {
                    refused(format!("checkpoint identity cannot be compared: {error}"))
                })?
            {
                return Err(refused(
                    "checkpoint directory is not the daemon-owned directory".to_string(),
                ));
            }
            if checkpoint_dir != &expected {
                return Err(refused(format!(
                    "checkpoint directory {} does not match daemon-owned path {}",
                    checkpoint_dir.display(),
                    expected.display()
                )));
            }
            checkpoint_source_handle = Some(
                requested_authority
                    .inherited_descriptor_authority()
                    .map_err(|error| {
                        refused(format!("checkpoint authority cannot be cloned: {error}"))
                    })?,
            );
        }
        let writable_resolution = WritableMountResolution {
            namespace: mount_namespace,
            checkpoint_destination: context.checkpoint_dir,
            canonical_checkpoint_dir: canonical_checkpoint_dir.as_deref(),
            checkpoint_source_handle: checkpoint_source_handle.as_ref(),
            project_source_handle: project_source_handle.as_ref(),
        };
        let configured_writable = self
            .inspection
            .filesystem
            .writable
            .iter()
            .filter(|configured| {
                context.filesystem_authority_ceiling
                    == IsolationFilesystemAuthorityCeiling::NodePolicy
                    || configured.as_str() == "{project}"
            });
        let mut resolved_writable_mounts =
            if context.project_authority == IsolationProjectAuthority::ReadOnly {
                // A read-only project never becomes writable, but the daemon's
                // own checkpoint directory for this launch does: a replay-aware
                // runtime records its progress there, never in the project.
                configured_writable
                    .filter(|configured| configured.as_str() == "{checkpoint_dir}")
                    .map(|configured| resolve_writable_mount(configured, &writable_resolution))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                configured_writable
                    .map(|configured| resolve_writable_mount(configured, &writable_resolution))
                    .collect::<Result<Vec<_>, _>>()?
            };
        if project_workspace.is_some() {
            resolved_writable_mounts.retain(|mount| {
                mount.as_ref().is_none_or(|mount| {
                    !(mount.source.starts_with(&canonical_project)
                        && mount.destination.starts_with(&project_destination))
                })
            });
        }
        let mut writable_mounts = Vec::<WritableMount>::new();
        for mount in resolved_writable_mounts.into_iter().flatten() {
            if let Some(existing) = writable_mounts.iter_mut().find(|existing| {
                existing.source == mount.source && existing.destination == mount.destination
            }) {
                if mount.authority == WritableMountAuthority::DaemonCheckpoint {
                    existing.authority = mount.authority;
                }
            } else {
                writable_mounts.push(mount);
            }
        }
        if let (Some(source), Some(destination), Some(source_handle)) = (
            canonical_state_root.as_ref(),
            context.state_root,
            state_root_source_handle.as_ref(),
        ) {
            // A daemon-owned state root is an exact descriptor authority. Do
            // not retain a broader policy mount that would expose sibling
            // daemon state merely because it contains this path.
            writable_mounts.retain(|mount| {
                !paths_overlap(&mount.source, source) || mount.source == canonical_project
            });
            writable_mounts.push(WritableMount {
                source: source.clone(),
                destination: destination.to_path_buf(),
                authority: WritableMountAuthority::DaemonStateRoot,
                source_handle: source_handle.clone(),
            });
        }
        if let Some(home) = bundle_state_home.as_ref().filter(|home| home.writable) {
            // The namespace is an exact descriptor authority. A broader policy
            // mount that would expose sibling namespaces or other bundles'
            // homes merely because it contains this path is dropped.
            writable_mounts.retain(|mount| {
                !paths_overlap(&mount.source, &home.source) || mount.source == canonical_project
            });
            writable_mounts.push(WritableMount {
                source: home.source.clone(),
                destination: PathBuf::from(BUNDLE_STATE_ISOLATION_DESTINATION),
                authority: WritableMountAuthority::BundleStateHome,
                source_handle: home.handle.clone(),
            });
        }
        writable_mounts.sort_by(|left, right| {
            left.destination
                .cmp(&right.destination)
                .then_with(|| left.source.cmp(&right.source))
        });
        let writable_validation = WritableMountValidation {
            app_root: self.app_root.as_deref(),
            daemon_socket: self
                .daemon_socket
                .as_ref()
                .map(|socket| socket.source.as_path()),
            canonical_project: &canonical_project,
            project_authority: context.project_authority,
            runtime_workspace_authorized,
            canonical_checkpoint_dir: canonical_checkpoint_dir.as_deref(),
            canonical_state_root: canonical_state_root.as_deref(),
            canonical_bundle_state_home: bundle_state_home
                .as_ref()
                .filter(|home| home.writable)
                .map(|home| home.source.as_path()),
        };
        for mount in &writable_mounts {
            validate_writable_mount(&mount.source, mount.authority, &writable_validation)?;
        }
        let code_namespace = CodeNamespace {
            project_destination: &project_destination,
            canonical_project: &canonical_project,
            bundle_roots: context.bundle_roots,
            project_mirror: fixed_parent_views.is_empty(),
        };
        let mut verified_code = context.verified_code.iter().collect::<Vec<_>>();
        if let Some(command) =
            verified_command_authority.map(IsolationCommandAuthorityRef::identity)
            && !verified_code.contains(&command)
        {
            verified_code.push(command);
        }
        let mut prepared_code = Vec::with_capacity(verified_code.len());
        let mut verified_code_handoff = BTreeMap::new();
        for verified in verified_code {
            let command_authority =
                verified_command_authority.filter(|authority| authority.identity() == verified);
            let require_executable = command_authority.is_some();
            let descriptor_bound = matches!(
                command_authority,
                Some(IsolationCommandAuthorityRef::DescriptorBound(_))
            );
            let prepared = match command_authority {
                Some(IsolationCommandAuthorityRef::DescriptorBound(command)) => {
                    self.prepare_descriptor_bound_command(command, code_namespace)?
                }
                Some(IsolationCommandAuthorityRef::RealizationMember(_)) => {
                    // The exact executable descriptor is overlaid at its
                    // realization-relative destination after the complete
                    // tree mount is compiled below. Preparing it as ordinary
                    // verified code would strip that sibling layout.
                    continue;
                }
                _ => match command_authority {
                    None => match self.prepare_verified_code_from_admitted_mount(
                        verified,
                        context.external_read_only_mounts,
                    )? {
                        Some(prepared) => prepared,
                        None => self.prepare_verified_code(
                            verified,
                            code_namespace,
                            require_executable,
                        )?,
                    },
                    Some(_) => {
                        self.prepare_verified_code(verified, code_namespace, require_executable)?
                    }
                },
            };
            if descriptor_bound {
                rewrite_descriptor_bound_code_references(
                    &mut args,
                    &mut envs,
                    context.verbatim_env_names,
                    &verified.source_path,
                    &prepared.artifact.destination,
                )?;
            } else {
                rewrite_verified_code_references(
                    &mut args,
                    &mut envs,
                    context.verbatim_env_names,
                    &verified.source_path,
                    &prepared.canonical_source,
                    &prepared.artifact.destination,
                )?;
            }
            insert_verified_code_handoff_entry(
                &mut verified_code_handoff,
                &prepared.artifact.destination,
                &prepared.canonical_source,
                &verified.content_hash,
            )?;
            prepared_code.push(prepared);
        }
        push_verified_code_handoff(&mut envs, verified_code_handoff)?;

        let lexical_command = PathBuf::from(&cmd);
        require_absolute_command(&lexical_command)?;
        let (canonical_command, command_argv0) = match verified_command_authority {
            Some(IsolationCommandAuthorityRef::DescriptorBound(command)) => {
                if lexical_command != command.identity().source_path {
                    return Err(refused(format!(
                        "descriptor-bound command {} does not match its admitted lexical identity {}",
                        lexical_command.display(),
                        command.identity().source_path.display()
                    )));
                }
                (command.identity().source_path.clone(), Some(cmd.clone()))
            }
            Some(IsolationCommandAuthorityRef::RealizationMember(command)) => {
                if lexical_command != command.command().identity().source_path {
                    return Err(refused(format!(
                        "realization-member command {} does not match its admitted lexical identity {}",
                        lexical_command.display(),
                        command.command().identity().source_path.display()
                    )));
                }
                (
                    command.command().identity().source_path.clone(),
                    Some(cmd.clone()),
                )
            }
            _ => {
                let canonical_command = canonicalize_context_mount("command", &lexical_command)?;
                // Preserve argv[0] only when the requested command spelling
                // traversed a symlink. The executable itself comes from the
                // already-resolved target.
                let command_argv0 = (lexical_command != canonical_command).then(|| cmd.clone());
                (canonical_command, command_argv0)
            }
        };
        let verified_command = match verified_command_authority {
            Some(IsolationCommandAuthorityRef::DescriptorBound(command)) => prepared_code
                .iter()
                .find(|prepared| prepared.original == command.identity().source_path),
            Some(IsolationCommandAuthorityRef::RealizationMember(_)) => None,
            Some(IsolationCommandAuthorityRef::Revalidate(admitted)) => {
                prepared_code.iter().find(|prepared| {
                    admitted_verified_command_matches(
                        &admitted.source_path,
                        &prepared.original,
                        &prepared.canonical_source,
                        &lexical_command,
                        &canonical_command,
                    )
                })
            }
            None => prepared_code.iter().find(|prepared| {
                lexical_command == prepared.original
                    || canonical_command == prepared.canonical_source
            }),
        };
        let command_path = if let Some(prepared) = verified_command {
            prepared.artifact.destination.clone()
        } else if let Some(IsolationCommandAuthorityRef::RealizationMember(command)) =
            verified_command_authority
        {
            command.command().identity().source_path.clone()
        } else {
            if let Some(admitted) =
                verified_command_authority.map(IsolationCommandAuthorityRef::identity)
            {
                return Err(refused(format!(
                    "command {} no longer matches its admitted identity {}",
                    lexical_command.display(),
                    admitted.source_path.display()
                )));
            }
            let class = classify_unverified_command(&UnverifiedCommandPlace {
                lexical: &lexical_command,
                canonical: &canonical_command,
                app_root: self.app_root.as_deref(),
                app_root_destination: self.app_root_destination.as_deref(),
                runtime_workspace_project: (context.project_authority
                    == IsolationProjectAuthority::RuntimeWorkspace)
                    .then_some((project_destination.as_path(), canonical_project.as_path())),
                bundle_roots: context.bundle_roots,
            });
            let class = self.settle_system_command(class, &canonical_command)?;
            if class == UnverifiedCommandClass::SystemSurface {
                canonical_command.clone()
            } else {
                refuse_unverified_node_code(
                    class == UnverifiedCommandClass::NodeOrBundle,
                    &canonical_command,
                )?;
                // Operator/project executables such as a virtual-environment
                // interpreter are not signed bundle material. Capture the
                // exact opened bytes now and execute only the immutable copy.
                let prepared = self.prepare_current_command(&canonical_command, code_namespace)?;
                let command_path = prepared.artifact.destination.clone();
                prepared_code.push(prepared);
                command_path
            }
        };
        let mut verified_code_mounts = prepared_code
            .iter()
            .filter_map(|prepared| prepared.mirror.clone())
            .chain(
                prepared_code
                    .iter()
                    .map(|prepared| prepared.artifact.clone()),
            )
            .collect::<Vec<_>>();
        verified_code_mounts.sort_by(|left, right| {
            left.destination
                .cmp(&right.destination)
                .then_with(|| left.source.cmp(&right.source))
        });
        verified_code_mounts.dedup();
        let requested_daemon_socket = context.daemon_socket_path;
        if let Some(path) = requested_daemon_socket {
            validate_namespace_destination("requested daemon socket", path)?;
        }
        let canonical_requested_daemon_socket = requested_daemon_socket
            .map(|requested| {
                let configured = self.daemon_socket.as_ref().ok_or_else(|| {
                    refused(
                        "isolation launch requested daemon IPC without a daemon-pinned socket path"
                            .to_string(),
                    )
                })?;
                if requested != configured.destination {
                    return Err(refused(format!(
                        "isolation launch requested daemon socket {}, expected {}",
                        requested.display(),
                        configured.destination.display()
                    )));
                }
                let current = configured
                    .parent
                    .open_inherited_mount_entry(&configured.name)
                    .map_err(|error| {
                        refused(format!(
                            "daemon socket authority cannot be checked: {error}"
                        ))
                    })?
                    .ok_or_else(|| refused("daemon socket entry disappeared".to_string()))?;
                if !same_file_identity(&current, &configured.entry)? {
                    return Err(refused(format!(
                        "daemon socket {} changed after isolation load",
                        configured.destination.display()
                    )));
                }
                Ok(configured.source.clone())
            })
            .transpose()?;
        let readable_resolution = ReadableMountResolution {
            namespace: mount_namespace,
            project_source_handle: project_source_handle.as_ref(),
            app_root: self.app_root.as_deref(),
            app_root_authority: self.app_root_authority.as_deref(),
            app_root_destination: self.app_root_destination.as_deref(),
            daemon_socket: self.daemon_socket.as_ref(),
            requested_daemon_socket,
            bundle_roots: context.bundle_roots,
            verified_code_mounts: &verified_code_mounts,
        };
        if context.project_authority == IsolationProjectAuthority::ReadOnly
            && (self
                .inspection
                .filesystem
                .readable
                .iter()
                .any(|entry| entry == "{project}")
                || (retained_read_only_project
                    && self
                        .inspection
                        .filesystem
                        .writable
                        .iter()
                        .any(|entry| entry == "{project}")))
        {
            // Reuse the protected-root floor when narrowing project access.
            // Only a verified immutable materialization permits the exact
            // project inside node storage; it grants no sibling or parent.
            let project_validation = WritableMountValidation {
                app_root: if context.immutable_project.is_some() {
                    None
                } else {
                    writable_validation.app_root
                },
                ..writable_validation
            };
            validate_writable_mount(
                &canonical_project,
                WritableMountAuthority::Policy,
                &project_validation,
            )?;
        }
        let configured_readable = self
            .inspection
            .filesystem
            .readable
            .iter()
            .filter(|configured| {
                context.filesystem_authority_ceiling
                    == IsolationFilesystemAuthorityCeiling::NodePolicy
                    || configured.as_str() == "{verified_code}"
                    // A daemon-admitted captured-compatible callback keeps only
                    // the pinned socket entry; resolution mounts that entry, never
                    // its parent directory.
                    || (context.captured_callback_socket
                        && configured.as_str() == "{daemon_socket}")
                    || (context.project_authority == IsolationProjectAuthority::ReadOnly
                        && configured.as_str() == "{project}")
            });
        let mut readable_mounts = configured_readable
            .map(|configured| resolve_readable_mounts(configured, &readable_resolution))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        // Retained project authority narrows a configured project write grant;
        // a bare ReadOnly ceiling must not manufacture a project mount. Code-only
        // launches remain valid through their verified-code mounts and final cwd
        // visibility check. Never convert arbitrary writable paths or node state.
        // This is the same policy intersection for immutable child inputs and
        // independent candidate evaluation, not a workload-specific exception.
        if context.project_authority == IsolationProjectAuthority::ReadOnly
            && retained_read_only_project
            && self
                .inspection
                .filesystem
                .writable
                .iter()
                .any(|entry| entry == "{project}")
        {
            readable_mounts.extend(resolve_readable_mounts("{project}", &readable_resolution)?);
        }
        if project_workspace.is_some() {
            readable_mounts.retain(|mount| {
                !(mount.source.starts_with(&canonical_project)
                    && mount.destination.starts_with(&project_destination))
            });
        }
        if let Some(home) = bundle_state_home.as_ref().filter(|home| !home.writable) {
            readable_mounts.retain(|mount| !paths_overlap(&mount.source, &home.source));
            readable_mounts.push(ReadableMount {
                source: home.source.clone(),
                destination: PathBuf::from(BUNDLE_STATE_ISOLATION_DESTINATION),
                source_handle: home.handle.clone(),
                layer: 20,
            });
        }
        if bundle_state_home.is_some() {
            let destination = Path::new(BUNDLE_STATE_ISOLATION_DESTINATION);
            let collides = |other: &Path| paths_overlap(destination, other);
            if collides(&project_destination)
                || collides(&cwd_destination)
                || context.state_root.is_some_and(collides)
                || context.checkpoint_dir.is_some_and(collides)
                || self.app_root.as_deref().is_some_and(collides)
                || readable_mounts
                    .iter()
                    .any(|mount| mount.destination != destination && collides(&mount.destination))
                || writable_mounts
                    .iter()
                    .any(|mount| mount.destination != destination && collides(&mount.destination))
            {
                return Err(refused(format!(
                    "bundle state mount destination {BUNDLE_STATE_ISOLATION_DESTINATION} overlaps \
                     another launch authority"
                )));
            }
        }
        // Admitted realization mounts are added only after workspace
        // supersession: they are launch-admitted authority, not configured
        // project content, and their cache source lives under the project's
        // `.ryeos/state` — the retain above would silently strip them in
        // pinned-workspace mode, leaving live or absent bytes where identity
        // claims the realization.
        let mut external_destinations = Vec::with_capacity(context.external_read_only_mounts.len());
        IsolationReadOnlyMountAuthority::require_complete_original_manifest_pair(
            context.external_read_only_mounts,
        )
        .map_err(|error| refused(error.to_string()))?;
        for external in context.external_read_only_mounts {
            let destination = external.destination();
            validate_namespace_destination("external realization mount", destination)?;
            match external.scope() {
                IsolationReadOnlyMountScope::RuntimeConfiguration
                | IsolationReadOnlyMountScope::OriginalProductManifest(_) => {
                    if let IsolationReadOnlyMountScope::OriginalProductManifest(role) =
                        external.scope()
                        && destination != role.destination()
                    {
                        return Err(refused(
                            "original product manifest has a non-role destination".into(),
                        ));
                    }
                    ryeos_state::objects::validate_session_runtime_configuration_destination(
                        destination.to_str().ok_or_else(|| {
                            refused("runtime configuration destination is not UTF-8".into())
                        })?,
                    )
                    .map_err(|error| refused(error.to_string()))?;
                    if paths_overlap(destination, &project_destination)
                        || paths_overlap(destination, &command_path)
                        || context
                            .state_root
                            .is_some_and(|root| paths_overlap(destination, root))
                        || context
                            .checkpoint_dir
                            .is_some_and(|root| paths_overlap(destination, root))
                        || self
                            .app_root
                            .as_deref()
                            .is_some_and(|root| paths_overlap(destination, root))
                        || readable_mounts
                            .iter()
                            .any(|mount| paths_overlap(destination, &mount.destination))
                        || writable_mounts
                            .iter()
                            .any(|mount| paths_overlap(destination, &mount.destination))
                        || self
                            .network_runtime_files
                            .iter()
                            .any(|file| paths_overlap(destination, &file.destination))
                        || ["/usr", "/bin", "/sbin", "/lib", "/lib64"]
                            .iter()
                            .any(|root| paths_overlap(destination, Path::new(root)))
                    {
                        return Err(refused(
                            "runtime configuration overlaps another launch authority".into(),
                        ));
                    }
                }
                IsolationReadOnlyMountScope::ExecutionRuntimeRealization => {
                    let root = Path::new(ryeos_state::objects::EXECUTION_RUNTIME_REALIZATIONS_ROOT);
                    if destination == root || !destination.starts_with(root) {
                        return Err(refused(format!(
                            "execution-runtime realization {} is not a strict child of {}",
                            destination.display(),
                            root.display(),
                        )));
                    }
                    if destination.starts_with(&project_destination)
                        || project_destination.starts_with(destination)
                        || readable_mounts.iter().any(|mount| {
                            destination.starts_with(&mount.destination)
                                || mount.destination.starts_with(destination)
                        })
                        || writable_mounts.iter().any(|mount| {
                            destination.starts_with(&mount.destination)
                                || mount.destination.starts_with(destination)
                        })
                    {
                        return Err(refused("execution-runtime realization overlaps another launch mount or workspace".to_string()));
                    }
                }
                IsolationReadOnlyMountScope::ProjectRealization => {
                    if destination == project_destination
                        || !destination.starts_with(&project_destination)
                    {
                        return Err(refused(format!(
                            "external realization mount {} is not a strict child of project root {}",
                            destination.display(),
                            project_destination.display()
                        )));
                    }
                }
                IsolationReadOnlyMountScope::StateOverlay => {
                    let state_root = context.state_root.ok_or_else(|| {
                        refused(
                            "read-only state overlay has no exact state-root authority".to_string(),
                        )
                    })?;
                    if destination == state_root || !destination.starts_with(state_root) {
                        return Err(refused(format!(
                            "read-only state overlay {} is not a strict child of {}",
                            destination.display(),
                            state_root.display()
                        )));
                    }
                }
                IsolationReadOnlyMountScope::RuntimeEndpoint => {
                    let root = Path::new(ryeos_state::objects::SESSION_RUNTIME_ENDPOINTS_ROOT);
                    if destination == root || !destination.starts_with(root) {
                        return Err(refused(format!(
                            "session runtime endpoint {} is not a strict child of {}",
                            destination.display(),
                            root.display(),
                        )));
                    }
                    if paths_overlap(destination, &project_destination)
                        || paths_overlap(destination, &command_path)
                        || readable_mounts
                            .iter()
                            .any(|mount| paths_overlap(destination, &mount.destination))
                        || writable_mounts
                            .iter()
                            .any(|mount| paths_overlap(destination, &mount.destination))
                    {
                        return Err(refused(
                            "session runtime endpoint overlaps another launch authority".into(),
                        ));
                    }
                }
            }
            if external_destinations.iter().any(|other: &PathBuf| {
                destination.starts_with(other) || other.starts_with(destination)
            }) {
                return Err(refused(format!(
                    "external realization mount {} overlaps another admitted realization",
                    destination.display()
                )));
            }
            external_destinations.push(destination.to_path_buf());
            readable_mounts.push(ReadableMount {
                source: external.source_path().to_path_buf(),
                destination: destination.to_path_buf(),
                source_handle: external.source().clone(),
                layer: if matches!(
                    external.scope(),
                    IsolationReadOnlyMountScope::StateOverlay
                        | IsolationReadOnlyMountScope::RuntimeEndpoint
                ) {
                    40
                } else {
                    30
                },
            });
        }
        if context.writable_runtime_view_mounts.len()
            > ryeos_state::objects::MAX_SESSION_PROCESS_ENVIRONMENT_ENTRIES
        {
            return Err(refused(format!(
                "writable runtime-view mount count exceeds its bound of {}",
                ryeos_state::objects::MAX_SESSION_PROCESS_ENVIRONMENT_ENTRIES
            )));
        }
        let mut writable_runtime_view_mounts = context
            .writable_runtime_view_mounts
            .iter()
            .collect::<Vec<_>>();
        writable_runtime_view_mounts.sort_by(|left, right| {
            left.destination()
                .cmp(right.destination())
                .then_with(|| left.environment_name().cmp(right.environment_name()))
        });
        let mut runtime_view_destinations: Vec<PathBuf> =
            Vec::with_capacity(writable_runtime_view_mounts.len());
        for runtime_view in &writable_runtime_view_mounts {
            let destination = runtime_view.destination();
            let expected = ryeos_state::objects::runtime_view_mount_destination(
                runtime_view.environment_name(),
            )
            .map_err(|error| refused(format!("invalid writable runtime view: {error}")))?;
            if destination != expected {
                return Err(refused(
                    "writable runtime-view destination contradicts its environment name"
                        .to_string(),
                ));
            }
            match (
                project_workspace.is_some(),
                runtime_view.workspace_relative_path(),
            ) {
                (true, Some(_)) => {}
                (false, None)
                    if context.project_authority == IsolationProjectAuthority::EphemeralScratch => {
                }
                (true, None) => {
                    return Err(refused(
                        "runtime-workspace view requires an exact workspace-relative runtime-view directory"
                            .to_string(),
                    ));
                }
                (false, Some(_)) => {
                    return Err(refused(
                        "projectless runtime view cannot claim workspace-descendant authority"
                            .to_string(),
                    ));
                }
                (false, None) => {
                    return Err(refused(
                        "direct writable runtime view requires projectless scratch authority"
                            .to_string(),
                    ));
                }
            }
            validate_namespace_destination("writable runtime-view mount", destination)?;
            if paths_overlap(destination, &project_destination)
                || writable_mounts
                    .iter()
                    .any(|mount| paths_overlap(destination, &mount.destination))
                || readable_mounts
                    .iter()
                    .any(|mount| paths_overlap(destination, &mount.destination))
                || context
                    .state_root
                    .is_some_and(|path| paths_overlap(destination, path))
                || context
                    .checkpoint_dir
                    .is_some_and(|path| paths_overlap(destination, path))
                || runtime_view_destinations
                    .iter()
                    .any(|other| paths_overlap(destination, other))
            {
                return Err(refused(format!(
                    "writable runtime-view mount {} overlaps another launch mount or workspace",
                    destination.display()
                )));
            }
            runtime_view_destinations.push(destination.to_path_buf());
        }
        if context.producer_prepared_mounts.len()
            > ryeos_state::external_content::products::producer_recipe::MAX_PRODUCER_PREPARED_DIRECTORIES
        {
            return Err(refused("prepared producer directory count exceeds its bound".to_string()));
        }
        let mut producer_prepared_mounts =
            context.producer_prepared_mounts.iter().collect::<Vec<_>>();
        producer_prepared_mounts.sort_by(|left, right| left.id().cmp(right.id()));
        let mut prepared_destinations: Vec<PathBuf> =
            Vec::with_capacity(producer_prepared_mounts.len());
        let mut prepared_immutable_files = Vec::new();
        let mut immutable_destinations = BTreeSet::new();
        let mut prepared_ids = BTreeSet::new();
        for mount in &producer_prepared_mounts {
            let destination = mount.destination();
            if !prepared_ids.insert(mount.id()) {
                return Err(refused(
                    "prepared producer directory ID is duplicated".to_string(),
                ));
            }
            let expected = ryeos_state::external_content::products::producer_recipe::prepared_directory_mount_destination(mount.id())
                .map_err(|error| refused(format!("invalid prepared producer directory: {error}")))?;
            if destination != expected {
                return Err(refused(
                    "prepared producer destination differs from signed ID".to_string(),
                ));
            }
            validate_namespace_destination("prepared producer directory", destination)?;
            if paths_overlap(destination, &project_destination)
                || writable_mounts
                    .iter()
                    .any(|other| paths_overlap(destination, &other.destination))
                || readable_mounts
                    .iter()
                    .any(|other| paths_overlap(destination, &other.destination))
                || runtime_view_destinations
                    .iter()
                    .any(|other| paths_overlap(destination, other))
                || prepared_destinations
                    .iter()
                    .any(|other| paths_overlap(destination, other))
                || context
                    .state_root
                    .is_some_and(|path| paths_overlap(destination, path))
                || context
                    .checkpoint_dir
                    .is_some_and(|path| paths_overlap(destination, path))
            {
                return Err(refused(format!(
                    "prepared producer directory {} overlaps another launch authority",
                    destination.display()
                )));
            }
            prepared_destinations.push(destination.to_path_buf());
            for file in mount.immutable_files() {
                if file.destination().parent() != Some(destination)
                    || !immutable_destinations.insert(file.destination().to_path_buf())
                {
                    return Err(refused(
                        "prepared immutable file is not a unique direct child".to_string(),
                    ));
                }
                validate_namespace_destination("prepared immutable file", file.destination())?;
                file.verify_sealed_content().map_err(|error| {
                    refused(format!(
                        "prepared immutable file is not sealed exact content: {error}"
                    ))
                })?;
                prepared_immutable_files.push(file);
            }
        }
        if prepared_immutable_files.len()
            > ryeos_state::external_content::products::producer_recipe::MAX_PRODUCER_PREPARED_IMMUTABLE_FILES
        {
            return Err(refused("prepared immutable file count exceeds signed bound".to_string()));
        }
        prepared_immutable_files.sort_by(|left, right| left.destination().cmp(right.destination()));
        readable_mounts.sort_by(|left, right| {
            // The protocol applies realization trees before their read-only
            // state overlays regardless of where the node lives. Sorting by
            // path first can emit layer 40 before 30 (for example /home before
            // /ryeos), contradicting the existing ordered-overlay contract.
            left.layer
                .cmp(&right.layer)
                .then_with(|| left.destination.cmp(&right.destination))
                .then_with(|| left.source.cmp(&right.source))
        });
        readable_mounts.dedup();
        for mount in &writable_mounts {
            validate_namespace_destination("writable mount", &mount.destination)?;
        }
        for mount in &readable_mounts {
            validate_namespace_destination("readable mount", &mount.destination)?;
        }
        for required in &verified_code_mounts {
            if !readable_mounts.iter().any(|mount| mount == required) {
                return Err(refused(format!(
                    "verified code {} is not pinned read-only by the node isolation policy",
                    required.destination.display()
                )));
            }
        }
        for (kind, required_destination, required_source) in [
            (
                "state root",
                context.state_root,
                canonical_state_root.as_deref(),
            ),
            (
                "checkpoint directory",
                context.checkpoint_dir,
                canonical_checkpoint_dir.as_deref(),
            ),
        ] {
            if let (Some(required_destination), Some(required_source)) =
                (required_destination, required_source)
                && !writable_mounts.iter().any(|mount| {
                    required_source.starts_with(&mount.source)
                        && required_destination.starts_with(&mount.destination)
                })
            {
                return Err(refused(format!(
                    "{kind} {} is not writable under the node isolation policy",
                    required_destination.display()
                )));
            }
        }
        if let (Some(requested), Some(canonical_requested)) = (
            requested_daemon_socket,
            canonical_requested_daemon_socket.as_deref(),
        ) {
            let socket_is_visible = readable_mounts
                .iter()
                .any(|mount| mount.source == canonical_requested && mount.destination == requested);
            if !socket_is_visible {
                return Err(refused(format!(
                    "daemon socket {} is not readable under the node isolation policy",
                    requested.display()
                )));
            }
        }
        let cwd_is_visible = project_workspace.as_ref().is_some_and(|_| {
            canonical_cwd.starts_with(&canonical_project)
                && cwd_destination.starts_with(&project_destination)
        }) || writable_mounts.iter().any(|mount| {
            canonical_cwd.starts_with(&mount.source)
                && cwd_destination.starts_with(&mount.destination)
        }) || readable_mounts.iter().any(|mount| {
            canonical_cwd.starts_with(&mount.source)
                && cwd_destination.starts_with(&mount.destination)
        }) || producer_prepared_mounts
            .iter()
            .any(|mount| cwd_destination == mount.destination());
        if !cwd_is_visible {
            return Err(refused(format!(
                "working directory {} is not visible through a readable or writable node-policy mount",
                cwd_destination.display()
            )));
        }
        validate_namespace_destination("command", &command_path)?;
        // Borrow the existing original handoff before moving its exact roles.
        let original_occupancy_deadline = original_occupancy
            .as_ref()
            .map(lillux::time::OriginalNamespaceOccupancyHandoff::original_deadline);
        let (
            mut supervised_status,
            status_writer,
            status_fd,
            adapter_lifecycle,
            native_terminal_writer,
        ) = match lifecycle {
            RequestedLaunchLifecycle::Run => {
                let status = lillux::supervised_launcher_status_pipe().map_err(|reason| {
                    refused(format!(
                        "supervised launcher process tracking cannot be initialized: {reason}"
                    ))
                })?;
                let status_fd = status.writer_descriptor().map_err(|reason| {
                    refused(format!("invalid supervised status descriptor: {reason}"))
                })?;
                (
                    status.reader,
                    status.writer,
                    status_fd,
                    AdapterLaunchLifecycle::Run,
                    None,
                )
            }
            RequestedLaunchLifecycle::AwaitAttachment => {
                let mut status = lillux::supervised_launcher_attachment_status_pipe().map_err(
                    |reason| {
                        refused(format!(
                            "supervised launcher attachment boundary cannot be initialized: {reason}"
                        ))
                    },
                )?;
                let status_fd = status.writer_descriptor().map_err(|reason| {
                    refused(format!("invalid supervised status descriptor: {reason}"))
                })?;
                let native_terminal_writer =
                    if let Some(original) = original_occupancy_deadline {
                        status
                            .reader
                            .require_applied_launch_receipt(
                                ryeos_isolation_protocol::ISOLATION_APPLIED_LAUNCH_STATUS_SCHEMA,
                            )
                            .map_err(|reason| {
                                refused(format!("require original applied launch: {reason}"))
                            })?;
                        status
                            .reader
                            .require_mount_preparation_receipt()
                            .map_err(|reason| {
                                refused(format!("require original held mount: {reason}"))
                            })?;
                        Some(status.prepare_native_settlement_channel(original).map_err(
                            |reason| {
                                refused(format!(
                                    "prepare original native terminal channel: {reason}"
                                ))
                            },
                        )?)
                    } else {
                        None
                    };
                let release_reader = status.attachment_release_reader;
                let release_fd = inherited_fd(&release_reader)?;
                inherited_fds.push(release_reader);
                let release_keepalive_writer = status.attachment_release_keepalive_writer;
                let release_keepalive_fd = inherited_fd(&release_keepalive_writer)?;
                inherited_fds.push(release_keepalive_writer);
                (
                    status.reader,
                    status.writer,
                    status_fd,
                    AdapterLaunchLifecycle::AwaitAttachment {
                        release_fd,
                        release_keepalive_fd,
                    },
                    native_terminal_writer,
                )
            }
        };
        // Every adapter launch reads the adapter's not-executed document: a
        // target Lillux never executed is a spawn failure, never a run failure.
        supervised_status
            .accept_target_not_executed(
                ryeos_isolation_protocol::ISOLATION_TARGET_NOT_EXECUTED_STATUS_SCHEMA,
                ryeos_isolation_protocol::MAX_NOT_EXECUTED_DIAGNOSTIC_BYTES,
            )
            .map_err(|reason| refused(format!("accept not-executed status: {reason}")))?;
        inherited_fds.push(status_writer);
        let mut authorities = Vec::new();
        let mut mounts = Vec::new();
        let mut authority_handles = Vec::new();
        let target_authority = {
            let mut add_mount = |prefix: &str,
                                 index: usize,
                                 handle: lillux::InheritedDescriptorAuthority,
                                 destination: &Path,
                                 access: IsolationMountAccess,
                                 purpose: IsolationAuthorityPurpose,
                                 layer: u32|
             -> Result<IsolationAuthorityId, EngineError> {
                let id = IsolationAuthorityId::new(format!("{prefix}-{index}"))
                    .map_err(|error| refused(error.to_string()))?;
                let inherited_fd = inherited_fd(&handle)?;
                authorities.push(IsolationAuthority {
                    id: id.clone(),
                    inherited_fd,
                    purpose,
                });
                mounts.push(IsolationMount {
                    source: id.clone(),
                    destination: IsolationPath::new(destination.to_string_lossy().into_owned())
                        .map_err(|error| refused(error.to_string()))?,
                    access,
                    layer,
                });
                authority_handles.push(handle);
                Ok(id)
            };

            let mut system_readable_mounts = Vec::new();
            {
                for path in system_runtime_mount_roots(context.filesystem_authority_ceiling) {
                    let destination = PathBuf::from(path);
                    if destination.exists() {
                        let source =
                            canonicalize_launch_path("system runtime mount", &destination)?;
                        let source_handle = pin_mount_source("system runtime mount", &source)?;
                        system_readable_mounts.push(ReadableMount {
                            source,
                            destination,
                            source_handle,
                            layer: 20,
                        });
                    }
                }
            }

            // Network permission and filesystem permission are independent.
            // Only explicit sealed node-network inputs cross a captured view;
            // never restore the former ambient /etc directory mounts here.
            let network_runtime_files = if context.network_authority_ceiling
                == IsolationNetworkAuthorityCeiling::NodePolicy
                && self.inspection.network.mode == IsolationNetworkMode::Host
            {
                self.network_runtime_files.as_slice()
            } else {
                &[]
            };
            for file in network_runtime_files {
                let overlaps = |other: &Path| {
                    file.destination.starts_with(other) || other.starts_with(&file.destination)
                };
                if overlaps(&project_destination)
                    || overlaps(&command_path)
                    || overlaps(Path::new(VERIFIED_CODE_ISOLATION_ROOT))
                    || overlaps(Path::new(
                        ryeos_state::objects::EXECUTION_RUNTIME_REALIZATIONS_ROOT,
                    ))
                    || overlaps(Path::new("/proc"))
                    || overlaps(Path::new("/dev"))
                    || writable_mounts
                        .iter()
                        .any(|mount| overlaps(&mount.destination))
                    || readable_mounts
                        .iter()
                        .chain(system_readable_mounts.iter())
                        .any(|mount| overlaps(&mount.destination))
                {
                    return Err(refused(format!(
                        "network runtime input {} overlaps another launch authority",
                        file.destination.display()
                    )));
                }
            }

            for (index, mount) in writable_mounts.iter().enumerate() {
                add_mount(
                    "writable",
                    index,
                    mount.source_handle.clone(),
                    &mount.destination,
                    IsolationMountAccess::Writable,
                    IsolationAuthorityPurpose::WritableMount,
                    WRITABLE_MOUNT_LAYER,
                )?;
            }
            if project_workspace.is_none() {
                for (index, mount) in writable_runtime_view_mounts.iter().enumerate() {
                    add_mount(
                        "runtime-view",
                        index,
                        mount.source().clone(),
                        mount.destination(),
                        IsolationMountAccess::Writable,
                        IsolationAuthorityPurpose::WritableMount,
                        10,
                    )?;
                }
            }
            for (index, mount) in producer_prepared_mounts.iter().enumerate() {
                add_mount(
                    "producer-prepared",
                    index,
                    mount.source().clone(),
                    mount.destination(),
                    IsolationMountAccess::Writable,
                    IsolationAuthorityPurpose::WritableMount,
                    10,
                )?;
            }
            for (index, file) in prepared_immutable_files.iter().enumerate() {
                add_mount(
                    "producer-prepared-immutable",
                    index,
                    file.source().clone(),
                    file.destination(),
                    IsolationMountAccess::ReadOnly,
                    IsolationAuthorityPurpose::ReadOnlyMount,
                    20,
                )?;
            }
            for (index, mount) in readable_mounts
                .iter()
                .filter(|mount| mount.layer == 20 && !verified_code_mounts.contains(mount))
                .enumerate()
            {
                add_mount(
                    "readable",
                    index,
                    mount.source_handle.clone(),
                    &mount.destination,
                    IsolationMountAccess::ReadOnly,
                    IsolationAuthorityPurpose::ReadOnlyMount,
                    mount.layer,
                )?;
            }
            for (index, mount) in system_readable_mounts.iter().enumerate() {
                add_mount(
                    "system",
                    index,
                    mount.source_handle.clone(),
                    &mount.destination,
                    IsolationMountAccess::ReadOnly,
                    IsolationAuthorityPurpose::ReadOnlyMount,
                    20,
                )?;
            }
            for (index, file) in network_runtime_files.iter().enumerate() {
                add_mount(
                    "network-runtime",
                    index,
                    file.authority.clone(),
                    &file.destination,
                    IsolationMountAccess::ReadOnly,
                    IsolationAuthorityPurpose::ReadOnlyMount,
                    20,
                )?;
            }
            for (index, mount) in readable_mounts
                .iter()
                // Both realization inputs (30) and exact private-state
                // overlays (40) are admitted read-only mounts. Filtering to
                // layer 30 silently dropped baseline protection after it
                // passed authority checks. Verified code has its own owner
                // below and must not be emitted twice.
                .filter(|mount| mount.layer >= 30 && !verified_code_mounts.contains(mount))
                .enumerate()
            {
                add_mount(
                    "external-realization",
                    index,
                    mount.source_handle.clone(),
                    &mount.destination,
                    IsolationMountAccess::ReadOnly,
                    IsolationAuthorityPurpose::ReadOnlyMount,
                    mount.layer,
                )?;
            }
            let mut target_authority = None;
            if let Some(IsolationCommandAuthorityRef::RealizationMember(command)) =
                verified_command_authority
            {
                let matching_root = context.external_read_only_mounts.iter().find(|mount| {
                    matches!(
                        mount.scope(),
                        IsolationReadOnlyMountScope::ProjectRealization
                            | IsolationReadOnlyMountScope::ExecutionRuntimeRealization
                    ) && mount.destination() == command.realization_destination()
                });
                let matching_root = matching_root.ok_or_else(|| {
                    refused(
                        "realization-member command has no matching admitted tree mount"
                            .to_string(),
                    )
                })?;
                if matching_root
                    .source()
                    .directory_identity()
                    .map_err(|error| {
                        refused(format!("identify realization command root: {error}"))
                    })?
                    != command.realization_root()
                {
                    return Err(refused(
                        "realization-member command tree authority changed before launch"
                            .to_string(),
                    ));
                }
                validate_descriptor_bound_command(command.command())?;
                target_authority = Some(add_mount(
                    "realization-command",
                    0,
                    command.command().executable().clone(),
                    &command_path,
                    IsolationMountAccess::ReadOnly,
                    IsolationAuthorityPurpose::Executable,
                    40,
                )?);
            }
            for (index, mount) in verified_code_mounts.iter().enumerate() {
                let is_target = mount.destination == command_path;
                let id = add_mount(
                    "verified",
                    index,
                    mount.source_handle.clone(),
                    &mount.destination,
                    IsolationMountAccess::ReadOnly,
                    if is_target {
                        IsolationAuthorityPurpose::Executable
                    } else {
                        IsolationAuthorityPurpose::ReadOnlyMount
                    },
                    40,
                )?;
                if is_target {
                    target_authority = Some(id);
                }
            }
            match target_authority {
                Some(id) => id,
                None => {
                    let command_handle = pin_mount_source("target executable", &canonical_command)?;
                    add_mount(
                        "target",
                        0,
                        command_handle,
                        &command_path,
                        IsolationMountAccess::ReadOnly,
                        IsolationAuthorityPurpose::Executable,
                        50,
                    )?
                }
            }
        };

        let project_workspace_plan = if let Some(workspace) = project_workspace {
            let view = IsolationAuthorityId::new("workspace-view")
                .map_err(|error| refused(error.to_string()))?;
            let descriptor_identity = workspace
                .view
                .directory_identity()
                .map_err(|error| refused(format!("identify exact workspace view: {error}")))?;
            let identity_value = serde_json::to_value(descriptor_identity).map_err(|error| {
                refused(format!("encode workspace descriptor identity: {error}"))
            })?;
            let view_descriptor_identity = lillux::sha256_hex(
                lillux::canonical_json(&identity_value)
                    .map_err(|error| {
                        refused(format!(
                            "canonicalize workspace descriptor identity: {error}"
                        ))
                    })?
                    .as_bytes(),
            );
            authorities.push(IsolationAuthority {
                id: view.clone(),
                inherited_fd: inherited_fd(&workspace.view)?,
                purpose: IsolationAuthorityPurpose::WorkspaceView,
            });
            authority_handles.push(workspace.view);
            let mut writable_descendant_mounts =
                Vec::with_capacity(writable_runtime_view_mounts.len());
            for (index, runtime_view) in writable_runtime_view_mounts.iter().enumerate() {
                let source = IsolationAuthorityId::new(format!("workspace-descendant-{index}"))
                    .map_err(|error| refused(error.to_string()))?;
                authorities.push(IsolationAuthority {
                    id: source.clone(),
                    inherited_fd: inherited_fd(runtime_view.source())?,
                    purpose: IsolationAuthorityPurpose::WorkspaceViewDescendant,
                });
                authority_handles.push(runtime_view.source().clone());
                writable_descendant_mounts.push(IsolationWorkspaceDescendantMount {
                    source,
                    relative_path: runtime_view
                        .workspace_relative_path()
                        .expect("runtime-workspace views were validated above")
                        .to_owned(),
                    destination: IsolationPath::new(
                        runtime_view.destination().to_string_lossy().into_owned(),
                    )
                    .map_err(|error| refused(error.to_string()))?,
                });
            }
            let declared_placeholders = overlay_placeholders_beneath_view(
                context.external_read_only_mounts,
                &project_destination,
            )?;
            Some(IsolationProjectWorkspace {
                workspace_id: workspace.workspace_id,
                view,
                view_descriptor_identity,
                destination: IsolationPath::new(project_destination.to_string_lossy().into_owned())
                    .map_err(|error| refused(error.to_string()))?,
                writable_descendant_mounts,
                declared_placeholders,
            })
        } else {
            None
        };

        let mut target_channel_plan = Vec::with_capacity(context.target_channels.len());
        for (index, channel) in context.target_channels.iter().enumerate() {
            let source = IsolationAuthorityId::new(format!("target-channel-{index}"))
                .map_err(|error| refused(error.to_string()))?;
            let inherited_fd = channel
                .inherited_descriptor()
                .map_err(|error| refused(format!("inspect target-channel descriptor: {error}")))?;
            authorities.push(IsolationAuthority {
                id: source.clone(),
                inherited_fd,
                purpose: IsolationAuthorityPurpose::TargetDuplexChannel,
            });
            channel.retain_for_child(&mut authority_handles);
            target_channel_plan.push(IsolationTargetChannel {
                source,
                target_fd: channel.target_fd(),
                env_name: channel.env_name().to_owned(),
            });
        }

        let mut sealed_payload_plan = Vec::with_capacity(context.target_sealed_payloads.len());
        for (index, payload) in context.target_sealed_payloads.iter().enumerate() {
            let source = IsolationAuthorityId::new(format!("target-sealed-payload-{index}"))
                .map_err(|error| refused(error.to_string()))?;
            let inherited_fd = payload.inherited_descriptor().map_err(|error| {
                refused(format!("inspect target sealed-payload descriptor: {error}"))
            })?;
            authorities.push(IsolationAuthority {
                id: source.clone(),
                inherited_fd,
                purpose: IsolationAuthorityPurpose::TargetSealedPayload,
            });
            payload.retain_for_child(&mut authority_handles);
            sealed_payload_plan.push(IsolationTargetSealedPayload {
                source,
                target_fd: payload.target_fd(),
                env_name: payload.env_name().to_owned(),
            });
        }

        let mut character_device_plan = Vec::new();
        if let Some(devices) = selected_devices {
            character_device_plan.reserve(devices.authorities().len());
            for (index, device) in devices.authorities().iter().enumerate() {
                let identity = device.identity();
                let source = IsolationAuthorityId::new(format!("character-device-{index}"))
                    .map_err(|error| refused(error.to_string()))?;
                authorities.push(IsolationAuthority {
                    id: source.clone(),
                    inherited_fd: device.inherited_descriptor().map_err(|error| {
                        refused(format!("inspect character-device descriptor: {error}"))
                    })?,
                    purpose: IsolationAuthorityPurpose::CharacterDevice,
                });
                device.retain_for_child(&mut authority_handles);
                character_device_plan.push(ryeos_isolation_protocol::IsolationCharacterDevice {
                    source,
                    role: identity.role.clone(),
                    destination: IsolationPath::new(
                        identity.destination.to_string_lossy().into_owned(),
                    )
                    .map_err(|error| refused(error.to_string()))?,
                    access: match identity.access {
                        lillux::CharacterDeviceAccess::ReadOnly => {
                            ryeos_isolation_protocol::IsolationCharacterDeviceAccess::ReadOnly
                        }
                        lillux::CharacterDeviceAccess::ReadWrite => {
                            ryeos_isolation_protocol::IsolationCharacterDeviceAccess::ReadWrite
                        }
                    },
                    major: identity.major,
                    minor: identity.minor,
                });
            }
            character_device_plan.sort_by(|left, right| left.role.cmp(&right.role));
        }

        let mut environment = envs
            .into_iter()
            .filter(|(name, _)| name != "TMPDIR")
            .collect::<BTreeMap<_, _>>();
        environment.insert("TMPDIR".to_string(), "/tmp".to_string());
        for channel in &target_channel_plan {
            if environment
                .insert(channel.env_name.clone(), channel.target_fd.to_string())
                .is_some()
            {
                return Err(refused(format!(
                    "caller cannot provide protected target-channel environment variable {}",
                    channel.env_name
                )));
            }
        }
        for payload in &sealed_payload_plan {
            if environment
                .insert(payload.env_name.clone(), payload.target_fd.to_string())
                .is_some()
            {
                return Err(refused(format!(
                    "caller cannot provide protected target sealed-payload environment variable {}",
                    payload.env_name
                )));
            }
        }
        let argv0 = command_argv0.unwrap_or_else(|| command_path.to_string_lossy().into_owned());
        let target_limits = limits
            .filter(|limits| {
                limits.max_open_files.is_some()
                    || limits.max_address_space_bytes.is_some()
                    || limits.max_cpu_seconds.is_some()
                    || limits.max_processes.is_some()
                    || limits.deny_process_creation
            })
            .map(|limits| ryeos_isolation_protocol::IsolationTargetLimits {
                max_open_files: target_open_files(
                    self.inspection.limits.open_files,
                    limits.max_open_files,
                ),
                max_address_space_bytes: limits.max_address_space_bytes,
                max_cpu_seconds: limits.max_cpu_seconds,
                max_processes: limits.max_processes,
                deny_process_creation: limits.deny_process_creation,
            });
        relocate_sources_off_target_slots(
            &mut authorities,
            &mut authority_handles,
            &target_channel_plan,
            &sealed_payload_plan,
        )?;
        let plan = IsolationPlan {
            target_limits,
            target: IsolationTarget {
                executable: target_authority,
                argv0,
                arguments: args,
                cwd: IsolationPath::new(cwd_destination.to_string_lossy().into_owned())
                    .map_err(|error| refused(error.to_string()))?,
            },
            mounts,
            fixed_parent_views,
            project_workspace: project_workspace_plan,
            target_channels: target_channel_plan,
            target_sealed_payloads: sealed_payload_plan,
            environment: IsolationEnvironment {
                values: environment,
            },
            network: match context.network_authority_ceiling {
                IsolationNetworkAuthorityCeiling::Isolated => IsolationNetwork::Isolated,
                IsolationNetworkAuthorityCeiling::NodePolicy => {
                    match self.inspection.network.mode {
                        IsolationNetworkMode::Host => IsolationNetwork::Host,
                        IsolationNetworkMode::Isolated => IsolationNetwork::Isolated,
                    }
                }
            },
            loopback_ingress: loopback_ingress.cloned(),
            devices: IsolationDeviceSurface::Minimal,
            character_devices: character_device_plan,
            private_tmp: true,
            // Intersect the node's broader ceiling with this exact launch's
            // retained lifetime authority. Ordinary preparers/Tools retain
            // read-only task-only proc even on a nested-capable node.
            proc_filesystem: match (
                self.inspection.filesystem.proc_filesystem,
                containment.is_cgroup(),
            ) {
                (ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespaceNested, false) => {
                    ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespace
                }
                (selected, _) => selected,
            },
            pid_namespace: IsolationPidNamespace::Isolated,
            // Only a concrete retained containment replaces the strict group
            // contract. Node capability/configuration alone cannot do so.
            shared_process_group: containment == RetainedContainment::Group,
            // A child sandbox needs whole-execution containment AND a nested
            // proc ceiling; only the cgroup scope was designed for that. The
            // PID-namespace init gets ordinary task-only proc.
            nested_sandbox: containment.is_cgroup() && self.inspection.nested_sandbox(),
        };
        let required_capabilities = plan
            .validate(&authorities)
            .map_err(|error| refused(format!("invalid compiled isolation plan: {error}")))?;
        require_compiled_launch_capabilities(
            required_capabilities,
            backend,
            original_occupancy.is_some(),
        )?;
        let plan_digest = redacted_plan_digest(&plan)?;
        let expected_applied_launch = expected_applied_launch_commitments(&plan)?;
        let expected_mount_preparation =
            expected_mount_preparation_commitments(&plan, &authorities)?;
        let artifact_fds = backend
            .artifact_handles
            .iter()
            .map(|(role, handle)| inherited_fd(handle).map(|fd| (*role, fd)))
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let (transfer_receiver, transfer_child) = if loopback_ingress.is_some() {
            let (receiver, child) = lillux::inherited_descriptor_transfer_pair()
                .map_err(|error| refused(format!("create isolated loopback transfer: {error}")))?;
            (Some(receiver), Some(child))
        } else {
            (None, None)
        };
        let original_occupancy_handles = original_occupancy.map(|window| window.into_authorities());
        let original_namespace_occupancy = original_occupancy_handles
            .as_ref()
            .map(|(window, clock)| {
                Ok::<_, EngineError>(
                    ryeos_isolation_protocol::OriginalNamespaceOccupancyDescriptorRoles {
                        window_fd: inherited_fd(window)?,
                        clock_namespace_fd: inherited_fd(clock)?,
                    },
                )
            })
            .transpose()?;
        let launch_request = AdapterLaunchRequest {
            protocol: IsolationAdapterProtocolVersion::Current,
            plan,
            authorities,
            artifacts: artifact_fds,
            adapter_fd: inherited_fd(&backend.adapter_handle)?,
            status_fd,
            loopback_transfer_fd: transfer_child
                .as_ref()
                .map(|child| child.inherited_descriptor())
                .transpose()
                .map_err(|error| refused(format!("inspect loopback transfer endpoint: {error}")))?,
            original_namespace_occupancy,
            native_terminal_fd: native_terminal_writer
                .as_ref()
                .map(inherited_fd)
                .transpose()?,
            lifecycle: adapter_lifecycle,
        };
        launch_request
            .validate()
            .map_err(|error| refused(format!("invalid isolation launch request: {error}")))?;
        // Only now have descriptor/member preparation, target mount selection,
        // exact commitments and the complete request validation succeeded.
        let original_command_binding = if let Some(original_deadline) = original_occupancy_deadline
        {
            let target_role = launch_request
                .authorities
                .iter()
                .find(|authority| authority.id == launch_request.plan.target.executable)
                .ok_or_else(|| refused("original compiled target authority missing".into()))?;
            if target_role.purpose != IsolationAuthorityPurpose::Executable {
                return Err(refused(
                    "original compiled target is not executable authority".into(),
                ));
            }
            let prepared_target = authority_handles
                .iter()
                .find(|handle| handle.inherited_descriptor().ok() == Some(target_role.inherited_fd))
                .ok_or_else(|| {
                    refused("original compiled target descriptor owner missing".into())
                })?;
            let command =
                retain_original_prepared_command(verified_command_authority, prepared_target)?;
            let realization_tree =
                retain_original_prepared_tree(&command, context.external_read_only_mounts)?;
            let backend_capture = self.verified_backend_capture.as_ref().ok_or_else(|| {
                refused("original compiled command lacks captured backend".into())
            })?;
            let binding = CompiledOriginalCommandBinding {
                command,
                realization_tree,
                target: expected_applied_launch.clone(),
                mounts: expected_mount_preparation.clone(),
                backend: Arc::clone(backend_capture),
                original_deadline,
            };
            binding.require_same_compilation(
                &expected_applied_launch,
                &expected_mount_preparation,
                backend_capture,
            )?;
            Some(binding)
        } else {
            None
        };
        let request_bytes = serde_json::to_vec(&launch_request)
            .map_err(|error| refused(format!("serialize isolation request: {error}")))?;
        if request_bytes.len() > ryeos_isolation_protocol::MAX_REQUEST_BYTES {
            return Err(refused(format!(
                "isolation launch request exceeds {} bytes",
                ryeos_isolation_protocol::MAX_REQUEST_BYTES
            )));
        }
        let request_handle = lillux::sealed_memfd(c"ryeos-isolation-request", &request_bytes)
            .map_err(|error| refused(format!("seal isolation request: {error}")))?;
        let request_fd = inherited_fd(&request_handle)?.to_string();
        if let Some(child) = transfer_child.as_ref() {
            child.retain_for_child(&mut inherited_fds);
        }
        if let Some((window, clock)) = original_occupancy_handles {
            inherited_fds.push(window);
            inherited_fds.push(clock);
        }
        inherited_fds.extend(authority_handles);
        inherited_fds.extend(backend.artifact_handles.values().cloned());
        // The exact signed adapter is both the initial executable and the
        // typed source for its sandbox-side sealed-argv bridge. The adapter
        // verifies the identity, duplicates it into its private descriptor
        // range, and closes this original at the launcher exec boundary.
        inherited_fds.push(backend.adapter_handle.clone());
        inherited_fds.push(request_handle);
        if let Some(writer) = native_terminal_writer {
            let original = original_occupancy_deadline
                .ok_or_else(|| refused("native terminal writer lost original handoff".into()))?;
            // ALL actual inherited handles, including the newly sealed request.
            // Adapter checks its actual stdio independently before role closure.
            let companions = inherited_fds.iter().collect::<Vec<_>>();
            writer
                .require_distinct_nonblocking_pipe_writer(&companions, original)
                .map_err(|reason| {
                    refused(format!("validate original terminal writer: {reason}"))
                })?;
            inherited_fds.push(writer);
        }

        // The adapter's own limit covers its sandbox setup, which holds
        // descriptors in proportion to what it inherits and places every
        // target slot before the target's limit applies. The target inherits
        // it, so it also covers the target's own limit (`target_limits` in the
        // plan), or is the policy ceiling when the target sets none. Sources
        // relocated above the highest slot may sit at or above this limit:
        // they are already open when it is installed, and only new
        // descriptors (dup3 onto a slot included) are bounded by it.
        let highest_target_slot = launch_request
            .plan
            .target_channels
            .iter()
            .map(|channel| channel.target_fd)
            .chain(
                launch_request
                    .plan
                    .target_sealed_payloads
                    .iter()
                    .map(|payload| payload.target_fd),
            )
            .max();
        let target_open_files = launch_request
            .plan
            .target_limits
            .as_ref()
            .and_then(|limits| limits.max_open_files);
        let effective_open_files = adapter_setup_open_files(
            inherited_fds.len(),
            highest_target_slot,
            target_open_files,
            self.inspection.limits.open_files,
        )?;
        let effective_stdout_bytes = limits
            .as_ref()
            .and_then(|limits| limits.max_stdout_bytes)
            .map_or(self.inspection.limits.stdout_bytes, |requested| {
                requested.min(self.inspection.limits.stdout_bytes)
            });
        let effective_stderr_bytes = limits
            .as_ref()
            .and_then(|limits| limits.max_stderr_bytes)
            .map_or(self.inspection.limits.stderr_bytes, |requested| {
                requested.min(self.inspection.limits.stderr_bytes)
            });
        let limits = Some(lillux::SubprocessLimits {
            max_open_files: effective_open_files,
            max_stdout_bytes: Some(effective_stdout_bytes),
            max_stderr_bytes: Some(effective_stderr_bytes),
            max_address_space_bytes: limits
                .as_ref()
                .and_then(|limits| limits.max_address_space_bytes),
            max_cpu_seconds: limits.as_ref().and_then(|limits| limits.max_cpu_seconds),
            max_processes: limits.as_ref().and_then(|limits| limits.max_processes),
            // The sealed target carrier has already passed capability admission.
            // Trusted adapter setup still needs to fork the final target.
            deny_process_creation: false,
        });

        Ok(CompiledIsolationLaunch {
            request: lillux::SubprocessRequest {
                cmd: backend.adapter_handle.path().to_string_lossy().into_owned(),
                argv0: None,
                args: vec!["launch".to_string(), request_fd],
                cwd: Some(canonical_cwd.to_string_lossy().into_owned()),
                // The adapter receives only the sealed plan. It constructs the
                // target environment inside the selected isolation backend.
                envs: Vec::new(),
                stdin_data,
                timeout,
                limits,
                inherited_fds,
                inherited_fd_mappings: Vec::new(),
                supervised_status: Some(supervised_status),
            },
            provenance: self.launch_provenance(Some(plan_digest)),
            expected_applied_launch: Some(expected_applied_launch),
            expected_mount_preparation: Some(expected_mount_preparation),
            loopback_transfer: transfer_receiver.map(|receiver| CompiledLoopbackTransfer {
                receiver,
                request: launch_request,
            }),
            original_command_binding,
        })
    }

    fn launch_provenance(&self, plan_digest: Option<String>) -> IsolationLaunchProvenance {
        IsolationLaunchProvenance {
            process_scope_capabilities: self.inspection.process_scope_capabilities.clone(),
            policy_digest: self.inspection.digest.clone(),
            mode: self.inspection.mode,
            backend: self.inspection.backend.selection.clone(),
            backend_status: self.inspection.backend.status,
            bundle_manifest_digest: self.inspection.backend.bundle_manifest_digest.clone(),
            signer_fingerprint: self.inspection.backend.signer_fingerprint.clone(),
            adapter_digest: self.inspection.backend.adapter_digest.clone(),
            adapter_protocol: (self.state == IsolationRuntimeState::Enforced)
                .then(|| IsolationAdapterProtocolVersion::Current.into()),
            payloads: self.inspection.backend.artifacts.clone(),
            effective_capabilities: self.inspection.backend.effective_capabilities.clone(),
            network_runtime_files: network_inputs::digests(&self.network_runtime_files),
            plan_digest,
            command_delivery: None,
            execution_posture: self
                .host_direct
                .as_deref()
                .cloned()
                .map(IsolationExecutionPosture::HostDirect),
        }
    }

    fn resolve(resolution: IsolationRuntimeResolution) -> Result<Self, EngineError> {
        let IsolationRuntimeResolution {
            policy,
            source,
            digest,
            app_root,
            app_root_authority,
            app_root_destination,
            daemon_socket,
            backend,
            process_scope_provider,
            process_scope_authority_digest,
            job_memory_budget,
            scope_admission,
        } = resolution;
        if policy.version != ISOLATION_POLICY_VERSION {
            return Err(refused(format!(
                "unsupported node isolation policy version {} (expected {})",
                policy.version, ISOLATION_POLICY_VERSION
            )));
        }
        Self::validate_policy(&policy)?;

        let state = match policy.mode {
            IsolationMode::Disabled => IsolationRuntimeState::Disabled,
            IsolationMode::Enforce => IsolationRuntimeState::Enforced,
        };
        if state == IsolationRuntimeState::Enforced {
            validate_enforced_limits(&policy.limits)?;
            if app_root.is_none() {
                return Err(refused(
                    "enforced isolation runtime requires an app root".to_string(),
                ));
            }
            let selection = policy.backend.as_ref().ok_or_else(|| {
                refused("enforced isolation requires an explicit backend selection".to_string())
            })?;
            let resolved = backend.as_ref().ok_or_else(|| {
                refused(format!(
                    "enforced isolation requires signed bundle `{}` implementation `{}`",
                    selection.bundle, selection.implementation
                ))
            })?;
            resolved.validate()?;
            if &resolved.selection != selection {
                return Err(refused(
                    "resolved isolation backend does not match node policy selection".to_string(),
                ));
            }
        }
        // Production snapshots retain the signed generic adapter selection and
        // exact artifacts only when enforcement is enabled. No adapter may add
        // an engine-side OS implementation or an ambient-path fallback.
        // Disabled snapshots still retain the verified artifact store for
        // other execution-integrity duties, but never probe or materialize the
        // configured backend.
        let verified_artifacts = match app_root_authority.as_deref() {
            Some(app_root) => Some(Arc::new(VerifiedArtifactStore::create(
                app_root,
                &policy.limits,
            )?)),
            None => None,
        };
        let captured_backend = (state == IsolationRuntimeState::Enforced)
            .then(|| backend.expect("enforced backend was validated"));
        let runtime_workspaces = if let Some(app_root) = app_root_authority.as_deref() {
            let workspaces = open_or_create_relative_directory(
                app_root,
                &[crate::AI_DIR, "state", "cache", "executions"],
                0o700,
                "runtime workspace root",
            )?;
            workspaces.set_mode(0o700).map_err(|error| {
                refused(format!(
                    "runtime workspace root cannot be protected: {error}"
                ))
            })?;
            Some(Arc::new(workspaces))
        } else {
            None
        };
        let backend_not_inspected = captured_backend
            .as_ref()
            .is_some_and(|backend| backend.inspection == BackendInspection::NotInspected);
        let bundle_manifest_digest = captured_backend
            .as_ref()
            .map(|backend| backend.bundle_manifest_digest.clone());
        let signer_fingerprint = captured_backend
            .as_ref()
            .map(|backend| backend.signer_fingerprint.clone());
        let adapter_digest = captured_backend
            .as_ref()
            .map(|backend| backend.adapter_digest.clone());
        let adapter_build = captured_backend
            .as_ref()
            .map(|backend| backend.adapter_build.clone());
        let declared_capabilities = captured_backend
            .as_ref()
            .map(|backend| backend.declaration.capabilities.clone())
            .unwrap_or_default();
        let effective_capabilities = captured_backend
            .as_ref()
            .map(|backend| backend.effective_capabilities.clone())
            .unwrap_or_default();
        if policy.nested_sandbox()
            && !backend_not_inspected
            && !effective_capabilities.contains(&IsolationCapability::ProcessNestedSandbox)
        {
            return Err(refused(
                "selected node backend has not qualified nested-sandbox capability".to_owned(),
            ));
        }
        let inspected_artifacts = captured_backend
            .as_ref()
            .map(|backend| backend.inspected_artifacts.clone())
            .unwrap_or_default();
        let network_runtime_files = if state == IsolationRuntimeState::Enforced {
            network_inputs::capture(&policy.network, app_root.as_deref())?
        } else {
            Vec::new()
        };
        let not_probed = |reason: &str| lillux::ScopeLimitsQualification::Refused {
            reason: reason.to_owned(),
        };
        let (process_scope_provider, process_scope_capabilities, process_scope_resource_limits) =
            match (&policy.process_scopes, scope_admission) {
                (_, ProcessScopeAdmission::DefinitionValidation) => (
                    None,
                    BTreeSet::new(),
                    not_probed("not probed: this runtime validates definitions only"),
                ),
                (
                    IsolationProcessScopePolicy::Unconfigured {},
                    ProcessScopeAdmission::Execution,
                ) => (
                    None,
                    BTreeSet::new(),
                    not_probed("not probed: node policy configures no process scopes"),
                ),
                (
                    IsolationProcessScopePolicy::Required { control_timeout_ms },
                    ProcessScopeAdmission::Execution,
                ) => match process_scope_provider {
                    Some(provider) => {
                        let timeout = lillux::time::Duration::from_millis(*control_timeout_ms);
                        // The provider probes only the guarantees the signed
                        // floor asks of it; a freeze the floor does not name
                        // is neither exercised nor reported.
                        let wanted = policy.required_process_scope_capabilities();
                        let qualification = provider.qualify(timeout, &wanted).map_err(refused)?;
                        (
                            Some(provider),
                            qualification.capabilities,
                            qualification.resource_limits,
                        )
                    }
                    None => (
                        None,
                        BTreeSet::new(),
                        not_probed("not probed: no process-scope provider was delegated"),
                    ),
                },
            };
        let job_memory_ceiling = JobMemoryCeiling::judge(
            process_scope_provider.as_deref(),
            &process_scope_resource_limits,
            job_memory_budget,
        );
        let process_scope_readiness = ProcessScopeReadiness::classify(
            policy.process_scopes.clone(),
            policy.required_process_scope_capabilities(),
            policy.trusted_process_group_sessions,
            process_scope_authority_digest,
            process_scope_capabilities.clone(),
            // Qualified only for an enforced execution runtime; a definition
            // validator or disabled runtime launches nothing to contain.
            if state == IsolationRuntimeState::Enforced
                && matches!(scope_admission, ProcessScopeAdmission::Execution)
            {
                PidNamespaceContainmentQualification::probe()
                    .graded_by(&policy.requires_capabilities)
            } else {
                PidNamespaceContainmentQualification::not_probed(
                    "not probed: this runtime is not an enforced execution runtime",
                )
            },
        );
        Ok(Self {
            inspection: IsolationInspection {
                source,
                version: policy.version,
                host_class: policy.host_class,
                mode: policy.mode,
                digest,
                process_scopes: policy.process_scopes,
                requires_capabilities: policy.requires_capabilities,
                enclosure_inits: policy.enclosure_inits,
                host_lifetime_bound: policy.host_lifetime_bound,
                host_direct: policy.host_direct,
                on_program_change: policy.on_program_change,
                process_scope_capabilities,
                process_scope_resource_limits,
                job_memory_ceiling,
                process_scope_readiness,
                backend: IsolationBackendInspection {
                    selection: policy.backend,
                    status: if state != IsolationRuntimeState::Enforced {
                        IsolationBackendStatus::Disabled
                    } else if backend_not_inspected {
                        IsolationBackendStatus::NotInspected
                    } else {
                        IsolationBackendStatus::Available
                    },
                    bundle_manifest_digest,
                    signer_fingerprint,
                    adapter_digest,
                    adapter_build,
                    declared_capabilities,
                    effective_capabilities,
                    artifacts: inspected_artifacts,
                },
                filesystem: policy.filesystem,
                network: policy.network,
                environment: policy.environment,
                limits: policy.limits,
            },
            state,
            app_root,
            app_root_authority,
            runtime_workspaces,
            app_root_destination,
            daemon_socket,
            verified_artifacts,
            backend_capture: captured_backend,
            verified_backend_capture: None,
            network_runtime_files,
            process_scope_provider,
            _generation_lifeline: None,
            registered_generation_identity: None,
            generation_node_trust: None,
            generation_bundle_roots: None,
            generation_registered_bundle_roots: None,
            host_direct: None,
            program_record: Arc::default(),
        })
    }

    fn prepare_verified_code(
        &self,
        verified: &IsolationVerifiedCode,
        namespace: CodeNamespace<'_>,
        require_executable: bool,
    ) -> Result<PreparedVerifiedCode, EngineError> {
        if !verified.source_path.is_absolute() {
            return Err(refused(format!(
                "verified code path must be absolute: {}",
                verified.source_path.display()
            )));
        }
        if verified.content_hash.len() != 64
            || !verified
                .content_hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(refused(format!(
                "verified code has invalid SHA-256 digest `{}`",
                verified.content_hash
            )));
        }
        let artifacts = self
            .verified_artifacts
            .as_deref()
            .expect("enforced isolation runtime has a verified artifact store");
        let canonical_source = canonicalize_context_mount("code source", &verified.source_path)?;
        let (content, metadata) = artifacts.read_source("verified code", &verified.source_path)?;
        if require_executable
            && !metadata.is_executable().map_err(|error| {
                refused(format!("verified-code mode cannot be inspected: {error}"))
            })?
        {
            return Err(refused(format!(
                "verified code {} is not executable",
                verified.source_path.display()
            )));
        }
        let actual_hash = lillux::cas::sha256_hex(&content);
        if actual_hash != verified.content_hash {
            return Err(refused(format!(
                "verified code {} changed after verification (expected {}, got {})",
                verified.source_path.display(),
                verified.content_hash,
                actual_hash
            )));
        }
        let observed_source = canonicalize_context_mount("code source", &verified.source_path)?;
        if observed_source != canonical_source {
            return Err(refused(format!(
                "verified code {} changed filesystem identity while its bytes were captured",
                verified.source_path.display()
            )));
        }
        if let Some(artifact) =
            artifacts.existing(&verified.content_hash, &verified.content_hash)?
        {
            return self.finish_prepared_code(
                &verified.source_path,
                canonical_source,
                artifact,
                namespace,
            );
        }
        self.prepare_code_bytes(
            &verified.source_path,
            Some(&canonical_source),
            &verified.content_hash,
            &content,
            namespace,
        )
    }

    /// Validate one non-command verified-code member through an admitted
    /// read-only tree when its execution coordinate exists only in the future
    /// mount namespace. The exact member is copied into the ordinary sealed
    /// verified-artifact store and overlaid at the same logical destination;
    /// the complete tree mount remains the sibling/import authority.
    ///
    /// A matching admitted mount is mandatory authority. Its failure may not
    /// fall back to a same-path host file, and overlapping matching roots are
    /// ambiguous rather than an implicit precedence rule.
    fn prepare_verified_code_from_admitted_mount(
        &self,
        verified: &IsolationVerifiedCode,
        mounts: &[IsolationReadOnlyMountAuthority],
    ) -> Result<Option<PreparedVerifiedCode>, EngineError> {
        if !verified.source_path.is_absolute()
            || verified
                .source_path
                .components()
                .enumerate()
                .any(|(index, component)| {
                    !matches!(
                        (index, component),
                        (0, std::path::Component::RootDir) | (_, std::path::Component::Normal(_))
                    )
                })
        {
            return Err(refused(format!(
                "mounted verified code path must be absolute and normalized: {}",
                verified.source_path.display()
            )));
        }
        if verified.content_hash.len() != 64
            || !verified
                .content_hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(refused(format!(
                "verified code has invalid SHA-256 digest `{}`",
                verified.content_hash
            )));
        }

        // Classify namespace ownership before deciding whether the ordinary
        // host-path verifier is applicable. An unsupported mount scope or the
        // tree root itself still owns the coordinate and must fail closed;
        // neither is equivalent to there being no admitted mount.
        let covering = mounts
            .iter()
            .filter(|mount| {
                verified.source_path == mount.destination()
                    || verified.source_path.starts_with(mount.destination())
            })
            .collect::<Vec<_>>();
        let mount = match covering.as_slice() {
            [] => return Ok(None),
            [mount] => *mount,
            _ => {
                return Err(refused(format!(
                    "verified code {} matches multiple admitted read-only mounts",
                    verified.source_path.display()
                )));
            }
        };
        validate_namespace_destination("verified-code admitted mount", mount.destination())?;
        if matches!(
            mount.scope(),
            IsolationReadOnlyMountScope::StateOverlay
                | IsolationReadOnlyMountScope::RuntimeConfiguration
                | IsolationReadOnlyMountScope::RuntimeEndpoint
                | IsolationReadOnlyMountScope::OriginalProductManifest(_)
        ) {
            return Err(refused(format!(
                "verified code {} is covered by an ineligible configuration mount",
                verified.source_path.display()
            )));
        }
        if verified.source_path == mount.destination() {
            return Err(refused(format!(
                "verified code {} names an admitted tree root instead of one regular member",
                verified.source_path.display()
            )));
        }
        let relative = verified
            .source_path
            .strip_prefix(mount.destination())
            .map_err(|_| refused("verified code escaped its admitted mount".to_string()))?;
        if relative.as_os_str().is_empty()
            || relative
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            return Err(refused(format!(
                "verified code {} has an unsafe admitted-mount-relative path",
                verified.source_path.display()
            )));
        }
        let member = mount
            .source()
            .open_regular_descendant(relative)
            .map_err(|error| {
                refused(format!(
                    "open verified code through admitted mount {}: {error}",
                    mount.destination().display()
                ))
            })?
            .ok_or_else(|| {
                refused(format!(
                    "verified code {} is absent from its admitted read-only mount",
                    verified.source_path.display()
                ))
            })?;
        let artifacts = self
            .verified_artifacts
            .as_deref()
            .expect("enforced isolation runtime has a verified artifact store");
        let (content, _) = member
            .read_regular_file_stable_bounded(self.inspection.limits.verified_artifact_file_bytes)
            .map_err(|error| {
                refused(format!(
                    "read verified code through admitted mount {}: {error}",
                    verified.source_path.display()
                ))
            })?;
        let actual_hash = lillux::cas::sha256_hex(&content);
        if actual_hash != verified.content_hash {
            return Err(refused(format!(
                "verified code {} failed its admitted-mount content check (expected {}, got {actual_hash})",
                verified.source_path.display(),
                verified.content_hash
            )));
        }
        let artifact =
            artifacts.materialize(&verified.content_hash, &verified.content_hash, &content)?;
        Ok(Some(PreparedVerifiedCode {
            original: verified.source_path.clone(),
            // This is the exact authored namespace coordinate retained in the
            // verified-code handoff. The source descriptor above, not this
            // future pathname, supplied and authenticated the bytes.
            canonical_source: verified.source_path.clone(),
            mirror: None,
            artifact: ReadableMount {
                source: artifact.path,
                destination: verified.source_path.clone(),
                source_handle: artifact.handle,
                layer: 40,
            },
        }))
    }

    fn prepare_descriptor_bound_command(
        &self,
        command: &IsolationDescriptorBoundCommand,
        namespace: CodeNamespace<'_>,
    ) -> Result<PreparedVerifiedCode, EngineError> {
        validate_descriptor_bound_command(command)?;
        let identity = command.identity();
        self.finish_prepared_code(
            &identity.source_path,
            identity.source_path.clone(),
            MaterializedArtifact {
                path: identity.source_path.clone(),
                handle: command.executable().clone(),
            },
            namespace,
        )
    }

    /// Copy the exact admitted bytes from an already-open descriptor into a
    /// sealed executable memfd for disabled isolation. `source_path` is
    /// provenance only: reopening it here would let a pathname replacement
    /// substitute a different inode after executor materialization.
    fn seal_descriptor_bound_command_for_disabled(
        &self,
        command: &IsolationDescriptorBoundCommand,
    ) -> Result<
        (
            PathBuf,
            lillux::InheritedDescriptorAuthority,
            IsolationCommandDelivery,
        ),
        EngineError,
    > {
        validate_descriptor_bound_command(command)?;
        let identity = command.identity();
        if let Some(host_origin) = command.host_origin()
            && host_origin.file_name() == identity.source_path.file_name()
            && let Some(handle) =
                self.retain_verified_host_inode_for_disabled(host_origin, identity)?
        {
            return Ok((
                identity.source_path.clone(),
                handle,
                IsolationCommandDelivery::VerifiedHostInode,
            ));
        }

        #[cfg(not(unix))]
        {
            let _ = identity;
            return Err(refused(
                "descriptor-bound commands require Unix descriptor identity".to_string(),
            ));
        }

        #[cfg(unix)]
        {
            let max_bytes = self.inspection.limits.verified_artifact_file_bytes;
            let expected_size = command.file_identity().size;
            if expected_size > max_bytes {
                return Err(refused(format!(
                    "descriptor-bound command {} is {expected_size} bytes, exceeding configured per-file limit {max_bytes}",
                    identity.source_path.display()
                )));
            }
            let before_identity = descriptor_file_identity(command.executable())?;
            if before_identity != command.file_identity() {
                return Err(refused(format!(
                    "descriptor-bound command {} changed before its bytes were captured",
                    identity.source_path.display()
                )));
            }

            let (content, _) = command.executable().read_regular_file_stable_bounded(max_bytes)
            .map_err(|error| {
                refused(format!(
                    "descriptor-bound command {} cannot be read exactly from its retained descriptor: {error}",
                    identity.source_path.display()
                ))
            })?;

            let actual_hash = lillux::cas::sha256_hex(&content);
            let after_identity = descriptor_file_identity(command.executable())?;
            if after_identity != before_identity || after_identity != command.file_identity() {
                return Err(refused(format!(
                    "descriptor-bound command {} changed while its bytes were captured",
                    identity.source_path.display()
                )));
            }
            if actual_hash != identity.content_hash {
                return Err(refused(format!(
                    "descriptor-bound command {} failed its admitted content check (expected {}, got {})",
                    identity.source_path.display(),
                    identity.content_hash,
                    actual_hash
                )));
            }

            let handle =
                lillux::sealed_executable_memfd(c"ryeos-descriptor-bound-command", &content)
                    .map_err(|error| {
                        refused(format!(
                            "seal descriptor-bound command {}: {error}",
                            identity.source_path.display()
                        ))
                    })?;
            Ok((
                identity.source_path.clone(),
                handle,
                IsolationCommandDelivery::SealedCopy,
            ))
        }
    }

    /// Revalidate verified code and deliver it to a disabled-isolation launch.
    /// Disabled isolation deliberately provides no filesystem confinement, so
    /// a regular cache inode is not an immutable boundary against another
    /// same-UID workload; memfd seals make copied bytes immutable even after
    /// the descriptor is inherited by that workload. An admitted
    /// command on a system runtime surface that the daemon's effective
    /// identity provably cannot change runs from its own inode, re-digested
    /// through the retained descriptor, so its executable self lookup names
    /// the real file (multi-call binaries dispatch on that name). Everything
    /// else is copied into a kernel-sealed anonymous file. Neither carrier
    /// reopens a path after the digest.
    fn seal_verified_code_for_disabled(
        &self,
        verified: &IsolationVerifiedCode,
        executable: bool,
    ) -> Result<
        (
            PathBuf,
            lillux::InheritedDescriptorAuthority,
            IsolationCommandDelivery,
        ),
        EngineError,
    > {
        if !verified.source_path.is_absolute() {
            return Err(refused(format!(
                "verified code path must be absolute: {}",
                verified.source_path.display()
            )));
        }
        if verified.content_hash.len() != 64
            || !verified
                .content_hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(refused(format!(
                "verified code has invalid SHA-256 digest `{}`",
                verified.content_hash
            )));
        }
        let canonical_source = canonicalize_context_mount("verified code", &verified.source_path)?;
        if executable
            && let Some(handle) =
                self.retain_verified_host_inode_for_disabled(&canonical_source, verified)?
        {
            return Ok((
                canonical_source,
                handle,
                IsolationCommandDelivery::VerifiedHostInode,
            ));
        }
        let (content, metadata) = read_regular_file_bytes_limited(
            "verified code",
            &canonical_source,
            self.inspection.limits.verified_artifact_file_bytes,
        )?;
        if executable
            && !metadata.is_executable().map_err(|error| {
                refused(format!("verified-code mode cannot be inspected: {error}"))
            })?
        {
            return Err(refused(format!(
                "verified code {} is not executable",
                canonical_source.display()
            )));
        }
        let actual_hash = lillux::cas::sha256_hex(&content);
        if actual_hash != verified.content_hash {
            return Err(refused(format!(
                "verified code {} changed after verification (expected {}, got {})",
                canonical_source.display(),
                verified.content_hash,
                actual_hash
            )));
        }
        let observed_source = canonicalize_context_mount("verified code", &verified.source_path)?;
        if observed_source != canonical_source {
            return Err(refused(format!(
                "verified code {} changed filesystem identity while its bytes were captured",
                verified.source_path.display()
            )));
        }
        let handle = if executable {
            lillux::sealed_executable_memfd(c"ryeos-verified-command", &content)
        } else {
            lillux::sealed_memfd(c"ryeos-verified-code", &content)
        }
        .map_err(|error| refused(format!("seal verified code content: {error}")))?;
        Ok((
            canonical_source,
            handle,
            IsolationCommandDelivery::SealedCopy,
        ))
    }

    /// Retain the original inode of an admitted host command when the
    /// daemon's effective identity provably cannot change its bytes, which a
    /// workload launched with the same credentials therefore cannot either.
    /// `None` means that proof does not hold and the caller seals a copy; it
    /// is the delivery rule, not a fallback, and the launch records which
    /// carrier ran. A file that passes the proof but no longer carries the
    /// admitted digest refuses, exactly as a sealed capture would.
    fn retain_verified_host_inode_for_disabled(
        &self,
        canonical_source: &Path,
        verified: &IsolationVerifiedCode,
    ) -> Result<Option<lillux::InheritedDescriptorAuthority>, EngineError> {
        if !is_on_system_runtime_surface(canonical_source) {
            return Ok(None);
        }
        let pinned =
            lillux::open_pinned_regular_file_no_follow(canonical_source).map_err(|error| {
                refused(format!(
                    "open verified host command {}: {error:#}",
                    canonical_source.display()
                ))
            })?;
        let descriptor = pinned.try_clone_descriptor().map_err(|error| {
            refused(format!(
                "duplicate verified host command {}: {error:#}",
                canonical_source.display()
            ))
        })?;
        if let Err(error) = lillux::require_unwritable_by_effective_user(&descriptor) {
            tracing::debug!(
                command = %canonical_source.display(),
                reason = %format!("{error:#}"),
                "verified host command is not provably unwritable; sealing a copy"
            );
            return Ok(None);
        }
        drop(descriptor);
        pinned.require_executable().map_err(|error| {
            refused(format!(
                "verified code {} is not executable: {error:#}",
                canonical_source.display()
            ))
        })?;
        let observation = pinned.observation().map_err(|error| {
            refused(format!(
                "observe verified host command {}: {error:#}",
                canonical_source.display()
            ))
        })?;
        let max_bytes = self.inspection.limits.verified_artifact_file_bytes;
        if observation.size() > max_bytes {
            return Err(refused(format!(
                "verified host command {} is {} bytes, exceeding configured per-file limit {max_bytes}",
                canonical_source.display(),
                observation.size(),
            )));
        }
        let actual_hash = pinned.digest_stable_exact(&observation).map_err(|error| {
            refused(format!(
                "digest verified host command {}: {error:#}",
                canonical_source.display()
            ))
        })?;
        if actual_hash != verified.content_hash {
            return Err(refused(format!(
                "verified code {} changed after verification (expected {}, got {})",
                canonical_source.display(),
                verified.content_hash,
                actual_hash
            )));
        }
        let handle = pinned.inherited_descriptor_authority().map_err(|error| {
            refused(format!(
                "retain verified host command {}: {error:#}",
                canonical_source.display()
            ))
        })?;
        Ok(Some(handle))
    }

    fn prepare_current_command(
        &self,
        command: &Path,
        namespace: CodeNamespace<'_>,
    ) -> Result<PreparedVerifiedCode, EngineError> {
        let artifacts = self
            .verified_artifacts
            .as_deref()
            .expect("enforced isolation runtime has a verified artifact store");
        let (content, metadata) = artifacts.read_source("command", command)?;
        if !metadata
            .is_executable()
            .map_err(|error| refused(format!("command mode cannot be inspected: {error}")))?
        {
            return Err(refused(format!(
                "command {} is not executable",
                command.display()
            )));
        }
        let content_hash = lillux::cas::sha256_hex(&content);
        self.check_program_record(command, &content_hash)?;
        self.prepare_code_bytes(command, Some(command), &content_hash, &content, namespace)
    }

    fn prepare_code_bytes(
        &self,
        original: &Path,
        expected_canonical_source: Option<&Path>,
        content_hash: &str,
        content: &[u8],
        namespace: CodeNamespace<'_>,
    ) -> Result<PreparedVerifiedCode, EngineError> {
        let canonical_source = canonicalize_context_mount("code source", original)?;
        if expected_canonical_source.is_some_and(|expected| expected != canonical_source) {
            return Err(refused(format!(
                "code source {} changed filesystem identity before materialization",
                original.display()
            )));
        }
        let artifact_root = self
            .verified_artifacts
            .as_deref()
            .expect("enforced isolation runtime has a verified artifact store");
        let artifact = artifact_root.materialize(content_hash, content_hash, content)?;
        self.finish_prepared_code(original, canonical_source, artifact, namespace)
    }

    fn finish_prepared_code(
        &self,
        original: &Path,
        canonical_source: PathBuf,
        artifact: MaterializedArtifact,
        namespace: CodeNamespace<'_>,
    ) -> Result<PreparedVerifiedCode, EngineError> {
        let (mirror, destination) = code_namespace_layout(
            original,
            &canonical_source,
            namespace.project_destination,
            namespace.canonical_project,
            namespace.bundle_roots,
            namespace.project_mirror,
        )?;
        let artifact = ReadableMount {
            source_handle: artifact.handle,
            source: artifact.path,
            destination,
            layer: 40,
        };
        Ok(PreparedVerifiedCode {
            original: original.to_path_buf(),
            canonical_source,
            mirror,
            artifact,
        })
    }
}

impl IsolationRuntime {
    /// Construct the explicit policy-free disabled boundary used while
    /// authoring an engine generation or by an in-memory fixture. A running
    /// node must replace this value with its compiled node-policy generation
    /// before admitting execution; this is not a missing-policy fallback.
    pub fn disabled_for_authoring() -> Self {
        Self::resolve(IsolationRuntimeResolution {
            policy: IsolationPolicy::disabled_for_authoring(),
            source: None,
            digest: None,
            app_root: None,
            app_root_authority: None,
            app_root_destination: None,
            daemon_socket: None,
            backend: None,
            process_scope_provider: None,
            process_scope_authority_digest: None,
            job_memory_budget: None,
            scope_admission: ProcessScopeAdmission::DefinitionValidation,
        })
        .expect("compiled disabled isolation fixture policy is valid")
    }

    /// A policy-free runtime compiled from an explicit, unenforced test
    /// policy, for composed tests that need a lane field such as
    /// `host_direct` without an app root or backend.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test_policy(policy: IsolationPolicy) -> Result<Self, EngineError> {
        Self::resolve(IsolationRuntimeResolution {
            policy,
            source: None,
            digest: None,
            app_root: None,
            app_root_authority: None,
            app_root_destination: None,
            daemon_socket: None,
            backend: None,
            process_scope_provider: None,
            process_scope_authority_digest: None,
            job_memory_budget: None,
            scope_admission: ProcessScopeAdmission::DefinitionValidation,
        })
    }

    /// Construct the explicit disabled execution boundary with exact app-root
    /// and runtime-workspace descriptor authority. Downstream composed tests
    /// use this instead of the authoring-only runtime when they exercise the
    /// real workspace lifecycle owner.
    #[cfg(any(test, feature = "test-support"))]
    pub fn disabled_for_test_execution(app_root: &Path) -> Result<Self, EngineError> {
        let app_root_authority = lillux::PinnedDirectory::open_or_create(app_root)
            .map_err(|error| refused(format!("open test app-root authority: {error}")))?;
        Self::resolve(IsolationRuntimeResolution {
            policy: IsolationPolicy::disabled_for_authoring(),
            source: None,
            digest: None,
            app_root: Some(app_root.to_path_buf()),
            app_root_authority: Some(Arc::new(app_root_authority)),
            app_root_destination: None,
            daemon_socket: None,
            backend: None,
            process_scope_provider: None,
            process_scope_authority_digest: None,
            job_memory_budget: None,
            scope_admission: ProcessScopeAdmission::Execution,
        })
    }
}

fn descriptor_file_identity(
    file: &lillux::InheritedDescriptorAuthority,
) -> Result<IsolationDescriptorFileIdentity, EngineError> {
    let identity = file
        .file_identity()
        .map_err(|error| refused(format!("descriptor identity cannot be observed: {error}")))?;
    Ok(IsolationDescriptorFileIdentity {
        device: identity.device(),
        inode: identity.inode(),
        size: identity.size(),
        modified_seconds: identity.modified_seconds(),
        modified_nanoseconds: identity.modified_nanoseconds(),
        changed_seconds: identity.changed_seconds(),
        changed_nanoseconds: identity.changed_nanoseconds(),
        mode: identity.mode(),
        file_type: identity.file_type(),
    })
}

// The compiler admits the plan before forming AdapterLaunchRequest. Original
// reporter admission must therefore happen here as well as request.validate.
fn require_compiled_launch_capabilities(
    mut required: BTreeSet<IsolationCapability>,
    backend: &ResolvedIsolationBackend,
    original_occupancy: bool,
) -> Result<(), EngineError> {
    if original_occupancy {
        required.insert(IsolationCapability::ProcessOriginalNamespaceTerminalReporting);
    }
    let inspected = backend.inspected_capabilities()?;
    if !required.is_subset(inspected) {
        let missing = required
            .difference(inspected)
            .map(|capability| format!("{capability:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(refused(format!(
            "selected isolation adapter is missing required capabilities: {missing}"
        )));
    }
    Ok(())
}

fn validate_descriptor_bound_command(
    command: &IsolationDescriptorBoundCommand,
) -> Result<(), EngineError> {
    let identity = command.identity();
    if !identity.source_path.is_absolute()
        || identity
            .source_path
            .components()
            .enumerate()
            .any(|(index, component)| {
                !matches!(
                    (index, component),
                    (0, std::path::Component::RootDir) | (_, std::path::Component::Normal(_))
                )
            })
    {
        return Err(refused(format!(
            "descriptor-bound command path must be absolute and normalized: {}",
            identity.source_path.display()
        )));
    }
    if identity.content_hash.len() != 64
        || !identity
            .content_hash
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(refused(format!(
            "descriptor-bound command has invalid SHA-256 digest `{}`",
            identity.content_hash
        )));
    }
    #[cfg(not(unix))]
    {
        let _ = command;
        return Err(refused(
            "descriptor-bound commands require Unix descriptor identity".to_string(),
        ));
    }
    #[cfg(unix)]
    {
        command
            .executable()
            .require_owned_executable()
            .map_err(|error| {
                refused(format!(
                    "descriptor-bound command is not protected: {error}"
                ))
            })?;
        let observed = descriptor_file_identity(command.executable())?;
        if observed != command.file_identity() {
            return Err(refused(format!(
                "descriptor-bound command {} changed after materialization verification",
                identity.source_path.display()
            )));
        }
        Ok(())
    }
}

/// The floor is canonical data: well-formed names, each named once across
/// the whole floor. An `any_of` set lists at least two names in sorted
/// order, and the entries are sorted by their first name. An entry's
/// accepted grades and provider ids are sorted, unique tokens; which grade
/// texts exist is the entry's own refusal. A set never names
/// a per-scope capability, whose requirement decides how scopes are
/// configured and so must be unconditional. A weaker residency basis, which
/// a stronger basis does not meet, is named only in a set beside
/// `accounting`. A per-scope name needs a
/// configured scope provider, and a configured provider's scopes cannot run
/// without termination and recovery, so the floor must name both whenever
/// scopes are required. Trusted enclosure inits are sorted, unique
/// executable file names.
fn validate_capability_floor(policy: &IsolationPolicy) -> Result<(), EngineError> {
    use lillux::process_control::CapabilityRequirement;
    let entries = &policy.requires_capabilities;
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        let names = entry.names();
        if names.is_empty() {
            return Err(refused(format!(
                "isolation requires_capabilities entry {} names nothing",
                entry.label()
            )));
        }
        let is_set = match entry {
            CapabilityRequirement::Name(_) => false,
            CapabilityRequirement::Spec(spec) => !spec.any_of.is_empty(),
        };
        if is_set && names.len() < 2 {
            return Err(refused(format!(
                "isolation requires_capabilities entry {} must list at least two names",
                entry.label()
            )));
        }
        if is_set
            && let Some(reason) =
                lillux::process_control::ascending_refusal(names.iter().map(String::as_str))
        {
            return Err(refused(format!(
                "isolation requires_capabilities entry {} must list its names sorted and \
                 unique: {reason}",
                entry.label()
            )));
        }
        if let Some(reason) = lillux::process_control::floor_entry_refusal(entry) {
            return Err(refused(format!("isolation requires_capabilities {reason}")));
        }
        for name in names {
            if !well_formed_floor_token(name) {
                return Err(refused(format!(
                    "isolation requires_capabilities names an invalid capability {name:?}"
                )));
            }
            if !seen.insert(name.as_str()) {
                return Err(refused(format!(
                    "isolation requires_capabilities names {name} more than once"
                )));
            }
        }
        for (field, tokens) in [
            ("accept", entry.accepted_grades()),
            ("providers", entry.providers()),
        ] {
            if let Some(invalid) = tokens.iter().find(|token| !well_formed_floor_token(token)) {
                return Err(refused(format!(
                    "isolation requires_capabilities entry {} lists an invalid {field} value \
                     {invalid:?}",
                    entry.label()
                )));
            }
            if let Some(reason) =
                lillux::process_control::ascending_refusal(tokens.iter().map(String::as_str))
            {
                return Err(refused(format!(
                    "isolation requires_capabilities entry {} must list {field} sorted and \
                     unique: {reason}",
                    entry.label()
                )));
            }
        }
        // Which grade texts exist, and that an entry names one thing, is
        // the entry's own rule; the shape checks above keep its message
        // for well-formed tokens only.
        if let Some(reason) = entry.spec_refusal() {
            return Err(refused(format!("isolation requires_capabilities {reason}")));
        }
    }
    if let Some(reason) = lillux::process_control::ascending_refusal(
        entries.iter().map(|entry| entry.names()[0].as_str()),
    ) {
        return Err(refused(format!(
            "isolation requires_capabilities must be sorted and unique by each entry's first \
             name: {reason}"
        )));
    }
    let inits = &policy.enclosure_inits;
    if let Some(reason) = inits.iter().find_map(|init| init.refusal()) {
        return Err(refused(format!("isolation enclosure_inits: {reason}")));
    }
    // A name holds no space, so these keys order as (name, sha256) does.
    let keys: Vec<String> = inits
        .iter()
        .map(|init| format!("{} {}", init.name, init.sha256))
        .collect();
    if let Some(reason) =
        lillux::process_control::ascending_refusal(keys.iter().map(String::as_str))
    {
        return Err(refused(format!(
            "isolation enclosure_inits must be sorted and unique: {reason}"
        )));
    }
    if let Some(reason) = policy
        .host_lifetime_bound
        .as_ref()
        .and_then(|bound| bound.refusal())
    {
        return Err(refused(format!("isolation {reason}")));
    }
    let scoped = policy.required_process_scope_capabilities();
    match &policy.process_scopes {
        IsolationProcessScopePolicy::Unconfigured {} if !scoped.is_empty() => {
            Err(refused(format!(
                "isolation requires per-scope capabilities {} but process scopes are unconfigured",
                scoped
                    .iter()
                    .map(|capability| capability.capability_name())
                    .collect::<Vec<_>>()
                    .join(", ")
            )))
        }
        IsolationProcessScopePolicy::Required { .. } => {
            for capability in [
                lillux::ProcessScopeCapability::Termination,
                lillux::ProcessScopeCapability::Recovery,
            ] {
                if !scoped.contains(&capability) {
                    return Err(refused(format!(
                        "required process scopes need {} in isolation requires_capabilities",
                        capability.capability_name()
                    )));
                }
            }
            Ok(())
        }
        IsolationProcessScopePolicy::Unconfigured {} => Ok(()),
    }
}

/// Capability names, proof grades and provider ids share one token shape:
/// short, lowercase, and made of the characters the node report writes.
fn well_formed_floor_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'_' | b'-' | b':' | b'.')
        })
}

fn validate_policy_semantics(policy: &IsolationPolicy) -> Result<(), EngineError> {
    network_inputs::validate(&policy.network)?;
    validate_capability_floor(policy)?;
    policy
        .filesystem
        .live_project
        .limits()
        .validate()
        .map_err(|error| refused(error.to_string()))?;
    if policy.mode == IsolationMode::Enforce && policy.backend.is_none() {
        return Err(refused(
            "enforced isolation requires an explicit backend selection".to_string(),
        ));
    }
    if let Some(backend) = &policy.backend {
        backend
            .validate()
            .map_err(|error| refused(error.to_string()))?;
    }
    for configured in &policy.filesystem.readable {
        let is_placeholder = matches!(
            configured.as_str(),
            "{project}"
                | "{cwd}"
                | "{node_public_identity}"
                | "{daemon_socket}"
                | "{bundle_roots}"
                | "{verified_code}"
        );
        if !is_placeholder {
            validate_namespace_destination("readable policy path", Path::new(configured))?;
        }
    }
    for configured in &policy.filesystem.writable {
        if !matches!(
            configured.as_str(),
            "{project}" | "{cwd}" | "{checkpoint_dir}"
        ) {
            validate_namespace_destination("writable policy path", Path::new(configured))?;
        }
    }
    for allowed in &policy.environment.allow {
        let wildcard_count = allowed.bytes().filter(|byte| *byte == b'*').count();
        let valid = !allowed.is_empty()
            && (wildcard_count == 0
                || allowed == "*"
                || (wildcard_count == 1 && allowed.ends_with('*')));
        if !valid {
            return Err(refused(format!(
                "isolation environment allow pattern `{allowed}` must be exact, `*`, or a prefix ending in one `*`"
            )));
        }
    }
    validate_artifact_limits(&policy.limits)?;
    Ok(())
}

fn validate_artifact_limits(policy: &IsolationLimitsPolicy) -> Result<(), EngineError> {
    if policy.stdout_bytes == 0 {
        return Err(refused(
            "isolation stdout byte limit must be greater than zero".to_string(),
        ));
    }
    if policy.stderr_bytes == 0 {
        return Err(refused(
            "isolation stderr byte limit must be greater than zero".to_string(),
        ));
    }
    if policy.verified_artifact_file_bytes == 0 {
        return Err(refused(
            "isolation verified-artifact per-file byte limit must be greater than zero".to_string(),
        ));
    }
    if policy.verified_artifact_total_bytes < policy.verified_artifact_file_bytes {
        return Err(refused(format!(
            "isolation verified-artifact total-byte limit {} is below per-file limit {}",
            policy.verified_artifact_total_bytes, policy.verified_artifact_file_bytes
        )));
    }
    if policy.verified_artifact_files == 0 {
        return Err(refused(
            "isolation verified-artifact file limit must be greater than zero".to_string(),
        ));
    }
    Ok(())
}

fn validate_enforced_limits(policy: &IsolationLimitsPolicy) -> Result<(), EngineError> {
    let limits = lillux::SubprocessLimits {
        max_open_files: policy.open_files,
        max_stdout_bytes: Some(policy.stdout_bytes),
        max_stderr_bytes: Some(policy.stderr_bytes),
        ..lillux::SubprocessLimits::default()
    };
    lillux::validate_subprocess_limits(Some(&limits)).map_err(|reason| {
        refused(format!(
            "isolation subprocess limits are not enforceable: {reason}"
        ))
    })
}

fn environment_name_allowed(policy: &IsolationEnvironmentPolicy, name: &str) -> bool {
    policy.allow.iter().any(|allowed| {
        allowed == "*"
            || allowed == name
            || allowed
                .strip_suffix('*')
                .is_some_and(|prefix| name.starts_with(prefix))
    })
}

type VerifiedCodeHandoffMap = BTreeMap<String, BTreeMap<String, String>>;

fn insert_verified_code_handoff_entry(
    entries: &mut VerifiedCodeHandoffMap,
    execution_path: &Path,
    logical_path: &Path,
    content_hash: &str,
) -> Result<(), EngineError> {
    let execution_path = execution_path.to_str().ok_or_else(|| {
        refused(format!(
            "verified code execution path is not valid UTF-8: {}",
            execution_path.display()
        ))
    })?;
    let logical_path = logical_path.to_str().ok_or_else(|| {
        refused(format!(
            "verified code logical path is not valid UTF-8: {}",
            logical_path.display()
        ))
    })?;
    let mut entry = BTreeMap::new();
    entry.insert("content_hash".to_string(), content_hash.to_string());
    entry.insert("logical_path".to_string(), logical_path.to_string());
    if entries.insert(execution_path.to_string(), entry).is_some() {
        return Err(refused(format!(
            "duplicate verified code execution path in runtime handoff: {execution_path}"
        )));
    }
    Ok(())
}

fn push_verified_code_handoff(
    envs: &mut Vec<(String, String)>,
    entries: VerifiedCodeHandoffMap,
) -> Result<(), EngineError> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut handoff = BTreeMap::new();
    handoff.insert(
        "entries",
        serde_json::to_value(entries)
            .map_err(|error| refused(format!("encode verified-code entries: {error}")))?,
    );
    handoff.insert("version", serde_json::json!(1));
    envs.push((
        VERIFIED_CODE_MAP_ENV.to_string(),
        serde_json::to_string(&handoff)
            .map_err(|error| refused(format!("encode verified-code handoff: {error}")))?,
    ));
    Ok(())
}

fn rewrite_descriptor_bound_code_references(
    args: &mut [String],
    envs: &mut [(String, String)],
    verbatim_env_names: &[String],
    source: &Path,
    destination: &Path,
) -> Result<(), EngineError> {
    let source = source.to_str().ok_or_else(|| {
        refused(format!(
            "descriptor-bound code path is not valid UTF-8: {}",
            source.display()
        ))
    })?;
    let destination = destination.to_str().ok_or_else(|| {
        refused(format!(
            "descriptor-bound execution path is not valid UTF-8: {}",
            destination.display()
        ))
    })?;
    for (site, value) in rewrite_sites(args, envs, verbatim_env_names) {
        if let Some(rewritten) = replace_delimited_path(value, source, destination) {
            *value = rewritten;
        }
        if value.contains(source) {
            return Err(refused(format!(
                "descriptor-bound code reference in {site} cannot be rewritten safely"
            )));
        }
    }
    Ok(())
}

/// One rewritable argument or environment value, labelled by position or name
/// only. Refusals never echo the value itself.
enum RewriteSite<'a> {
    Argument(usize),
    Environment(&'a str),
}

impl std::fmt::Display for RewriteSite<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Argument(index) => write!(formatter, "argument {index}"),
            Self::Environment(name) => write!(formatter, "environment variable {name}"),
        }
    }
}

/// Arguments plus environment values that are subject to code-path rewriting.
/// Verbatim names are delivered exactly as admitted and are never inspected.
fn rewrite_sites<'a>(
    args: &'a mut [String],
    envs: &'a mut [(String, String)],
    verbatim_env_names: &'a [String],
) -> impl Iterator<Item = (RewriteSite<'a>, &'a mut String)> {
    args.iter_mut()
        .enumerate()
        .map(|(index, value)| (RewriteSite::Argument(index), value))
        .chain(
            envs.iter_mut()
                .filter(move |(name, _)| !verbatim_env_names.contains(name))
                .map(|(name, value)| (RewriteSite::Environment(name.as_str()), value)),
        )
}

fn rewrite_verified_code_references(
    args: &mut [String],
    envs: &mut [(String, String)],
    verbatim_env_names: &[String],
    source: &Path,
    canonical_source: &Path,
    destination: &Path,
) -> Result<(), EngineError> {
    let source = source.to_str().ok_or_else(|| {
        refused(format!(
            "verified code path is not valid UTF-8: {}",
            source.display()
        ))
    })?;
    let destination = destination.to_str().ok_or_else(|| {
        refused(format!(
            "verified code namespace path is not valid UTF-8: {}",
            destination.display()
        ))
    })?;
    let namespace_identity_is_preserved = source == destination
        && canonical_source
            .to_str()
            .is_some_and(|canonical| canonical == destination);
    for (site, value) in rewrite_sites(args, envs, verbatim_env_names) {
        if let Some(rewritten) = replace_delimited_path(value, source, destination) {
            *value = rewritten;
        } else {
            let exact_path = Path::new(value);
            if exact_path.is_absolute()
                && lillux::canonicalize_existing_path(exact_path)
                    .ok()
                    .is_some_and(|path| path == canonical_source)
            {
                *value = destination.to_string();
            } else if let Some((prefix, path)) = value.split_once('=') {
                let path = Path::new(path);
                if path.is_absolute()
                    && lillux::canonicalize_existing_path(path)
                        .ok()
                        .is_some_and(|path| path == canonical_source)
                {
                    *value = format!("{prefix}={destination}");
                }
            }
        }

        // Descriptor-backed source trees already occupy their admitted
        // namespace destination. In that one exact case, a safely delimited
        // reference is an authority-preserving no-op rather than a failed
        // rewrite. Remove only the recognized complete-path tokens from a
        // diagnostic copy; any embedded/alias reference still crosses the
        // ordinary refusal checks below.
        if namespace_identity_is_preserved
            && replace_delimited_path(value, source, "").is_some_and(|without_exact_tokens| {
                !without_exact_tokens.contains(source)
                    && !contains_canonical_path_reference(&without_exact_tokens, canonical_source)
            })
        {
            continue;
        }

        if value.contains(source)
            || canonical_source
                .to_str()
                .is_some_and(|canonical| value.contains(canonical))
            || contains_canonical_path_reference(value, canonical_source)
        {
            return Err(refused(format!(
                "verified code reference in {site} cannot be rewritten safely"
            )));
        }
    }
    Ok(())
}

/// Detect absolute path spellings (including symlink aliases) embedded in a
/// structured value. Any alias that still resolves to verified code after the
/// supported rewrite forms is refused rather than allowed to reopen live bytes.
fn contains_canonical_path_reference(value: &str, canonical_source: &Path) -> bool {
    fn terminates_path(character: char) -> bool {
        character.is_whitespace()
            || matches!(
                character,
                '=' | ':'
                    | ';'
                    | ','
                    | '"'
                    | '\''
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '('
                    | ')'
                    | '?'
                    | '&'
                    | '|'
            )
    }

    value
        .char_indices()
        .filter(|(_, character)| *character == '/')
        .any(|(start, _)| {
            let suffix = &value[start..];
            suffix
                .char_indices()
                .skip(1)
                .filter_map(|(index, character)| terminates_path(character).then_some(index))
                .chain(std::iter::once(suffix.len()))
                .any(|end| {
                    let candidate = Path::new(&suffix[..end]);
                    lillux::canonicalize_existing_path(candidate)
                        .ok()
                        .is_some_and(|path| path == canonical_source)
                })
        })
}

/// Replace a verified file path only when it occupies a complete token inside
/// an argument or structured environment value. A raw substring replacement
/// would also rewrite unrelated paths such as `entry.py.backup`.
fn replace_delimited_path(value: &str, source: &str, destination: &str) -> Option<String> {
    if source.is_empty() {
        return None;
    }

    fn boundary(character: Option<char>) -> bool {
        character.is_none_or(|character| {
            character.is_whitespace()
                || matches!(
                    character,
                    '=' | ':' | ';' | ',' | '"' | '\'' | '[' | ']' | '{' | '}' | '(' | ')'
                )
        })
    }

    let mut cursor = 0;
    let mut rewritten = String::with_capacity(value.len());
    let mut changed = false;
    while let Some(relative_start) = value[cursor..].find(source) {
        let start = cursor + relative_start;
        let end = start + source.len();
        if boundary(value[..start].chars().next_back()) && boundary(value[end..].chars().next()) {
            rewritten.push_str(&value[cursor..start]);
            rewritten.push_str(destination);
            cursor = end;
            changed = true;
        } else {
            let first_len = value[start..]
                .chars()
                .next()
                .expect("a non-empty source match has one character")
                .len_utf8();
            rewritten.push_str(&value[cursor..start + first_len]);
            cursor = start + first_len;
        }
    }
    rewritten.push_str(&value[cursor..]);
    changed.then_some(rewritten)
}

/// Where a command lies under the node's interpreter rule. Capture, plan
/// validation and the node doctor all judge through [`command_origin`] on the
/// same canonical paths, so they cannot disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandOrigin {
    /// A file inside the live project.
    LiveProject,
    /// A project-local symlink (a virtual environment's interpreter link)
    /// that resolves onto the system runtime surface.
    ProjectLinkToSystemSurface,
    /// Named on, and resolving onto, the system runtime surface.
    SystemSurface,
    /// Outside every surface the node runs a command from.
    NotAdmitted,
}

/// Judge `command` with `project_root` as the live project, using the same
/// canonicalisation as [`IsolationRuntime::capture_verified_command`].
/// Returns the canonical command beside its origin. A path that cannot be
/// canonicalised is an error, not a judgement.
pub fn classify_command_origin(
    command: &Path,
    project_root: Option<&Path>,
) -> Result<(PathBuf, CommandOrigin), EngineError> {
    let canonical_project = project_root
        .map(|root| canonicalize_context_mount("project", root))
        .transpose()?;
    let canonical_command = canonicalize_context_mount("command", command)?;
    let origin = command_origin(command, canonical_project.as_deref(), &canonical_command);
    Ok((canonical_command, origin))
}

fn command_origin(
    command: &Path,
    canonical_project: Option<&Path>,
    canonical_command: &Path,
) -> CommandOrigin {
    match canonical_project {
        Some(project) if command.starts_with(project) => {
            if canonical_command.starts_with(project) {
                CommandOrigin::LiveProject
            } else if is_on_system_runtime_surface(canonical_command) {
                CommandOrigin::ProjectLinkToSystemSurface
            } else {
                CommandOrigin::NotAdmitted
            }
        }
        _ if is_lexically_on_system_runtime_surface(command)
            && is_on_system_runtime_surface(canonical_command) =>
        {
            CommandOrigin::SystemSurface
        }
        _ => CommandOrigin::NotAdmitted,
    }
}

fn interpreter_not_admitted(command: &Path, canonical_command: &Path) -> EngineError {
    EngineError::InterpreterNotAdmitted {
        command: command.to_path_buf(),
        canonical: canonical_command.to_path_buf(),
        rule: crate::error::InterpreterRule::OutsideRuntimeSurfaces,
    }
}

const NODE_POLICY_SYSTEM_RUNTIME_ROOTS: [&str; 4] = ["/usr", "/bin", "/lib", "/lib64"];

/// The host directories every enclosure under node policy binds read-only so
/// that dynamically linked programs can run. A captured ceiling binds none of
/// them. The spawn path and the admission check both read this one function.
pub fn system_runtime_mount_roots(
    ceiling: IsolationFilesystemAuthorityCeiling,
) -> &'static [&'static str] {
    match ceiling {
        IsolationFilesystemAuthorityCeiling::NodePolicy => &NODE_POLICY_SYSTEM_RUNTIME_ROOTS,
        IsolationFilesystemAuthorityCeiling::CapturedExecution
        | IsolationFilesystemAuthorityCeiling::CapturedInputs => &[],
    }
}

fn is_on_system_runtime_surface(path: &Path) -> bool {
    system_runtime_mount_roots(IsolationFilesystemAuthorityCeiling::NodePolicy)
        .iter()
        .filter_map(|root| lillux::canonicalize_existing_path(Path::new(root)).ok())
        .any(|root| path.starts_with(root))
}

fn is_lexically_on_system_runtime_surface(path: &Path) -> bool {
    ["/usr", "/bin", "/sbin", "/lib", "/lib64"]
        .iter()
        .any(|root| path.starts_with(root))
}

fn admitted_verified_command_matches(
    admitted_source: &Path,
    prepared_original: &Path,
    prepared_canonical: &Path,
    lexical_command: &Path,
    canonical_command: &Path,
) -> bool {
    prepared_original == admitted_source
        && (lexical_command == prepared_original || canonical_command == prepared_canonical)
}

fn code_namespace_layout(
    original: &Path,
    canonical_source: &Path,
    project_destination: &Path,
    canonical_project: &Path,
    bundle_roots: &[PathBuf],
    project_mirror: bool,
) -> Result<(Option<ReadableMount>, PathBuf), EngineError> {
    let mut candidates = Vec::new();
    if project_mirror {
        candidates.push((
            canonical_project.to_path_buf(),
            project_destination.to_path_buf(),
        ));
    }
    for bundle_root in bundle_roots {
        candidates.push((
            canonicalize_context_mount("bundle root", bundle_root)?,
            bundle_root.clone(),
        ));
    }
    let selected = candidates
        .into_iter()
        .filter(|(canonical, _)| canonical_source.starts_with(canonical))
        .max_by_key(|(canonical, _)| canonical.components().count());

    let Some((authority_source, authority_destination)) = selected else {
        let file_name = canonical_source.file_name().ok_or_else(|| {
            refused(format!(
                "code source {} has no file name",
                canonical_source.display()
            ))
        })?;
        let authority_id = lillux::cas::sha256_hex(canonical_source.as_os_str().as_encoded_bytes());
        let namespace_root = PathBuf::from(VERIFIED_CODE_ISOLATION_ROOT).join(authority_id);
        return Ok((None, namespace_root.join(file_name)));
    };
    let relative = original
        .strip_prefix(&authority_destination)
        .ok()
        .or_else(|| canonical_source.strip_prefix(&authority_source).ok())
        .ok_or_else(|| {
            refused(format!(
                "code source {} is not beneath namespace authority {}",
                original.display(),
                authority_destination.display()
            ))
        })?;
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(refused(format!(
            "code source {} has an unsafe namespace-relative path",
            original.display()
        )));
    }
    let authority_id = lillux::cas::sha256_hex(authority_source.as_os_str().as_encoded_bytes());
    let namespace_root = PathBuf::from(VERIFIED_CODE_ISOLATION_ROOT).join(authority_id);
    Ok((
        Some(ReadableMount {
            source_handle: pin_mount_source("code authority", &authority_source)?,
            source: authority_source,
            destination: namespace_root.clone(),
            layer: 40,
        }),
        namespace_root.join(relative),
    ))
}

fn read_descriptor_relative_regular_file_limited(
    root: &lillux::PinnedDirectory,
    relative: &Path,
    max_bytes: u64,
) -> Result<(Vec<u8>, lillux::OpenRegularFileObservation), EngineError> {
    let components = relative
        .components()
        .map(|component| match component {
            std::path::Component::Normal(name) => Ok(name.to_os_string()),
            _ => Err(refused(format!(
                "captured command has unsafe descriptor-relative path: {}",
                relative.display()
            ))),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (file_name, parents) = components.split_last().ok_or_else(|| {
        refused("captured command path is empty relative to its project root".to_string())
    })?;
    let mut directory = root.try_clone().map_err(|error| {
        refused(format!(
            "duplicate live project descriptor for command capture: {error}"
        ))
    })?;
    for component in parents {
        directory = directory
            .open_child_directory(component)
            .map_err(|error| {
                refused(format!(
                    "open descriptor-relative command directory {}: {error}",
                    component.to_string_lossy()
                ))
            })?
            .ok_or_else(|| {
                refused(format!(
                    "descriptor-relative command directory disappeared: {}",
                    component.to_string_lossy()
                ))
            })?;
    }
    let file = directory
        .open_regular(file_name, false)
        .map_err(|error| {
            refused(format!(
                "open descriptor-relative command {}: {error}",
                relative.display()
            ))
        })?
        .ok_or_else(|| {
            refused(format!(
                "descriptor-relative command disappeared: {}",
                relative.display()
            ))
        })?;
    read_regular_file_handle_limited(
        "captured command",
        &root.path().join(relative),
        file,
        max_bytes,
    )
}

fn read_regular_file_bytes_limited(
    kind: &str,
    path: &Path,
    max_bytes: u64,
) -> Result<(Vec<u8>, lillux::OpenRegularFileObservation), EngineError> {
    if !path.is_absolute() {
        return Err(refused(format!(
            "{kind} path must be absolute: {}",
            path.display()
        )));
    }

    let file = lillux::open_pinned_regular_file_no_follow(path).map_err(|error| {
        refused(format!(
            "{kind} {} cannot be opened: {error}",
            path.display()
        ))
    })?;
    let file = file.try_clone_descriptor().map_err(|error| {
        refused(format!(
            "{kind} {} cannot be retained: {error}",
            path.display()
        ))
    })?;
    read_regular_file_handle_limited(kind, path, file, max_bytes)
}

fn read_regular_file_handle_limited(
    kind: &str,
    path: &Path,
    file: std::fs::File,
    max_bytes: u64,
) -> Result<(Vec<u8>, lillux::OpenRegularFileObservation), EngineError> {
    let observation = lillux::observe_open_regular_file(&file).map_err(|error| {
        refused(format!(
            "{kind} {} cannot be inspected: {error}",
            path.display()
        ))
    })?;
    if observation.size() > max_bytes {
        return Err(refused(format!(
            "{kind} {} is {} bytes, exceeding configured per-file limit {max_bytes}",
            path.display(),
            observation.size()
        )));
    }
    let content = lillux::read_open_regular_file_stable_bounded(&file, &observation, max_bytes)
        .map_err(|error| refused(format!("{kind} {} cannot be read: {error}", path.display())))?;
    Ok((content, observation))
}

fn canonicalize_launch_path(kind: &str, path: &Path) -> Result<PathBuf, EngineError> {
    lillux::canonicalize_existing_path(path).map_err(|error| {
        refused(format!(
            "{kind} path {} cannot be resolved: {error}",
            path.display()
        ))
    })
}

/// Open one already-canonical mount source and retain an inheritable O_PATH
/// descriptor for the isolation adapter. Validation and mount execution therefore refer
/// to the same kernel object; a pathname swap after this point cannot redirect
/// the bind to a protected node path.
/// An admitted bundle state namespace, canonicalized and pinned.
struct ResolvedBundleStateHome {
    source: PathBuf,
    handle: lillux::InheritedDescriptorAuthority,
    writable: bool,
}

/// Prove `home` is one exact namespace directory of one bundle's home beneath
/// `<app_root>/.ryeos/state/bundle-state/` and pin it. Anything else, including
/// the root itself, a bundle's whole home, a deeper descendant, or a path
/// that resolves outside through a link, is refused.
fn resolve_bundle_state_home(
    home: &IsolationBundleStateHome,
    app_root: &Path,
) -> Result<ResolvedBundleStateHome, EngineError> {
    use std::path::Component;

    let source = canonicalize_context_mount("bundle state home", &home.namespace_dir)?;
    let root = app_root
        .join(crate::AI_DIR)
        .join("state")
        .join("bundle-state");
    let relative = source.strip_prefix(&root).map_err(|_| {
        refused(format!(
            "bundle state home {} is not beneath {}",
            source.display(),
            root.display()
        ))
    })?;
    let exact_namespace = relative.components().count() == 2
        && relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)));
    if !exact_namespace {
        return Err(refused(format!(
            "bundle state home {} is not one exact namespace directory of one bundle beneath {}",
            source.display(),
            root.display()
        )));
    }
    let handle = pin_mount_source("bundle state home", &source)?;
    Ok(ResolvedBundleStateHome {
        source,
        handle,
        writable: home.writable,
    })
}

fn pin_mount_source(
    kind: &str,
    path: &Path,
) -> Result<lillux::InheritedDescriptorAuthority, EngineError> {
    lillux::pin_canonical_mount_source(path).map_err(|error| {
        refused(format!(
            "{kind} {} cannot be pinned: {error}",
            path.display()
        ))
    })
}

fn inherited_fd(handle: &lillux::InheritedDescriptorAuthority) -> Result<u32, EngineError> {
    handle
        .inherited_descriptor()
        .map_err(|error| refused(format!("invalid inherited descriptor authority: {error}")))
}

fn same_file_identity(
    left: &lillux::InheritedDescriptorAuthority,
    right: &lillux::InheritedDescriptorAuthority,
) -> Result<bool, EngineError> {
    left.same_file_identity(right)
        .map_err(|error| refused(format!("isolation authority cannot be compared: {error}")))
}

fn resolve_writable_mount(
    configured: &str,
    resolution: &WritableMountResolution<'_>,
) -> Result<Option<WritableMount>, EngineError> {
    let MountNamespace {
        project_destination,
        canonical_project,
        cwd_destination,
        canonical_cwd,
    } = resolution.namespace;
    let authority = if configured == "{checkpoint_dir}" {
        WritableMountAuthority::DaemonCheckpoint
    } else {
        WritableMountAuthority::Policy
    };
    let (source, destination) = match configured {
        "{project}" => (
            canonical_project.to_path_buf(),
            project_destination.to_path_buf(),
        ),
        "{cwd}" => (canonical_cwd.to_path_buf(), cwd_destination.to_path_buf()),
        "{checkpoint_dir}" => match (
            resolution.canonical_checkpoint_dir,
            resolution.checkpoint_destination,
        ) {
            (Some(source), Some(destination)) => (source.to_path_buf(), destination.to_path_buf()),
            (None, None) => return Ok(None),
            _ => {
                return Err(refused(
                    "isolation checkpoint source/destination mismatch".to_string(),
                ));
            }
        },
        other => {
            let destination = PathBuf::from(other);
            let source = lillux::canonicalize_existing_path(&destination).map_err(|error| {
                refused(format!(
                    "isolation path {} cannot be resolved: {error}",
                    destination.display()
                ))
            })?;
            (source, destination)
        }
    };
    if !destination.is_absolute() {
        return Err(refused(format!(
            "isolation path `{}` is not absolute",
            destination.display()
        )));
    }
    let source_handle = if authority == WritableMountAuthority::DaemonCheckpoint {
        resolution
            .checkpoint_source_handle
            .cloned()
            .ok_or_else(|| refused("daemon checkpoint mount has no pinned authority".to_string()))?
    } else if source.as_path() == canonical_project && resolution.project_source_handle.is_some() {
        resolution
            .project_source_handle
            .cloned()
            .expect("checked project source handle")
    } else {
        pin_mount_source("writable mount", &source)?
    };
    Ok(Some(WritableMount {
        source,
        destination,
        authority,
        source_handle,
    }))
}

/// The spellings under which the control socket could be mounted: as
/// configured and as its canonical location.
fn withheld_endpoint_spellings(endpoint: &Path) -> Result<Vec<PathBuf>, EngineError> {
    validate_namespace_destination("withheld control socket", endpoint)?;
    let mut spellings = vec![endpoint.to_path_buf()];
    if let (Some(parent), Some(name)) = (endpoint.parent(), endpoint.file_name()) {
        let canonical = canonicalize_launch_path("withheld control socket parent", parent)?;
        spellings.push(canonical.join(name));
    }
    spellings.dedup();
    Ok(spellings)
}

/// The project mount a launch of this authority would carry, built by the
/// same resolvers `apply` calls for the policy entry `{project}`: the proof's
/// descriptor (re-verified now, as at launch) is the source handle, a read
/// grant comes out of `resolve_readable_mounts` and is mounted read-only, and a
/// write grant comes out of `resolve_writable_mount` and is mounted writable.
/// A qualification probe runs a real process against it; the returned handle
/// owns the descriptor the mount names.
#[cfg(any(test, feature = "test-support"))]
pub fn project_mount_for_probe(
    proof: &ryeos_state::PinnedProjectMaterialization,
    destination: &Path,
    writable: bool,
) -> Result<
    (
        lillux::LinuxSandboxMount,
        lillux::InheritedDescriptorAuthority,
    ),
    EngineError,
> {
    let canonical_project = canonicalize_context_mount("project", proof.path())?;
    if !proof.owns_path(&canonical_project).map_err(|error| {
        refused(format!(
            "immutable project binding cannot be checked: {error}"
        ))
    })? {
        return Err(refused(
            "immutable project proof does not own the execution input".to_string(),
        ));
    }
    let handle = proof.verified_mount_descriptor().map_err(|error| {
        refused(format!(
            "immutable project content changed before launch: {error}"
        ))
    })?;
    let namespace = MountNamespace {
        project_destination: destination,
        canonical_project: &canonical_project,
        cwd_destination: destination,
        canonical_cwd: &canonical_project,
    };
    let (source_handle, destination, access, layer) = if writable {
        let mount = resolve_writable_mount(
            "{project}",
            &WritableMountResolution {
                namespace,
                checkpoint_destination: None,
                canonical_checkpoint_dir: None,
                checkpoint_source_handle: None,
                project_source_handle: Some(&handle),
            },
        )?
        .ok_or_else(|| refused("a project write grant resolved to no mount".to_string()))?;
        (
            mount.source_handle,
            mount.destination,
            IsolationMountAccess::Writable,
            WRITABLE_MOUNT_LAYER,
        )
    } else {
        let mut mounts = resolve_readable_mounts(
            "{project}",
            &ReadableMountResolution {
                namespace,
                project_source_handle: Some(&handle),
                app_root: None,
                app_root_authority: None,
                app_root_destination: None,
                daemon_socket: None,
                requested_daemon_socket: None,
                bundle_roots: &[],
                verified_code_mounts: &[],
            },
        )?;
        let mount = mounts
            .pop()
            .filter(|_| mounts.is_empty())
            .ok_or_else(|| refused("a project read grant resolved to no one mount".to_string()))?;
        (
            mount.source_handle,
            mount.destination,
            IsolationMountAccess::ReadOnly,
            // The layer the resolver gave this mount, as apply reads it.
            mount.layer,
        )
    };
    let source_fd = source_handle
        .inherited_descriptor()
        .map_err(|error| refused(format!("project mount descriptor: {error}")))?;
    // The handle owns the descriptor the mount names: the caller keeps it
    // alive until the sandbox has been prepared.
    Ok((
        sandbox_mount(source_fd, destination, access, layer),
        source_handle,
    ))
}

/// Resolve one readable policy entry, refusing any mount that equals or
/// contains a withheld daemon endpoint. A broad operator readable entry (a
/// state directory, a runtime directory) therefore cannot hand a sandbox the
/// control socket that the callback-only socket exists to keep from it.
fn resolve_readable_mounts(
    configured: &str,
    resolution: &ReadableMountResolution<'_>,
) -> Result<Vec<ReadableMount>, EngineError> {
    let mounts = resolve_readable_mounts_unchecked(configured, resolution)?;
    if let Some(socket) = resolution.daemon_socket {
        for mount in &mounts {
            for withheld in &socket.withheld {
                if mount.destination.starts_with(withheld)
                    || withheld.starts_with(&mount.destination)
                    || mount.source.starts_with(withheld)
                    || withheld.starts_with(&mount.source)
                {
                    return Err(refused(format!(
                        "isolation readable entry `{configured}` resolves to {}, which equals or contains the withheld daemon control socket {}",
                        mount.destination.display(),
                        withheld.display()
                    )));
                }
            }
        }
    }
    Ok(mounts)
}

fn resolve_readable_mounts_unchecked(
    configured: &str,
    resolution: &ReadableMountResolution<'_>,
) -> Result<Vec<ReadableMount>, EngineError> {
    let MountNamespace {
        project_destination,
        canonical_project,
        cwd_destination,
        canonical_cwd,
    } = resolution.namespace;
    if configured == "{node_public_identity}" {
        let source_path = resolution
            .app_root
            .ok_or_else(|| {
                refused(
                    "isolation runtime cannot resolve {node_public_identity} without an app root"
                        .to_string(),
                )
            })?
            .join(crate::AI_DIR)
            .join("node/identity/public-identity.json");
        let authority = resolution.app_root_authority.ok_or_else(|| {
            refused(
                "isolation runtime cannot resolve {node_public_identity} without pinned app-root authority"
                    .to_string(),
            )
        })?;
        let destination = resolution
            .app_root_destination
            .ok_or_else(|| {
                refused(
                    "isolation runtime cannot resolve {node_public_identity} destination without an app root"
                        .to_string(),
                )
            })?
            .join(crate::AI_DIR)
            .join("node/identity/public-identity.json");
        let identity_parent = open_relative_directory(
            authority,
            &[crate::AI_DIR, "node", "identity"],
            "node public identity parent",
        )?;
        let source_handle = identity_parent
            .open_inherited_regular("public-identity.json".as_ref(), false)
            .map_err(|error| refused(format!("node public identity cannot be opened: {error}")))?
            .ok_or_else(|| {
                refused(format!(
                    "node public identity {} is missing",
                    source_path.display()
                ))
            })?;
        return Ok(vec![ReadableMount {
            source: source_path,
            destination,
            source_handle,
            layer: 20,
        }]);
    }

    if configured == "{daemon_socket}" {
        let Some(requested) = resolution.requested_daemon_socket else {
            return Ok(Vec::new());
        };
        let configured = resolution.daemon_socket.ok_or_else(|| {
            refused(
                "isolation launch requested daemon IPC without a daemon-pinned socket path"
                    .to_string(),
            )
        })?;
        if !requested.is_absolute() {
            return Err(refused(format!(
                "requested daemon socket path must be absolute: {}",
                requested.display()
            )));
        }
        if requested != configured.destination {
            return Err(refused(format!(
                "isolation launch requested daemon socket {}, expected {}",
                requested.display(),
                configured.destination.display()
            )));
        }
        return Ok(vec![ReadableMount {
            source: configured.source.clone(),
            destination: requested.to_path_buf(),
            source_handle: configured.entry.clone(),
            layer: 20,
        }]);
    }

    if configured == "{bundle_roots}" {
        return resolution
            .bundle_roots
            .iter()
            .map(|destination| {
                let source = canonicalize_context_mount("bundle root", destination)?;
                let source_handle = pin_mount_source("bundle root", &source)?;
                Ok(ReadableMount {
                    source,
                    destination: destination.to_path_buf(),
                    source_handle,
                    layer: 20,
                })
            })
            .collect();
    }

    if configured == "{verified_code}" {
        return Ok(resolution.verified_code_mounts.to_vec());
    }

    let (source, destination) = match configured {
        "{project}" => (
            canonical_project.to_path_buf(),
            project_destination.to_path_buf(),
        ),
        "{cwd}" => (canonical_cwd.to_path_buf(), cwd_destination.to_path_buf()),
        other => {
            let destination = PathBuf::from(other);
            let source = lillux::canonicalize_existing_path(&destination).map_err(|error| {
                refused(format!(
                    "isolation readable path {} cannot be resolved: {error}",
                    destination.display()
                ))
            })?;
            (source, destination)
        }
    };
    if !destination.is_absolute() && !matches!(configured, "{project}" | "{cwd}") {
        return Err(refused(format!(
            "isolation path `{}` is not absolute",
            destination.display()
        )));
    }
    let source_handle = if source.as_path() == canonical_project {
        match resolution.project_source_handle {
            Some(handle) => handle.clone(),
            None => pin_mount_source("readable mount", &source)?,
        }
    } else {
        pin_mount_source("readable mount", &source)?
    };
    Ok(vec![ReadableMount {
        destination,
        source,
        source_handle,
        layer: 20,
    }])
}

fn canonicalize_context_mount(kind: &str, path: &Path) -> Result<PathBuf, EngineError> {
    if !path.is_absolute() {
        return Err(refused(format!(
            "isolation {kind} path must be absolute: {}",
            path.display()
        )));
    }
    canonicalize_launch_path(kind, path)
}

/// Require a path spelling that an isolation adapter cannot reinterpret through `.` or
/// `..` while constructing its new root. Host-side authority checks use
/// canonical sources, but namespace destinations deliberately retain their
/// configured spelling, so every destination must cross this lexical gate.
fn validate_namespace_destination(kind: &str, path: &Path) -> Result<(), EngineError> {
    use std::path::Component;

    let path_text = path.to_str().ok_or_else(|| {
        refused(format!(
            "isolation {kind} namespace destination is not valid UTF-8: {}",
            path.display()
        ))
    })?;
    if path_text.contains('\0') {
        return Err(refused(format!(
            "isolation {kind} namespace destination contains an interior NUL"
        )));
    }
    let mut components = path.components();
    #[cfg(windows)]
    let root_is_valid = matches!(components.next(), Some(Component::Prefix(_)))
        && matches!(components.next(), Some(Component::RootDir));
    #[cfg(not(windows))]
    let root_is_valid = matches!(components.next(), Some(Component::RootDir));
    let remainder_is_normal = components.all(|component| matches!(component, Component::Normal(_)));
    if !root_is_valid || !remainder_is_normal {
        return Err(refused(format!(
            "isolation {kind} namespace destination must contain only an absolute root followed by normal path components: {}",
            path.display()
        )));
    }
    Ok(())
}

fn validate_thread_path_component(thread_id: &str) -> Result<(), EngineError> {
    use std::path::Component;

    let mut components = Path::new(thread_id).components();
    let is_single_normal_component =
        matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none();
    if thread_id.is_empty() || !is_single_normal_component {
        return Err(refused(format!(
            "isolation thread id must be one normal path component: `{thread_id}`"
        )));
    }
    Ok(())
}

fn validate_writable_mount(
    path: &Path,
    mount_authority: WritableMountAuthority,
    validation: &WritableMountValidation<'_>,
) -> Result<(), EngineError> {
    if path == Path::new("/") {
        return Err(refused(
            "isolation writable path `/` would expose the entire host".to_string(),
        ));
    }

    if let Some(app_root) = validation.app_root {
        let execution_root = app_root.join(crate::AI_DIR).join("state/cache/executions");
        let is_exact_runtime_workspace = matches!(
            validation.project_authority,
            IsolationProjectAuthority::RuntimeWorkspace
                | IsolationProjectAuthority::EphemeralScratch
        ) && validation.runtime_workspace_authorized
            && validation.canonical_project.parent() == Some(execution_root.as_path())
            && path.starts_with(validation.canonical_project);
        let is_exact_daemon_checkpoint = mount_authority
            == WritableMountAuthority::DaemonCheckpoint
            && validation.canonical_checkpoint_dir == Some(path);
        let is_exact_daemon_state_root = mount_authority == WritableMountAuthority::DaemonStateRoot
            && validation.canonical_state_root == Some(path);
        let is_exact_bundle_state_home = mount_authority == WritableMountAuthority::BundleStateHome
            && validation.canonical_bundle_state_home == Some(path);
        if paths_overlap(path, app_root)
            && !is_exact_runtime_workspace
            && !is_exact_daemon_checkpoint
            && !is_exact_daemon_state_root
            && !is_exact_bundle_state_home
        {
            return Err(refused(format!(
                "isolation writable path {} overlaps protected app root {}",
                path.display(),
                app_root.display()
            )));
        }
    }
    if let Some(socket) = validation.daemon_socket
        && paths_overlap(path, socket)
    {
        return Err(refused(format!(
            "isolation writable path {} overlaps protected daemon socket {}",
            path.display(),
            socket.display()
        )));
    }

    for protected in lillux::protected_system_write_roots() {
        if paths_overlap(path, &protected) {
            return Err(refused(format!(
                "isolation writable path {} overlaps protected system root {}",
                path.display(),
                protected.display()
            )));
        }
    }

    if let Some(home) = lillux::current_user_home() {
        // Projects beneath HOME are normal; HOME itself or an ancestor is
        // too broad because it would expose unrelated credentials/config.
        if home.starts_with(path) {
            return Err(refused(format!(
                "isolation writable path {} contains protected home directory {}",
                path.display(),
                home.display()
            )));
        }
    }

    Ok(())
}

fn paths_overlap(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

#[cfg(any(test, feature = "test-support"))]
fn load_policy_source(app_root: &Path) -> Result<LoadedIsolationPolicy, EngineError> {
    validate_namespace_destination("app root", app_root)?;
    // Bind the policy bytes and all later authority checks to one canonical
    // app-root identity. The supplied spelling remains the namespace
    // destination, but it is never used as the host-side authority root.
    let runtime_app_root = canonicalize_context_mount("app root", app_root)?;
    let app_root_authority = lillux::PinnedDirectory::open(&runtime_app_root)
        .map_err(|error| refused(format!("app root cannot be pinned: {error}")))?
        .ok_or_else(|| {
            refused("app root disappeared while loading isolation policy".to_string())
        })?;
    let policy_parent = open_relative_directory(
        &app_root_authority,
        &[crate::AI_DIR, "test-fixtures"],
        "isolation policy parent",
    )?;
    let source = runtime_app_root
        .join(crate::AI_DIR)
        .join(TEST_ISOLATION_POLICY_RELATIVE_PATH);
    let mut file = policy_parent
        .open_regular("isolation-policy.yaml".as_ref(), false)
        .map_err(|error| refused(format!("node isolation policy cannot be opened: {error}")))?
        .ok_or_else(|| {
            refused(format!(
                "node isolation policy is required at {}",
                source.display()
            ))
        })?;
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|error| EngineError::IsolationPolicyRefused {
            reason: format!(
                "node isolation policy is required at {}: {error}",
                source.display()
            ),
        })?;
    let policy =
        serde_yaml::from_str(&raw).map_err(|error| EngineError::IsolationPolicyRefused {
            reason: format!(
                "invalid node isolation policy {}: {error}",
                source.display()
            ),
        })?;
    let digest = format!("sha256:{}", lillux::sha256_hex(raw.as_bytes()));
    let observed_app_root = lillux::PinnedDirectory::open(app_root)
        .map_err(|error| refused(format!("app root cannot be rechecked: {error}")))?
        .ok_or_else(|| {
            refused("app root disappeared while loading isolation policy".to_string())
        })?;
    if !app_root_authority
        .is_same_directory(&observed_app_root)
        .map_err(|error| refused(format!("app-root identity cannot be compared: {error}")))?
    {
        return Err(refused(format!(
            "app root {} changed while its isolation policy was being loaded",
            app_root.display()
        )));
    }
    Ok(LoadedIsolationPolicy {
        policy,
        source,
        digest,
        runtime_app_root,
        app_root_authority,
    })
}

fn workspace_transfer_value_digest(value: serde_json::Value) -> Result<String, EngineError> {
    Ok(lillux::sha256_hex(
        lillux::canonical_json(&value)
            .map_err(|error| refused(format!("encode workspace view identity: {error}")))?
            .as_bytes(),
    ))
}

/// Pure correlation check shared by the real bounded packet receive path and
/// its tests. This is not descriptor adoption or mount identity proof: the
/// caller must still retain and inspect the actual received authority.
fn validate_workspace_view_receipt(
    bytes: &[u8],
    descriptor_count: usize,
    request: &AdapterWorkspaceRequest,
    response: &AdapterWorkspaceResponse,
) -> Result<(), EngineError> {
    let receipt: ryeos_isolation_protocol::WorkspaceViewTransferReceipt =
        ryeos_isolation_protocol::from_json_slice_strict(bytes)
            .map_err(|error| refused(format!("decode workspace view receipt: {error}")))?;
    receipt
        .validate()
        .map_err(|error| refused(format!("validate workspace view receipt: {error}")))?;
    let canonical_receipt = lillux::canonical_json(
        &serde_json::to_value(&receipt)
            .map_err(|error| refused(format!("encode view receipt: {error}")))?,
    )
    .map_err(|error| refused(format!("canonicalize view receipt: {error}")))?;
    if canonical_receipt.as_bytes() != bytes {
        return Err(refused(
            "workspace view receipt is not canonical".to_string(),
        ));
    }
    let request_digest = workspace_transfer_value_digest(
        serde_json::to_value(request)
            .map_err(|error| refused(format!("encode workspace request: {error}")))?,
    )?;
    let response_digest = workspace_transfer_value_digest(
        serde_json::to_value(response)
            .map_err(|error| refused(format!("encode workspace response: {error}")))?,
    )?;
    if receipt.protocol != request.protocol
        || receipt.request_digest != request_digest
        || receipt.response_digest != response_digest
        || descriptor_count != 1
    {
        return Err(refused(
            "workspace view receipt changed its exact invocation".to_string(),
        ));
    }
    Ok(())
}

/// Correlate one received listener to the exact sealed held-launch request.
/// This is only a packet check; socket type/address, applied launch, namespace
/// ownership and scope settlement require independent checks by their owners.
fn validate_loopback_listener_transfer_receipt(
    bytes: &[u8],
    descriptor_count: usize,
    request: &AdapterLaunchRequest,
) -> Result<ryeos_isolation_protocol::LoopbackListenerTransferReceipt, EngineError> {
    if bytes.len() > ryeos_isolation_protocol::MAX_LOOPBACK_LISTENER_RECEIPT_BYTES
        || descriptor_count != 1
        || request.plan.loopback_ingress.is_none()
        || request.loopback_transfer_fd.is_none()
        || !matches!(
            request.lifecycle,
            AdapterLaunchLifecycle::AwaitAttachment { .. }
        )
    {
        return Err(refused("invalid loopback listener transfer shape".into()));
    }
    let receipt: ryeos_isolation_protocol::LoopbackListenerTransferReceipt =
        ryeos_isolation_protocol::from_json_slice_strict(bytes)
            .map_err(|error| refused(format!("decode loopback listener receipt: {error}")))?;
    receipt
        .validate()
        .map_err(|error| refused(format!("validate loopback listener receipt: {error}")))?;
    let canonical = lillux::canonical_json(
        &serde_json::to_value(&receipt)
            .map_err(|error| refused(format!("encode loopback listener receipt: {error}")))?,
    )
    .map_err(|error| refused(format!("canonicalize loopback listener receipt: {error}")))?;
    let request_digest = workspace_transfer_value_digest(
        serde_json::to_value(request)
            .map_err(|error| refused(format!("encode loopback launch request: {error}")))?,
    )?;
    if canonical.as_bytes() != bytes
        || receipt.protocol != request.protocol
        || receipt.request_digest != request_digest
    {
        return Err(refused(
            "loopback listener receipt changed its exact invocation".into(),
        ));
    }
    Ok(receipt)
}

fn expected_applied_launch_commitments(
    plan: &IsolationPlan,
) -> Result<lillux::LinuxSandboxAppliedLaunchCommitments, EngineError> {
    // This projection is computed by the independent compiler before the
    // signed adapter sees the sealed plan. The mount destination is the
    // executable passed to Lillux, not its descriptor/source authority ID.
    let executable = plan
        .mounts
        .iter()
        .find(|mount| mount.source == plan.target.executable)
        .ok_or_else(|| refused("compiled target executable has no mount".into()))?;
    let executable = PathBuf::from(executable.destination.as_str());
    let argv0 = std::ffi::OsString::from(&plan.target.argv0);
    let arguments = plan
        .target
        .arguments
        .iter()
        .map(std::ffi::OsString::from)
        .collect::<Vec<_>>();
    let cwd = PathBuf::from(plan.target.cwd.as_str());
    let environment = plan
        .environment
        .values
        .iter()
        .map(|(name, value)| {
            (
                std::ffi::OsString::from(name),
                std::ffi::OsString::from(value),
            )
        })
        .collect::<BTreeMap<_, _>>();
    lillux::LinuxSandboxAppliedLaunchCommitments::from_target(
        lillux::LinuxSandboxAppliedLaunchTarget {
            executable: &executable,
            argv0: &argv0,
            arguments: &arguments,
            cwd: &cwd,
            environment: &environment,
        },
    )
    .map_err(|error| refused(format!("compile applied target commitments: {error}")))
}

fn expected_mount_preparation_commitments(
    plan: &IsolationPlan,
    authorities: &[IsolationAuthority],
) -> Result<lillux::LinuxSandboxMountPreparationCommitments, EngineError> {
    // This compiler reads the admitted source descriptors and signed plan
    // before the adapter sees its sealed request. It does not trust the
    // adapter's later native translation or its child-origin receipt.
    let by_id = authorities
        .iter()
        .map(|authority| (&authority.id, authority.inherited_fd))
        .collect::<BTreeMap<_, _>>();
    let mounts = plan
        .mounts
        .iter()
        .map(|mount| {
            let source_fd = *by_id.get(&mount.source).ok_or_else(|| {
                refused("compiled mount source has no admitted descriptor".into())
            })?;
            Ok(sandbox_mount(
                source_fd,
                PathBuf::from(mount.destination.as_str()),
                mount.access,
                mount.layer,
            ))
        })
        .collect::<Result<Vec<_>, EngineError>>()?;
    let descendants = plan
        .project_workspace
        .as_ref()
        .map(|workspace| {
            workspace
                .writable_descendant_mounts
                .iter()
                .map(|mount| PathBuf::from(mount.destination.as_str()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    lillux::LinuxSandboxMountPreparationCommitments::from_admitted_mounts(&mounts, &descendants)
        .map_err(|error| refused(format!("compile final-root mount commitments: {error}")))
}

/// The declared overlay placeholders of one launch beneath its project view.
/// Only a daemon-declared project-realization mount may become one, and only
/// at its own coordinate: its destination must equal the view destination
/// joined with the declared relative path, exactly.
fn overlay_placeholders_beneath_view(
    mounts: &[IsolationReadOnlyMountAuthority],
    project_destination: &Path,
) -> Result<Vec<String>, EngineError> {
    let mut declared = Vec::new();
    for mount in mounts {
        let Some(relative) = mount.overlay_placeholder() else {
            continue;
        };
        if mount.scope() != IsolationReadOnlyMountScope::ProjectRealization
            || mount.destination() != project_destination.join(relative)
        {
            return Err(refused(format!(
                "declared overlay placeholder {relative} is not its mount's coordinate beneath the project view"
            )));
        }
        declared.push(relative.to_owned());
    }
    declared.sort();
    if declared.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(refused(
            "declared overlay placeholders must be unique".to_string(),
        ));
    }
    Ok(declared)
}

fn refused(reason: String) -> EngineError {
    EngineError::IsolationPolicyRefused { reason }
}

fn not_pinned(reason: ExecutableNotPinnedReason, detail: String) -> EngineError {
    EngineError::ExecutableNotPinned { reason, detail }
}

/// Node and bundle executables run only with an admitted content identity.
fn refuse_unverified_node_code(
    is_node_or_bundle_code: bool,
    canonical_command: &Path,
) -> Result<(), EngineError> {
    if is_node_or_bundle_code {
        return Err(unverified_node_code(canonical_command));
    }
    Ok(())
}

/// The refusal of node or bundle code that carries no admitted content
/// identity.
fn unverified_node_code(canonical_command: &Path) -> EngineError {
    not_pinned(
        ExecutableNotPinnedReason::NoVerifiedIdentity,
        format!(
            "node or bundle executable {} lacks a verified content identity",
            canonical_command.display()
        ),
    )
}

/// Open-file limit the target runs under: the caller's request, narrowed by
/// the policy ceiling.
fn target_open_files(policy: Option<u64>, requested: Option<u64>) -> Option<u64> {
    match (policy, requested) {
        (Some(policy), Some(requested)) => Some(policy.min(requested)),
        (_, requested) => requested,
    }
}

/// Open-file limit for the adapter process that builds the sandbox, derived
/// from the descriptors it inherits, the highest target slot it places and
/// the limit its target installs, and bounded by the policy ceiling. A need
/// above the ceiling is refused here rather than failing mid-setup.
fn adapter_setup_open_files(
    inherited_descriptors: usize,
    highest_target_slot: Option<u32>,
    target_open_files: Option<u64>,
    policy: Option<u64>,
) -> Result<Option<u64>, EngineError> {
    lillux::descriptor_budget::setup_open_files(
        inherited_descriptors,
        highest_target_slot,
        target_open_files,
        policy,
    )
    .map_err(|error| refused(error.to_string()))
}

/// Keep every inherited source descriptor off the child's declared target
/// slots. A target slot is a fixed child coordinate (a sealed payload's
/// descriptor number, a channel above stdio), while source descriptors are
/// whatever numbers the daemon holds; one that happens to sit on another
/// role's slot would be overwritten when that slot is placed, so the
/// protocol refuses the request. Such a source is duplicated above the
/// highest slot and the plan names the duplicate.
fn relocate_sources_off_target_slots(
    authorities: &mut [IsolationAuthority],
    authority_handles: &mut [lillux::InheritedDescriptorAuthority],
    target_channels: &[IsolationTargetChannel],
    sealed_payloads: &[IsolationTargetSealedPayload],
) -> Result<(), EngineError> {
    let slots = target_channels
        .iter()
        .filter(|channel| channel.target_fd > 2)
        .map(|channel| (channel.target_fd, &channel.source))
        .chain(
            sealed_payloads
                .iter()
                .map(|payload| (payload.target_fd, &payload.source)),
        )
        .collect::<BTreeMap<u32, &IsolationAuthorityId>>();
    let Some(highest) = slots.keys().next_back().copied() else {
        return Ok(());
    };
    let floor = highest
        .checked_add(1)
        .ok_or_else(|| refused("target descriptor slot has no successor".into()))?;
    for authority in authorities.iter_mut() {
        let Some(owner) = slots.get(&authority.inherited_fd) else {
            continue;
        };
        // A role's own source may already sit on its own slot.
        if **owner == authority.id {
            continue;
        }
        let handle = authority_handles
            .iter_mut()
            .find(|handle| handle.inherited_descriptor().ok() == Some(authority.inherited_fd))
            .ok_or_else(|| {
                refused(format!(
                    "source descriptor of {} sits on a target slot and has no retained owner",
                    authority.id.as_str()
                ))
            })?;
        let relocated = handle.duplicate_at_or_above(floor).map_err(|error| {
            refused(format!(
                "relocate {} off a target slot: {error}",
                authority.id.as_str()
            ))
        })?;
        authority.inherited_fd = relocated
            .inherited_descriptor()
            .map_err(|error| refused(format!("inspect relocated descriptor: {error}")))?;
        *handle = relocated;
    }
    Ok(())
}

/// Decode the adapter's typed placeholder refusal document, strictly. Empty
/// output is no document. A document must be a `workspace_refused` refusal
/// carrying exactly the closed reason and a canonical project-relative path;
/// anything else is a protocol refusal, never a default.
fn decode_workspace_placeholder_refusal(stdout: &str) -> Result<Option<EngineError>, EngineError> {
    if stdout.trim().is_empty() {
        return Ok(None);
    }
    let invalid = |why: &str| refused(format!("invalid workspace refusal document: {why}"));
    let document: ryeos_isolation_protocol::LauncherRefusalDocument =
        ryeos_isolation_protocol::from_json_str_strict(stdout)
            .map_err(|_| invalid("not a refusal document"))?;
    let diagnostic = document.refused;
    if diagnostic.code != ryeos_isolation_protocol::IsolationDiagnosticCode::WorkspaceRefused {
        return Err(invalid("not a workspace refusal"));
    }
    if diagnostic.details.len() != 2 {
        return Err(invalid("details are not exactly the reason and the path"));
    }
    let reason = diagnostic
        .details
        .get(ryeos_isolation_protocol::PLACEHOLDER_REFUSAL_DETAIL)
        .and_then(|name| lillux::LinuxOverlayPlaceholderReason::from_name(name))
        .ok_or_else(|| invalid("missing or unknown placeholder reason"))?;
    let path = diagnostic
        .details
        .get(ryeos_isolation_protocol::PLACEHOLDER_PATH_DETAIL)
        .ok_or_else(|| invalid("missing placeholder path"))?;
    ryeos_state::objects::validate_canonical_project_relative_path(path)
        .map_err(|_| invalid("placeholder path is not canonical and project-relative"))?;
    Ok(Some(EngineError::OverlayPlaceholderRefused {
        reason,
        path: path.clone(),
    }))
}

#[cfg(test)]
mod tests {

    fn refusal_document(details: &[(&str, &str)], code: &str) -> String {
        let details: serde_json::Map<String, serde_json::Value> = details
            .iter()
            .map(|(name, value)| ((*name).to_owned(), serde_json::Value::from(*value)))
            .collect();
        serde_json::json!({"refused": {"code": code, "message": "m", "details": details}})
            .to_string()
    }

    /// Every closed reason decodes to the typed refusal with its relative
    /// path; anything else is a protocol refusal, never a default.
    #[test]
    fn a_workspace_placeholder_refusal_decodes_strictly() {
        for reason in lillux::LinuxOverlayPlaceholderReason::ALL {
            let document = refusal_document(
                &[
                    ("placeholder_refusal", reason.as_str()),
                    ("path", ".ryeos/tools/x"),
                ],
                "workspace_refused",
            );
            match decode_workspace_placeholder_refusal(&document) {
                Ok(Some(EngineError::OverlayPlaceholderRefused { reason: got, path })) => {
                    assert_eq!(got, reason);
                    assert_eq!(path, ".ryeos/tools/x");
                }
                other => panic!("{reason:?}: {other:?}"),
            }
        }
        assert!(matches!(decode_workspace_placeholder_refusal(""), Ok(None)));
        for (details, code) in [
            (
                vec![
                    ("placeholder_refusal", "lower_counterpart"),
                    ("path", ".ryeos/x"),
                ],
                "workspace_refused",
            ),
            (
                vec![("placeholder_refusal", "lower_present")],
                "workspace_refused",
            ),
            (vec![("path", ".ryeos/x")], "workspace_refused"),
            (
                vec![
                    ("placeholder_refusal", "lower_present"),
                    ("path", "/var/cache/x"),
                ],
                "workspace_refused",
            ),
            (
                vec![("placeholder_refusal", "lower_present"), ("path", "../x")],
                "workspace_refused",
            ),
            (
                vec![
                    ("placeholder_refusal", "lower_present"),
                    ("path", ".ryeos/x"),
                    ("extra", "y"),
                ],
                "workspace_refused",
            ),
            (
                vec![
                    ("placeholder_refusal", "lower_present"),
                    ("path", ".ryeos/x"),
                ],
                "launch_refused",
            ),
        ] {
            let document = refusal_document(&details, code);
            assert!(
                decode_workspace_placeholder_refusal(&document).is_err(),
                "{document}"
            );
        }
        let duplicated = r#"{"refused":{"code":"workspace_refused","message":"m","details":{"placeholder_refusal":"lower_present","placeholder_refusal":"lower_whiteout","path":".ryeos/x"}}}"#;
        assert!(decode_workspace_placeholder_refusal(duplicated).is_err());
    }
    use super::*;
    use ryeos_isolation_protocol::{
        InspectedArtifact, IsolationArtifactRole, IsolationBackendDeclaration,
        IsolationBackendSelection, IsolationCapability,
    };
    use std::collections::BTreeSet;

    #[cfg(unix)]
    #[test]
    fn overlay_placeholder_must_be_its_mounts_coordinate_beneath_the_project_view() {
        const RELATIVE: &str = ".ryeos/tools/ryeos/core/evaluate";
        let source = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let plain = |destination: PathBuf| {
            IsolationReadOnlyMountAuthority::new(
                source.path().to_path_buf(),
                destination,
                lillux::PinnedDirectory::open(source.path())
                    .unwrap()
                    .unwrap()
                    .inherited_descriptor_authority()
                    .unwrap(),
            )
        };
        let declared = |destination: PathBuf, relative: &str| {
            plain(destination)
                .declare_overlay_placeholder(relative.to_owned())
                .unwrap()
        };
        assert_eq!(
            overlay_placeholders_beneath_view(
                &[
                    declared(project.path().join(RELATIVE), RELATIVE),
                    plain(project.path().join(".ryeos/tools/plain")),
                ],
                project.path(),
            )
            .unwrap(),
            vec![RELATIVE.to_owned()]
        );
        // A shorter relative path is a suffix of the destination, so the
        // mount accepts the declaration, but it is not the mount's own
        // coordinate beneath the view: the plan builder refuses it.
        let suffix = "tools/ryeos/core/evaluate";
        let error = overlay_placeholders_beneath_view(
            &[declared(project.path().join(RELATIVE), suffix)],
            project.path(),
        )
        .unwrap_err();
        assert!(error.to_string().contains(suffix), "{error}");
        // The same relative path below another root is not beneath this view.
        assert!(
            overlay_placeholders_beneath_view(
                &[declared(elsewhere.path().join(RELATIVE), RELATIVE)],
                project.path(),
            )
            .is_err()
        );
        // A declaration that names no part of the destination never forms.
        assert!(
            plain(project.path().join(RELATIVE))
                .declare_overlay_placeholder(".ryeos/tools/other".to_owned())
                .is_err()
        );
        assert!(
            overlay_placeholders_beneath_view(
                &[
                    declared(project.path().join(RELATIVE), RELATIVE),
                    declared(project.path().join(RELATIVE), RELATIVE),
                ],
                project.path(),
            )
            .is_err()
        );
    }

    #[test]
    fn target_open_files_stays_the_request_narrowed_by_policy() {
        assert_eq!(target_open_files(Some(4096), Some(64)), Some(64));
        assert_eq!(target_open_files(Some(32), Some(64)), Some(32));
        assert_eq!(target_open_files(None, Some(64)), Some(64));
        assert_eq!(target_open_files(Some(4096), None), None);
    }

    #[test]
    fn adapter_open_files_follow_inherited_descriptors_not_the_target_request() {
        let small = adapter_setup_open_files(4, None, Some(64), Some(4096))
            .unwrap()
            .unwrap();
        let large = adapter_setup_open_files(60, None, Some(64), Some(4096))
            .unwrap()
            .unwrap();
        assert!(large > small);
        // A full bundle set must not be squeezed to the target's 64.
        assert!(large > 64);
        assert_eq!(
            adapter_setup_open_files(60, None, Some(64), None).unwrap(),
            None
        );
    }

    #[test]
    fn adapter_open_files_cover_a_high_sealed_payload_slot() {
        // A session start seals its delivered secret at a fixed slot far above
        // what a handful of inherited descriptors would budget.
        let limit = adapter_setup_open_files(5, Some(197), Some(64), Some(4096))
            .unwrap()
            .unwrap();
        assert!(limit > 197, "{limit}");
        // With no target limit of its own the target inherits the adapter's,
        // so the adapter runs at the ceiling.
        assert_eq!(
            adapter_setup_open_files(5, Some(197), None, Some(4096)).unwrap(),
            Some(4096)
        );
    }

    #[test]
    fn node_or_bundle_code_without_a_verified_identity_is_refused_with_its_typed_code() {
        let path = Path::new("/node/bundles/tool");
        match refuse_unverified_node_code(true, path).unwrap_err() {
            EngineError::ExecutableNotPinned { reason, detail } => {
                assert_eq!(reason.code(), "executable_not_pinned_no_verified_identity");
                assert!(
                    detail.contains("lacks a verified content identity"),
                    "{detail}"
                );
            }
            other => panic!("unexpected error {other:?}"),
        }
        assert!(refuse_unverified_node_code(false, path).is_ok());
    }

    #[test]
    fn adapter_open_files_refuse_above_the_policy_ceiling_with_a_clear_reason() {
        let error = adapter_setup_open_files(1000, None, Some(64), Some(128)).unwrap_err();
        match error {
            EngineError::IsolationPolicyRefused { reason } => {
                assert!(reason.contains("1000"), "{reason}");
                assert!(reason.contains("128"), "{reason}");
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn a_source_on_another_roles_target_slot_is_moved_above_every_slot() {
        let memfd = |name: &std::ffi::CStr| lillux::sealed_memfd(name, b"x").unwrap();
        // Put an unrelated authority's source exactly on the payload's slot,
        // and the payload's own source on its slot too (that one may stay).
        let slot = 997;
        let other = memfd(c"other").duplicate_at_or_above(slot).unwrap();
        let other_fd = other.inherited_descriptor().unwrap();
        assert_eq!(other_fd, slot, "the test needs the slot free");
        let payload = memfd(c"payload");
        let payload_fd = payload.inherited_descriptor().unwrap();
        let other_id = IsolationAuthorityId::new("character-device-0").unwrap();
        let payload_id = IsolationAuthorityId::new("target-sealed-payload-0").unwrap();
        let mut authorities = vec![
            IsolationAuthority {
                id: other_id,
                inherited_fd: other_fd,
                purpose: IsolationAuthorityPurpose::CharacterDevice,
            },
            IsolationAuthority {
                id: payload_id.clone(),
                inherited_fd: payload_fd,
                purpose: IsolationAuthorityPurpose::TargetSealedPayload,
            },
        ];
        let mut handles = vec![other, payload];
        let payloads = [IsolationTargetSealedPayload {
            source: payload_id,
            target_fd: slot,
            env_name: "SLOT".to_owned(),
        }];
        relocate_sources_off_target_slots(&mut authorities, &mut handles, &[], &payloads).unwrap();
        assert!(authorities[0].inherited_fd > slot);
        assert_eq!(
            handles[0].inherited_descriptor().unwrap(),
            authorities[0].inherited_fd
        );
        assert_eq!(authorities[1].inherited_fd, payload_fd);
    }

    fn workspace_receipt_fixture() -> (
        AdapterWorkspaceRequest,
        AdapterWorkspaceResponse,
        ryeos_isolation_protocol::WorkspaceViewTransferReceipt,
    ) {
        let request = AdapterWorkspaceRequest {
            protocol: IsolationAdapterProtocolVersion::Current,
            operation: WorkspaceLifecycleOperation::Create,
            workspace_id: "receipt-fixture".to_owned(),
            launch_owner: "{\"attempt\":1}".to_owned(),
            base_snapshot: "a".repeat(64),
            authorities: vec![
                IsolationAuthority {
                    id: IsolationAuthorityId::new("project").unwrap(),
                    inherited_fd: 10,
                    purpose: IsolationAuthorityPurpose::WorkspaceProject,
                },
                IsolationAuthority {
                    id: IsolationAuthorityId::new("backend").unwrap(),
                    inherited_fd: 11,
                    purpose: IsolationAuthorityPurpose::WorkspaceBackendState,
                },
            ],
            transfer_fd: Some(12),
            mount_identity: None,
            declared_placeholders: Vec::new(),
        };
        let mut response = AdapterWorkspaceResponse {
            protocol: request.protocol,
            operation: request.operation,
            workspace_id: request.workspace_id.clone(),
            launch_owner: request.launch_owner.clone(),
            backend_id: "fixture".to_owned(),
            backend_version: "1".to_owned(),
            pinned_root_identities: BTreeMap::from([
                ("project".to_owned(), "dev1-ino10".to_owned()),
                ("backend_state".to_owned(), "dev1-ino11".to_owned()),
            ]),
            mount_identity: None,
            view_descriptor_identity: Some("b".repeat(64)),
            mutation_content_root: None,
            mutations: Vec::new(),
            destroyed: false,
        };
        response.mount_identity = Some(
            workspace_transfer_value_digest(response.mount_identity_value(&request).unwrap())
                .unwrap(),
        );
        request.validate().unwrap();
        response.validate_for(&request).unwrap();
        let receipt = ryeos_isolation_protocol::WorkspaceViewTransferReceipt {
            protocol: request.protocol,
            request_digest: workspace_transfer_value_digest(
                serde_json::to_value(&request).unwrap(),
            )
            .unwrap(),
            response_digest: workspace_transfer_value_digest(
                serde_json::to_value(&response).unwrap(),
            )
            .unwrap(),
        };
        (request, response, receipt)
    }

    #[test]
    fn workspace_receipt_accepts_only_the_unchanged_exact_invocation() {
        let (request, response, receipt) = workspace_receipt_fixture();
        let bytes = lillux::canonical_json(&serde_json::to_value(receipt).unwrap()).unwrap();
        validate_workspace_view_receipt(bytes.as_bytes(), 1, &request, &response).unwrap();
        let mut changed_request = request.clone();
        changed_request.transfer_fd = Some(13);
        assert!(
            validate_workspace_view_receipt(bytes.as_bytes(), 1, &changed_request, &response)
                .is_err()
        );
        let mut changed_response = response.clone();
        changed_response.view_descriptor_identity = Some("c".repeat(64));
        assert!(
            validate_workspace_view_receipt(bytes.as_bytes(), 1, &request, &changed_response)
                .is_err()
        );
    }

    #[test]
    fn workspace_receipt_refuses_wrong_digests_or_descriptor_count() {
        let (request, response, receipt) = workspace_receipt_fixture();
        let value = serde_json::to_value(receipt).unwrap();
        let bytes = lillux::canonical_json(&value).unwrap();
        for count in [0, 2] {
            assert!(
                validate_workspace_view_receipt(bytes.as_bytes(), count, &request, &response)
                    .is_err()
            );
        }
        for field in ["request_digest", "response_digest"] {
            let mut changed = value.clone();
            changed[field] = serde_json::Value::String("d".repeat(64));
            let changed = lillux::canonical_json(&changed).unwrap();
            assert!(
                validate_workspace_view_receipt(changed.as_bytes(), 1, &request, &response)
                    .is_err()
            );
        }
    }

    #[test]
    fn workspace_receipt_refuses_noncanonical_or_unknown_fields() {
        let (request, response, receipt) = workspace_receipt_fixture();
        let mut value = serde_json::to_value(receipt).unwrap();
        let pretty = serde_json::to_vec_pretty(&value).unwrap();
        assert!(
            validate_workspace_view_receipt(&pretty, 1, &request, &response)
                .unwrap_err()
                .to_string()
                .contains("not canonical")
        );
        value["unexpected"] = serde_json::Value::Bool(true);
        let unknown = lillux::canonical_json(&value).unwrap();
        assert!(
            validate_workspace_view_receipt(unknown.as_bytes(), 1, &request, &response)
                .unwrap_err()
                .to_string()
                .contains("unknown field")
        );
    }

    #[cfg(unix)]
    fn resolved_backend() -> ResolvedIsolationBackend {
        let launcher = lillux::sealed_memfd(c"test-launcher", b"").unwrap();
        ResolvedIsolationBackend {
            inspection: BackendInspection::Inspected,
            selection: IsolationBackendSelection {
                bundle: "example-isolation-backend".to_string(),
                implementation: "example".to_string(),
            },
            declaration: IsolationBackendDeclaration {
                id: "example".to_string(),
                protocol: IsolationAdapterProtocolVersion::Current,
                targets: vec![
                    ryeos_isolation_protocol::IsolationTargetTriple::X86_64UnknownLinuxGnu,
                ],
                adapter: "adapter".to_string(),
                artifacts: BTreeMap::from([(
                    IsolationArtifactRole::Launcher,
                    "launcher".to_string(),
                )]),
                capabilities: BTreeSet::from([IsolationCapability::FilesystemPrivateRoot]),
            },
            bundle_manifest_digest: "a".repeat(64),
            signer_fingerprint: "b".repeat(64),
            adapter_digest: "d".repeat(64),
            adapter_handle: lillux::sealed_memfd(c"test-adapter", b"").unwrap(),
            artifact_handles: BTreeMap::from([(IsolationArtifactRole::Launcher, launcher)]),
            adapter_build: "0.1.0".to_string(),
            effective_capabilities: BTreeSet::from([IsolationCapability::FilesystemPrivateRoot]),
            inspected_artifacts: BTreeMap::from([(
                IsolationArtifactRole::Launcher,
                InspectedArtifact {
                    version: "example 1.0.0".to_string(),
                    digest: "c".repeat(64),
                },
            )]),
        }
    }

    #[test]
    #[cfg(unix)]
    fn compiled_original_launch_requires_reporter_before_request_validation() {
        let mut backend = resolved_backend();
        let required = BTreeSet::from([IsolationCapability::FilesystemPrivateRoot]);
        require_compiled_launch_capabilities(required.clone(), &backend, false).unwrap();
        assert!(require_compiled_launch_capabilities(required.clone(), &backend, true).is_err());
        let reporter = IsolationCapability::ProcessOriginalNamespaceTerminalReporting;
        backend.declaration.capabilities.insert(reporter);
        // A signed declaration without inspected effective support is insufficient.
        assert!(require_compiled_launch_capabilities(required.clone(), &backend, true).is_err());
        backend.effective_capabilities.insert(reporter);
        require_compiled_launch_capabilities(required, &backend, true).unwrap();
        // Metadata admission only; these sealed empty fixture handles are not
        // a qualified native publisher or a protected App acceptance fixture.
    }

    pub(super) fn write_policy(app_root: &Path, policy: &IsolationPolicy) {
        let policy_path = app_root
            .join(crate::AI_DIR)
            .join(TEST_ISOLATION_POLICY_RELATIVE_PATH);
        std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
        std::fs::write(policy_path, serde_yaml::to_string(policy).unwrap()).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn admitted_realization_member_promotion_checks_exact_pinned_bytes() {
        use std::os::unix::fs::PermissionsExt as _;

        let app_root = tempfile::tempdir().unwrap();
        let backend = resolved_backend();
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(backend.selection.clone());
        write_policy(app_root.path(), &policy);
        let runtime =
            IsolationRuntime::load_with_backend(app_root.path(), Some(Arc::new(backend))).unwrap();

        let source = app_root.path().join("retained-runtime");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("codex"), b"exact-executable").unwrap();
        std::fs::set_permissions(source.join("codex"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let pinned = lillux::PinnedDirectory::open(&source).unwrap().unwrap();
        let mount = IsolationReadOnlyMountAuthority::new_execution_runtime(
            source.clone(),
            PathBuf::from("/ryeos/realizations/codex_runtime"),
            pinned.inherited_descriptor_authority().unwrap(),
        );
        let expected = lillux::sha256_hex(b"exact-executable");
        let promoted = runtime
            .bind_admitted_realization_member_command(&mount, Path::new("codex"), &expected)
            .unwrap();
        assert_eq!(promoted.command().identity().content_hash, expected);
        std::fs::rename(source.join("codex"), source.join("old-codex")).unwrap();
        std::fs::write(source.join("codex"), b"replacement-bytes").unwrap();
        std::fs::set_permissions(source.join("codex"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let (retained_bytes, _) = promoted
            .command()
            .executable()
            .read_regular_file_stable_bounded(1024)
            .unwrap();
        assert_eq!(retained_bytes, b"exact-executable");
        assert!(
            runtime
                .bind_admitted_realization_member_command(&mount, Path::new("codex"), &expected)
                .is_err()
        );
        assert!(
            runtime
                .bind_admitted_realization_member_command(
                    &mount,
                    Path::new("codex"),
                    &"0".repeat(64),
                )
                .is_err()
        );
        assert!(
            runtime
                .bind_admitted_realization_member_command(&mount, Path::new("../codex"), &expected)
                .is_err()
        );
        std::fs::write(source.join("codex"), b"exact-executable").unwrap();
        std::fs::set_permissions(source.join("codex"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(
            runtime
                .bind_admitted_realization_member_command(&mount, Path::new("codex"), &expected)
                .unwrap_err()
                .to_string()
                .contains("expected 0o755 or 0o555")
        );
    }

    #[test]
    fn a_realization_command_binds_at_0o755_or_0o555_and_no_other_full_mode() {
        use lillux::tree_entry::test_support::set_mode;

        let app_root = tempfile::tempdir().unwrap();
        let backend = resolved_backend();
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(backend.selection.clone());
        write_policy(app_root.path(), &policy);
        let runtime =
            IsolationRuntime::load_with_backend(app_root.path(), Some(Arc::new(backend))).unwrap();

        let source = app_root.path().join("platform");
        std::fs::create_dir_all(source.join("rust/bin")).unwrap();
        let cargo = source.join("rust/bin/cargo");
        std::fs::write(&cargo, b"exact-cargo").unwrap();
        let pinned = lillux::PinnedDirectory::open(&source).unwrap().unwrap();
        let mount = IsolationReadOnlyMountAuthority::new_execution_runtime(
            source.clone(),
            PathBuf::from("/ryeos/realizations/platform"),
            pinned.inherited_descriptor_authority().unwrap(),
        );
        let expected = lillux::sha256_hex(b"exact-cargo");
        let member = Path::new("rust/bin/cargo");

        // The large-object store's shared executable inode.
        set_mode(&cargo, 0o555).unwrap();
        let promoted = runtime
            .bind_admitted_realization_member_command(&mount, member, &expected)
            .unwrap();
        assert_eq!(promoted.command().identity().content_hash, expected);
        // Read-only, but not the exact pinned bytes: still refused.
        assert!(
            runtime
                .bind_admitted_realization_member_command(&mount, member, &"0".repeat(64))
                .is_err()
        );

        // A content tree's executable.
        set_mode(&cargo, 0o755).unwrap();
        runtime
            .bind_admitted_realization_member_command(&mount, member, &expected)
            .unwrap();

        // The set-id and sticky modes read as 0o755 once masked to 0o777, so
        // they are refused only because the full mode is checked.
        for mode in [0o775, 0o757, 0o4755, 0o2755, 0o1755, 0o554] {
            set_mode(&cargo, mode).unwrap();
            let refusal = runtime
                .bind_admitted_realization_member_command(&mount, member, &expected)
                .unwrap_err()
                .to_string();
            assert!(
                refusal.contains("expected 0o755 or 0o555"),
                "{mode:#o}: {refusal}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn verified_artifact_reuse_keeps_one_pinned_inode_across_parallel_reads() {
        let app_root = tempfile::tempdir().unwrap();
        let pinned_root = lillux::PinnedDirectory::open(app_root.path())
            .unwrap()
            .unwrap();
        let store = Arc::new(
            VerifiedArtifactStore::create(
                &pinned_root,
                &IsolationPolicy::disabled_for_authoring().limits,
            )
            .unwrap(),
        );
        let content = vec![0x5a; 256 * 1024];
        let content_hash = lillux::cas::sha256_hex(&content);
        let first = store
            .materialize(&content_hash, &content_hash, &content)
            .unwrap();
        let first_metadata = first.handle.file_identity().unwrap();

        // Reuse is anchored to the already-verified open inode, not a fresh
        // pathname lookup. Removing the name therefore cannot redirect later
        // readers, and each reader still re-hashes the pinned bytes.
        std::fs::remove_file(&first.path).unwrap();
        let before_reuse = first.handle.file_identity().unwrap();
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let workers = (0..8)
                .map(|_| {
                    let store = Arc::clone(&store);
                    let content_hash = content_hash.clone();
                    let start = &start;
                    scope.spawn(move || {
                        start.wait();
                        store
                            .existing(&content_hash, &content_hash)
                            .unwrap()
                            .unwrap()
                    })
                })
                .collect::<Vec<_>>();
            for worker in workers {
                let reused = worker.join().unwrap();
                let metadata = reused.handle.file_identity().unwrap();
                assert_eq!(metadata.device(), first_metadata.device());
                assert_eq!(metadata.inode(), first_metadata.inode());
            }
        });
        assert_eq!(first.handle.file_identity().unwrap(), before_reuse);
    }

    #[cfg(unix)]
    #[test]
    fn verified_artifact_reuse_refuses_instead_of_repairing_changed_permissions() {
        let app_root = tempfile::tempdir().unwrap();
        let pinned_root = lillux::PinnedDirectory::open(app_root.path())
            .unwrap()
            .unwrap();
        let store = VerifiedArtifactStore::create(
            &pinned_root,
            &IsolationPolicy::disabled_for_authoring().limits,
        )
        .unwrap();
        let hash = lillux::cas::sha256_hex(b"admitted bytes");
        let artifact = store.materialize(&hash, &hash, b"admitted bytes").unwrap();
        artifact.handle.set_regular_file_mode(0o700).unwrap();
        let changed = artifact.handle.file_identity().unwrap();
        assert!(
            store
                .existing(&hash, &hash)
                .unwrap_err()
                .to_string()
                .contains("protected permissions")
        );
        assert_eq!(artifact.handle.file_identity().unwrap(), changed);
    }

    #[cfg(unix)]
    #[test]
    fn verified_code_cache_hit_still_revalidates_mutable_source() {
        use std::os::unix::fs::PermissionsExt as _;

        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let mut runtime = IsolationRuntime::load(app_root.path()).unwrap();
        runtime.state = IsolationRuntimeState::Enforced;

        let project = tempfile::tempdir().unwrap();
        let command = project.path().join("python");
        std::fs::write(&command, b"first").unwrap();
        std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o755)).unwrap();
        let verified = IsolationVerifiedCode {
            source_path: command.clone(),
            content_hash: lillux::cas::sha256_hex(b"first"),
        };
        let namespace = CodeNamespace {
            project_destination: project.path(),
            canonical_project: project.path(),
            bundle_roots: &[],
            project_mirror: true,
        };
        runtime
            .prepare_verified_code(&verified, namespace, true)
            .unwrap();

        std::fs::write(&command, b"second").unwrap();
        let error = runtime
            .prepare_verified_code(&verified, namespace, true)
            .unwrap_err();
        assert!(error.to_string().contains("changed after verification"));
    }

    #[cfg(unix)]
    #[test]
    fn project_command_capture_is_descriptor_rooted_and_content_identified() {
        use std::os::unix::fs::PermissionsExt as _;

        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let mut runtime = IsolationRuntime::load(app_root.path()).unwrap();
        runtime.state = IsolationRuntimeState::Enforced;

        let project = tempfile::tempdir().unwrap();
        let command_dir = project.path().join(".venv/bin");
        std::fs::create_dir_all(&command_dir).unwrap();
        let command = command_dir.join("python");
        std::fs::write(&command, b"descriptor-rooted-python").unwrap();
        std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = lillux::PinnedDirectory::open(project.path())
            .unwrap()
            .unwrap();
        let root_identity = root.identity().unwrap();
        let live_access = IsolationLiveAccessAuthority::DescriptorRootedFixedParents {
            root: Arc::new(root),
            root_identity,
            denied_control_paths: ryeos_state::project_sync::live_execution_denied_control_paths()
                .into_iter()
                .map(PathBuf::from)
                .collect(),
            authorized_write_namespaces: vec!["project".to_string()],
        };

        let captured = runtime
            .capture_verified_command(&command, Some(project.path()), Some(&live_access))
            .unwrap();
        assert_eq!(captured.source_path, command);
        assert_eq!(
            captured.content_hash,
            lillux::cas::sha256_hex(b"descriptor-rooted-python")
        );
    }

    #[cfg(unix)]
    #[test]
    fn external_symlink_to_system_runtime_is_not_an_admitted_lexical_origin() {
        use std::os::unix::fs::symlink;

        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let mut runtime = IsolationRuntime::load(app_root.path()).unwrap();
        runtime.state = IsolationRuntimeState::Enforced;
        let project = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        let command = external.path().join("python");
        symlink("/bin/true", &command).unwrap();

        let error = runtime
            .capture_verified_command(&command, Some(project.path()), None)
            .unwrap_err();
        assert!(
            matches!(
                &error,
                EngineError::InterpreterNotAdmitted {
                    rule: crate::error::InterpreterRule::OutsideRuntimeSurfaces,
                    ..
                }
            ),
            "{error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn venv_interpreter_outside_the_surfaces_is_typed_not_admitted() {
        use std::os::unix::fs::PermissionsExt as _;

        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let mut runtime = IsolationRuntime::load(app_root.path()).unwrap();
        runtime.state = IsolationRuntimeState::Enforced;
        let project = tempfile::tempdir().unwrap();
        let venv = tempfile::tempdir().unwrap();
        let bin = venv.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let command = bin.join("python");
        std::fs::write(&command, b"venv-python").unwrap();
        std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o755)).unwrap();

        let error = runtime
            .capture_verified_command(&command, Some(project.path()), None)
            .unwrap_err();
        let EngineError::InterpreterNotAdmitted {
            command: refused_command,
            rule,
            ..
        } = &error
        else {
            panic!("a venv interpreter must be typed not admitted: {error:?}");
        };
        assert_eq!(refused_command, &command);
        assert_eq!(*rule, crate::error::InterpreterRule::OutsideRuntimeSurfaces);
        let message = error.to_string();
        assert!(message.contains("/usr, /bin, /lib, /lib64"), "{message}");
        assert!(
            message.contains(&command.display().to_string()),
            "{message}"
        );

        let (_, origin) = classify_command_origin(&command, Some(project.path())).unwrap();
        assert_eq!(origin, CommandOrigin::NotAdmitted);
    }

    #[cfg(unix)]
    #[test]
    fn project_symlink_to_an_outside_interpreter_is_typed_not_admitted() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::fs::symlink;

        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let mut runtime = IsolationRuntime::load(app_root.path()).unwrap();
        runtime.state = IsolationRuntimeState::Enforced;
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("python3");
        std::fs::write(&target, b"outside-python").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir_all(project.path().join(".venv/bin")).unwrap();
        let command = project.path().join(".venv/bin/python");
        symlink(&target, &command).unwrap();

        let error = runtime
            .capture_verified_command(&command, Some(project.path()), None)
            .unwrap_err();
        assert!(
            matches!(&error, EngineError::InterpreterNotAdmitted { .. }),
            "{error:?}"
        );
        let (canonical, origin) = classify_command_origin(&command, Some(project.path())).unwrap();
        assert_eq!(origin, CommandOrigin::NotAdmitted);
        assert_eq!(canonical, std::fs::canonicalize(&target).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn classify_command_origin_agrees_with_capture_on_admitted_origins() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".venv/bin")).unwrap();
        let link = project.path().join(".venv/bin/python");
        symlink("/bin/true", &link).unwrap();
        let local = project.path().join("run.sh");
        std::fs::write(&local, b"#!/bin/sh\n").unwrap();

        assert_eq!(
            classify_command_origin(&link, Some(project.path()))
                .unwrap()
                .1,
            CommandOrigin::ProjectLinkToSystemSurface
        );
        assert_eq!(
            classify_command_origin(&local, Some(project.path()))
                .unwrap()
                .1,
            CommandOrigin::LiveProject
        );
        assert_eq!(
            classify_command_origin(Path::new("/bin/true"), None)
                .unwrap()
                .1,
            CommandOrigin::SystemSurface
        );
        // A project path judged with no live project is outside every surface.
        assert_eq!(
            classify_command_origin(&local, None).unwrap().1,
            CommandOrigin::NotAdmitted
        );
    }

    #[cfg(unix)]
    #[test]
    fn parent_components_cannot_bypass_project_or_system_lexical_origins() {
        use std::os::unix::fs::symlink;

        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let mut runtime = IsolationRuntime::load(app_root.path()).unwrap();
        runtime.state = IsolationRuntimeState::Enforced;
        let parent = tempfile::tempdir().unwrap();
        let project = parent.path().join("project");
        let external = parent.path().join("external");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(&external).unwrap();
        symlink("/bin/true", external.join("python")).unwrap();

        let project_escape = project.join("../external/python");
        let error = runtime
            .capture_verified_command(&project_escape, Some(&project), None)
            .unwrap_err();
        assert!(error.to_string().contains("not lexically normalized"));

        let system_escape = PathBuf::from("/usr/../../tmp/python");
        let error = runtime
            .capture_verified_command(&system_escape, Some(&project), None)
            .unwrap_err();
        assert!(error.to_string().contains("not lexically normalized"));
    }

    #[cfg(unix)]
    #[test]
    fn project_runtime_symlink_refuses_replaced_root_binding() {
        use std::os::unix::fs::symlink;

        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let mut runtime = IsolationRuntime::load(app_root.path()).unwrap();
        runtime.state = IsolationRuntimeState::Enforced;

        let parent = tempfile::tempdir().unwrap();
        let project = parent.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let root = lillux::PinnedDirectory::open(&project).unwrap().unwrap();
        let root_identity = root.identity().unwrap();
        let live_access = IsolationLiveAccessAuthority::DescriptorRootedFixedParents {
            root: Arc::new(root),
            root_identity,
            denied_control_paths: ryeos_state::project_sync::live_execution_denied_control_paths()
                .into_iter()
                .map(PathBuf::from)
                .collect(),
            authorized_write_namespaces: vec!["project".to_string()],
        };

        std::fs::rename(&project, parent.path().join("original-project")).unwrap();
        std::fs::create_dir_all(project.join(".venv/bin")).unwrap();
        let command = project.join(".venv/bin/python");
        symlink("/bin/true", &command).unwrap();

        let error = runtime
            .capture_verified_command(&command, Some(&project), Some(&live_access))
            .unwrap_err();
        assert!(error.to_string().contains("path binding changed"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn original_prepared_command_refuses_missing_and_data_only_owners() {
        let target = lillux::sealed_memfd(c"unselected-target", b"data").unwrap();
        let identity = IsolationVerifiedCode {
            source_path: "/admitted/owner".into(),
            content_hash: lillux::sha256_hex(b"data"),
        };
        assert!(retain_original_prepared_command(None, &target).is_err());
        assert!(
            retain_original_prepared_command(
                Some(IsolationCommandAuthorityRef::Revalidate(&identity)),
                &target,
            )
            .is_err()
        );
        assert!(target.file_identity().is_ok());
    }

    #[cfg(target_os = "linux")]
    fn original_retention_control_command() -> IsolationDescriptorBoundCommand {
        let bytes = b"original command retention component control";
        let executable =
            lillux::sealed_executable_memfd(c"original-command-control", bytes).unwrap();
        let file_identity = descriptor_file_identity(&executable).unwrap();
        IsolationDescriptorBoundCommand::new(
            IsolationVerifiedCode {
                source_path: "/admitted/owner".into(),
                content_hash: lillux::sha256_hex(bytes),
            },
            executable,
            file_identity,
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn original_prepared_command_refuses_different_inode_with_identical_bytes() {
        let command = original_retention_control_command();
        let replacement = original_retention_control_command();
        assert_eq!(command.identity(), replacement.identity());
        assert!(
            retain_original_prepared_command(
                Some(IsolationCommandAuthorityRef::DescriptorBound(&command)),
                replacement.executable(),
            )
            .is_err()
        );
        assert!(command.executable().file_identity().is_ok());
        assert!(replacement.executable().file_identity().is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn original_prepared_command_retains_exact_owner_after_source_drop() {
        let command = original_retention_control_command();
        let retained = retain_original_prepared_command(
            Some(IsolationCommandAuthorityRef::DescriptorBound(&command)),
            command.executable(),
        )
        .unwrap();
        assert!(retained.same_binding_as(&command.clone().into()).unwrap());
        let before = command.file_identity();
        drop(command);
        let IsolationAdmittedCommand::DescriptorBound(command) = retained else {
            panic!("retention changed command variant");
        };
        assert_eq!(
            descriptor_file_identity(command.executable()).unwrap(),
            before
        );
        validate_descriptor_bound_command(&command).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn original_prepared_member_retains_root_and_destination_distinctions() {
        let command = original_retention_control_command();
        let root_a = tempfile::tempdir().unwrap();
        let root_b = tempfile::tempdir().unwrap();
        let root_a = lillux::PinnedDirectory::open(root_a.path())
            .unwrap()
            .unwrap();
        let root_b = lillux::PinnedDirectory::open(root_b.path())
            .unwrap()
            .unwrap();
        let member = IsolationRealizationMemberCommand::new(
            command.clone(),
            root_a.identity().unwrap(),
            "/runtime/selected".into(),
        );
        let retained = retain_original_prepared_command(
            Some(IsolationCommandAuthorityRef::RealizationMember(&member)),
            command.executable(),
        )
        .unwrap();
        assert!(retained.same_binding_as(&member.clone().into()).unwrap());
        let other_root = IsolationRealizationMemberCommand::new(
            command.clone(),
            root_b.identity().unwrap(),
            "/runtime/selected".into(),
        );
        let other_destination = IsolationRealizationMemberCommand::new(
            command,
            root_a.identity().unwrap(),
            "/runtime/substituted".into(),
        );
        assert!(!retained.same_binding_as(&other_root.into()).unwrap());
        assert!(!retained.same_binding_as(&other_destination.into()).unwrap());
        drop(member);
        let IsolationAdmittedCommand::RealizationMember(member) = retained else {
            panic!("retention discarded member tree placement");
        };
        validate_descriptor_bound_command(member.command()).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn original_prepared_tree_refuses_substitution_and_retains_live_root() {
        let source = tempfile::tempdir().unwrap();
        let foreign = tempfile::tempdir().unwrap();
        let root = lillux::PinnedDirectory::open(source.path())
            .unwrap()
            .unwrap();
        let other = lillux::PinnedDirectory::open(foreign.path())
            .unwrap()
            .unwrap();
        let member: IsolationAdmittedCommand = IsolationRealizationMemberCommand::new(
            original_retention_control_command(),
            root.identity().unwrap(),
            "/runtime/selected".into(),
        )
        .into();
        let mount = IsolationReadOnlyMountAuthority::new_execution_runtime(
            source.path().into(),
            "/runtime/selected".into(),
            root.inherited_descriptor_authority().unwrap(),
        );
        let replacement = IsolationReadOnlyMountAuthority::new_execution_runtime(
            foreign.path().into(),
            "/runtime/selected".into(),
            other.inherited_descriptor_authority().unwrap(),
        );
        let wrong_destination = IsolationReadOnlyMountAuthority::new_execution_runtime(
            source.path().into(),
            "/runtime/other".into(),
            root.inherited_descriptor_authority().unwrap(),
        );
        assert!(retain_original_prepared_tree(&member, &[]).is_err());
        assert!(retain_original_prepared_tree(&member, &[replacement]).is_err());
        assert!(retain_original_prepared_tree(&member, &[wrong_destination]).is_err());
        let identity = root.identity().unwrap();
        let retained = retain_original_prepared_tree(&member, &[mount])
            .unwrap()
            .unwrap();
        drop(root);
        assert_eq!(retained.directory_identity().unwrap(), identity);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn admitted_nonexecutable_cas_blob_becomes_a_hash_checked_sealed_command() {
        use std::os::unix::fs::PermissionsExt as _;

        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let source_dir = tempfile::tempdir().unwrap();
        let source_path = source_dir.path().join("cas-blob");
        let bytes = std::fs::read("/bin/echo").unwrap();
        std::fs::write(&source_path, &bytes).unwrap();
        std::fs::set_permissions(&source_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let identity = IsolationVerifiedCode {
            source_path: source_path.clone(),
            content_hash: lillux::cas::sha256_hex(&bytes),
        };

        let command = runtime
            .bind_admitted_verified_command(
                identity.clone(),
                std::fs::File::open(&source_path).unwrap(),
            )
            .unwrap();
        assert_eq!(command.identity(), &identity);
        assert_ne!(
            command.executable().file_identity().unwrap().mode() & 0o111,
            0
        );
        assert!(
            lillux::descriptor_seals::memfd_seals(
                command.executable().inherited_descriptor().unwrap() as i32
            )
            .is_ok(),
            "retained command must be a sealed memfd"
        );

        let mut wrong_identity = identity;
        wrong_identity.content_hash = "0".repeat(64);
        let error = runtime
            .bind_admitted_verified_command(
                wrong_identity,
                std::fs::File::open(&source_path).unwrap(),
            )
            .unwrap_err();
        assert!(error.to_string().contains("failed its content check"));
        match error {
            EngineError::ExecutableNotPinned { reason, .. } => {
                assert_eq!(reason.code(), "executable_not_pinned_content_mismatch");
            }
            other => {
                panic!("an unpinned executable must be refused with its typed code: {other:?}")
            }
        }

        let malformed = IsolationVerifiedCode {
            source_path: source_path.clone(),
            content_hash: "not-a-digest".to_owned(),
        };
        match runtime
            .bind_admitted_verified_command(malformed, std::fs::File::open(&source_path).unwrap())
            .unwrap_err()
        {
            EngineError::ExecutableNotPinned { reason, .. } => {
                assert_eq!(reason.code(), "executable_not_pinned_invalid_digest");
            }
            other => panic!("a malformed digest must be refused with its typed code: {other:?}"),
        }

        let relative = IsolationVerifiedCode {
            source_path: PathBuf::from("relative/cas-blob"),
            content_hash: lillux::cas::sha256_hex(&bytes),
        };
        match runtime
            .bind_admitted_verified_command(relative, std::fs::File::open(&source_path).unwrap())
            .unwrap_err()
        {
            EngineError::ExecutableNotPinned { reason, .. } => {
                assert_eq!(reason.code(), "executable_not_pinned_invalid_source_path");
            }
            other => panic!("a relative source must be refused with its typed code: {other:?}"),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn disabled_descriptor_bound_command_seals_retained_fd_without_reopening_path() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let cache = tempfile::tempdir().unwrap();
        let command_path = cache.path().join("ordinary-executor-cache-entry");
        // A script, not a copied host binary: Ubuntu's multi-call coreutils
        // refuse to run under another file name, and this fixture is about
        // descriptor retention, not the host's utilities.
        let admitted_bytes = b"#!/bin/sh\nprintf '%s\\n' \"$1\"\n".to_vec();
        std::fs::write(&command_path, &admitted_bytes).unwrap();
        std::fs::set_permissions(&command_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let executable = lillux::PinnedDirectory::open(cache.path())
            .unwrap()
            .unwrap()
            .open_inherited_regular(command_path.file_name().unwrap(), false)
            .unwrap()
            .unwrap();
        let original_inode = executable.file_identity().unwrap().inode();
        assert!(
            lillux::descriptor_seals::memfd_seals(executable.inherited_descriptor().unwrap() as i32)
                .is_err(),
            "fixture must begin as an ordinary unsealed cache file"
        );
        let retained_inode_path = cache.path().join("retained-original-inode");
        std::fs::rename(&command_path, &retained_inode_path).unwrap();
        std::fs::write(&command_path, vec![0_u8; admitted_bytes.len()]).unwrap();
        std::fs::set_permissions(&command_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_ne!(
            std::fs::metadata(&command_path).unwrap().ino(),
            original_inode,
            "fixture replacement must occupy a different pathname inode"
        );
        let original_identity = descriptor_file_identity(&executable).unwrap();
        let command = IsolationDescriptorBoundCommand::new(
            IsolationVerifiedCode {
                source_path: command_path.clone(),
                content_hash: lillux::cas::sha256_hex(&admitted_bytes),
            },
            executable,
            original_identity,
        );

        let applied = runtime
            .apply_with_provenance(
                lillux::SubprocessRequest {
                    cmd: command_path.to_string_lossy().into_owned(),
                    argv0: None,
                    args: vec!["admitted".to_string()],
                    cwd: Some(app_root.path().to_string_lossy().into_owned()),
                    envs: Vec::new(),
                    stdin_data: None,
                    timeout: 1.0,
                    limits: None,
                    inherited_fds: Vec::new(),
                    inherited_fd_mappings: Vec::new(),
                    supervised_status: None,
                },
                IsolationLaunchContext {
                    immutable_project: None,
                    workspace_view: None,
                    project_path: app_root.path(),
                    project_authority: IsolationProjectAuthority::ReadOnly,
                    filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
                    live_access: None,
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: None,
                    captured_callback_socket: false,
                    bundle_roots: &[],
                    verified_code: std::slice::from_ref(command.identity()),
                    verified_command: Some(&command),
                    external_read_only_mounts: &[],
                    writable_runtime_view_mounts: &[],
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "tool:tests/descriptor-bound-disabled",
                    thread_id: "T-descriptor-bound-disabled",
                    verbatim_env_names: &[],
                },
            )
            .unwrap();
        assert!(applied.request.cmd.starts_with("/proc/self/fd/"));
        assert_eq!(
            applied.request.argv0.as_deref(),
            Some(command_path.to_str().unwrap())
        );
        assert_eq!(applied.request.inherited_fds.len(), 1);

        let mutated_bytes = vec![0_u8; admitted_bytes.len()];
        std::fs::write(&retained_inode_path, &mutated_bytes).unwrap();
        assert_eq!(
            std::fs::metadata(&retained_inode_path).unwrap().ino(),
            original_inode,
            "mutation must target the already-open original inode"
        );

        let prepared = &applied.request.inherited_fds[0];
        let (prepared_bytes, _) = prepared
            .read_regular_file_stable_bounded(admitted_bytes.len() as u64)
            .unwrap();
        assert_eq!(prepared_bytes, admitted_bytes);
        // F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE
        let required_seals = 0x1 | 0x2 | 0x4 | 0x8;
        let seals =
            lillux::descriptor_seals::memfd_seals(prepared.inherited_descriptor().unwrap() as i32)
                .unwrap();
        assert_eq!(seals & required_seals, required_seals);
        assert_ne!(prepared.file_identity().unwrap().mode() & 0o111, 0);
        assert!(std::fs::write(prepared.path(), b"mutate").is_err());
        assert_eq!(
            applied.provenance.command_delivery,
            Some(IsolationCommandDelivery::SealedCopy)
        );

        let result = lillux::run(applied.request);
        assert!(result.success, "stderr: {}", result.stderr);
        assert_eq!(result.stdout.trim_end(), "admitted");
    }

    #[test]
    fn disabled_runtime_executes_restartable_command_through_pinned_descriptor() {
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let captured = runtime
            .capture_verified_command(Path::new("/bin/true"), None, None)
            .expect("disabled isolation still retains an executable-integrity store");
        let request = lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: Some(app_root.path().to_string_lossy().into_owned()),
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        let applied = runtime
            .apply_with_provenance(
                request,
                IsolationLaunchContext {
                    immutable_project: None,
                    workspace_view: None,
                    project_path: app_root.path(),
                    project_authority: IsolationProjectAuthority::ReadOnly,
                    filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
                    live_access: None,
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: None,
                    captured_callback_socket: false,
                    bundle_roots: &[],
                    verified_code: std::slice::from_ref(&captured),
                    verified_command: Some(&captured),
                    external_read_only_mounts: &[],
                    writable_runtime_view_mounts: &[],
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "tool:tests/verified-command",
                    thread_id: "T-verified-command",
                    verbatim_env_names: &[],
                },
            )
            .unwrap();
        assert!(applied.request.cmd.starts_with("/proc/self/fd/"));
        assert_eq!(applied.request.argv0.as_deref(), Some("/bin/true"));
        assert_eq!(applied.request.inherited_fds.len(), 1);
        assert!(std::fs::write(applied.request.inherited_fds[0].path(), b"mutate").is_err());
        // A root-owned system command runs from its own inode, so a multi-call
        // binary's self lookup names the real file; a root daemon can write
        // every file and therefore seals a copy.
        if lillux::guest_account::effective_uid().unwrap() == 0 {
            assert_eq!(
                applied.provenance.command_delivery,
                Some(IsolationCommandDelivery::SealedCopy)
            );
        } else {
            assert_eq!(
                applied.provenance.command_delivery,
                Some(IsolationCommandDelivery::VerifiedHostInode)
            );
            assert_eq!(
                std::fs::read_link(applied.request.inherited_fds[0].path()).unwrap(),
                std::fs::canonicalize("/bin/true").unwrap()
            );
        }
        assert!(lillux::run(applied.request).success);
    }

    #[cfg(target_os = "linux")]
    fn apply_admitted_host_command(
        runtime: &IsolationRuntime,
        work: &Path,
        admitted_bytes: &[u8],
        host_origin: &Path,
    ) -> Result<AppliedIsolationLaunch, EngineError> {
        let blob = work.join("blob");
        std::fs::write(&blob, admitted_bytes).unwrap();
        let content_hash = lillux::cas::sha256_hex(admitted_bytes);
        let execution_path = PathBuf::from("/ryeos/admitted-direct-command")
            .join(&content_hash)
            .join(host_origin.file_name().unwrap());
        let command = runtime
            .bind_admitted_verified_command(
                IsolationVerifiedCode {
                    source_path: execution_path.clone(),
                    content_hash,
                },
                std::fs::File::open(&blob).unwrap(),
            )
            .unwrap()
            .with_host_origin(Some(host_origin.to_path_buf()));
        runtime.apply_with_provenance(
            lillux::SubprocessRequest {
                cmd: execution_path.to_string_lossy().into_owned(),
                argv0: None,
                args: Vec::new(),
                cwd: Some(work.to_string_lossy().into_owned()),
                envs: Vec::new(),
                stdin_data: None,
                timeout: 1.0,
                limits: None,
                inherited_fds: Vec::new(),
                inherited_fd_mappings: Vec::new(),
                supervised_status: None,
            },
            IsolationLaunchContext {
                immutable_project: None,
                workspace_view: None,
                project_path: work,
                project_authority: IsolationProjectAuthority::ReadOnly,
                filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
                network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
                live_access: None,
                state_root: None,
                bundle_state_home: None,
                checkpoint_dir: None,
                checkpoint_authority: None,
                daemon_socket_path: None,
                captured_callback_socket: false,
                bundle_roots: &[],
                verified_code: std::slice::from_ref(command.identity()),
                verified_command: Some(&command),
                external_read_only_mounts: &[],
                writable_runtime_view_mounts: &[],
                producer_prepared_mounts: &[],
                target_channels: &[],
                target_sealed_payloads: &[],
                item_ref: "tool:tests/admitted-host-command",
                thread_id: "T-admitted-host-command",
                verbatim_env_names: &[],
            },
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn disabled_admitted_command_runs_from_its_unwritable_host_origin() {
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let origin = std::fs::canonicalize("/bin/true").unwrap();
        let applied = apply_admitted_host_command(
            &runtime,
            app_root.path(),
            &std::fs::read(&origin).unwrap(),
            &origin,
        )
        .unwrap();
        if lillux::guest_account::effective_uid().unwrap() == 0 {
            assert_eq!(
                applied.provenance.command_delivery,
                Some(IsolationCommandDelivery::SealedCopy)
            );
        } else {
            assert_eq!(
                applied.provenance.command_delivery,
                Some(IsolationCommandDelivery::VerifiedHostInode)
            );
            assert_eq!(
                std::fs::read_link(applied.request.inherited_fds[0].path()).unwrap(),
                origin
            );
        }
        assert!(lillux::run(applied.request).success);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn disabled_admitted_command_refuses_a_host_origin_with_other_bytes() {
        if lillux::guest_account::effective_uid().unwrap() == 0 {
            return;
        }
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let origin = std::fs::canonicalize("/bin/true").unwrap();
        let error =
            apply_admitted_host_command(&runtime, app_root.path(), b"#!/bin/sh\nexit 0\n", &origin)
                .err()
                .expect("an origin that no longer carries the admitted bytes must refuse");
        assert!(
            error.to_string().contains("changed after verification"),
            "{error}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn disabled_runtime_seals_a_command_the_daemon_could_change() {
        use std::os::unix::fs::PermissionsExt as _;

        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".ryeos")).unwrap();
        let command = project.path().join("owned-command");
        std::fs::write(&command, b"#!/bin/sh\nprintf sealed\n").unwrap();
        std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o755)).unwrap();
        let captured = runtime
            .capture_verified_command(&command, Some(project.path()), None)
            .unwrap();
        let applied = runtime
            .apply_with_provenance(
                lillux::SubprocessRequest {
                    cmd: command.to_string_lossy().into_owned(),
                    argv0: None,
                    args: Vec::new(),
                    cwd: Some(project.path().to_string_lossy().into_owned()),
                    envs: Vec::new(),
                    stdin_data: None,
                    timeout: 1.0,
                    limits: None,
                    inherited_fds: Vec::new(),
                    inherited_fd_mappings: Vec::new(),
                    supervised_status: None,
                },
                IsolationLaunchContext {
                    immutable_project: None,
                    workspace_view: None,
                    project_path: project.path(),
                    project_authority: IsolationProjectAuthority::ReadOnly,
                    filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
                    live_access: None,
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: None,
                    captured_callback_socket: false,
                    bundle_roots: &[],
                    verified_code: std::slice::from_ref(&captured),
                    verified_command: Some(&captured),
                    external_read_only_mounts: &[],
                    writable_runtime_view_mounts: &[],
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "tool:tests/owned-command",
                    thread_id: "T-owned-command",
                    verbatim_env_names: &[],
                },
            )
            .unwrap();
        assert_eq!(
            applied.provenance.command_delivery,
            Some(IsolationCommandDelivery::SealedCopy)
        );
        std::fs::write(&command, b"#!/bin/sh\nprintf mutated\n").unwrap();
        assert!(std::fs::write(applied.request.inherited_fds[0].path(), b"mutate").is_err());
        let result = lillux::run(applied.request);
        assert!(result.success, "stderr: {}", result.stderr);
        assert_eq!(result.stdout, "sealed");
    }

    #[cfg(unix)]
    #[test]
    fn disabled_runtime_seals_and_rewrites_all_verified_code_before_exec() {
        use std::os::unix::fs::PermissionsExt as _;

        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".ryeos")).unwrap();
        let tool = project.path().join("tool.sh");
        std::fs::write(&tool, b"printf admitted").unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let tool_identity = IsolationVerifiedCode {
            source_path: tool.clone(),
            content_hash: lillux::cas::sha256_hex(b"printf admitted"),
        };
        let command = runtime
            .capture_verified_command(Path::new("/bin/sh"), None, None)
            .unwrap();
        let verified_code = [tool_identity, command.clone()];
        let applied = runtime
            .apply_with_provenance(
                lillux::SubprocessRequest {
                    cmd: "/bin/sh".to_string(),
                    argv0: None,
                    args: vec![tool.to_string_lossy().into_owned()],
                    cwd: Some(project.path().to_string_lossy().into_owned()),
                    envs: Vec::new(),
                    stdin_data: None,
                    timeout: 1.0,
                    limits: None,
                    inherited_fds: Vec::new(),
                    inherited_fd_mappings: Vec::new(),
                    supervised_status: None,
                },
                IsolationLaunchContext {
                    immutable_project: None,
                    workspace_view: None,
                    project_path: project.path(),
                    project_authority: IsolationProjectAuthority::ReadOnly,
                    filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
                    live_access: None,
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: None,
                    captured_callback_socket: false,
                    bundle_roots: &[],
                    verified_code: &verified_code,
                    verified_command: Some(&command),
                    external_read_only_mounts: &[],
                    writable_runtime_view_mounts: &[],
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "tool:tests/sealed-code",
                    thread_id: "T-sealed-code",
                    verbatim_env_names: &[],
                },
            )
            .unwrap();
        assert!(applied.request.args[0].starts_with("/proc/self/fd/"));
        assert_eq!(applied.request.inherited_fds.len(), 2);

        std::fs::write(&tool, b"printf mutated").unwrap();
        for handle in &applied.request.inherited_fds {
            assert!(std::fs::write(handle.path(), b"mutate").is_err());
        }
        let result = lillux::run(applied.request);
        assert!(result.success, "stderr: {}", result.stderr);
        assert_eq!(result.stdout, "admitted");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn enforced_runtime_hands_verified_code_identity_to_runtime_loader() {
        let app_root = tempfile::tempdir().unwrap();
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(resolved_backend().selection.clone());
        policy.filesystem.readable = vec!["{verified_code}".to_string()];
        policy.filesystem.writable = vec!["{project}".to_string()];
        write_policy(app_root.path(), &policy);

        let mut backend = resolved_backend();
        backend.effective_capabilities = BTreeSet::from([
            IsolationCapability::FilesystemPrivateRoot,
            IsolationCapability::FilesystemFdReadOnly,
            IsolationCapability::FilesystemFdWritable,
            IsolationCapability::FilesystemOrderedOverlays,
            IsolationCapability::FilesystemFixedParentViews,
            IsolationCapability::FilesystemPrivateTmp,
            IsolationCapability::FilesystemPidNamespaceProc,
            IsolationCapability::DevicesMinimal,
            IsolationCapability::EnvironmentExact,
            IsolationCapability::NetworkIsolated,
            IsolationCapability::NetworkHost,
            IsolationCapability::ProcessHostPidNamespace,
            IsolationCapability::ProcessIsolatedPidNamespace,
            IsolationCapability::ProcessTargetPidReporting,
            IsolationCapability::LifecycleSharedProcessGroup,
        ]);
        backend.declaration.capabilities = backend.effective_capabilities.clone();
        let mut runtime =
            IsolationRuntime::load_with_backend(app_root.path(), Some(Arc::new(backend))).unwrap();

        // Exercise compilation against the broader node ceiling without
        // provisioning a native provider in this unit fixture. This is not
        // generation qualification; the separate refusal/native tests own it.
        runtime.inspection.filesystem.proc_filesystem =
            ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespaceNested;

        let project = tempfile::tempdir().unwrap();
        let tool = project.path().join(".ryeos/tools/probe/tool.py");
        let admitted_source_parent = tempfile::tempdir().unwrap();
        let admitted_source = admitted_source_parent.path().join("source");
        std::fs::create_dir(&admitted_source).unwrap();
        std::fs::write(admitted_source.join("tool.py"), b"print('sealed')\n").unwrap();
        std::fs::write(admitted_source.join("helper.py"), b"VALUE = 'sibling'\n").unwrap();
        let admitted_source_root = lillux::PinnedDirectory::open(&admitted_source)
            .unwrap()
            .unwrap();
        let admitted_mount = IsolationReadOnlyMountAuthority::new(
            admitted_source.clone(),
            tool.parent().unwrap().to_path_buf(),
            admitted_source_root
                .inherited_descriptor_authority()
                .unwrap(),
        );
        assert!(
            !tool.exists(),
            "namespace target must not exist before launch"
        );
        let verified = IsolationVerifiedCode {
            source_path: tool.clone(),
            content_hash: lillux::cas::sha256_hex(b"print('sealed')\n"),
        };
        let root = lillux::PinnedDirectory::open(project.path())
            .unwrap()
            .unwrap();
        let root_identity = root.identity().unwrap();
        let live_access = IsolationLiveAccessAuthority::DescriptorRootedFixedParents {
            root: Arc::new(root),
            root_identity,
            denied_control_paths: ryeos_state::project_sync::live_execution_denied_control_paths()
                .into_iter()
                .map(PathBuf::from)
                .collect(),
            authorized_write_namespaces: vec!["project".to_string()],
        };
        let applied = runtime
            .apply_with_provenance(
                lillux::SubprocessRequest {
                    cmd: "/bin/true".to_string(),
                    argv0: None,
                    args: vec![tool.to_string_lossy().into_owned()],
                    cwd: Some(project.path().to_string_lossy().into_owned()),
                    envs: Vec::new(),
                    stdin_data: None,
                    timeout: 1.0,
                    limits: None,
                    inherited_fds: Vec::new(),
                    inherited_fd_mappings: Vec::new(),
                    supervised_status: None,
                },
                IsolationLaunchContext {
                    immutable_project: None,
                    workspace_view: None,
                    project_path: project.path(),
                    project_authority: IsolationProjectAuthority::External,
                    filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
                    live_access: Some(&live_access),
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: None,
                    captured_callback_socket: false,
                    bundle_roots: &[],
                    verified_code: std::slice::from_ref(&verified),
                    verified_command: None,
                    external_read_only_mounts: std::slice::from_ref(&admitted_mount),
                    writable_runtime_view_mounts: &[],
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "tool:tests/enforced-handoff",
                    thread_id: "T-enforced-handoff",
                    verbatim_env_names: &[],
                },
            )
            .unwrap();

        let (request_bytes, _) = applied
            .request
            .inherited_fds
            .last()
            .unwrap()
            .read_regular_file_stable_bounded(ryeos_isolation_protocol::MAX_REQUEST_BYTES as u64)
            .unwrap();
        let request: serde_json::Value = serde_json::from_slice(&request_bytes).unwrap();
        assert_eq!(
            request["plan"]["shared_process_group"], true,
            "ordinary compilation must retain strict-group containment"
        );
        assert_eq!(request["plan"]["nested_sandbox"], false);
        assert_eq!(request["plan"]["proc_filesystem"], "pid_namespace");
        let typed_request: AdapterLaunchRequest = serde_json::from_slice(&request_bytes).unwrap();
        let source_tree_mount = typed_request
            .plan
            .mounts
            .iter()
            .find(|mount| {
                mount.destination.as_str() == tool.parent().unwrap().to_string_lossy()
                    && mount.layer == 30
            })
            .expect("compiled plan retains the complete admitted source tree");
        let source_tree_authority = typed_request
            .authorities
            .iter()
            .find(|authority| authority.id == source_tree_mount.source)
            .expect("source-tree mount has one inherited descriptor authority");
        let retained_source_tree = applied
            .request
            .inherited_fds
            .iter()
            .find(|handle| {
                handle.inherited_descriptor().ok() == Some(source_tree_authority.inherited_fd)
            })
            .expect("compiled subprocess retains the source-tree descriptor");
        let renamed_source = admitted_source_parent.path().join("source-renamed");
        std::fs::rename(&admitted_source, &renamed_source).unwrap();
        let helper = retained_source_tree
            .open_regular_descendant(Path::new("helper.py"))
            .unwrap()
            .expect("renaming the source root does not invalidate descriptor authority");
        let (helper_bytes, _) = helper.read_regular_file_stable_bounded(1024).unwrap();
        assert_eq!(helper_bytes, b"VALUE = 'sibling'\n");
        let handoff = request["plan"]["environment"]["values"][VERIFIED_CODE_MAP_ENV]
            .as_str()
            .expect("enforced plan carries verified-code loader handoff");
        let handoff: serde_json::Value = serde_json::from_str(handoff).unwrap();
        assert_eq!(handoff["version"], 1);
        let entries = handoff["entries"].as_object().unwrap();
        assert_eq!(entries.len(), 1);
        let (execution_path, identity) = entries.iter().next().unwrap();
        assert_eq!(execution_path, tool.to_string_lossy().as_ref());
        assert_eq!(identity["logical_path"], tool.to_string_lossy().as_ref());
        assert_eq!(identity["content_hash"], verified.content_hash);
        assert!(
            !tool.exists(),
            "descriptor-backed preparation must not populate the sparse host root"
        );

        // Once a namespace coordinate is covered by an admitted mount, a
        // same-path host file is never an alternate source. If that ambient
        // file matches the claimed digest but the admitted member does not,
        // preparation must still refuse.
        std::fs::create_dir_all(tool.parent().unwrap()).unwrap();
        std::fs::write(&tool, b"ambient decoy\n").unwrap();
        let decoy_identity = IsolationVerifiedCode {
            source_path: tool.clone(),
            content_hash: lillux::cas::sha256_hex(b"ambient decoy\n"),
        };
        let error = runtime
            .prepare_verified_code_from_admitted_mount(
                &decoy_identity,
                std::slice::from_ref(&admitted_mount),
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("failed its admitted-mount content check"),
            "{error}"
        );

        // Descriptor traversal refuses a symlink member instead of resolving
        // it to another member of (or outside) the admitted tree.
        use std::os::unix::fs::symlink;
        let link_source = tempfile::tempdir().unwrap();
        std::fs::write(link_source.path().join("real.py"), b"admitted\n").unwrap();
        symlink("real.py", link_source.path().join("tool.py")).unwrap();
        let link_source_root = lillux::PinnedDirectory::open(link_source.path())
            .unwrap()
            .unwrap();
        let link_destination = project.path().join("mounted-link");
        let link_mount = IsolationReadOnlyMountAuthority::new(
            link_source.path().to_path_buf(),
            link_destination.clone(),
            link_source_root.inherited_descriptor_authority().unwrap(),
        );
        let error = runtime
            .prepare_verified_code_from_admitted_mount(
                &IsolationVerifiedCode {
                    source_path: link_destination.join("tool.py"),
                    content_hash: lillux::cas::sha256_hex(b"admitted\n"),
                },
                std::slice::from_ref(&link_mount),
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("open verified code through admitted mount"),
            "{error}"
        );

        // Overlapping authorities do not acquire an implicit precedence.
        let broad_source = tempfile::tempdir().unwrap();
        let narrow_source = tempfile::tempdir().unwrap();
        let broad_root = lillux::PinnedDirectory::open(broad_source.path())
            .unwrap()
            .unwrap();
        let narrow_root = lillux::PinnedDirectory::open(narrow_source.path())
            .unwrap()
            .unwrap();
        let ambiguous_target = project.path().join("overlap/narrow/tool.py");
        let overlapping_mounts = [
            IsolationReadOnlyMountAuthority::new(
                broad_source.path().to_path_buf(),
                project.path().join("overlap"),
                broad_root.inherited_descriptor_authority().unwrap(),
            ),
            IsolationReadOnlyMountAuthority::new(
                narrow_source.path().to_path_buf(),
                project.path().join("overlap/narrow"),
                narrow_root.inherited_descriptor_authority().unwrap(),
            ),
        ];
        let error = runtime
            .prepare_verified_code_from_admitted_mount(
                &IsolationVerifiedCode {
                    source_path: ambiguous_target,
                    content_hash: "a".repeat(64),
                },
                &overlapping_mounts,
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("matches multiple admitted read-only mounts"),
            "{error}"
        );

        let error = runtime
            .prepare_verified_code_from_admitted_mount(
                &IsolationVerifiedCode {
                    source_path: admitted_mount.destination().to_path_buf(),
                    content_hash: "a".repeat(64),
                },
                std::slice::from_ref(&admitted_mount),
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("names an admitted tree root instead of one regular member"),
            "{error}"
        );

        let state_destination = project.path().join("state-overlay");
        let state_mount = IsolationReadOnlyMountAuthority::new_state_overlay(
            admitted_source.clone(),
            state_destination.clone(),
            admitted_source_root
                .inherited_descriptor_authority()
                .unwrap(),
        );
        let error = runtime
            .prepare_verified_code_from_admitted_mount(
                &IsolationVerifiedCode {
                    source_path: state_destination.join("tool.py"),
                    content_hash: verified.content_hash.clone(),
                },
                std::slice::from_ref(&state_mount),
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("covered by an ineligible configuration mount"),
            "{error}"
        );

        let configuration_source = tempfile::tempdir().unwrap();
        let configuration_path = configuration_source.path().join("policy");
        std::fs::write(&configuration_path, b"closed=true\n").unwrap();
        let configuration_file =
            lillux::open_pinned_regular_file_no_follow(&configuration_path).unwrap();
        let configuration = IsolationReadOnlyMountAuthority::new_runtime_configuration(
            configuration_path.clone(),
            PathBuf::from("/etc/qualification/runtime.conf"),
            configuration_file.inherited_descriptor_authority().unwrap(),
        )
        .unwrap();
        std::fs::write(&configuration_path, b"closed=false\n").unwrap();
        assert_eq!(
            configuration
                .source()
                .read_regular_file_stable_bounded(64)
                .unwrap()
                .0,
            b"closed=true\n"
        );
        let error = runtime
            .prepare_verified_code_from_admitted_mount(
                &IsolationVerifiedCode {
                    source_path: configuration.destination().to_path_buf(),
                    content_hash: lillux::sha256_hex(b"closed=true\n"),
                },
                std::slice::from_ref(&configuration),
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("ineligible configuration mount"),
            "{error}"
        );

        let error = runtime
            .prepare_verified_code_from_admitted_mount(
                &IsolationVerifiedCode {
                    source_path: admitted_mount.destination().join("../escape.py"),
                    content_hash: "a".repeat(64),
                },
                std::slice::from_ref(&admitted_mount),
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("must be absolute and normalized"),
            "{error}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn captured_execution_plan_has_no_ambient_system_mounts() {
        let app_root = tempfile::tempdir().unwrap();
        let network_inputs = tempfile::tempdir().unwrap();
        let network_source = network_inputs.path().join("resolver");
        std::fs::write(&network_source, b"exact transport input").unwrap();
        let network_destination = Path::new("/etc/qualification-network-input");
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(resolved_backend().selection.clone());
        policy.filesystem.readable = vec![
            "{node_public_identity}".to_string(),
            "{daemon_socket}".to_string(),
            "{bundle_roots}".to_string(),
            "{verified_code}".to_string(),
        ];
        policy.filesystem.writable = vec!["{project}".to_string(), "{checkpoint_dir}".to_string()];
        policy.network.mode = IsolationNetworkMode::Host;
        policy.network.runtime_files = vec![IsolationNetworkRuntimeFile {
            source: network_source,
            destination: network_destination.to_path_buf(),
            max_bytes: 64,
        }];
        write_policy(app_root.path(), &policy);

        let mut backend = resolved_backend();
        backend.effective_capabilities = BTreeSet::from([
            IsolationCapability::FilesystemPrivateRoot,
            IsolationCapability::FilesystemFdReadOnly,
            IsolationCapability::FilesystemFdWritable,
            IsolationCapability::FilesystemOrderedOverlays,
            IsolationCapability::FilesystemFixedParentViews,
            IsolationCapability::FilesystemPrivateTmp,
            IsolationCapability::DevicesMinimal,
            IsolationCapability::EnvironmentExact,
            IsolationCapability::NetworkIsolated,
            IsolationCapability::NetworkHost,
            IsolationCapability::ProcessHostPidNamespace,
            IsolationCapability::ProcessIsolatedPidNamespace,
            IsolationCapability::ProcessIsolatedPidNamespace,
            IsolationCapability::ProcessTargetPidReporting,
            IsolationCapability::LifecycleSharedProcessGroup,
        ]);
        backend.declaration.capabilities = backend.effective_capabilities.clone();
        let runtime =
            IsolationRuntime::load_with_backend(app_root.path(), Some(Arc::new(backend))).unwrap();
        let command = runtime
            .capture_verified_command(Path::new("/bin/true"), None, None)
            .unwrap();
        let project = runtime
            .runtime_workspaces
            .as_ref()
            .unwrap()
            .open_or_create_child(std::ffi::OsStr::new("captured-plan"), 0o700)
            .unwrap();
        let content_directory = tempfile::tempdir().unwrap();
        let content = lillux::PinnedDirectory::open(content_directory.path())
            .unwrap()
            .unwrap();
        let runtime_destination =
            Path::new(ryeos_state::objects::EXECUTION_RUNTIME_REALIZATIONS_ROOT).join("fixture");
        let runtime_mount = IsolationReadOnlyMountAuthority::new_execution_runtime(
            content.path().to_path_buf(),
            runtime_destination.clone(),
            content.inherited_descriptor_authority().unwrap(),
        );
        let project_destination = project.path().join("selected-input");
        let project_mount = IsolationReadOnlyMountAuthority::new(
            content.path().to_path_buf(),
            project_destination.clone(),
            content.inherited_descriptor_authority().unwrap(),
        );
        let node_state = app_root.path().join(crate::AI_DIR).join("state");
        let private_state = node_state.join("a-captured-state");
        // Force the old path-only order to put a layer-40 state overlay before
        // a layer-30 realization, independent of the temporary root's prefix.
        assert!(private_state.join("baseline") < project_destination);
        std::fs::create_dir(&private_state).unwrap();
        let sibling_state = node_state.join("unrelated-state");
        std::fs::create_dir(&sibling_state).unwrap();
        std::fs::write(content.path().join("baseline"), b"admitted = true\n").unwrap();
        let baseline = content
            .open_pinned_regular(std::ffi::OsStr::new("baseline"), false)
            .unwrap()
            .unwrap();
        let request = || lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: Some(project.path().to_string_lossy().into_owned()),
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        let immutable_project =
            ryeos_state::PinnedProjectMaterialization::from_observed_tree_for_test(
                "a".repeat(64),
                project.path(),
                BTreeMap::new(),
            )
            .unwrap();
        // Immutable child/evaluator inputs intersect the node's exact project
        // grant with read-only launch authority. They must not lose visibility
        // merely because the node ceiling permits writing, nor gain any grant
        // when the node omitted the project altogether.
        for ceiling in [
            IsolationFilesystemAuthorityCeiling::CapturedExecution,
            IsolationFilesystemAuthorityCeiling::NodePolicy,
        ] {
            for (readable_project, writable_project) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let mut narrowed = runtime.clone();
                narrowed.inspection.filesystem.readable = vec!["{verified_code}".into()];
                narrowed.inspection.filesystem.writable.clear();
                if readable_project {
                    narrowed
                        .inspection
                        .filesystem
                        .readable
                        .push("{project}".into());
                }
                if writable_project {
                    narrowed
                        .inspection
                        .filesystem
                        .writable
                        .push("{project}".into());
                }
                // An unrelated writable grant must never turn into a read
                // mount when the project authority is read-only.
                narrowed
                    .inspection
                    .filesystem
                    .writable
                    .push(content.path().to_string_lossy().into_owned());
                let context = IsolationLaunchContext {
                    immutable_project: Some(&immutable_project),
                    workspace_view: None,
                    project_path: project.path(),
                    project_authority: IsolationProjectAuthority::ReadOnly,
                    filesystem_authority_ceiling: ceiling,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::Isolated,
                    live_access: None,
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: None,
                    captured_callback_socket: false,
                    bundle_roots: &[],
                    verified_code: &[],
                    verified_command: Some(&command),
                    external_read_only_mounts: &[],
                    writable_runtime_view_mounts: &[],
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "tool:tests/immutable-project",
                    thread_id: "T-immutable-project",
                    verbatim_env_names: &[],
                };
                let applied = narrowed.apply_with_provenance(request(), context);
                if !readable_project && !writable_project {
                    let error = applied.err().expect("missing project grant must refuse");
                    assert!(
                        error.to_string().contains("node ceilings")
                            || error.to_string().contains("not visible"),
                        "{error}"
                    );
                    continue;
                }
                let applied = applied.unwrap();
                let (bytes, _) = applied
                    .request
                    .inherited_fds
                    .last()
                    .unwrap()
                    .read_regular_file_stable_bounded(
                        ryeos_isolation_protocol::MAX_REQUEST_BYTES as u64,
                    )
                    .unwrap();
                let wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let mounts = wire["plan"]["mounts"].as_array().unwrap();
                let project_mounts: Vec<_> = mounts
                    .iter()
                    .filter(|mount| mount["destination"].as_str() == project.path().to_str())
                    .collect();
                assert_eq!(project_mounts.len(), 1);
                assert_eq!(project_mounts[0]["access"], "read_only");
                assert!(
                    !mounts
                        .iter()
                        .any(|mount| mount["destination"].as_str() == content.path().to_str())
                );
                // Removing the proof must not expose protected node storage,
                // whether the policy requested project read or project write.
                let error = narrowed
                    .apply_with_provenance(
                        request(),
                        IsolationLaunchContext {
                            immutable_project: None,
                            ..context
                        },
                    )
                    .err()
                    // The bare ceiling: no proof for a project under node
                    // storage refuses, whatever kind of run asked.
                    .expect("unproved node-storage project must refuse");
                assert!(
                    error.to_string().contains("protected app root")
                        || error.to_string().contains("not visible"),
                    "{error}"
                );
                let wrong_input =
                    ryeos_state::PinnedProjectMaterialization::from_observed_tree_for_test(
                        "b".repeat(64),
                        &sibling_state,
                        BTreeMap::new(),
                    )
                    .unwrap();
                let error = narrowed
                    .apply_with_provenance(
                        request(),
                        IsolationLaunchContext {
                            immutable_project: Some(&wrong_input),
                            ..context
                        },
                    )
                    .err()
                    .expect("subject or sibling proof must not own input");
                assert!(
                    error
                        .to_string()
                        .contains("does not own the execution input"),
                    "{error}"
                );
                std::fs::write(project.path().join("changed"), b"not captured").unwrap();
                let error = narrowed
                    .apply_with_provenance(request(), context)
                    .err()
                    .expect("same inode with changed content must refuse");
                assert!(
                    error
                        .to_string()
                        .contains("immutable project content changed"),
                    "{error}"
                );
                std::fs::remove_file(project.path().join("changed")).unwrap();
            }
        }
        for (exact_state, network_ceiling) in [
            (None, IsolationNetworkAuthorityCeiling::Isolated),
            (
                Some(private_state.as_path()),
                IsolationNetworkAuthorityCeiling::Isolated,
            ),
            (None, IsolationNetworkAuthorityCeiling::NodePolicy),
            (
                Some(private_state.as_path()),
                IsolationNetworkAuthorityCeiling::NodePolicy,
            ),
        ] {
            let mut external_mounts = vec![runtime_mount.clone(), project_mount.clone()];
            let configuration_destination = Path::new("/etc/qualification-runtime-policy");
            external_mounts.push(
                IsolationReadOnlyMountAuthority::new_runtime_configuration(
                    baseline.path().to_path_buf(),
                    configuration_destination.to_path_buf(),
                    baseline.inherited_descriptor_authority().unwrap(),
                )
                .unwrap(),
            );
            if let Some(state_root) = exact_state {
                external_mounts.push(IsolationReadOnlyMountAuthority::new_state_overlay(
                    baseline.path().to_path_buf(),
                    state_root.join("baseline"),
                    baseline.inherited_descriptor_authority().unwrap(),
                ));
            }
            let context = IsolationLaunchContext {
                immutable_project: None,
                workspace_view: None,
                project_path: project.path(),
                project_authority: IsolationProjectAuthority::EphemeralScratch,
                filesystem_authority_ceiling:
                    IsolationFilesystemAuthorityCeiling::CapturedExecution,
                network_authority_ceiling: network_ceiling,
                live_access: None,
                state_root: exact_state,
                bundle_state_home: None,
                checkpoint_dir: None,
                checkpoint_authority: None,
                daemon_socket_path: None,
                captured_callback_socket: false,
                bundle_roots: &[],
                verified_code: &[],
                verified_command: Some(&command),
                external_read_only_mounts: &external_mounts,
                writable_runtime_view_mounts: &[],
                producer_prepared_mounts: &[],
                target_channels: &[],
                target_sealed_payloads: &[],
                item_ref: "worker:tests/captured-plan",
                thread_id: "T-captured-plan",
                verbatim_env_names: &[],
            };
            // /tmp is a protected namespace, refused by configuration
            // admission before the planner can consider overlap. The paths are
            // spelled explicitly because the fixture roots live wherever the
            // host's temporary directory is.
            for forbidden in [
                Path::new("/tmp/captured-plan"),
                Path::new("/tmp/a-captured-state"),
            ] {
                assert!(
                    IsolationReadOnlyMountAuthority::new_runtime_configuration(
                        baseline.path().to_path_buf(),
                        forbidden.to_path_buf(),
                        baseline.inherited_descriptor_authority().unwrap(),
                    )
                    .is_err()
                );
            }
            for forbidden in [
                network_destination,
                configuration_destination,
                Path::new("/usr/share/qualification-policy"),
            ] {
                let mut conflicting_mounts = external_mounts.clone();
                conflicting_mounts.push(
                    IsolationReadOnlyMountAuthority::new_runtime_configuration(
                        baseline.path().to_path_buf(),
                        forbidden.to_path_buf(),
                        baseline.inherited_descriptor_authority().unwrap(),
                    )
                    .unwrap(),
                );
                assert!(
                    runtime
                        .apply_with_provenance(
                            request(),
                            IsolationLaunchContext {
                                external_read_only_mounts: &conflicting_mounts,
                                ..context
                            }
                        )
                        .is_err(),
                    "{}",
                    forbidden.display()
                );
            }
            if exact_state.is_some() {
                for invalid_root in [node_state.as_path(), content.path()] {
                    let error = runtime
                        .apply_with_provenance(
                            request(),
                            IsolationLaunchContext {
                                state_root: Some(invalid_root),

                                bundle_state_home: None,
                                ..context
                            },
                        )
                        .err()
                        .expect("broad/outside state root must refuse");
                    assert!(
                        error
                            .to_string()
                            .contains("not one exact daemon-owned child"),
                        "{error}"
                    );
                }
                let error = runtime
                    .apply_with_provenance(
                        request(),
                        IsolationLaunchContext {
                            state_root: Some(&sibling_state),

                            bundle_state_home: None,
                            ..context
                        },
                    )
                    .err()
                    .expect("overlay outside its exact private root must refuse");
                assert!(
                    error.to_string().contains("read-only state overlay"),
                    "{error}"
                );
            }
            if network_ceiling == IsolationNetworkAuthorityCeiling::NodePolicy {
                for forbidden in [
                    project.path(),
                    runtime_destination.as_path(),
                    Path::new("/proc/input"),
                ] {
                    let mut conflicting = runtime.clone();
                    conflicting.network_runtime_files[0].destination = forbidden.to_path_buf();
                    let error = conflicting
                        .apply_with_provenance(request(), IsolationLaunchContext { ..context })
                        .err()
                        .expect("network input cannot override admitted authority");
                    assert!(
                        error
                            .to_string()
                            .contains("overlaps another launch authority"),
                        "{error}"
                    );
                }
            }
            let applied = runtime.apply_with_provenance(request(), context).unwrap();
            let (request_bytes, _) = applied
                .request
                .inherited_fds
                .last()
                .unwrap()
                .read_regular_file_stable_bounded(
                    ryeos_isolation_protocol::MAX_REQUEST_BYTES as u64,
                )
                .unwrap();
            let request: serde_json::Value = serde_json::from_slice(&request_bytes).unwrap();
            let host_network = network_ceiling == IsolationNetworkAuthorityCeiling::NodePolicy;
            assert_eq!(
                request["plan"]["network"],
                if host_network { "host" } else { "isolated" }
            );
            let mounts = request["plan"]["mounts"].as_array().unwrap();
            assert!(mounts.iter().any(|mount| {
                mount["destination"].as_str() == configuration_destination.to_str()
                    && mount["access"] == "read_only"
                    && mount["layer"] == 30
            }));
            assert_eq!(
                mounts.iter().any(|mount| {
                    mount["destination"].as_str() == network_destination.to_str()
                        && mount["access"] == "read_only"
                }),
                host_network
            );
            assert_eq!(
                applied.provenance.network_runtime_files[network_destination],
                lillux::sha256_hex(b"exact transport input")
            );
            assert!(mounts.windows(2).all(|pair| {
                pair[0]["layer"].as_u64().unwrap() <= pair[1]["layer"].as_u64().unwrap()
            }));
            assert!(mounts.iter().any(|mount| {
                mount["destination"].as_str() == project_destination.to_str()
                    && mount["layer"] == 30
            }));
            assert!(
                mounts
                    .iter()
                    .any(|mount| mount["destination"].as_str() == runtime_destination.to_str())
            );
            assert_eq!(
                mounts.iter().any(|mount| {
                    mount["destination"].as_str() == private_state.to_str()
                        && mount["access"] == "writable"
                }),
                exact_state.is_some()
            );
            if exact_state.is_some() {
                assert!(mounts.iter().any(|mount| {
                    mount["destination"].as_str() == private_state.join("baseline").to_str()
                        && mount["access"] == "read_only"
                        && mount["layer"] == 40
                }));
            }
            for mount in mounts {
                let destination = mount["destination"].as_str().unwrap();
                if Some(destination) == configuration_destination.to_str() {
                    continue;
                }
                if host_network && Some(destination) == network_destination.to_str() {
                    continue;
                }
                assert_ne!(Some(destination), node_state.to_str());
                assert_ne!(Some(destination), sibling_state.to_str());
                assert!(
                    !["/usr", "/bin", "/lib", "/lib64", "/etc"]
                        .iter()
                        .any(|ambient| destination == *ambient
                            || destination.starts_with(&format!("{ambient}/"))),
                    "captured plan exposed ambient system mount {destination}"
                );
            }
        }
    }

    /// An enforced runtime over a fake backend with the capabilities a captured
    /// launch needs, a verified command, and a scratch project to launch in.
    #[cfg(target_os = "linux")]
    struct BundleStateFixture {
        app_root: tempfile::TempDir,
        runtime: IsolationRuntime,
        command: IsolationVerifiedCode,
        project: lillux::PinnedDirectory,
    }

    #[cfg(target_os = "linux")]
    impl BundleStateFixture {
        fn new() -> Self {
            let app_root = tempfile::tempdir().unwrap();
            let mut policy = IsolationPolicy::disabled_for_authoring();
            policy.mode = IsolationMode::Enforce;
            policy.backend = Some(resolved_backend().selection.clone());
            policy.filesystem.readable = vec![
                "{node_public_identity}".to_string(),
                "{daemon_socket}".to_string(),
                "{bundle_roots}".to_string(),
                "{verified_code}".to_string(),
            ];
            policy.filesystem.writable =
                vec!["{project}".to_string(), "{checkpoint_dir}".to_string()];
            policy.network.mode = IsolationNetworkMode::Host;
            write_policy(app_root.path(), &policy);
            let mut backend = resolved_backend();
            backend.effective_capabilities = BTreeSet::from([
                IsolationCapability::FilesystemPrivateRoot,
                IsolationCapability::FilesystemFdReadOnly,
                IsolationCapability::FilesystemFdWritable,
                IsolationCapability::FilesystemOrderedOverlays,
                IsolationCapability::FilesystemFixedParentViews,
                IsolationCapability::FilesystemPrivateTmp,
                IsolationCapability::DevicesMinimal,
                IsolationCapability::EnvironmentExact,
                IsolationCapability::NetworkIsolated,
                IsolationCapability::NetworkHost,
                IsolationCapability::ProcessHostPidNamespace,
                IsolationCapability::ProcessIsolatedPidNamespace,
                IsolationCapability::ProcessTargetPidReporting,
                IsolationCapability::LifecycleSharedProcessGroup,
            ]);
            backend.declaration.capabilities = backend.effective_capabilities.clone();
            let runtime =
                IsolationRuntime::load_with_backend(app_root.path(), Some(Arc::new(backend)))
                    .unwrap();
            let command = runtime
                .capture_verified_command(Path::new("/bin/true"), None, None)
                .unwrap();
            let project = runtime
                .runtime_workspaces
                .as_ref()
                .unwrap()
                .open_or_create_child(std::ffi::OsStr::new("bundle-state-plan"), 0o700)
                .unwrap();
            Self {
                app_root,
                runtime,
                command,
                project,
            }
        }

        /// `<app_root>/.ryeos/state/bundle-state/<bundle>/<namespace>`, created.
        fn namespace(&self, bundle: &str, namespace: &str) -> PathBuf {
            let path = self
                .app_root
                .path()
                .join(crate::AI_DIR)
                .join("state")
                .join("bundle-state")
                .join(bundle)
                .join(namespace);
            std::fs::create_dir_all(&path).unwrap();
            path
        }

        fn request(&self) -> lillux::SubprocessRequest {
            lillux::SubprocessRequest {
                cmd: "/bin/true".to_string(),
                argv0: None,
                args: Vec::new(),
                cwd: Some(self.project.path().to_string_lossy().into_owned()),
                envs: Vec::new(),
                stdin_data: None,
                timeout: 1.0,
                limits: None,
                inherited_fds: Vec::new(),
                inherited_fd_mappings: Vec::new(),
                supervised_status: None,
            }
        }

        fn context<'a>(
            &'a self,
            state_root: Option<&'a Path>,
            bundle_state_home: Option<&'a IsolationBundleStateHome>,
        ) -> IsolationLaunchContext<'a> {
            IsolationLaunchContext {
                immutable_project: None,
                workspace_view: None,
                project_path: self.project.path(),
                project_authority: IsolationProjectAuthority::EphemeralScratch,
                filesystem_authority_ceiling:
                    IsolationFilesystemAuthorityCeiling::CapturedExecution,
                network_authority_ceiling: IsolationNetworkAuthorityCeiling::Isolated,
                live_access: None,
                state_root,
                bundle_state_home,
                checkpoint_dir: None,
                checkpoint_authority: None,
                daemon_socket_path: None,
                captured_callback_socket: false,
                bundle_roots: &[],
                verified_code: &[],
                verified_command: Some(&self.command),
                external_read_only_mounts: &[],
                writable_runtime_view_mounts: &[],
                producer_prepared_mounts: &[],
                target_channels: &[],
                target_sealed_payloads: &[],
                item_ref: "worker:tests/bundle-state",
                thread_id: "T-bundle-state",
                verbatim_env_names: &[],
            }
        }

        /// The mounts of the plan isolation compiled for `context`.
        fn mounts(&self, context: IsolationLaunchContext<'_>) -> Vec<serde_json::Value> {
            let applied = self
                .runtime
                .apply_with_provenance(self.request(), context)
                .unwrap();
            let (request_bytes, _) = applied
                .request
                .inherited_fds
                .last()
                .unwrap()
                .read_regular_file_stable_bounded(
                    ryeos_isolation_protocol::MAX_REQUEST_BYTES as u64,
                )
                .unwrap();
            let request: serde_json::Value = serde_json::from_slice(&request_bytes).unwrap();
            request["plan"]["mounts"].as_array().unwrap().clone()
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bundle_state_home_mounts_exact_namespace_only() {
        let fixture = BundleStateFixture::new();
        let ns1 = fixture.namespace("central-auth", "realm-a");
        let ns2 = fixture.namespace("central-auth", "realm-b");
        let other_bundle = fixture.namespace("other-bundle", "realm-a");
        let home = IsolationBundleStateHome {
            namespace_dir: ns1.clone(),
            writable: true,
        };
        let mounts = fixture.mounts(fixture.context(None, Some(&home)));
        let destinations: Vec<&str> = mounts
            .iter()
            .filter_map(|mount| mount["destination"].as_str())
            .collect();
        let state_mount = mounts
            .iter()
            .find(|mount| mount["destination"] == BUNDLE_STATE_ISOLATION_DESTINATION)
            .expect("the namespace is mounted at its fixed destination");
        assert_eq!(state_mount["access"], "writable");
        // Neither the sibling namespace, the other bundle's home, the bundle
        // directory, nor the root of all homes is mounted or even named as a
        // destination.
        let bundle_state_root = fixture
            .app_root
            .path()
            .join(crate::AI_DIR)
            .join("state")
            .join("bundle-state");
        for hidden in [
            ns2.as_path(),
            other_bundle.as_path(),
            ns1.parent().unwrap(),
            bundle_state_root.as_path(),
            ns1.as_path(),
        ] {
            assert!(
                !destinations
                    .iter()
                    .any(|destination| Path::new(destination).starts_with(hidden)),
                "{} must not be visible; destinations: {destinations:?}",
                hidden.display()
            );
        }

        // The app root itself is never a destination (the launch's scratch
        // project legitimately lives beneath it).
        assert!(!destinations.contains(&fixture.app_root.path().to_str().unwrap()));

        // Read-only access mounts the same directory read-only.
        let read_only = IsolationBundleStateHome {
            namespace_dir: ns2,
            writable: false,
        };
        let mounts = fixture.mounts(fixture.context(None, Some(&read_only)));
        let state_mount = mounts
            .iter()
            .find(|mount| mount["destination"] == BUNDLE_STATE_ISOLATION_DESTINATION)
            .expect("the read-only namespace is mounted");
        assert_eq!(state_mount["access"], "read_only");

        // A launch that opened no state home mounts none.
        let mounts = fixture.mounts(fixture.context(None, None));
        assert!(
            !mounts
                .iter()
                .any(|mount| mount["destination"] == BUNDLE_STATE_ISOLATION_DESTINATION)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bundle_state_home_outside_bundle_state_root_refused() {
        let fixture = BundleStateFixture::new();
        let namespace = fixture.namespace("central-auth", "realm-a");
        let node_state = fixture.app_root.path().join(crate::AI_DIR).join("state");
        let sibling = node_state.join("unrelated-state");
        std::fs::create_dir(&sibling).unwrap();
        let outside = tempfile::tempdir().unwrap();
        let deeper = namespace.join("deeper");
        std::fs::create_dir(&deeper).unwrap();
        let bundle_dir = namespace.parent().unwrap().to_path_buf();
        let root = bundle_dir.parent().unwrap().to_path_buf();
        // A link inside a namespace-looking spelling cannot lead out.
        let escape = bundle_dir.join("escape");
        lillux::PinnedDirectory::open(&bundle_dir)
            .unwrap()
            .unwrap()
            .create_symlink(
                std::ffi::OsStr::new("escape"),
                outside.path().to_str().unwrap().as_bytes(),
            )
            .unwrap();
        for refused_path in [
            sibling.as_path(),
            node_state.as_path(),
            root.as_path(),
            bundle_dir.as_path(),
            deeper.as_path(),
            outside.path(),
            escape.as_path(),
            fixture.app_root.path(),
        ] {
            let home = IsolationBundleStateHome {
                namespace_dir: refused_path.to_path_buf(),
                writable: true,
            };
            let error = fixture
                .runtime
                .apply_with_provenance(fixture.request(), fixture.context(None, Some(&home)))
                .err()
                .unwrap_or_else(|| panic!("{} must refuse", refused_path.display()));
            assert!(
                error.to_string().contains("bundle state home"),
                "{}: {error}",
                refused_path.display()
            );
        }
        // The one exact namespace is admitted.
        let home = IsolationBundleStateHome {
            namespace_dir: namespace,
            writable: true,
        };
        fixture.mounts(fixture.context(None, Some(&home)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bundle_state_home_coexists_with_pinned_scratch_state_root() {
        let fixture = BundleStateFixture::new();
        let namespace = fixture.namespace("central-auth", "realm-a");
        let scratch = fixture
            .app_root
            .path()
            .join(crate::AI_DIR)
            .join("state")
            .join("a-scratch-state");
        std::fs::create_dir(&scratch).unwrap();
        let home = IsolationBundleStateHome {
            namespace_dir: namespace,
            writable: true,
        };
        let mounts = fixture.mounts(fixture.context(Some(&scratch), Some(&home)));
        let writable_destinations: Vec<&str> = mounts
            .iter()
            .filter(|mount| mount["access"] == "writable")
            .filter_map(|mount| mount["destination"].as_str())
            .collect();
        assert!(
            writable_destinations.contains(&scratch.to_str().unwrap()),
            "the pinned scratch state root stays mounted: {writable_destinations:?}"
        );
        assert!(
            writable_destinations.contains(&BUNDLE_STATE_ISOLATION_DESTINATION),
            "the bundle state namespace is mounted beside it: {writable_destinations:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn disabled_runtime_rejects_command_mutation_after_admission() {
        use std::os::unix::fs::PermissionsExt as _;

        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join(".ryeos")).unwrap();
        let command = project.path().join("runner");
        std::fs::write(&command, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o755)).unwrap();
        let live_access = IsolationLiveAccessAuthority::UnconfinedHost {
            authorized_write_namespaces: vec!["project".to_string()],
        };
        let captured = runtime
            .capture_verified_command(&command, Some(project.path()), Some(&live_access))
            .unwrap();
        std::fs::write(&command, b"#!/bin/sh\nexit 9\n").unwrap();

        let error = runtime
            .apply_with_provenance(
                lillux::SubprocessRequest {
                    cmd: command.to_string_lossy().into_owned(),
                    argv0: None,
                    args: Vec::new(),
                    cwd: Some(project.path().to_string_lossy().into_owned()),
                    envs: Vec::new(),
                    stdin_data: None,
                    timeout: 1.0,
                    limits: None,
                    inherited_fds: Vec::new(),
                    inherited_fd_mappings: Vec::new(),
                    supervised_status: None,
                },
                IsolationLaunchContext {
                    immutable_project: None,
                    workspace_view: None,
                    project_path: project.path(),
                    project_authority: IsolationProjectAuthority::External,
                    filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
                    live_access: Some(&live_access),
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: None,
                    captured_callback_socket: false,
                    bundle_roots: &[],
                    verified_code: std::slice::from_ref(&captured),
                    verified_command: Some(&captured),
                    external_read_only_mounts: &[],
                    writable_runtime_view_mounts: &[],
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "tool:tests/mutated-command",
                    thread_id: "T-mutated-command",
                    verbatim_env_names: &[],
                },
            )
            .err()
            .expect("mutated admitted command must be refused");
        assert!(error.to_string().contains("changed after verification"));
    }

    #[test]
    fn projectless_restartable_command_can_capture_the_system_runtime_surface() {
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let mut runtime = IsolationRuntime::load(app_root.path()).unwrap();
        runtime.state = IsolationRuntimeState::Enforced;

        let captured = runtime
            .capture_verified_command(Path::new("/bin/true"), None, None)
            .expect("projectless system executable should be capturable");
        assert!(is_on_system_runtime_surface(&captured.source_path));
        assert!(!captured.content_hash.is_empty());
    }

    #[test]
    fn admitted_command_cannot_fall_through_to_another_verified_file() {
        assert!(admitted_verified_command_matches(
            Path::new("/usr/bin/python3.14"),
            Path::new("/usr/bin/python3.14"),
            Path::new("/usr/bin/python3.14"),
            Path::new("/project/.venv/bin/python"),
            Path::new("/usr/bin/python3.14"),
        ));
        assert!(!admitted_verified_command_matches(
            Path::new("/usr/bin/python3.14"),
            Path::new("/project/.ryeos/tools/task.py"),
            Path::new("/project/.ryeos/tools/task.py"),
            Path::new("/project/.ryeos/tools/task.py"),
            Path::new("/project/.ryeos/tools/task.py"),
        ));
    }

    fn host_direct_grant(containment: IsolationHostDirectContainment) -> IsolationHostDirectGrant {
        IsolationHostDirectGrant {
            policy_generation: "a".repeat(64),
            grant_id: "guarded-cargo".into(),
            item: "tool:ryeos/development/guarded-cargo".into(),
            signer: "b".repeat(64),
            source_closure: None,
            runtime_ref: "tool:ryeos/core/runtimes/python/script".into(),
            runtime_content_hash: "c".repeat(64),
            origin: "direct".into(),
            containment,
            host_env: vec!["PATH".into()],
        }
    }

    fn runtime_with_host_direct(host_direct: IsolationHostDirect) -> IsolationRuntime {
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.host_direct = host_direct;
        IsolationRuntime::resolve(IsolationRuntimeResolution {
            policy,
            source: None,
            digest: None,
            app_root: None,
            app_root_authority: None,
            app_root_destination: None,
            daemon_socket: None,
            backend: None,
            process_scope_provider: None,
            process_scope_authority_digest: None,
            job_memory_budget: None,
            scope_admission: ProcessScopeAdmission::DefinitionValidation,
        })
        .unwrap()
    }

    #[test]
    fn host_direct_view_needs_an_operator_granted_lane() {
        let unavailable = runtime_with_host_direct(IsolationHostDirect::Unavailable);
        let error = unavailable
            .host_direct_launch(host_direct_grant(IsolationHostDirectContainment::Group))
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("host_access_lane_unavailable"), "{error}");
        assert!(error.contains("unavailable"), "{error}");
    }

    #[test]
    fn host_direct_view_applies_no_adapter_and_records_the_grant() {
        let lane = runtime_with_host_direct(IsolationHostDirect::OperatorGranted);
        assert!(lane.host_direct_grant().is_none());
        assert!(lane.launch_provenance(None).execution_posture.is_none());
        let view = lane
            .host_direct_launch(host_direct_grant(IsolationHostDirectContainment::Group))
            .unwrap();
        assert!(!view.is_enforced());
        assert_eq!(view.host_direct_grant().unwrap().grant_id, "guarded-cargo");
        match view.launch_provenance(None).execution_posture {
            Some(IsolationExecutionPosture::HostDirect(grant)) => {
                assert_eq!(grant.item, "tool:ryeos/development/guarded-cargo");
                assert_eq!(grant.containment, IsolationHostDirectContainment::Group);
            }
            other => panic!("host-direct provenance missing: {other:?}"),
        }
        // The node's shared runtime is untouched.
        assert!(lane.host_direct_grant().is_none());
        assert!(
            view.host_direct_launch(host_direct_grant(IsolationHostDirectContainment::Group))
                .is_err()
        );
    }

    #[test]
    fn host_direct_scope_containment_needs_a_scope_provider() {
        let lane = runtime_with_host_direct(IsolationHostDirect::OperatorGranted);
        let error = lane
            .host_direct_launch(host_direct_grant(IsolationHostDirectContainment::Scope))
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("host_access_containment_unavailable"),
            "{error}"
        );
    }

    #[test]
    fn disabled_runtime_retains_policy_identity_without_capturing_a_backend() {
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());

        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        assert_eq!(runtime.mode(), IsolationMode::Disabled);
        assert!(!runtime.is_enforced());
        assert!(runtime.digest().unwrap().starts_with("sha256:"));
        assert_eq!(
            runtime.inspection().backend.status,
            IsolationBackendStatus::Disabled
        );
        assert!(
            runtime
                .inspection()
                .backend
                .bundle_manifest_digest
                .is_none()
        );
        assert!(runtime.inspection().backend.signer_fingerprint.is_none());
        assert!(runtime.inspection().backend.adapter_digest.is_none());
        assert!(
            runtime
                .inspection()
                .backend
                .declared_capabilities
                .is_empty()
        );
        assert!(runtime.inspection().backend.adapter_build.is_none());
        assert!(runtime.inspection().backend.artifacts.is_empty());
    }

    #[test]
    fn disabled_runtime_refuses_descriptor_mounts_instead_of_discarding_them() {
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let source_path = app_root.path().join("sealed");
        std::fs::create_dir(&source_path).unwrap();
        let external = IsolationReadOnlyMountAuthority::new(
            source_path.clone(),
            app_root.path().join("external"),
            lillux::pin_canonical_mount_source(&source_path).unwrap(),
        );
        let request = lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: None,
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        let error = match runtime.apply(
            request,
            IsolationLaunchContext {
                immutable_project: None,
                workspace_view: None,
                project_path: app_root.path(),
                project_authority: IsolationProjectAuthority::EphemeralScratch,
                filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
                network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
                live_access: None,
                state_root: None,
                bundle_state_home: None,
                checkpoint_dir: None,
                checkpoint_authority: None,
                daemon_socket_path: None,
                captured_callback_socket: false,
                bundle_roots: &[],
                verified_code: &[],
                verified_command: None,
                external_read_only_mounts: std::slice::from_ref(&external),
                writable_runtime_view_mounts: &[],
                producer_prepared_mounts: &[],
                target_channels: &[],
                target_sealed_payloads: &[],
                item_ref: "tool:tests/external-mount",
                thread_id: "T-external-mount",
                verbatim_env_names: &[],
            },
        ) {
            Ok(_) => panic!("disabled isolation accepted a descriptor mount"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("read-only mounts require an enforced isolation backend")
        );
    }

    #[cfg(unix)]
    #[test]
    fn disabled_runtime_refuses_writable_runtime_view_descriptors() {
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let source = tempfile::tempdir().unwrap();
        let source = lillux::PinnedDirectory::open(source.path())
            .unwrap()
            .unwrap();
        let runtime_view = IsolationWritableRuntimeViewMountAuthority::new(
            "XDG_CACHE_HOME".to_string(),
            source.inherited_descriptor_authority().unwrap(),
        )
        .unwrap();
        let error = runtime
            .apply(
                lillux::SubprocessRequest {
                    cmd: "/bin/true".to_string(),
                    argv0: None,
                    args: Vec::new(),
                    cwd: None,
                    envs: Vec::new(),
                    stdin_data: None,
                    timeout: 1.0,
                    limits: None,
                    inherited_fds: Vec::new(),
                    inherited_fd_mappings: Vec::new(),
                    supervised_status: None,
                },
                IsolationLaunchContext {
                    immutable_project: None,
                    workspace_view: None,
                    project_path: app_root.path(),
                    project_authority: IsolationProjectAuthority::EphemeralScratch,
                    filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
                    live_access: None,
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: None,
                    captured_callback_socket: false,
                    bundle_roots: &[],
                    verified_code: &[],
                    verified_command: None,
                    external_read_only_mounts: &[],
                    writable_runtime_view_mounts: std::slice::from_ref(&runtime_view),
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "worker:tests/runtime-view-disabled",
                    thread_id: "T-runtime-view-disabled",
                    verbatim_env_names: &[],
                },
            )
            .err()
            .expect("disabled isolation must reject writable runtime-view mounts");
        assert!(
            error
                .to_string()
                .contains("writable runtime views require an enforced isolation backend")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_only_project_launch_keeps_daemon_checkpoint_writable_and_project_read_only() {
        let app_root = tempfile::tempdir().unwrap();
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(resolved_backend().selection.clone());
        policy.filesystem.readable = vec!["{verified_code}".to_string(), "{project}".to_string()];
        policy.filesystem.writable = vec!["{project}".to_string(), "{checkpoint_dir}".to_string()];
        write_policy(app_root.path(), &policy);

        let mut backend = resolved_backend();
        backend.effective_capabilities = BTreeSet::from([
            IsolationCapability::FilesystemPrivateRoot,
            IsolationCapability::FilesystemFdReadOnly,
            IsolationCapability::FilesystemFdWritable,
            IsolationCapability::FilesystemOrderedOverlays,
            IsolationCapability::FilesystemFixedParentViews,
            IsolationCapability::FilesystemPrivateTmp,
            IsolationCapability::FilesystemPidNamespaceProc,
            IsolationCapability::DevicesMinimal,
            IsolationCapability::EnvironmentExact,
            IsolationCapability::NetworkIsolated,
            IsolationCapability::NetworkHost,
            IsolationCapability::ProcessHostPidNamespace,
            IsolationCapability::ProcessIsolatedPidNamespace,
            IsolationCapability::ProcessTargetPidReporting,
            IsolationCapability::LifecycleSharedProcessGroup,
        ]);
        backend.declaration.capabilities = backend.effective_capabilities.clone();
        let runtime =
            IsolationRuntime::load_with_backend(app_root.path(), Some(Arc::new(backend))).unwrap();
        let command = runtime
            .capture_verified_command(Path::new("/bin/true"), None, None)
            .unwrap();

        let project = tempfile::tempdir().unwrap();
        let canonical_app_root = std::fs::canonicalize(app_root.path()).unwrap();
        let checkpoint_dir = canonical_app_root
            .join("threads")
            .join("T-read-only-checkpoint")
            .join("checkpoints");
        std::fs::create_dir_all(&checkpoint_dir).unwrap();
        let checkpoint_authority = lillux::PinnedDirectory::open(&checkpoint_dir)
            .unwrap()
            .unwrap();
        let request = || lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: Some(project.path().to_string_lossy().into_owned()),
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        let context = IsolationLaunchContext {
            immutable_project: None,
            workspace_view: None,
            project_path: project.path(),
            project_authority: IsolationProjectAuthority::ReadOnly,
            filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
            network_authority_ceiling: IsolationNetworkAuthorityCeiling::Isolated,
            live_access: None,
            state_root: None,
            bundle_state_home: None,
            checkpoint_dir: Some(&checkpoint_dir),
            checkpoint_authority: Some(&checkpoint_authority),
            daemon_socket_path: None,
            captured_callback_socket: false,
            bundle_roots: &[],
            verified_code: &[],
            verified_command: Some(&command),
            external_read_only_mounts: &[],
            writable_runtime_view_mounts: &[],
            producer_prepared_mounts: &[],
            target_channels: &[],
            target_sealed_payloads: &[],
            item_ref: "worker:tests/read-only-checkpoint",
            thread_id: "T-read-only-checkpoint",
            verbatim_env_names: &[],
        };

        let applied = runtime.apply_with_provenance(request(), context).unwrap();
        let (bytes, _) = applied
            .request
            .inherited_fds
            .last()
            .unwrap()
            .read_regular_file_stable_bounded(ryeos_isolation_protocol::MAX_REQUEST_BYTES as u64)
            .unwrap();
        let wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let mounts = wire["plan"]["mounts"].as_array().unwrap();
        assert!(
            mounts.iter().any(|mount| {
                mount["destination"].as_str() == checkpoint_dir.to_str()
                    && mount["access"] == "writable"
            }),
            "the daemon checkpoint directory must stay writable: {mounts:?}"
        );
        assert!(
            !mounts.iter().any(|mount| {
                mount["access"] == "writable"
                    && mount["destination"].as_str().is_some_and(|destination| {
                        Path::new(destination).starts_with(project.path())
                    })
            }),
            "a read-only project must never become writable: {mounts:?}"
        );

        let mut without_checkpoint = runtime.clone();
        without_checkpoint.inspection.filesystem.writable = vec!["{project}".to_string()];
        let error = without_checkpoint
            .apply_with_provenance(request(), context)
            .err()
            .expect("a policy without {checkpoint_dir} must refuse the checkpoint directory");
        assert!(
            error
                .to_string()
                .contains("is not writable under the node isolation policy"),
            "{error}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn enforced_runtime_compiles_exact_writable_runtime_view_and_refuses_duplicates() {
        let app_root = tempfile::tempdir().unwrap();
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(resolved_backend().selection.clone());
        policy.filesystem.readable = vec!["{verified_code}".to_string()];
        policy.filesystem.writable = vec!["{project}".to_string()];
        write_policy(app_root.path(), &policy);

        let mut backend = resolved_backend();
        backend.effective_capabilities = BTreeSet::from([
            IsolationCapability::FilesystemPrivateRoot,
            IsolationCapability::FilesystemFdReadOnly,
            IsolationCapability::FilesystemFdWritable,
            IsolationCapability::FilesystemOrderedOverlays,
            IsolationCapability::FilesystemFixedParentViews,
            IsolationCapability::FilesystemPrivateTmp,
            IsolationCapability::DevicesMinimal,
            IsolationCapability::EnvironmentExact,
            IsolationCapability::NetworkIsolated,
            IsolationCapability::NetworkHost,
            IsolationCapability::ProcessHostPidNamespace,
            IsolationCapability::ProcessIsolatedPidNamespace,
            IsolationCapability::ProcessTargetPidReporting,
            IsolationCapability::LifecycleSharedProcessGroup,
        ]);
        backend.declaration.capabilities = backend.effective_capabilities.clone();
        let runtime =
            IsolationRuntime::load_with_backend(app_root.path(), Some(Arc::new(backend))).unwrap();
        let command = runtime
            .capture_verified_command(Path::new("/bin/true"), None, None)
            .unwrap();
        let project = runtime
            .runtime_workspaces
            .as_ref()
            .unwrap()
            .open_or_create_child(std::ffi::OsStr::new("runtime-view-plan"), 0o700)
            .unwrap();
        let source = tempfile::tempdir().unwrap();
        let source = lillux::PinnedDirectory::open(source.path())
            .unwrap()
            .unwrap();
        let runtime_view = IsolationWritableRuntimeViewMountAuthority::new(
            "XDG_CACHE_HOME".to_string(),
            source.inherited_descriptor_authority().unwrap(),
        )
        .unwrap();
        let request = || lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: Some(project.path().to_string_lossy().into_owned()),
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        let views = [runtime_view.clone()];
        let context = IsolationLaunchContext {
            immutable_project: None,
            workspace_view: None,
            project_path: project.path(),
            project_authority: IsolationProjectAuthority::EphemeralScratch,
            filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::CapturedExecution,
            network_authority_ceiling: IsolationNetworkAuthorityCeiling::Isolated,
            live_access: None,
            state_root: None,
            bundle_state_home: None,
            checkpoint_dir: None,
            checkpoint_authority: None,
            daemon_socket_path: None,
            captured_callback_socket: false,
            bundle_roots: &[],
            verified_code: &[],
            verified_command: Some(&command),
            external_read_only_mounts: &[],
            writable_runtime_view_mounts: &views,
            producer_prepared_mounts: &[],
            target_channels: &[],
            target_sealed_payloads: &[],
            item_ref: "worker:tests/runtime-view",
            thread_id: "T-runtime-view",
            verbatim_env_names: &[],
        };
        let applied = runtime.apply_with_provenance(request(), context).unwrap();
        let (request_bytes, _) = applied
            .request
            .inherited_fds
            .last()
            .unwrap()
            .read_regular_file_stable_bounded(ryeos_isolation_protocol::MAX_REQUEST_BYTES as u64)
            .unwrap();
        let adapter_request: AdapterLaunchRequest = serde_json::from_slice(&request_bytes).unwrap();
        let destination =
            ryeos_state::objects::runtime_view_mount_destination("XDG_CACHE_HOME").unwrap();
        let mount = adapter_request
            .plan
            .mounts
            .iter()
            .find(|mount| mount.destination.as_str() == destination.to_string_lossy())
            .expect("compiled plan contains the exact derived runtime-view destination");
        assert_eq!(mount.access, IsolationMountAccess::Writable);
        assert_eq!(mount.layer, 10);
        assert!(adapter_request.authorities.iter().any(|authority| {
            authority.id == mount.source
                && authority.purpose == IsolationAuthorityPurpose::WritableMount
        }));

        let duplicates = [runtime_view.clone(), runtime_view];
        let error = runtime
            .apply_with_provenance(
                request(),
                IsolationLaunchContext {
                    writable_runtime_view_mounts: &duplicates,
                    producer_prepared_mounts: &[],
                    ..context
                },
            )
            .err()
            .expect("duplicate runtime-view destinations must be refused");
        assert!(
            error
                .to_string()
                .contains("overlaps another launch mount or workspace")
        );

        let prepared_root = project
            .create_child(std::ffi::OsStr::new("prepared"), 0o700)
            .unwrap();
        let prepared_home = prepared_root
            .create_child(std::ffi::OsStr::new("codex-home"), 0o700)
            .unwrap();
        prepared_home
            .atomic_create_regular(
                std::ffi::OsStr::new("config.toml"),
                b"model = 'fixture'\n",
                0o600,
                crate::ENGINE_TEMP_PURPOSE,
            )
            .unwrap()
            .unwrap();
        let prepared_config = prepared_home
            .open_pinned_regular(std::ffi::OsStr::new("config.toml"), false)
            .unwrap()
            .unwrap();
        let captured_config = prepared_config
            .capture_sealed_bounded(&prepared_config.observation().unwrap(), 65536)
            .unwrap();
        let immutable_config = IsolationProducerPreparedImmutableFileAuthority::new(
            &ryeos_state::external_content::products::producer_recipe::ProducerPreparedImmutableFile {
                prepared_directory_id: "codex-home".into(),
                leaf_name: "config.toml".into(),
                maximum_bytes: 65536,
                expected_sha256: lillux::sha256_hex(b"model = 'fixture'\n"),
            },
            captured_config,
        )
        .unwrap();
        let workspace_view = project.inherited_descriptor_authority().unwrap();
        let prepared = IsolationProducerPreparedDirectoryAuthority::new(
            "codex-home".into(),
            "prepared/codex-home".into(),
            prepared_home.inherited_descriptor_authority().unwrap(),
        )
        .unwrap()
        .with_immutable_files(vec![immutable_config])
        .unwrap();
        let prepared_destination = prepared.destination().to_string_lossy().into_owned();
        let prepared_request = || {
            let mut selected = request();
            selected.cwd = Some(prepared_destination.clone());
            selected.envs = vec![
                ("CODEX_HOME".into(), prepared_destination.clone()),
                ("HOME".into(), prepared_destination.clone()),
            ];
            selected
        };
        let prepared_mounts = [prepared.clone()];
        let prepared_context = IsolationLaunchContext {
            workspace_view: Some(&workspace_view),
            writable_runtime_view_mounts: &[],
            producer_prepared_mounts: &prepared_mounts,
            ..context
        };
        let applied = runtime
            .apply_with_provenance(prepared_request(), prepared_context)
            .unwrap();
        let (request_bytes, _) = applied
            .request
            .inherited_fds
            .last()
            .unwrap()
            .read_regular_file_stable_bounded(ryeos_isolation_protocol::MAX_REQUEST_BYTES as u64)
            .unwrap();
        let adapter_request: AdapterLaunchRequest = serde_json::from_slice(&request_bytes).unwrap();
        assert_eq!(
            adapter_request.plan.target.cwd.as_str(),
            prepared_destination
        );
        assert_eq!(
            adapter_request.plan.environment.values.get("CODEX_HOME"),
            Some(&prepared_destination)
        );
        assert_eq!(
            adapter_request.plan.environment.values.get("HOME"),
            Some(&prepared_destination)
        );
        let prepared_mount = adapter_request
            .plan
            .mounts
            .iter()
            .find(|mount| mount.destination.as_str() == prepared_destination)
            .unwrap();
        assert_eq!(prepared_mount.access, IsolationMountAccess::Writable);
        assert!(adapter_request.authorities.iter().any(|authority| {
            authority.id == prepared_mount.source
                && authority.purpose == IsolationAuthorityPurpose::WritableMount
        }));
        let immutable_mount = adapter_request
            .plan
            .mounts
            .iter()
            .find(|mount| {
                mount.destination.as_str() == format!("{prepared_destination}/config.toml")
            })
            .unwrap();
        assert_eq!(immutable_mount.access, IsolationMountAccess::ReadOnly);
        assert_eq!(immutable_mount.layer, 20);
        assert!(adapter_request.authorities.iter().any(|authority| {
            authority.id == immutable_mount.source
                && authority.purpose == IsolationAuthorityPurpose::ReadOnlyMount
        }));
        let duplicates = [prepared.clone(), prepared];
        assert!(
            runtime
                .apply_with_provenance(
                    prepared_request(),
                    IsolationLaunchContext {
                        producer_prepared_mounts: &duplicates,
                        ..prepared_context
                    },
                )
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn enforced_runtime_compiles_runtime_view_as_exact_workspace_descendant() {
        let app_root = tempfile::tempdir().unwrap();
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(resolved_backend().selection.clone());
        policy.filesystem.readable = vec!["{verified_code}".to_string()];
        policy.filesystem.writable = vec!["{project}".to_string()];
        write_policy(app_root.path(), &policy);

        let mut backend = resolved_backend();
        backend.effective_capabilities = BTreeSet::from([
            IsolationCapability::FilesystemPrivateRoot,
            IsolationCapability::FilesystemFdReadOnly,
            IsolationCapability::FilesystemFdWritable,
            IsolationCapability::FilesystemOrderedOverlays,
            IsolationCapability::FilesystemFixedParentViews,
            IsolationCapability::FilesystemProjectWorkspaceCow,
            IsolationCapability::FilesystemWorkspaceDelta,
            IsolationCapability::FilesystemPrivateTmp,
            IsolationCapability::DevicesMinimal,
            IsolationCapability::EnvironmentExact,
            IsolationCapability::NetworkIsolated,
            IsolationCapability::ProcessIsolatedPidNamespace,
            IsolationCapability::ProcessTargetPidReporting,
            IsolationCapability::LifecycleSharedProcessGroup,
        ]);
        backend.declaration.capabilities = backend.effective_capabilities.clone();
        let runtime =
            IsolationRuntime::load_with_backend(app_root.path(), Some(Arc::new(backend))).unwrap();
        let command = runtime
            .capture_verified_command(Path::new("/bin/true"), None, None)
            .unwrap();
        let workspace = runtime
            .runtime_workspaces
            .as_ref()
            .unwrap()
            .open_or_create_child(std::ffi::OsStr::new("runtime-view-workspace"), 0o700)
            .unwrap();
        let project = workspace
            .open_or_create_child(
                std::ffi::OsStr::new(crate::execution_workspace::PROJECT_DIR),
                0o700,
            )
            .unwrap();
        let workspace_view = project.inherited_descriptor_authority().unwrap();
        let relative = ".ryeos/cache/ryeos-runtime/cargo/home";
        let source = workspace_view
            .open_or_create_private_directory_descendant(Path::new(relative))
            .unwrap();
        let runtime_view = IsolationWritableRuntimeViewMountAuthority::new_workspace_descendant(
            "CARGO_HOME".to_string(),
            relative.to_string(),
            source,
        )
        .unwrap();
        let views = [runtime_view];
        let applied = runtime
            .apply_with_provenance(
                lillux::SubprocessRequest {
                    cmd: "/bin/true".to_string(),
                    argv0: None,
                    args: Vec::new(),
                    cwd: Some(project.path().to_string_lossy().into_owned()),
                    envs: Vec::new(),
                    stdin_data: None,
                    timeout: 1.0,
                    limits: None,
                    inherited_fds: Vec::new(),
                    inherited_fd_mappings: Vec::new(),
                    supervised_status: None,
                },
                IsolationLaunchContext {
                    immutable_project: None,
                    workspace_view: Some(&workspace_view),
                    project_path: project.path(),
                    project_authority: IsolationProjectAuthority::RuntimeWorkspace,
                    filesystem_authority_ceiling:
                        IsolationFilesystemAuthorityCeiling::CapturedExecution,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::Isolated,
                    live_access: None,
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: None,
                    captured_callback_socket: false,
                    bundle_roots: &[],
                    verified_code: &[],
                    verified_command: Some(&command),
                    external_read_only_mounts: &[],
                    writable_runtime_view_mounts: &views,
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "worker:tests/runtime-view-workspace",
                    thread_id: "T-runtime-view-workspace",
                    verbatim_env_names: &[],
                },
            )
            .unwrap();
        let (request_bytes, _) = applied
            .request
            .inherited_fds
            .last()
            .unwrap()
            .read_regular_file_stable_bounded(ryeos_isolation_protocol::MAX_REQUEST_BYTES as u64)
            .unwrap();
        let request: AdapterLaunchRequest = serde_json::from_slice(&request_bytes).unwrap();
        let workspace = request
            .plan
            .project_workspace
            .as_ref()
            .expect("runtime workspace remains the project owner");
        assert_eq!(workspace.writable_descendant_mounts.len(), 1);
        let descendant = &workspace.writable_descendant_mounts[0];
        assert_eq!(descendant.relative_path, relative);
        assert_eq!(
            descendant.destination.as_str(),
            ryeos_state::objects::runtime_view_mount_destination("CARGO_HOME")
                .unwrap()
                .to_string_lossy()
                .as_ref()
        );
        assert!(request.authorities.iter().any(|authority| {
            authority.id == descendant.source
                && authority.purpose == IsolationAuthorityPurpose::WorkspaceViewDescendant
        }));
        assert!(!request.plan.mounts.iter().any(|mount| {
            mount.destination == descendant.destination
                && mount.access == IsolationMountAccess::Writable
        }));

        let direct = IsolationWritableRuntimeViewMountAuthority::new(
            "CARGO_HOME".to_string(),
            project.inherited_descriptor_authority().unwrap(),
        )
        .unwrap();
        let error = runtime
            .apply_with_provenance(
                lillux::SubprocessRequest {
                    cmd: "/bin/true".to_string(),
                    argv0: None,
                    args: Vec::new(),
                    cwd: Some(project.path().to_string_lossy().into_owned()),
                    envs: Vec::new(),
                    stdin_data: None,
                    timeout: 1.0,
                    limits: None,
                    inherited_fds: Vec::new(),
                    inherited_fd_mappings: Vec::new(),
                    supervised_status: None,
                },
                IsolationLaunchContext {
                    immutable_project: None,
                    writable_runtime_view_mounts: std::slice::from_ref(&direct),
                    producer_prepared_mounts: &[],
                    workspace_view: Some(&workspace_view),
                    project_path: project.path(),
                    project_authority: IsolationProjectAuthority::RuntimeWorkspace,
                    filesystem_authority_ceiling:
                        IsolationFilesystemAuthorityCeiling::CapturedExecution,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::Isolated,
                    live_access: None,
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: None,
                    captured_callback_socket: false,
                    bundle_roots: &[],
                    verified_code: &[],
                    verified_command: Some(&command),
                    external_read_only_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "worker:tests/runtime-view-workspace",
                    thread_id: "T-runtime-view-workspace",
                    verbatim_env_names: &[],
                },
            )
            .err()
            .expect("direct mount must not stand in for workspace-descendant authority");
        assert!(
            error
                .to_string()
                .contains("requires an exact workspace-relative runtime-view directory"),
            "{error}"
        );
    }

    #[test]
    fn captured_execution_refuses_ambient_context_authority() {
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let mut runtime = IsolationRuntime::load(app_root.path()).unwrap();
        // The ceiling is checked before backend compilation. Make the fixture
        // exercise the enforced contract without pretending a backend exists.
        runtime.state = IsolationRuntimeState::Enforced;
        let request = lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: None,
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        let error = match runtime.apply(
            request,
            IsolationLaunchContext {
                immutable_project: None,
                workspace_view: None,
                project_path: app_root.path(),
                project_authority: IsolationProjectAuthority::EphemeralScratch,
                filesystem_authority_ceiling:
                    IsolationFilesystemAuthorityCeiling::CapturedExecution,
                network_authority_ceiling: IsolationNetworkAuthorityCeiling::Isolated,
                live_access: None,
                state_root: None,
                bundle_state_home: None,
                checkpoint_dir: None,
                checkpoint_authority: None,
                daemon_socket_path: None,
                captured_callback_socket: false,
                bundle_roots: &[app_root.path().to_path_buf()],
                verified_code: &[],
                verified_command: None,
                external_read_only_mounts: &[],
                writable_runtime_view_mounts: &[],
                producer_prepared_mounts: &[],
                target_channels: &[],
                target_sealed_payloads: &[],
                item_ref: "worker:tests/captured",
                thread_id: "T-captured",
                verbatim_env_names: &[],
            },
        ) {
            Ok(_) => panic!("captured execution accepted ambient node filesystem policy"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("captured execution context carries ambient filesystem authority")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn captured_execution_carries_only_the_admitted_callback_socket() {
        let app_root = tempfile::tempdir().unwrap();
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(resolved_backend().selection.clone());
        policy.filesystem.readable =
            vec!["{verified_code}".to_string(), "{daemon_socket}".to_string()];
        policy.filesystem.writable = vec!["{project}".to_string()];
        write_policy(app_root.path(), &policy);

        let mut backend = resolved_backend();
        backend.effective_capabilities = BTreeSet::from([
            IsolationCapability::FilesystemPrivateRoot,
            IsolationCapability::FilesystemFdReadOnly,
            IsolationCapability::FilesystemFdWritable,
            IsolationCapability::FilesystemOrderedOverlays,
            IsolationCapability::FilesystemFixedParentViews,
            IsolationCapability::FilesystemPrivateTmp,
            IsolationCapability::DevicesMinimal,
            IsolationCapability::EnvironmentExact,
            IsolationCapability::NetworkIsolated,
            IsolationCapability::NetworkHost,
            IsolationCapability::ProcessHostPidNamespace,
            IsolationCapability::ProcessIsolatedPidNamespace,
            IsolationCapability::ProcessTargetPidReporting,
            IsolationCapability::LifecycleSharedProcessGroup,
        ]);
        backend.declaration.capabilities = backend.effective_capabilities.clone();
        // A real Unix socket in its own directory, so a parent-directory mount
        // would be distinguishable from the socket entry.
        let socket_dir = tempfile::tempdir().unwrap();
        let socket_path = socket_dir.path().join("daemon.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let runtime = IsolationRuntime::load_for_daemon(
            app_root.path(),
            &socket_path,
            Some(Arc::new(backend)),
        )
        .unwrap();
        let command = runtime
            .capture_verified_command(Path::new("/bin/true"), None, None)
            .unwrap();
        let project = runtime
            .runtime_workspaces
            .as_ref()
            .unwrap()
            .open_or_create_child(std::ffi::OsStr::new("captured-callback"), 0o700)
            .unwrap();
        let request = || lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: Some(project.path().to_string_lossy().into_owned()),
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        let socket_ref: &Path = &socket_path;
        let context = |with_socket: bool, admitted: bool, bundle_roots: &'static [PathBuf]| {
            IsolationLaunchContext {
                immutable_project: None,
                workspace_view: None,
                project_path: project.path(),
                project_authority: IsolationProjectAuthority::EphemeralScratch,
                filesystem_authority_ceiling:
                    IsolationFilesystemAuthorityCeiling::CapturedExecution,
                network_authority_ceiling: IsolationNetworkAuthorityCeiling::Isolated,
                live_access: None,
                state_root: None,
                bundle_state_home: None,
                checkpoint_dir: None,
                checkpoint_authority: None,
                daemon_socket_path: with_socket.then_some(socket_ref),
                captured_callback_socket: admitted,
                bundle_roots,
                verified_code: &[],
                verified_command: Some(&command),
                external_read_only_mounts: &[],
                writable_runtime_view_mounts: &[],
                producer_prepared_mounts: &[],
                target_channels: &[],
                target_sealed_payloads: &[],
                item_ref: "worker:tests/captured-callback",
                thread_id: "T-captured-callback",
                verbatim_env_names: &[],
            }
        };
        let plan_of = |applied: AppliedIsolationLaunch| {
            let (bytes, _) = applied
                .request
                .inherited_fds
                .last()
                .unwrap()
                .read_regular_file_stable_bounded(
                    ryeos_isolation_protocol::MAX_REQUEST_BYTES as u64,
                )
                .unwrap();
            serde_json::from_slice::<AdapterLaunchRequest>(&bytes).unwrap()
        };
        let socket_text = socket_path.to_string_lossy().into_owned();
        let parent_text = socket_dir.path().to_string_lossy().into_owned();

        // Baseline: a captured launch without a socket.
        let baseline = plan_of(
            runtime
                .apply_with_provenance(request(), context(false, false, &[]))
                .unwrap(),
        );
        assert!(
            baseline
                .plan
                .mounts
                .iter()
                .all(|m| m.destination.as_str() != socket_text)
        );

        // On the class: exactly one more mount, the socket entry, read-only,
        // backed by a descriptor authority; the parent directory is not mounted.
        let admitted = plan_of(
            runtime
                .apply_with_provenance(request(), context(true, true, &[]))
                .unwrap(),
        );
        assert_eq!(admitted.plan.mounts.len(), baseline.plan.mounts.len() + 1);
        let mounts = admitted
            .plan
            .mounts
            .iter()
            .filter(|m| m.destination.as_str() == socket_text)
            .collect::<Vec<_>>();
        assert_eq!(mounts.len(), 1);
        assert!(
            admitted
                .plan
                .mounts
                .iter()
                .all(|m| m.destination.as_str() != parent_text)
        );
        assert!(admitted.authorities.iter().any(|authority| {
            authority.id == mounts[0].source
                && authority.purpose == IsolationAuthorityPurpose::ReadOnlyMount
        }));

        // Off the class a captured launch carrying the socket is refused.
        let error = runtime
            .apply_with_provenance(request(), context(true, false, &[]))
            .err()
            .expect("captured launch off the class must refuse the socket");
        assert!(
            error
                .to_string()
                .contains("captured execution context carries ambient filesystem authority")
        );

        // On the class, other ambient authority is still refused.
        static ROOTS: std::sync::OnceLock<Vec<PathBuf>> = std::sync::OnceLock::new();
        let roots = ROOTS.get_or_init(|| vec![PathBuf::from("/ryeos-bundle-root")]);
        let error = runtime
            .apply_with_provenance(request(), context(true, true, roots))
            .err()
            .expect("bundle roots stay refused under captured execution");
        assert!(
            error
                .to_string()
                .contains("captured execution context carries ambient filesystem authority")
        );
    }

    /// The daemon pins its callback-only socket, never the control socket that
    /// sits beside it. Both a captured tool on the class and a node-policy
    /// callback tool receive exactly that one socket entry: not its parent
    /// directory, and not the control socket.
    #[cfg(target_os = "linux")]
    #[test]
    fn callback_tools_mount_only_the_pinned_runtime_socket_entry() {
        let app_root = tempfile::tempdir().unwrap();
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(resolved_backend().selection.clone());
        policy.filesystem.readable =
            vec!["{verified_code}".to_string(), "{daemon_socket}".to_string()];
        policy.filesystem.writable = vec!["{project}".to_string()];
        write_policy(app_root.path(), &policy);

        let mut backend = resolved_backend();
        backend.effective_capabilities = BTreeSet::from([
            IsolationCapability::FilesystemPrivateRoot,
            IsolationCapability::FilesystemFdReadOnly,
            IsolationCapability::FilesystemFdWritable,
            IsolationCapability::FilesystemOrderedOverlays,
            IsolationCapability::FilesystemFixedParentViews,
            IsolationCapability::FilesystemPrivateTmp,
            IsolationCapability::DevicesMinimal,
            IsolationCapability::EnvironmentExact,
            IsolationCapability::NetworkIsolated,
            IsolationCapability::NetworkHost,
            IsolationCapability::ProcessHostPidNamespace,
            IsolationCapability::ProcessIsolatedPidNamespace,
            IsolationCapability::ProcessTargetPidReporting,
            IsolationCapability::LifecycleSharedProcessGroup,
        ]);
        backend.declaration.capabilities = backend.effective_capabilities.clone();
        let socket_dir = tempfile::tempdir().unwrap();
        let control_path = socket_dir.path().join("ryeosd.sock");
        let runtime_path = socket_dir.path().join("ryeosd-runtime.sock");
        let _control = std::os::unix::net::UnixListener::bind(&control_path).unwrap();
        let _runtime = std::os::unix::net::UnixListener::bind(&runtime_path).unwrap();
        let runtime = IsolationRuntime::load_for_daemon(
            app_root.path(),
            &runtime_path,
            Some(Arc::new(backend)),
        )
        .unwrap();
        let command = runtime
            .capture_verified_command(Path::new("/bin/true"), None, None)
            .unwrap();
        let project = runtime
            .runtime_workspaces
            .as_ref()
            .unwrap()
            .open_or_create_child(std::ffi::OsStr::new("runtime-socket"), 0o700)
            .unwrap();
        let request = || lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: Some(project.path().to_string_lossy().into_owned()),
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        let context = |socket: &'static Path,
                       ceiling: IsolationFilesystemAuthorityCeiling,
                       captured: bool| IsolationLaunchContext {
            immutable_project: None,
            workspace_view: None,
            project_path: project.path(),
            project_authority: IsolationProjectAuthority::EphemeralScratch,
            filesystem_authority_ceiling: ceiling,
            network_authority_ceiling: IsolationNetworkAuthorityCeiling::Isolated,
            live_access: None,
            state_root: None,
            bundle_state_home: None,
            checkpoint_dir: None,
            checkpoint_authority: None,
            daemon_socket_path: Some(socket),
            captured_callback_socket: captured,
            bundle_roots: &[],
            verified_code: &[],
            verified_command: Some(&command),
            external_read_only_mounts: &[],
            writable_runtime_view_mounts: &[],
            producer_prepared_mounts: &[],
            target_channels: &[],
            target_sealed_payloads: &[],
            item_ref: "worker:tests/runtime-socket",
            thread_id: "T-runtime-socket",
            verbatim_env_names: &[],
        };
        static RUNTIME: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        static CONTROL: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let runtime_static: &'static Path = RUNTIME.get_or_init(|| runtime_path.clone());
        let control_static: &'static Path = CONTROL.get_or_init(|| control_path.clone());
        let plan_of = |applied: AppliedIsolationLaunch| {
            let (bytes, _) = applied
                .request
                .inherited_fds
                .last()
                .unwrap()
                .read_regular_file_stable_bounded(
                    ryeos_isolation_protocol::MAX_REQUEST_BYTES as u64,
                )
                .unwrap();
            serde_json::from_slice::<AdapterLaunchRequest>(&bytes).unwrap()
        };
        let runtime_text = runtime_path.to_string_lossy().into_owned();
        let control_text = control_path.to_string_lossy().into_owned();
        let parent_text = socket_dir.path().to_string_lossy().into_owned();

        for (label, ceiling, captured) in [
            (
                "captured tool on the class",
                IsolationFilesystemAuthorityCeiling::CapturedExecution,
                true,
            ),
            (
                "node-policy callback tool",
                IsolationFilesystemAuthorityCeiling::NodePolicy,
                false,
            ),
        ] {
            let plan = plan_of(
                runtime
                    .apply_with_provenance(request(), context(runtime_static, ceiling, captured))
                    .unwrap(),
            );
            let destinations = plan
                .plan
                .mounts
                .iter()
                .map(|mount| mount.destination.as_str())
                .collect::<Vec<_>>();
            assert_eq!(
                destinations
                    .iter()
                    .filter(|destination| **destination == runtime_text)
                    .count(),
                1,
                "{label}: the runtime socket entry is mounted once"
            );
            assert!(
                !destinations.contains(&control_text.as_str()),
                "{label}: the control socket is not mounted"
            );
            assert!(
                !destinations.contains(&parent_text.as_str()),
                "{label}: the socket directory is not mounted"
            );

            // The control socket is not an admissible callback endpoint.
            let error = runtime
                .apply_with_provenance(request(), context(control_static, ceiling, captured))
                .err()
                .unwrap_or_else(|| panic!("{label}: the control socket must be refused"));
            assert!(error.to_string().contains("expected"), "{label}: {error}");
        }
    }

    /// A broad readable entry must not hand a sandbox the control socket: any
    /// entry that equals or contains it is refused by name at launch.
    #[cfg(target_os = "linux")]
    #[test]
    fn readable_entries_cannot_expose_the_control_socket() {
        let app_root = tempfile::tempdir().unwrap();
        let socket_dir = tempfile::tempdir().unwrap();
        let control_path = socket_dir.path().join("ryeosd.sock");
        let runtime_path = socket_dir.path().join("ryeosd-runtime.sock");
        let _control = std::os::unix::net::UnixListener::bind(&control_path).unwrap();
        let _runtime = std::os::unix::net::UnixListener::bind(&runtime_path).unwrap();
        let mut backend = resolved_backend();
        backend.effective_capabilities = BTreeSet::from([
            IsolationCapability::FilesystemPrivateRoot,
            IsolationCapability::FilesystemFdReadOnly,
            IsolationCapability::FilesystemFdWritable,
            IsolationCapability::FilesystemOrderedOverlays,
            IsolationCapability::FilesystemFixedParentViews,
            IsolationCapability::FilesystemPrivateTmp,
            IsolationCapability::DevicesMinimal,
            IsolationCapability::EnvironmentExact,
            IsolationCapability::NetworkIsolated,
            IsolationCapability::NetworkHost,
            IsolationCapability::ProcessHostPidNamespace,
            IsolationCapability::ProcessIsolatedPidNamespace,
            IsolationCapability::ProcessTargetPidReporting,
            IsolationCapability::LifecycleSharedProcessGroup,
        ]);
        backend.declaration.capabilities = backend.effective_capabilities.clone();
        let backend = Arc::new(backend);
        static RUNTIME_ONLY: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let runtime_static: &'static Path = RUNTIME_ONLY.get_or_init(|| runtime_path.clone());

        for broad in [
            socket_dir.path().to_string_lossy().into_owned(),
            control_path.to_string_lossy().into_owned(),
        ] {
            let mut policy = IsolationPolicy::disabled_for_authoring();
            policy.mode = IsolationMode::Enforce;
            policy.backend = Some(resolved_backend().selection.clone());
            policy.filesystem.readable = vec![
                "{verified_code}".to_string(),
                "{daemon_socket}".to_string(),
                broad.clone(),
            ];
            policy.filesystem.writable = vec!["{project}".to_string()];
            let runtime = IsolationRuntime::resolve_compiled_policy_for_daemon(
                app_root.path(),
                &runtime_path,
                Some(&control_path),
                policy,
                app_root.path().join("isolation.yaml"),
                format!("sha256:{}", "0".repeat(64)),
                Some(backend.clone()),
                None,
                None,
                None,
            )
            .unwrap();
            let command = runtime
                .capture_verified_command(Path::new("/bin/true"), None, None)
                .unwrap();
            let project = runtime
                .runtime_workspaces
                .as_ref()
                .unwrap()
                .open_or_create_child(std::ffi::OsStr::new("withheld"), 0o700)
                .unwrap();
            let error = runtime
                .apply_with_provenance(
                    lillux::SubprocessRequest {
                        cmd: "/bin/true".to_string(),
                        argv0: None,
                        args: Vec::new(),
                        cwd: Some(project.path().to_string_lossy().into_owned()),
                        envs: Vec::new(),
                        stdin_data: None,
                        timeout: 1.0,
                        limits: None,
                        inherited_fds: Vec::new(),
                        inherited_fd_mappings: Vec::new(),
                        supervised_status: None,
                    },
                    IsolationLaunchContext {
                        immutable_project: None,
                        workspace_view: None,
                        project_path: project.path(),
                        project_authority: IsolationProjectAuthority::EphemeralScratch,
                        filesystem_authority_ceiling:
                            IsolationFilesystemAuthorityCeiling::NodePolicy,
                        network_authority_ceiling: IsolationNetworkAuthorityCeiling::Isolated,
                        live_access: None,
                        state_root: None,
                        bundle_state_home: None,
                        checkpoint_dir: None,
                        checkpoint_authority: None,
                        daemon_socket_path: Some(runtime_static),
                        captured_callback_socket: false,
                        bundle_roots: &[],
                        verified_code: &[],
                        verified_command: Some(&command),
                        external_read_only_mounts: &[],
                        writable_runtime_view_mounts: &[],
                        producer_prepared_mounts: &[],
                        target_channels: &[],
                        target_sealed_payloads: &[],
                        item_ref: "worker:tests/withheld",
                        thread_id: "T-withheld",
                        verbatim_env_names: &[],
                    },
                )
                .err()
                .unwrap_or_else(|| panic!("readable `{broad}` must be refused"));
            assert!(
                error.to_string().contains("withheld daemon control socket"),
                "{broad}: {error}"
            );
        }
    }

    /// The captured verifier on the enforced lane: a read-only project, the
    /// admitted execution-runtime mounts and the captured-compatible callback
    /// socket must coexist in one plan, and the node reports the captured
    /// filesystem guarantee only because its ceilings admit exactly this.
    #[cfg(target_os = "linux")]
    #[test]
    fn captured_verifier_plan_carries_readonly_project_runtime_mounts_and_callback_socket() {
        let app_root = tempfile::tempdir().unwrap();
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(resolved_backend().selection.clone());
        policy.filesystem.readable = vec![
            "{verified_code}".to_string(),
            "{daemon_socket}".to_string(),
            "{project}".to_string(),
        ];
        policy.filesystem.writable = Vec::new();
        write_policy(app_root.path(), &policy);
        let mut backend = resolved_backend();
        backend.effective_capabilities = BTreeSet::from([
            IsolationCapability::FilesystemPrivateRoot,
            IsolationCapability::FilesystemFdReadOnly,
            IsolationCapability::FilesystemFdWritable,
            IsolationCapability::FilesystemOrderedOverlays,
            IsolationCapability::FilesystemFixedParentViews,
            IsolationCapability::FilesystemPrivateTmp,
            IsolationCapability::DevicesMinimal,
            IsolationCapability::EnvironmentExact,
            IsolationCapability::NetworkIsolated,
            IsolationCapability::NetworkHost,
            IsolationCapability::ProcessHostPidNamespace,
            IsolationCapability::ProcessIsolatedPidNamespace,
            IsolationCapability::ProcessTargetPidReporting,
            IsolationCapability::LifecycleSharedProcessGroup,
        ]);
        backend.declaration.capabilities = backend.effective_capabilities.clone();
        let socket_dir = tempfile::tempdir().unwrap();
        let socket_path = socket_dir.path().join("daemon.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let runtime = IsolationRuntime::load_for_daemon(
            app_root.path(),
            &socket_path,
            Some(Arc::new(backend)),
        )
        .unwrap();
        assert!(runtime.inspection().admits_captured_filesystem());
        let command = runtime
            .capture_verified_command(Path::new("/bin/true"), None, None)
            .unwrap();
        let project = tempfile::tempdir().unwrap();
        let runtime_source = tempfile::tempdir().unwrap();
        std::fs::write(runtime_source.path().join("member"), b"member").unwrap();
        let pinned = lillux::PinnedDirectory::open(runtime_source.path())
            .unwrap()
            .unwrap();
        let mount = IsolationReadOnlyMountAuthority::new_execution_runtime(
            runtime_source.path().to_path_buf(),
            PathBuf::from("/ryeos/realizations/guest-runtime"),
            pinned.inherited_descriptor_authority().unwrap(),
        );
        let mounts = [mount];
        let request = lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: Some(project.path().to_string_lossy().into_owned()),
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        let applied = runtime
            .apply_with_provenance(
                request,
                IsolationLaunchContext {
                    immutable_project: None,
                    workspace_view: None,
                    project_path: project.path(),
                    project_authority: IsolationProjectAuthority::ReadOnly,
                    filesystem_authority_ceiling:
                        IsolationFilesystemAuthorityCeiling::CapturedExecution,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::Isolated,
                    live_access: None,
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: Some(&socket_path),
                    captured_callback_socket: true,
                    bundle_roots: &[],
                    verified_code: &[],
                    verified_command: Some(&command),
                    external_read_only_mounts: &mounts,
                    writable_runtime_view_mounts: &[],
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "tool:tests/captured-verifier",
                    thread_id: "T-captured-verifier",
                    verbatim_env_names: &[],
                },
            )
            .expect("the captured verifier launch must compile on the enforced lane");
        let (bytes, _) = applied
            .request
            .inherited_fds
            .last()
            .unwrap()
            .read_regular_file_stable_bounded(ryeos_isolation_protocol::MAX_REQUEST_BYTES as u64)
            .unwrap();
        let plan = serde_json::from_slice::<AdapterLaunchRequest>(&bytes)
            .unwrap()
            .plan;
        let destinations = plan
            .mounts
            .iter()
            .map(|mount| mount.destination.as_str().to_owned())
            .collect::<Vec<_>>();
        let socket_text = socket_path.to_string_lossy().into_owned();
        assert!(destinations.contains(&socket_text), "{destinations:?}");
        assert!(
            destinations
                .iter()
                .any(|d| d == "/ryeos/realizations/guest-runtime"),
            "{destinations:?}"
        );
        let project_text = project
            .path()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            destinations
                .iter()
                .any(|d| d.ends_with(&project_text) || *d == project_text),
            "{project_text} not in {destinations:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn contained_verifier_plan_keeps_readonly_project_runtime_mounts_and_callback_socket_under_pid_namespace_init()
     {
        let app_root = tempfile::tempdir().unwrap();
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(resolved_backend().selection.clone());
        policy.filesystem.readable = vec![
            "{verified_code}".to_string(),
            "{daemon_socket}".to_string(),
            "{project}".to_string(),
        ];
        policy.filesystem.writable = Vec::new();
        write_policy(app_root.path(), &policy);
        let mut backend = resolved_backend();
        backend.effective_capabilities = BTreeSet::from([
            IsolationCapability::FilesystemPrivateRoot,
            IsolationCapability::FilesystemFdReadOnly,
            IsolationCapability::FilesystemFdWritable,
            IsolationCapability::FilesystemOrderedOverlays,
            IsolationCapability::FilesystemFixedParentViews,
            IsolationCapability::FilesystemPrivateTmp,
            IsolationCapability::DevicesMinimal,
            IsolationCapability::EnvironmentExact,
            IsolationCapability::NetworkIsolated,
            IsolationCapability::NetworkHost,
            IsolationCapability::ProcessHostPidNamespace,
            IsolationCapability::ProcessIsolatedPidNamespace,
            IsolationCapability::ProcessTargetPidReporting,
            IsolationCapability::LifecycleSharedProcessGroup,
        ]);
        backend.declaration.capabilities = backend.effective_capabilities.clone();
        let socket_dir = tempfile::tempdir().unwrap();
        let socket_path = socket_dir.path().join("daemon.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        let runtime = IsolationRuntime::load_for_daemon(
            app_root.path(),
            &socket_path,
            Some(Arc::new(backend)),
        )
        .unwrap();
        assert!(runtime.inspection().admits_captured_filesystem());
        let command = runtime
            .capture_verified_command(Path::new("/bin/true"), None, None)
            .unwrap();
        let project = tempfile::tempdir().unwrap();
        let runtime_source = tempfile::tempdir().unwrap();
        std::fs::write(runtime_source.path().join("member"), b"member").unwrap();
        let pinned = lillux::PinnedDirectory::open(runtime_source.path())
            .unwrap()
            .unwrap();
        let mount = IsolationReadOnlyMountAuthority::new_execution_runtime(
            runtime_source.path().to_path_buf(),
            PathBuf::from("/ryeos/realizations/guest-runtime"),
            pinned.inherited_descriptor_authority().unwrap(),
        );
        let mounts = [mount];
        let request = lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: Some(project.path().to_string_lossy().into_owned()),
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        // The verifier's PID-namespace init containment (the sealed policy's
        // `containment_empty`), compiled together with the captured ceilings,
        // pushed-head read-only project, runtime mounts and callback socket.
        let applied = runtime
            .apply_with_provenance_current(
                request,
                IsolationLaunchContext {
                    immutable_project: None,
                    workspace_view: None,
                    project_path: project.path(),
                    project_authority: IsolationProjectAuthority::ReadOnly,
                    filesystem_authority_ceiling:
                        IsolationFilesystemAuthorityCeiling::CapturedExecution,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::Isolated,
                    live_access: None,
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: Some(&socket_path),
                    captured_callback_socket: true,
                    bundle_roots: &[],
                    verified_code: &[],
                    verified_command: Some(&command),
                    external_read_only_mounts: &mounts,
                    writable_runtime_view_mounts: &[],
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "tool:tests/captured-verifier",
                    thread_id: "T-captured-verifier",
                    verbatim_env_names: &[],
                },
                RequestedLaunchLifecycle::Run,
                RetainedContainment::PidNamespaceInit,
                None,
                None,
                None,
            )
            .expect("the contained captured verifier launch must compile on the enforced lane");
        let (bytes, _) = applied
            .request
            .inherited_fds
            .last()
            .unwrap()
            .read_regular_file_stable_bounded(ryeos_isolation_protocol::MAX_REQUEST_BYTES as u64)
            .unwrap();
        let plan = serde_json::from_slice::<AdapterLaunchRequest>(&bytes)
            .unwrap()
            .plan;
        // setsid/setpgid are permitted (no strict group), contained by the
        // retained init; no nested sandbox and ordinary task-only proc.
        assert!(!plan.shared_process_group);
        assert!(!plan.nested_sandbox);
        let destinations = plan
            .mounts
            .iter()
            .map(|mount| mount.destination.as_str().to_owned())
            .collect::<Vec<_>>();
        let socket_text = socket_path.to_string_lossy().into_owned();
        assert!(destinations.contains(&socket_text), "{destinations:?}");
        assert!(
            destinations
                .iter()
                .any(|d| d == "/ryeos/realizations/guest-runtime"),
            "{destinations:?}"
        );
        let project_text = project
            .path()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            destinations
                .iter()
                .any(|d| d.ends_with(&project_text) || *d == project_text),
            "{project_text} not in {destinations:?}"
        );
    }

    /// The rollout shape for a host with no delegated cgroup: scopes
    /// unconfigured, the floor naming the PID-namespace containment instead of
    /// any per-scope capability. Containment must not depend on
    /// `process_scopes: required` or on `exclusive_session` readiness.
    #[cfg(target_os = "linux")]
    #[test]
    fn pid_namespace_containment_needs_no_configured_process_scopes() {
        let app_root = tempfile::tempdir().unwrap();
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(resolved_backend().selection.clone());
        policy.filesystem.readable = vec!["{verified_code}".to_string()];
        policy.filesystem.writable = vec!["{project}".to_string()];
        policy.trusted_process_group_sessions = true;
        policy.requires_capabilities = [
            "recovery:pid_namespace",
            "termination:pid_namespace",
            "time",
        ]
        .into_iter()
        .map(lillux::process_control::CapabilityRequirement::from)
        .collect();
        assert!(matches!(
            policy.process_scopes,
            IsolationProcessScopePolicy::Unconfigured {}
        ));
        write_policy(app_root.path(), &policy);
        let mut backend = resolved_backend();
        backend.effective_capabilities = BTreeSet::from([
            IsolationCapability::FilesystemPrivateRoot,
            IsolationCapability::FilesystemFdReadOnly,
            IsolationCapability::FilesystemFdWritable,
            IsolationCapability::FilesystemOrderedOverlays,
            IsolationCapability::FilesystemFixedParentViews,
            IsolationCapability::FilesystemPrivateTmp,
            IsolationCapability::DevicesMinimal,
            IsolationCapability::EnvironmentExact,
            IsolationCapability::NetworkIsolated,
            IsolationCapability::NetworkHost,
            IsolationCapability::ProcessHostPidNamespace,
            IsolationCapability::ProcessIsolatedPidNamespace,
            IsolationCapability::ProcessTargetPidReporting,
            IsolationCapability::LifecycleSharedProcessGroup,
        ]);
        backend.declaration.capabilities = backend.effective_capabilities.clone();
        let runtime =
            IsolationRuntime::load_with_backend(app_root.path(), Some(Arc::new(backend))).unwrap();
        let readiness = &runtime.inspection().process_scope_readiness;
        // No scope policy, no provider: the cgroup lane is genuinely absent.
        assert!(!readiness.exclusive_session.ready);
        assert!(!readiness.descendant_containment.cgroup_scope);
        if !readiness.descendant_containment.pid_namespace.qualified {
            eprintln!(
                "skipped: this host does not qualify PID-namespace containment: {}",
                readiness.descendant_containment.pid_namespace.detail
            );
            return;
        }
        // Yet descendant containment is available, by the namespace init. This
        // is the guarantee every admission (connector gate, Q Worker launch,
        // verifier launch) consults.
        assert_eq!(
            readiness.descendant_containment.enforced_guarantee(),
            Some(DescendantContainmentGuarantee::PidNamespaceInit)
        );
        // A PID-namespace scope is accepted at the engine seam without a
        // process-scope provider or a control timeout.
        runtime
            .validate_retained_scope(&lillux::ProcessScope::pid_namespace_init())
            .unwrap();
    }

    #[test]
    fn job_controls_are_isolated_only_by_observed_backend_facts() {
        let disabled = IsolationRuntime::disabled_for_authoring()
            .inspection()
            .clone();
        assert!(
            disabled
                .job_controls_gap()
                .is_some_and(|gap| gap.contains("without an enforced sandbox"))
        );
        assert!(matches!(
            disabled.job_memory_ceiling,
            JobMemoryCeiling::Absent { .. }
        ));
        assert_eq!(
            IsolationRuntime::disabled_for_authoring().job_scope_limits(),
            None
        );

        let mut enforced = disabled;
        enforced.backend.status = IsolationBackendStatus::Available;
        enforced.host_direct = IsolationHostDirect::Unavailable;
        assert!(
            enforced
                .job_controls_gap()
                .is_some_and(|gap| gap.contains("a private root"))
        );
        enforced
            .backend
            .effective_capabilities
            .insert(IsolationCapability::FilesystemPrivateRoot);
        assert!(
            enforced
                .job_controls_gap()
                .is_some_and(|gap| gap.contains("its own PID namespace"))
        );
        enforced
            .backend
            .effective_capabilities
            .insert(IsolationCapability::FilesystemPidNamespaceProc);
        assert_eq!(enforced.job_controls_gap(), None);
        // A declared capability the probe did not qualify proves nothing.
        let mut declared_only = enforced.clone();
        declared_only.backend.effective_capabilities.clear();
        declared_only
            .backend
            .declared_capabilities
            .insert(IsolationCapability::FilesystemPrivateRoot);
        assert!(declared_only.job_controls_gap().is_some());
        enforced.host_direct = IsolationHostDirect::OperatorGranted;
        assert!(
            enforced
                .job_controls_gap()
                .is_some_and(|gap| gap.contains("host-direct"))
        );
    }

    #[test]
    fn captured_filesystem_guarantee_follows_the_node_ceilings_not_the_enforced_bit() {
        let host = GuaranteeHost::default();
        let inspection = |readable: &[&str], writable: &[&str]| {
            let mut inspection = IsolationRuntime::disabled_for_authoring()
                .inspection()
                .clone();
            inspection.filesystem.readable = readable.iter().map(|s| s.to_string()).collect();
            inspection.filesystem.writable = writable.iter().map(|s| s.to_string()).collect();
            inspection
        };
        let held = |inspection: &IsolationInspection, enforced: bool| {
            let view = inspection.reported_guarantees(enforced, &host);
            (
                view.provided.contains_key(ISOLATION_ENFORCED),
                view.provided.contains_key(FILESYSTEM_CAPTURED_EXECUTION),
                view.provided.contains_key(CALLBACK_CAPTURED_COMPATIBLE),
            )
        };
        // Admission's ceilings: {verified_code} readable, {project} writable or readable.
        let writable_project = inspection(&["{verified_code}"], &["{project}"]);
        assert_eq!(held(&writable_project, true), (true, true, true));
        let readable_project = inspection(&["{verified_code}", "{project}"], &[]);
        assert_eq!(held(&readable_project, true), (true, true, true));
        // Enforced, but without {verified_code} or without any {project} access.
        let no_code = inspection(&["{project}"], &["{project}"]);
        assert_eq!(held(&no_code, true), (true, false, false));
        let view = no_code.reported_guarantees(true, &host);
        assert!(view.missing[FILESYSTEM_CAPTURED_EXECUTION].contains("ceilings"));
        let no_project = inspection(&["{verified_code}"], &[]);
        assert_eq!(held(&no_project, true), (true, false, false));
        // The ceilings alone are not enforcement.
        assert_eq!(held(&writable_project, false), (false, false, false));
    }

    #[test]
    fn target_channel_refuses_competing_stdin_in_every_isolation_mode() {
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let (_daemon, worker) = lillux::inherited_duplex_channel_pair().unwrap();
        let channel = IsolationTargetChannelAuthority::new(worker, 0, "RYEOS_SESSION_FD").unwrap();
        let request = lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: None,
            envs: Vec::new(),
            stdin_data: Some(String::new()),
            timeout: 1.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        let error = match runtime.apply(
            request,
            IsolationLaunchContext {
                immutable_project: None,
                workspace_view: None,
                project_path: app_root.path(),
                project_authority: IsolationProjectAuthority::EphemeralScratch,
                filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
                network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
                live_access: None,
                state_root: None,
                bundle_state_home: None,
                checkpoint_dir: None,
                checkpoint_authority: None,
                daemon_socket_path: None,
                captured_callback_socket: false,
                bundle_roots: &[],
                verified_code: &[],
                verified_command: None,
                external_read_only_mounts: &[],
                writable_runtime_view_mounts: &[],
                producer_prepared_mounts: &[],
                target_channels: std::slice::from_ref(&channel),
                target_sealed_payloads: &[],
                item_ref: "worker:tests/channel",
                thread_id: "T-channel",
                verbatim_env_names: &[],
            },
        ) {
            Ok(_) => panic!("typed target channel accepted competing stdin"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("cannot also carry target stdin"));
    }

    #[cfg(unix)]
    #[test]
    fn disabled_runtime_owns_complete_private_project_workspaces() {
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let workspaces = runtime.runtime_workspaces.as_ref().unwrap();
        let workspace = workspaces
            .open_or_create_child(std::ffi::OsStr::new("native-cow"), 0o700)
            .unwrap();
        workspace
            .open_or_create_child(
                std::ffi::OsStr::new(crate::execution_workspace::PROJECT_DIR),
                0o700,
            )
            .unwrap();
        let project = workspace
            .path()
            .join(crate::execution_workspace::PROJECT_DIR);
        let base_snapshot = "a".repeat(64);
        let invocation = |operation, mount_identity| WorkspaceLifecycleInvocation {
            operation,
            workspace_id: "native-cow",
            launch_owner: "{\"attempt\":1}",
            base_snapshot: &base_snapshot,
            project_path: &project,
            mount_identity,
            declared_placeholders: &[],
        };
        assert!(
            runtime
                .workspace_lifecycle(invocation(WorkspaceLifecycleOperation::Create, None))
                .unwrap_err()
                .to_string()
                .contains("workspace creation requires retained view")
        );
        let created = runtime
            .create_workspace(
                invocation(WorkspaceLifecycleOperation::Create, None),
                &|_| panic!("explicit disabled isolation must not spawn a creator"),
            )
            .unwrap()
            .evidence;
        assert_eq!(created.backend_id, DAEMON_PRIVATE_WORKSPACE_BACKEND_ID);
        assert_eq!(
            created
                .pinned_root_identities
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
            vec!["project".to_string()]
        );
        assert!(!workspace.path().join("backend-state").exists());
        assert!(!created.destroyed);
        let frozen = runtime
            .workspace_lifecycle(invocation(
                WorkspaceLifecycleOperation::FreezeAndDiff,
                created.mount_identity.as_deref(),
            ))
            .unwrap();
        assert_eq!(frozen.mount_identity, created.mount_identity);
        assert!(frozen.mutations.is_empty());

        let compiled = runtime
            .apply(
                lillux::SubprocessRequest {
                    cmd: "/bin/true".to_string(),
                    argv0: None,
                    args: Vec::new(),
                    cwd: Some(project.to_string_lossy().into_owned()),
                    envs: Vec::new(),
                    stdin_data: None,
                    timeout: 1.0,
                    limits: None,
                    inherited_fds: Vec::new(),
                    inherited_fd_mappings: Vec::new(),
                    supervised_status: None,
                },
                IsolationLaunchContext {
                    immutable_project: None,
                    workspace_view: None,
                    project_path: &project,
                    project_authority: IsolationProjectAuthority::RuntimeWorkspace,
                    filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
                    live_access: None,
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: None,
                    captured_callback_socket: false,
                    bundle_roots: &[],
                    verified_code: &[],
                    verified_command: None,
                    external_read_only_mounts: &[],
                    writable_runtime_view_mounts: &[],
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "graph:tests/native-cow",
                    thread_id: "T-native-cow",
                    verbatim_env_names: &[],
                },
            )
            .unwrap();
        assert_eq!(
            compiled.cwd.as_deref(),
            Some(project.to_string_lossy().as_ref())
        );
        assert!(lillux::run(compiled).success);

        let destroyed = runtime
            .workspace_lifecycle(invocation(
                WorkspaceLifecycleOperation::Destroy,
                created.mount_identity.as_deref(),
            ))
            .unwrap();
        assert!(destroyed.destroyed);
        assert_eq!(destroyed.mount_identity, created.mount_identity);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_containment_selects_the_group_contract_nested_authority_and_proc_surface() {
        let app_root = tempfile::tempdir().unwrap();
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(resolved_backend().selection.clone());
        policy.filesystem.readable = vec!["{verified_code}".to_string()];
        policy.filesystem.writable = vec!["{project}".to_string()];
        write_policy(app_root.path(), &policy);
        let mut backend = resolved_backend();
        backend.effective_capabilities = BTreeSet::from([
            IsolationCapability::FilesystemPrivateRoot,
            IsolationCapability::FilesystemFdReadOnly,
            IsolationCapability::FilesystemFdWritable,
            IsolationCapability::FilesystemOrderedOverlays,
            IsolationCapability::FilesystemFixedParentViews,
            IsolationCapability::FilesystemPrivateTmp,
            IsolationCapability::FilesystemPidNamespaceProc,
            IsolationCapability::DevicesMinimal,
            IsolationCapability::EnvironmentExact,
            IsolationCapability::NetworkIsolated,
            IsolationCapability::NetworkHost,
            IsolationCapability::ProcessHostPidNamespace,
            IsolationCapability::ProcessIsolatedPidNamespace,
            IsolationCapability::ProcessTargetPidReporting,
            IsolationCapability::LifecycleSharedProcessGroup,
            IsolationCapability::ProcessNestedSandbox,
        ]);
        backend.declaration.capabilities = backend.effective_capabilities.clone();
        let mut runtime =
            IsolationRuntime::load_with_backend(app_root.path(), Some(Arc::new(backend))).unwrap();
        // A broader node ceiling than any one launch's retained authority.
        runtime.inspection.filesystem.proc_filesystem =
            ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespaceNested;
        runtime.inspection.requires_capabilities =
            vec![lillux::process_control::CapabilityRequirement::from(
                lillux::process_control::ISOLATION_NAMESPACES,
            )];
        assert!(
            runtime.inspection.nested_sandbox(),
            "fixture node must permit a nested sandbox so the PID-namespace case proves it is withheld"
        );
        let cgroup_recovery: lillux::ProcessScopeRecovery =
            serde_json::from_value(serde_json::json!({
                "version": 5, "control_timeout": {"secs": 1, "nanos": 0},
                "configuration": {"version": 3, "backend": {
                    "implementation": "linux_cgroup_v2", "parent": "/fixture/delegation"}},
                "backend": {"implementation": "linux_cgroup_v2",
                    "boot_id": "00000000-0000-4000-8000-000000000000",
                    "parent": {"filesystem": {"device": 1}, "inode": 2},
                    "directory": {"filesystem": {"device": 1}, "inode": 3},
                    "name": "fixture-scope"}
            }))
            .unwrap();
        let project = tempfile::tempdir().unwrap();
        let root = lillux::PinnedDirectory::open(project.path())
            .unwrap()
            .unwrap();
        let root_identity = root.identity().unwrap();
        let live_access = IsolationLiveAccessAuthority::DescriptorRootedFixedParents {
            root: Arc::new(root),
            root_identity,
            denied_control_paths: ryeos_state::project_sync::live_execution_denied_control_paths()
                .into_iter()
                .map(PathBuf::from)
                .collect(),
            authorized_write_namespaces: vec!["project".to_string()],
        };
        let compile = |containment| {
            let applied = runtime
                .apply_with_provenance_current(
                    lillux::SubprocessRequest {
                        cmd: "/bin/true".to_string(),
                        argv0: None,
                        args: Vec::new(),
                        cwd: Some(project.path().to_string_lossy().into_owned()),
                        envs: Vec::new(),
                        stdin_data: None,
                        timeout: 1.0,
                        limits: None,
                        inherited_fds: Vec::new(),
                        inherited_fd_mappings: Vec::new(),
                        supervised_status: None,
                    },
                    IsolationLaunchContext {
                        immutable_project: None,
                        workspace_view: None,
                        project_path: project.path(),
                        project_authority: IsolationProjectAuthority::External,
                        captured_callback_socket: false,
                        filesystem_authority_ceiling:
                            IsolationFilesystemAuthorityCeiling::NodePolicy,
                        network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
                        live_access: Some(&live_access),
                        state_root: None,
                        bundle_state_home: None,
                        checkpoint_dir: None,
                        checkpoint_authority: None,
                        daemon_socket_path: None,
                        bundle_roots: &[],
                        verified_code: &[],
                        verified_command: None,
                        external_read_only_mounts: &[],
                        writable_runtime_view_mounts: &[],
                        producer_prepared_mounts: &[],
                        target_channels: &[],
                        target_sealed_payloads: &[],
                        item_ref: "tool:tests/containment",
                        thread_id: "T-containment",
                        verbatim_env_names: &[],
                    },
                    RequestedLaunchLifecycle::Run,
                    containment,
                    None,
                    None,
                    None,
                )
                .unwrap();
            let (bytes, _) = applied
                .request
                .inherited_fds
                .last()
                .unwrap()
                .read_regular_file_stable_bounded(
                    ryeos_isolation_protocol::MAX_REQUEST_BYTES as u64,
                )
                .unwrap();
            let request: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let plan = &request["plan"];
            (
                plan["shared_process_group"].as_bool().unwrap(),
                plan["nested_sandbox"].as_bool().unwrap(),
                plan["proc_filesystem"].as_str().unwrap().to_owned(),
            )
        };
        // Strict group: the sandbox denies setsid/setpgid; no nested sandbox.
        assert_eq!(
            compile(RetainedContainment::Group),
            (true, false, "pid_namespace".to_owned())
        );
        // Cgroup scope: retained externally, so descendants may nest sandboxes.
        assert_eq!(
            compile(RetainedContainment::Cgroup(&cgroup_recovery)),
            (false, true, "pid_namespace_nested".to_owned())
        );
        // PID-namespace init: setsid/double-fork are permitted (no strict
        // group), contained by the retained init; a nested sandbox would
        // need a nested-proc ceiling this mechanism was not designed for.
        assert_eq!(
            compile(RetainedContainment::PidNamespaceInit),
            (false, false, "pid_namespace".to_owned())
        );
    }

    #[test]
    fn disabled_attachment_compilation_preserves_the_distinct_request_type() {
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let live_access = IsolationLiveAccessAuthority::UnconfinedHost {
            authorized_write_namespaces: vec!["project".to_string()],
        };
        let context = IsolationLaunchContext {
            immutable_project: None,
            workspace_view: None,
            project_path: app_root.path(),
            project_authority: IsolationProjectAuthority::External,
            filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
            network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
            live_access: Some(&live_access),
            state_root: None,
            bundle_state_home: None,
            checkpoint_dir: None,
            checkpoint_authority: None,
            daemon_socket_path: None,
            captured_callback_socket: false,
            bundle_roots: &[],
            verified_code: &[],
            verified_command: None,
            external_read_only_mounts: &[],
            writable_runtime_view_mounts: &[],
            producer_prepared_mounts: &[],
            target_channels: &[],
            target_sealed_payloads: &[],
            item_ref: "tool:tests/attachment",
            thread_id: "T-attachment",
            verbatim_env_names: &[],
        };
        let request = lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: None,
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };

        let awaiting = runtime.apply_awaiting_attachment(request, context).unwrap();
        // The raw request deliberately cannot be recovered and routed through
        // normal spawn; construction of this distinct type is the contract.
        drop(awaiting);

        let status = lillux::supervised_launcher_attachment_status_pipe().unwrap();
        let request = lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: None,
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: None,
            inherited_fds: vec![
                status.writer,
                status.attachment_release_reader,
                status.attachment_release_keepalive_writer,
            ],
            inherited_fd_mappings: Vec::new(),
            supervised_status: Some(status.reader),
        };
        let context = IsolationLaunchContext {
            immutable_project: None,
            workspace_view: None,
            project_path: app_root.path(),
            project_authority: IsolationProjectAuthority::External,
            filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
            network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
            live_access: Some(&live_access),
            state_root: None,
            bundle_state_home: None,
            checkpoint_dir: None,
            checkpoint_authority: None,
            daemon_socket_path: None,
            captured_callback_socket: false,
            bundle_roots: &[],
            verified_code: &[],
            verified_command: None,
            external_read_only_mounts: &[],
            writable_runtime_view_mounts: &[],
            producer_prepared_mounts: &[],
            target_channels: &[],
            target_sealed_payloads: &[],
            item_ref: "tool:tests/attachment",
            thread_id: "T-attachment",
            verbatim_env_names: &[],
        };
        let error = runtime
            .apply_awaiting_attachment(request, context)
            .err()
            .expect("disabled attachment must reject caller-supplied supervision");
        assert!(error.to_string().contains("native direct boundary"));
    }

    #[test]
    fn disabled_runtime_accepts_only_explicit_unconfined_live_authority() {
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let request = || lillux::SubprocessRequest {
            cmd: "/bin/true".to_string(),
            argv0: None,
            args: Vec::new(),
            cwd: None,
            envs: Vec::new(),
            stdin_data: None,
            timeout: 1.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        let unconfined = IsolationLiveAccessAuthority::UnconfinedHost {
            authorized_write_namespaces: vec!["project".to_string()],
        };
        let context = |live_access| IsolationLaunchContext {
            immutable_project: None,
            workspace_view: None,
            project_path: app_root.path(),
            project_authority: IsolationProjectAuthority::External,
            filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
            network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
            live_access,
            state_root: None,
            bundle_state_home: None,
            checkpoint_dir: None,
            checkpoint_authority: None,
            daemon_socket_path: None,
            captured_callback_socket: false,
            bundle_roots: &[],
            verified_code: &[],
            verified_command: None,
            external_read_only_mounts: &[],
            writable_runtime_view_mounts: &[],
            producer_prepared_mounts: &[],
            target_channels: &[],
            target_sealed_payloads: &[],
            item_ref: "tool:tests/live",
            thread_id: "T-live",
            verbatim_env_names: &[],
        };
        runtime
            .apply_with_provenance(request(), context(Some(&unconfined)))
            .unwrap();

        let error = runtime
            .apply_with_provenance(request(), context(None))
            .err()
            .expect("external live authority must name its confinement");
        assert!(
            error
                .to_string()
                .contains("requires an explicit filesystem confinement")
        );

        let confined = IsolationLiveAccessAuthority::DescriptorRootedFixedParents {
            root: Arc::new(
                lillux::PinnedDirectory::open(app_root.path())
                    .unwrap()
                    .expect("app root"),
            ),
            root_identity: serde_json::from_value(
                serde_json::json!({"filesystem": {"device": 0}, "inode": 0}),
            )
            .unwrap(),
            denied_control_paths: vec![PathBuf::from(".ryeos")],
            authorized_write_namespaces: vec!["project".to_string()],
        };
        let error = runtime
            .apply_with_provenance(request(), context(Some(&confined)))
            .err()
            .expect("descriptor-rooted authority must be rejected when isolation is disabled");
        assert!(
            error
                .to_string()
                .contains("descriptor-rooted live project authority requires enforced isolation")
        );
    }

    #[test]
    fn disabled_runtime_rejects_an_ambient_path_claimed_as_a_runtime_workspace() {
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &IsolationPolicy::disabled_for_authoring());
        let runtime = IsolationRuntime::load(app_root.path()).unwrap();
        let error = runtime
            .apply_with_provenance(
                lillux::SubprocessRequest {
                    cmd: "/bin/true".to_string(),
                    argv0: None,
                    args: Vec::new(),
                    cwd: None,
                    envs: Vec::new(),
                    stdin_data: None,
                    timeout: 1.0,
                    limits: None,
                    inherited_fds: Vec::new(),
                    inherited_fd_mappings: Vec::new(),
                    supervised_status: None,
                },
                IsolationLaunchContext {
                    immutable_project: None,
                    workspace_view: None,
                    project_path: app_root.path(),
                    project_authority: IsolationProjectAuthority::RuntimeWorkspace,
                    filesystem_authority_ceiling: IsolationFilesystemAuthorityCeiling::NodePolicy,
                    network_authority_ceiling: IsolationNetworkAuthorityCeiling::NodePolicy,
                    live_access: None,
                    state_root: None,
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    daemon_socket_path: None,
                    captured_callback_socket: false,
                    bundle_roots: &[],
                    verified_code: &[],
                    verified_command: None,
                    external_read_only_mounts: &[],
                    writable_runtime_view_mounts: &[],
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: "tool:tests/runtime-workspace",
                    thread_id: "T-runtime-workspace",
                    verbatim_env_names: &[],
                },
            )
            .err()
            .expect("an ambient app root is not a daemon-owned runtime workspace");
        assert!(
            error
                .to_string()
                .contains("runtime workspace project is not the canonical project child"),
            "{error}"
        );
    }

    #[test]
    fn only_enforced_runtime_workspace_requires_exact_retained_view() {
        let directory = tempfile::tempdir().unwrap();
        let view = lillux::PinnedDirectory::open(directory.path())
            .unwrap()
            .unwrap()
            .inherited_descriptor_authority()
            .unwrap();
        for state in [
            IsolationRuntimeState::Disabled,
            IsolationRuntimeState::Enforced,
        ] {
            for project in [
                IsolationProjectAuthority::External,
                IsolationProjectAuthority::RuntimeWorkspace,
                IsolationProjectAuthority::EphemeralScratch,
                IsolationProjectAuthority::ReadOnly,
            ] {
                let requires_view = state == IsolationRuntimeState::Enforced
                    && project == IsolationProjectAuthority::RuntimeWorkspace;
                assert_eq!(
                    validate_workspace_view_context(state, project, None).is_err(),
                    requires_view
                );
                let accepts_view = state == IsolationRuntimeState::Enforced
                    && matches!(
                        project,
                        IsolationProjectAuthority::RuntimeWorkspace
                            | IsolationProjectAuthority::EphemeralScratch
                    );
                assert_eq!(
                    validate_workspace_view_context(state, project, Some(&view)).is_ok(),
                    accepts_view
                );
            }
        }
    }

    #[test]
    fn live_project_mount_uses_retained_descriptor_after_path_replacement() {
        let parent = tempfile::tempdir().unwrap();
        let project = parent.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let retained = pin_mount_source("test live project", &project).unwrap();
        let displaced = parent.path().join("displaced");
        std::fs::rename(&project, &displaced).unwrap();
        std::fs::create_dir(&project).unwrap();

        let namespace = MountNamespace {
            project_destination: &project,
            canonical_project: &project,
            cwd_destination: &project,
            canonical_cwd: &project,
        };
        let writable_resolution = WritableMountResolution {
            namespace,
            checkpoint_destination: None,
            canonical_checkpoint_dir: None,
            checkpoint_source_handle: None,
            project_source_handle: Some(&retained),
        };
        let writable = resolve_writable_mount("{project}", &writable_resolution)
            .unwrap()
            .unwrap();
        assert!(same_file_identity(&retained, &writable.source_handle).unwrap());

        let readable_resolution = ReadableMountResolution {
            namespace,
            project_source_handle: Some(&retained),
            app_root: None,
            app_root_authority: None,
            app_root_destination: None,
            daemon_socket: None,
            requested_daemon_socket: None,
            bundle_roots: &[],
            verified_code_mounts: &[],
        };
        let readable = resolve_readable_mounts("{project}", &readable_resolution)
            .unwrap()
            .pop()
            .unwrap();
        assert!(same_file_identity(&retained, &readable.source_handle).unwrap());

        let replacement = pin_mount_source("replacement live project", &project).unwrap();
        assert!(!same_file_identity(&retained, &replacement).unwrap());
    }

    #[test]
    fn launch_plan_digest_redacts_arguments_and_environment_values() {
        let mut plan = IsolationPlan {
            target_limits: None,
            target: IsolationTarget {
                executable: IsolationAuthorityId::new("target").unwrap(),
                argv0: "tool".to_string(),
                arguments: vec!["first-secret".to_string()],
                cwd: IsolationPath::new("/workspace").unwrap(),
            },
            mounts: vec![IsolationMount {
                source: IsolationAuthorityId::new("target").unwrap(),
                destination: IsolationPath::new("/run/ryeos/verified-code/tool").unwrap(),
                access: IsolationMountAccess::ReadOnly,
                layer: 0,
            }],
            fixed_parent_views: Vec::new(),
            project_workspace: None,
            target_channels: Vec::new(),
            target_sealed_payloads: Vec::new(),
            environment: IsolationEnvironment {
                values: BTreeMap::from([("API_TOKEN".to_string(), "first-token".to_string())]),
            },
            network: IsolationNetwork::Isolated,
            loopback_ingress: None,
            devices: IsolationDeviceSurface::Minimal,
            character_devices: Vec::new(),
            private_tmp: true,
            proc_filesystem: ryeos_isolation_protocol::IsolationProcFilesystem::Empty,
            pid_namespace: IsolationPidNamespace::Isolated,
            shared_process_group: true,
            nested_sandbox: false,
        };
        let digest = redacted_plan_digest(&plan).unwrap();
        let target = expected_applied_launch_commitments(&plan).unwrap();

        plan.target.arguments[0] = "second-secret".to_string();
        plan.environment
            .values
            .insert("API_TOKEN".to_string(), "second-token".to_string());
        assert_eq!(redacted_plan_digest(&plan).unwrap(), digest);
        let changed = expected_applied_launch_commitments(&plan).unwrap();
        assert_eq!(target.executable_sha256, changed.executable_sha256);
        assert_eq!(target.cwd_sha256, changed.cwd_sha256);
        assert_ne!(target.argv_sha256, changed.argv_sha256);
        assert_ne!(target.environment_sha256, changed.environment_sha256);

        plan.target_limits = Some(ryeos_isolation_protocol::IsolationTargetLimits {
            max_open_files: None,
            max_address_space_bytes: None,
            max_cpu_seconds: Some(3),
            max_processes: None,
            deny_process_creation: true,
        });
        assert_ne!(redacted_plan_digest(&plan).unwrap(), digest);
        plan.target_limits = None;
        plan.network = IsolationNetwork::Host;
        assert_ne!(redacted_plan_digest(&plan).unwrap(), digest);
    }

    #[cfg(unix)]
    #[test]
    fn engine_mount_expectation_moves_with_exact_plan_before_adapter_contact() {
        use std::os::fd::AsRawFd as _;

        let source = tempfile::tempfile().unwrap();
        let id = IsolationAuthorityId::new("target").unwrap();
        let authority = IsolationAuthority {
            id: id.clone(),
            inherited_fd: source.as_raw_fd() as u32,
            purpose: IsolationAuthorityPurpose::Executable,
        };
        let mut plan = IsolationPlan {
            target_limits: None,
            target: IsolationTarget {
                executable: id.clone(),
                argv0: "tool".into(),
                arguments: Vec::new(),
                cwd: IsolationPath::new("/workspace").unwrap(),
            },
            mounts: vec![IsolationMount {
                source: id,
                destination: IsolationPath::new("/run/ryeos/verified-code/tool").unwrap(),
                access: IsolationMountAccess::ReadOnly,
                layer: 0,
            }],
            fixed_parent_views: Vec::new(),
            project_workspace: None,
            target_channels: Vec::new(),
            target_sealed_payloads: Vec::new(),
            environment: IsolationEnvironment {
                values: BTreeMap::new(),
            },
            network: IsolationNetwork::Isolated,
            loopback_ingress: None,
            devices: IsolationDeviceSurface::Minimal,
            character_devices: Vec::new(),
            private_tmp: true,
            proc_filesystem: ryeos_isolation_protocol::IsolationProcFilesystem::Empty,
            pid_namespace: IsolationPidNamespace::Isolated,
            shared_process_group: true,
            nested_sandbox: false,
        };
        let expected =
            expected_mount_preparation_commitments(&plan, std::slice::from_ref(&authority))
                .unwrap();
        assert_eq!(expected.schema, 1);
        assert_eq!(expected.mount_count, 1);
        plan.mounts[0].access = IsolationMountAccess::Writable;
        let writable =
            expected_mount_preparation_commitments(&plan, std::slice::from_ref(&authority))
                .unwrap();
        assert_ne!(
            writable.destination_access_sha256,
            expected.destination_access_sha256
        );
        plan.mounts[0].access = IsolationMountAccess::ReadOnly;
        plan.mounts[0].destination = IsolationPath::new("/run/ryeos/verified-code/other").unwrap();
        let moved = expected_mount_preparation_commitments(&plan, &[authority]).unwrap();
        assert_ne!(
            moved.destination_access_sha256,
            expected.destination_access_sha256
        );
    }

    #[test]
    fn loopback_receipt_requires_exact_held_request_and_one_descriptor() {
        let plan = IsolationPlan {
            target_limits: None,
            target: IsolationTarget {
                executable: IsolationAuthorityId::new("target").unwrap(),
                argv0: "tool".into(),
                arguments: vec!["arg".into()],
                cwd: IsolationPath::new("/workspace").unwrap(),
            },
            mounts: Vec::new(),
            fixed_parent_views: Vec::new(),
            project_workspace: None,
            target_channels: Vec::new(),
            target_sealed_payloads: Vec::new(),
            environment: IsolationEnvironment {
                values: BTreeMap::new(),
            },
            network: IsolationNetwork::Isolated,
            loopback_ingress: Some(ryeos_isolation_protocol::IsolationLoopbackIngress {
                address: "127.0.0.1:7411".into(),
            }),
            devices: IsolationDeviceSurface::Minimal,
            character_devices: Vec::new(),
            private_tmp: true,
            proc_filesystem: ryeos_isolation_protocol::IsolationProcFilesystem::Empty,
            pid_namespace: IsolationPidNamespace::Isolated,
            shared_process_group: true,
            nested_sandbox: false,
        };
        let mut request = AdapterLaunchRequest {
            protocol: IsolationAdapterProtocolVersion::Current,
            plan,
            authorities: Vec::new(),
            artifacts: BTreeMap::new(),
            adapter_fd: 10,
            status_fd: 11,
            loopback_transfer_fd: Some(12),
            original_namespace_occupancy: None,
            native_terminal_fd: None,
            lifecycle: AdapterLaunchLifecycle::AwaitAttachment {
                release_fd: 13,
                release_keepalive_fd: 14,
            },
        };
        let digest =
            workspace_transfer_value_digest(serde_json::to_value(&request).unwrap()).unwrap();
        let receipt = ryeos_isolation_protocol::LoopbackListenerTransferReceipt {
            protocol: request.protocol,
            request_digest: digest,
        };
        let bytes = lillux::canonical_json(&serde_json::to_value(receipt).unwrap()).unwrap();
        validate_loopback_listener_transfer_receipt(bytes.as_bytes(), 1, &request).unwrap();
        assert!(
            validate_loopback_listener_transfer_receipt(bytes.as_bytes(), 0, &request).is_err()
        );
        request.plan.target.arguments.push("changed".into());
        assert!(
            validate_loopback_listener_transfer_receipt(bytes.as_bytes(), 1, &request).is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolved_backend_requires_exact_identity_capabilities_and_artifact_sets() {
        resolved_backend().validate().unwrap();

        let mut wrong_implementation = resolved_backend();
        wrong_implementation.selection.implementation = "other".to_string();
        assert!(wrong_implementation.validate().is_err());

        let mut narrowed_capabilities = resolved_backend();
        narrowed_capabilities.effective_capabilities.clear();
        narrowed_capabilities.validate().unwrap();

        let mut broadened_capabilities = resolved_backend();
        broadened_capabilities
            .effective_capabilities
            .insert(IsolationCapability::NetworkHost);
        assert!(
            broadened_capabilities
                .validate()
                .unwrap_err()
                .to_string()
                .contains("exceed its signed declaration")
        );

        let mut mismatched_artifacts = resolved_backend();
        mismatched_artifacts.inspected_artifacts.clear();
        assert!(
            mismatched_artifacts
                .validate()
                .unwrap_err()
                .to_string()
                .contains("artifact sets do not exactly match")
        );

        let mut invalid_digest = resolved_backend();
        invalid_digest
            .inspected_artifacts
            .get_mut(&IsolationArtifactRole::Launcher)
            .unwrap()
            .digest = "invalid".to_string();
        assert!(
            invalid_digest
                .validate()
                .unwrap_err()
                .to_string()
                .contains("lowercase SHA-256")
        );
    }

    #[test]
    fn enforced_runtime_requires_the_exact_selected_signed_backend() {
        let app_root = tempfile::tempdir().unwrap();
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(resolved_backend().selection);
        write_policy(app_root.path(), &policy);

        let error = IsolationRuntime::load(app_root.path()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("requires signed bundle `example-isolation-backend`")
        );
    }

    #[test]
    fn a_verified_but_not_inspected_backend_reports_no_capabilities_and_cannot_launch() {
        let app_root = tempfile::tempdir().unwrap();
        let mut backend = resolved_backend();
        backend.inspection = BackendInspection::NotInspected;
        backend.effective_capabilities.clear();
        backend.inspected_artifacts.clear();
        backend.adapter_build = "not-inspected".to_owned();
        backend.validate().unwrap();
        // The typed state answers with a refusal, never an empty set.
        assert!(
            backend
                .inspected_capabilities()
                .unwrap_err()
                .to_string()
                .contains("not inspected")
        );
        // Facts the adapter alone can give may not be smuggled in.
        let mut smuggled = backend.clone();
        smuggled.effective_capabilities = resolved_backend().effective_capabilities;
        assert!(smuggled.validate().is_err());

        let backend = Arc::new(backend);
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(backend.selection.clone());
        let runtime = IsolationRuntime::resolve_compiled_policy_for_definition_validation(
            app_root.path(),
            policy,
            app_root.path().join("isolation.yaml"),
            lillux::Sha256Digest::of(b"policy").to_string(),
            Some(backend),
        )
        .unwrap();
        assert_eq!(
            runtime.inspection().backend.status,
            IsolationBackendStatus::NotInspected
        );
        assert!(!runtime.enforces_isolated_network());
        assert!(runtime.workspace_backend_identity().is_err());
        assert!(runtime.inspection().job_controls_gap().is_some());
    }

    #[test]
    fn prospective_validation_preserves_policy_without_granting_controller_scopes() {
        let app_root = tempfile::tempdir().unwrap();
        let backend = Arc::new(resolved_backend());
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(backend.selection.clone());
        policy.process_scopes = serde_json::from_value(serde_json::json!({
            "mode": "required", "control_timeout_ms": 1000,
        }))
        .unwrap();
        policy.requires_capabilities = vec!["recovery:scope".into(), "termination:scope".into()];
        let source = app_root.path().join("isolation.yaml");
        let digest = format!("sha256:{}", "a".repeat(64));
        let prospective = IsolationRuntime::resolve_compiled_policy_for_definition_validation(
            app_root.path(),
            policy.clone(),
            source.clone(),
            digest.clone(),
            Some(Arc::clone(&backend)),
        )
        .unwrap();
        assert_eq!(prospective.mode(), IsolationMode::Enforce);
        assert_eq!(prospective.digest(), Some(digest.as_str()));
        assert_eq!(
            prospective.inspection().process_scopes,
            policy.process_scopes
        );
        assert!(
            prospective
                .inspection()
                .process_scope_capabilities
                .is_empty()
        );
        assert!(
            prospective
                .launch_provenance(None)
                .process_scope_capabilities
                .is_empty()
        );
        assert!(prospective.process_scope_control_timeout().is_err());
        assert!(prospective.plan_process_scope("not-a-controller").is_err());
        assert!(!app_root.path().join("absent-host-delegation").exists());

        // Ordinary execution preserves the signed semantic requirement but
        // cannot advertise scope capability without a host-injected provider.
        let runtime = IsolationRuntime::resolve_compiled_policy(
            app_root.path(),
            policy.clone(),
            source.clone(),
            digest.clone(),
            Some(Arc::clone(&backend)),
        )
        .unwrap();
        assert!(runtime.process_scope_control_timeout().is_err());

        // Prospective validation does not waive signed backend capabilities.
        policy.requires_capabilities = vec![
            ISOLATION_NAMESPACES.into(),
            "recovery:scope".into(),
            "termination:scope".into(),
        ];
        policy.filesystem.proc_filesystem =
            ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespaceNested;
        assert!(policy.nested_sandbox());
        let error = IsolationRuntime::resolve_compiled_policy_for_definition_validation(
            app_root.path(),
            policy,
            source,
            digest,
            Some(backend),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("has not qualified nested-sandbox")
        );
    }

    #[test]
    fn control_timeout_maximum_is_accepted_at_the_boundary_and_refused_above() {
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.requires_capabilities = vec!["recovery:scope".into(), "termination:scope".into()];
        policy.process_scopes = IsolationProcessScopePolicy::Required {
            control_timeout_ms: MAX_PROCESS_SCOPE_CONTROL_TIMEOUT_MS,
        };
        IsolationRuntime::validate_policy(&policy).unwrap();
        policy.process_scopes = IsolationProcessScopePolicy::Required {
            control_timeout_ms: MAX_PROCESS_SCOPE_CONTROL_TIMEOUT_MS + 1,
        };
        match IsolationRuntime::validate_policy(&policy).unwrap_err() {
            EngineError::IsolationPolicyValueAboveMaximum {
                field,
                value_ms,
                maximum_ms,
            } => {
                assert_eq!(field, "process_scopes.control_timeout_ms");
                assert_eq!(value_ms, MAX_PROCESS_SCOPE_CONTROL_TIMEOUT_MS + 1);
                assert_eq!(maximum_ms, MAX_PROCESS_SCOPE_CONTROL_TIMEOUT_MS);
            }
            other => panic!("expected the typed maximum refusal, got {other:?}"),
        }
    }

    #[test]
    fn every_shipped_profile_signs_a_control_timeout_within_the_maximum() {
        let profiles = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/.ryeos/node/init/profiles");
        let mut seen = 0;
        for entry in std::fs::read_dir(&profiles).unwrap() {
            let path = entry.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            for line in text.lines() {
                let Some(value) = line.trim().strip_prefix("control_timeout_ms:") else {
                    continue;
                };
                let value: u64 = value.trim().parse().unwrap();
                assert!(
                    (1..=MAX_PROCESS_SCOPE_CONTROL_TIMEOUT_MS).contains(&value),
                    "{} signs control_timeout_ms {value}",
                    path.display()
                );
                seen += 1;
            }
        }
        assert!(seen > 0, "no shipped profile declares a control timeout");
    }

    #[test]
    fn process_scope_policy_is_explicit_and_cannot_advertise_unqualified_support() {
        let policy = IsolationPolicy::disabled_for_authoring();
        IsolationRuntime::validate_policy(&policy).unwrap();
        let mut scoped_without_sandbox = policy.clone();
        scoped_without_sandbox.process_scopes = IsolationProcessScopePolicy::Required {
            control_timeout_ms: 1_000,
        };
        // Required scopes cannot run without termination and recovery, so
        // the declared floor must name both; quiescence stays optional.
        let error = IsolationRuntime::validate_policy(&scoped_without_sandbox).unwrap_err();
        assert!(
            error.to_string().contains("need termination:scope"),
            "{error}"
        );
        scoped_without_sandbox.requires_capabilities =
            vec!["recovery:scope".into(), "termination:scope".into()];
        IsolationRuntime::validate_policy(&scoped_without_sandbox).unwrap();
        let mut unsorted = scoped_without_sandbox.clone();
        unsorted.requires_capabilities.reverse();
        assert!(IsolationRuntime::validate_policy(&unsorted).is_err());
        let mut unconfigured_scope_floor = policy.clone();
        unconfigured_scope_floor.requires_capabilities = vec!["termination:scope".into()];
        assert!(IsolationRuntime::validate_policy(&unconfigured_scope_floor).is_err());
        // A set of alternatives accepts a weaker grade only by naming it.
        let any_of = |names: &[&str]| {
            lillux::process_control::CapabilityRequirement::Spec(
                lillux::process_control::CapabilityRequirementSpec {
                    name: None,
                    any_of: names.iter().map(|name| (*name).to_owned()).collect(),
                    accept: Vec::new(),
                    providers: Vec::new(),
                },
            )
        };
        let mut alternatives = policy.clone();
        alternatives.requires_capabilities = vec![
            any_of(&["accounting", "residency:swap_absent"]),
            "time".into(),
        ];
        IsolationRuntime::validate_policy(&alternatives).unwrap();
        let value = serde_json::to_value(&alternatives).unwrap();
        assert_eq!(
            value["requires_capabilities"],
            serde_json::json!([{"any_of": ["accounting", "residency:swap_absent"]}, "time"])
        );
        assert_eq!(
            serde_json::from_value::<IsolationPolicy>(value).unwrap(),
            alternatives
        );
        for (floor, refusal) in [
            (
                vec![any_of(&["accounting"]), "time".into()],
                "at least two names",
            ),
            (
                vec![any_of(&["residency:swap_absent", "accounting"])],
                "names sorted and unique: `accounting` must come before `residency:swap_absent`",
            ),
            (
                vec![any_of(&["accounting", "termination:scope"])],
                "per-scope capability",
            ),
            (
                vec![any_of(&["accounting", "limits:scope"])],
                "per-scope capability",
            ),
            (
                vec!["residency:swap_absent".into()],
                "stronger residency basis does not meet",
            ),
            (
                vec![any_of(&["residency:locked", "residency:swap_absent"])],
                "stronger residency basis does not meet",
            ),
            (
                vec![
                    "accounting".into(),
                    any_of(&["accounting", "residency:swap_absent"]),
                ],
                "more than once",
            ),
            (
                vec![
                    "time".into(),
                    any_of(&["accounting", "residency:swap_absent"]),
                ],
                "first name: `accounting` must come before `time`",
            ),
        ] {
            let mut invalid = policy.clone();
            invalid.requires_capabilities = floor;
            let error = IsolationRuntime::validate_policy(&invalid)
                .unwrap_err()
                .to_string();
            assert!(error.contains(refusal), "{refusal}: {error}");
        }
        let mut inits = scoped_without_sandbox.clone();
        let init = |name: &str, digit: char| lillux::process_control::TrustedEnclosureInit {
            name: name.to_owned(),
            sha256: digit.to_string().repeat(64),
        };
        // Two builds of one init are two entries.
        inits.enclosure_inits = vec![
            init("docker-init", '1'),
            init("tini", '1'),
            init("tini", '2'),
        ];
        IsolationRuntime::validate_policy(&inits).unwrap();
        inits.enclosure_inits.reverse();
        assert!(IsolationRuntime::validate_policy(&inits).is_err());
        inits.enclosure_inits = vec![init("tini", '1'), init("tini", '1')];
        assert!(IsolationRuntime::validate_policy(&inits).is_err());
        inits.enclosure_inits = vec![init("/usr/bin/tini", '1')];
        assert!(IsolationRuntime::validate_policy(&inits).is_err());
        inits.enclosure_inits = vec![init("tini", 'A')];
        assert!(IsolationRuntime::validate_policy(&inits).is_err());
        let mut bounded = scoped_without_sandbox.clone();
        bounded.host_lifetime_bound = Some(lillux::process_control::HostLifetimeBound {
            provider: "test-sandbox".to_owned(),
            seconds: 86_400,
        });
        IsolationRuntime::validate_policy(&bounded).unwrap();
        let value = serde_json::to_value(&bounded).unwrap();
        assert_eq!(value["host_lifetime_bound"]["seconds"], 86_400);
        assert_eq!(
            serde_json::from_value::<IsolationPolicy>(value).unwrap(),
            bounded
        );
        assert!(
            serde_json::to_value(&scoped_without_sandbox)
                .unwrap()
                .get("host_lifetime_bound")
                .is_none()
        );
        bounded.host_lifetime_bound = Some(lillux::process_control::HostLifetimeBound {
            provider: "test-sandbox".to_owned(),
            seconds: 0,
        });
        let error = IsolationRuntime::validate_policy(&bounded)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("host lifetime bound must be positive"),
            "{error}"
        );
        assert_eq!(scoped_without_sandbox.mode, IsolationMode::Disabled);
        assert!(!scoped_without_sandbox.nested_sandbox());
        let mut value = serde_json::to_value(&policy).unwrap();
        value.as_object_mut().unwrap().remove("process_scopes");
        assert!(serde_json::from_value::<IsolationPolicy>(value).is_err());
        let mut value = serde_json::to_value(&policy).unwrap();
        value["process_scopes"]["implicit_delegation"] = true.into();
        assert!(serde_json::from_value::<IsolationPolicy>(value).is_err());
        let runtime = IsolationRuntime::disabled_for_authoring();
        assert!(runtime.inspection().process_scope_capabilities.is_empty());
        assert!(
            runtime
                .launch_provenance(None)
                .process_scope_capabilities
                .is_empty()
        );
        assert!(runtime.process_scope_control_timeout().is_err());
        assert!(runtime.plan_process_scope("unconfigured-fixture").is_err());
        let mut value = serde_json::to_value(&policy).unwrap();
        value["mode"] = "enforce".into();
        value["backend"] = serde_json::to_value(resolved_backend().selection).unwrap();
        value["process_scopes"] = serde_json::json!({
            "mode":"required", "control_timeout_ms":1000
        });
        value["requires_capabilities"] =
            serde_json::json!([ISOLATION_NAMESPACES, "recovery:scope", "termination:scope"]);
        value["process_scopes"]["configuration"] = serde_json::json!({
            "version": 3,
            "backend": {
                "implementation": "linux_cgroup_v2",
                "parent": "/must-not-enter-signed-policy"
            }
        });
        assert!(
            serde_json::from_value::<IsolationPolicy>(value.clone()).is_err(),
            "native Lillux configuration must not be accepted in signed ryeos policy"
        );
        value["process_scopes"]
            .as_object_mut()
            .unwrap()
            .remove("configuration");
        let parsed: IsolationPolicy = serde_json::from_value(value.clone()).unwrap();
        assert!(
            IsolationRuntime::validate_policy(&parsed)
                .unwrap_err()
                .to_string()
                .contains("requires pid_namespace_nested proc")
        );
        value["filesystem"]["proc_filesystem"] = "pid_namespace_nested".into();
        let parsed: IsolationPolicy = serde_json::from_value(value).unwrap();
        IsolationRuntime::validate_policy(&parsed).unwrap();
        assert!(parsed.nested_sandbox());
        // Refuse before opening the deliberately inert provider path. A signed
        // declaration/configuration is not native capability qualification.
        let app_root = tempfile::tempdir().unwrap();
        write_policy(app_root.path(), &parsed);
        let error = IsolationRuntime::load_with_backend(
            app_root.path(),
            Some(Arc::new(resolved_backend())),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("has not qualified nested-sandbox")
        );
    }

    fn spec(
        name: Option<&str>,
        any_of: &[&str],
        accept: &[&str],
        providers: &[&str],
    ) -> lillux::process_control::CapabilityRequirement {
        lillux::process_control::CapabilityRequirement::Spec(
            lillux::process_control::CapabilityRequirementSpec {
                name: name.map(str::to_owned),
                any_of: any_of.iter().map(|name| (*name).to_owned()).collect(),
                accept: accept.iter().map(|grade| (*grade).to_owned()).collect(),
                providers: providers.iter().map(|id| (*id).to_owned()).collect(),
            },
        )
    }

    #[test]
    fn a_policy_document_validates_every_declared_host_class() {
        let shared = IsolationPolicy::disabled_for_authoring();
        let mut document = IsolationPolicyDocument::from_selected_policy(shared);
        let base = document.host_classes.remove(AUTHORING_HOST_CLASS).unwrap();
        let mut local = base.clone();
        local.requires_capabilities = vec!["accounting".into(), "time".into()];
        let mut hosted = base;
        hosted.requires_capabilities = vec![
            spec(None, &["accounting", "residency:swap_absent"], &[], &[]),
            spec(
                Some("recovery:enclosure_trusted_init"),
                &[],
                &["measured", "trusted"],
                &[],
            ),
            spec(
                Some("termination:enclosure_trusted_init"),
                &[],
                &["measured", "trusted"],
                &[],
            ),
            "time".into(),
        ];
        document.host_classes = [
            ("hosted".to_owned(), hosted.clone()),
            ("local".to_owned(), local),
        ]
        .into();
        IsolationRuntime::validate_policy_document(&document).unwrap();

        // A malformed floor in one class is refused under that class's name.
        let mut unsorted = document.clone();
        unsorted
            .host_classes
            .get_mut("hosted")
            .unwrap()
            .requires_capabilities
            .reverse();
        let error = IsolationRuntime::validate_policy_document(&unsorted)
            .unwrap_err()
            .to_string();
        assert!(error.contains("isolation host class `hosted`"), "{error}");
        assert!(error.contains("sorted and unique"), "{error}");

        let mut misnamed = document.clone();
        misnamed.host_classes.insert("Hosted".to_owned(), hosted);
        let error = IsolationRuntime::validate_policy_document(&misnamed)
            .unwrap_err()
            .to_string();
        assert!(error.contains("not a canonical name"), "{error}");

        let mut none = document.clone();
        none.host_classes.clear();
        assert!(IsolationRuntime::validate_policy_document(&none).is_err());

        let mut previous = document;
        previous.version = ISOLATION_POLICY_VERSION - 1;
        let error = IsolationRuntime::validate_policy_document(&previous)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!(
                "unsupported node isolation policy version {}",
                ISOLATION_POLICY_VERSION - 1
            )),
            "{error}"
        );
    }

    #[test]
    fn previous_policy_version_is_refused_as_foreign() {
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.version = ISOLATION_POLICY_VERSION - 1;
        let error = IsolationRuntime::validate_policy(&policy)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("unsupported node isolation policy version"),
            "{error}"
        );
        let mut value = serde_json::to_value(IsolationPolicy::disabled_for_authoring()).unwrap();
        value["process_scopes"] = serde_json::json!({
            "mode": "required", "control_timeout_ms": 1000, "nested_sandbox": false,
        });
        let error = serde_json::from_value::<IsolationPolicy>(value)
            .unwrap_err()
            .to_string();
        assert!(error.contains("nested_sandbox"), "{error}");
    }

    #[test]
    fn floor_entries_declare_accepted_grades_and_providers() {
        let policy = IsolationPolicy::disabled_for_authoring();
        let mut declared = policy.clone();
        declared.requires_capabilities = vec![
            spec(
                None,
                &["accounting", "residency:swap_absent"],
                &["measured"],
                &[],
            ),
            spec(Some("storage:durable_root"), &[], &[], &["host"]),
            spec(Some("termination:process_group"), &[], &["trusted"], &[]),
            spec(
                Some("time"),
                &[],
                &["measured", "provider_attested"],
                &["host", "provider_env"],
            ),
        ];
        IsolationRuntime::validate_policy(&declared).unwrap();
        let value = serde_json::to_value(&declared).unwrap();
        assert_eq!(
            value["requires_capabilities"][2]["name"],
            serde_json::json!("termination:process_group")
        );
        assert_eq!(
            value["requires_capabilities"][2]["accept"],
            serde_json::json!(["trusted"])
        );
        assert_eq!(
            serde_json::from_value::<IsolationPolicy>(value).unwrap(),
            declared
        );
        let object_form: Vec<lillux::process_control::CapabilityRequirement> =
            serde_json::from_value(serde_json::json!([
                {"any_of": ["accounting", "residency:swap_absent"], "accept": ["measured"]},
                {"name": "storage:durable_root", "providers": ["host"]},
                {"name": "termination:process_group", "accept": ["trusted"]},
                {"name": "time", "accept": ["measured", "provider_attested"],
                 "providers": ["host", "provider_env"]},
            ]))
            .unwrap();
        assert_eq!(object_form, declared.requires_capabilities);
        assert!(
            serde_json::from_value::<Vec<lillux::process_control::CapabilityRequirement>>(
                serde_json::json!([{"name": "time", "grade": "measured"}])
            )
            .is_err()
        );

        for (floor, refusal) in [
            (
                vec![spec(Some("time"), &[], &["peer_attested"], &[])],
                "peer_attested",
            ),
            (
                vec![spec(Some("time"), &[], &["Measured"], &[])],
                "cannot judge",
            ),
            (
                vec![spec(
                    Some("time"),
                    &[],
                    &["provider_attested", "measured"],
                    &[],
                )],
                "accept sorted and unique: `measured` must come before `provider_attested`",
            ),
            (
                vec![spec(Some("time"), &[], &["measured", "measured"], &[])],
                "grade measured twice",
            ),
            (
                vec![spec(Some("time"), &[], &[], &["host_service", "host"])],
                "providers sorted and unique: `host` must come before `host_service`",
            ),
            (
                vec![spec(Some("time"), &[], &[], &["external controller"])],
                "invalid providers value",
            ),
            (
                vec![spec(Some("accounting"), &["accounting", "time"], &[], &[])],
                "requires_capabilities",
            ),
            (vec![spec(None, &[], &[], &[])], "requires_capabilities"),
            (
                vec![spec(None, &["accounting", "termination:scope"], &[], &[])],
                "per-scope capability",
            ),
            (
                vec![spec(None, &["time", "accounting"], &[], &[])],
                "requires_capabilities",
            ),
            (
                vec![
                    "accounting".into(),
                    spec(Some("accounting"), &[], &["trusted"], &[]),
                ],
                "more than once",
            ),
        ] {
            let mut invalid = policy.clone();
            invalid.requires_capabilities = floor;
            let error = IsolationRuntime::validate_policy(&invalid)
                .unwrap_err()
                .to_string();
            assert!(error.contains(refusal), "{refusal}: {error}");
        }
    }

    #[test]
    fn nested_sandbox_is_the_namespaces_floor_entry_with_nested_proc() {
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.mode = IsolationMode::Enforce;
        policy.backend = Some(resolved_backend().selection);
        policy.process_scopes = IsolationProcessScopePolicy::Required {
            control_timeout_ms: 1_000,
        };
        policy.requires_capabilities = vec!["recovery:scope".into(), "termination:scope".into()];
        IsolationRuntime::validate_policy(&policy).unwrap();
        assert!(!policy.nested_sandbox());

        let mut proc_only = policy.clone();
        proc_only.filesystem.proc_filesystem =
            ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespaceNested;
        let error = IsolationRuntime::validate_policy(&proc_only)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("pid_namespace_nested proc requires isolation:namespaces"),
            "{error}"
        );
        assert!(!proc_only.nested_sandbox());

        let mut floor_only = policy.clone();
        floor_only.requires_capabilities = vec![
            ISOLATION_NAMESPACES.into(),
            "recovery:scope".into(),
            "termination:scope".into(),
        ];
        let error = IsolationRuntime::validate_policy(&floor_only)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("requires pid_namespace_nested proc"),
            "{error}"
        );
        assert!(!floor_only.nested_sandbox());

        let mut nested = floor_only.clone();
        nested.filesystem.proc_filesystem =
            ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespaceNested;
        IsolationRuntime::validate_policy(&nested).unwrap();
        assert!(nested.nested_sandbox());
        assert!(nested_sandbox_from(
            &nested.requires_capabilities,
            nested.filesystem.proc_filesystem
        ));

        // The object form of the same outright requirement still grants it.
        let mut constrained = nested.clone();
        constrained.requires_capabilities[0] =
            spec(Some(ISOLATION_NAMESPACES), &[], &["measured"], &["host"]);
        IsolationRuntime::validate_policy(&constrained).unwrap();
        assert!(constrained.nested_sandbox());

        let mut unscoped = nested.clone();
        unscoped.process_scopes = IsolationProcessScopePolicy::Unconfigured {};
        unscoped.requires_capabilities = vec![ISOLATION_NAMESPACES.into()];
        let error = IsolationRuntime::validate_policy(&unscoped)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("requires required process scopes"),
            "{error}"
        );

        let mut unenforced = nested.clone();
        unenforced.mode = IsolationMode::Disabled;
        unenforced.backend = None;
        let error = IsolationRuntime::validate_policy(&unenforced)
            .unwrap_err()
            .to_string();
        assert!(error.contains("requires enforced isolation"), "{error}");
    }

    #[test]
    fn scope_provider_is_asked_only_for_the_floor_named_guarantees() {
        let mut policy = IsolationPolicy::disabled_for_authoring();
        policy.process_scopes = IsolationProcessScopePolicy::Required {
            control_timeout_ms: 1_000,
        };
        policy.requires_capabilities = vec!["recovery:scope".into(), "termination:scope".into()];
        IsolationRuntime::validate_policy(&policy).unwrap();
        assert_eq!(
            policy.required_process_scope_capabilities(),
            BTreeSet::from([
                lillux::ProcessScopeCapability::Termination,
                lillux::ProcessScopeCapability::Recovery,
            ])
        );
        policy.requires_capabilities = vec![
            spec(
                Some("quiescence:scope"),
                &[],
                &["measured"],
                &["host_service"],
            ),
            "recovery:scope".into(),
            "termination:scope".into(),
        ];
        IsolationRuntime::validate_policy(&policy).unwrap();
        assert!(
            policy
                .required_process_scope_capabilities()
                .contains(&lillux::ProcessScopeCapability::Quiescence)
        );
    }

    #[test]
    fn policy_schema_and_semantic_limits_fail_closed_in_disabled_mode() {
        let app_root = tempfile::tempdir().unwrap();
        let policy_path = app_root
            .path()
            .join(crate::AI_DIR)
            .join(TEST_ISOLATION_POLICY_RELATIVE_PATH);
        std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();

        let mut unsupported = IsolationPolicy::disabled_for_authoring();
        unsupported.version = ISOLATION_POLICY_VERSION + 1;
        write_policy(app_root.path(), &unsupported);
        assert!(
            IsolationRuntime::load(app_root.path())
                .unwrap_err()
                .to_string()
                .contains(&format!("expected {ISOLATION_POLICY_VERSION}"))
        );

        let mut unknown =
            serde_yaml::to_string(&IsolationPolicy::disabled_for_authoring()).unwrap();
        unknown.push_str("unknown_policy_field: true\n");
        std::fs::write(&policy_path, unknown).unwrap();
        assert!(
            IsolationRuntime::load(app_root.path())
                .unwrap_err()
                .to_string()
                .contains("unknown field")
        );

        let mut zero_output = IsolationPolicy::disabled_for_authoring();
        zero_output.limits.stdout_bytes = 0;
        write_policy(app_root.path(), &zero_output);
        assert!(
            IsolationRuntime::load(app_root.path())
                .unwrap_err()
                .to_string()
                .contains("stdout byte limit")
        );
    }

    #[cfg(unix)]
    #[test]
    fn policy_source_must_be_a_regular_non_symlink_file() {
        use std::os::unix::fs::symlink;

        let app_root = tempfile::tempdir().unwrap();
        let policy_path = app_root
            .path()
            .join(crate::AI_DIR)
            .join(TEST_ISOLATION_POLICY_RELATIVE_PATH);
        std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
        let real_policy = policy_path.with_file_name("isolation-source.yaml");
        std::fs::write(
            &real_policy,
            serde_yaml::to_string(&IsolationPolicy::disabled_for_authoring()).unwrap(),
        )
        .unwrap();
        symlink(real_policy, policy_path).unwrap();

        let error = IsolationRuntime::load(app_root.path()).unwrap_err();
        assert!(matches!(&error, EngineError::IsolationPolicyRefused { .. }));
        assert!(
            error
                .to_string()
                .contains("node isolation policy cannot be opened")
        );
    }

    #[test]
    fn verified_path_rewrite_requires_unambiguous_token_boundaries() {
        assert_eq!(
            replace_delimited_path(
                "--entry=/project/entry.py",
                "/project/entry.py",
                "/run/verified/entry.py"
            )
            .as_deref(),
            Some("--entry=/run/verified/entry.py")
        );
        assert_eq!(
            replace_delimited_path(
                "/project/entry.py.backup",
                "/project/entry.py",
                "/run/verified/entry.py"
            ),
            None
        );

        let logical = Path::new("/project/mounted/entry.py");
        let mut namespace_preserving = vec![logical.to_string_lossy().into_owned()];
        let mut namespace_environment = vec![(
            "ENTRY".to_string(),
            format!("--entry={}", logical.display()),
        )];
        rewrite_verified_code_references(
            &mut namespace_preserving,
            &mut namespace_environment,
            &[],
            logical,
            logical,
            logical,
        )
        .unwrap();
        assert_eq!(namespace_preserving[0], logical.to_string_lossy().as_ref());
        assert_eq!(
            namespace_environment[0].1,
            format!("--entry={}", logical.display())
        );
        let mut embedded_noop = vec![format!("{}.backup", logical.display())];
        let mut no_environment = Vec::new();
        assert!(
            rewrite_verified_code_references(
                &mut embedded_noop,
                &mut no_environment,
                &[],
                logical,
                logical,
                logical,
            )
            .unwrap_err()
            .to_string()
            .contains("cannot be rewritten safely")
        );

        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("entry.py");
        std::fs::write(&source, b"verified\n").unwrap();
        let canonical_source = std::fs::canonicalize(&source).unwrap();
        let mut arguments = vec![format!("{}.backup", source.display())];
        let mut environment = Vec::new();
        assert!(
            rewrite_verified_code_references(
                &mut arguments,
                &mut environment,
                &[],
                &source,
                &canonical_source,
                Path::new("/run/verified/entry.py"),
            )
            .unwrap_err()
            .to_string()
            .contains("cannot be rewritten safely")
        );
    }

    #[test]
    fn verbatim_secret_values_are_neither_rewritten_nor_echoed() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("entry.py");
        std::fs::write(&source, b"verified\n").unwrap();
        let canonical_source = std::fs::canonicalize(&source).unwrap();
        let destination = Path::new("/run/verified/entry.py");
        let secret = format!("synthetic-secret-{}.backup", source.display());
        let verbatim = vec!["API_TOKEN".to_string()];

        let mut arguments = Vec::new();
        let mut environment = vec![("API_TOKEN".to_string(), secret.clone())];
        rewrite_verified_code_references(
            &mut arguments,
            &mut environment,
            &verbatim,
            &source,
            &canonical_source,
            destination,
        )
        .unwrap();
        rewrite_descriptor_bound_code_references(
            &mut arguments,
            &mut environment,
            &verbatim,
            &source,
            destination,
        )
        .unwrap();
        assert_eq!(environment[0].1, secret);

        let refusal = rewrite_verified_code_references(
            &mut arguments,
            &mut environment,
            &[],
            &source,
            &canonical_source,
            destination,
        )
        .unwrap_err()
        .to_string();
        assert!(refusal.contains("API_TOKEN"), "{refusal}");
        assert!(!refusal.contains("synthetic-secret"), "{refusal}");
        let refusal = rewrite_descriptor_bound_code_references(
            &mut arguments,
            &mut environment,
            &[],
            &source,
            destination,
        )
        .unwrap_err()
        .to_string();
        assert!(refusal.contains("API_TOKEN"), "{refusal}");
        assert!(!refusal.contains("synthetic-secret"), "{refusal}");
    }

    #[test]
    fn namespace_and_thread_destinations_reject_ambiguous_paths() {
        validate_namespace_destination("test", Path::new("/safe/normal/path")).unwrap();
        for path in ["relative/path", "/safe/../usr"] {
            assert!(
                validate_namespace_destination("test", Path::new(path))
                    .unwrap_err()
                    .to_string()
                    .contains("normal path components")
            );
        }
        for thread_id in ["", ".", "..", "../thread", "thread/child"] {
            assert!(
                validate_thread_path_component(thread_id).is_err(),
                "{thread_id}"
            );
        }
        validate_thread_path_component("T-valid_123").unwrap();
    }
}
