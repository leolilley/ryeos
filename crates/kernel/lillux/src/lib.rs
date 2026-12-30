pub mod atomic_fs;
pub mod cas;
pub mod character_device;
pub mod child_group;
pub mod crypto;
pub mod custody;
pub mod descriptor_budget;
pub mod descriptor_seals;
pub mod digest;
pub mod elf_linkage;
pub mod environment;
pub mod exec;
pub mod executable_checks;
#[cfg(unix)]
pub mod fatal_signal;
pub mod guest_account;
pub mod host_floor;
pub mod host_id_map_tools;
pub mod host_service;
pub mod identity;
pub mod inherited_pipes;
pub mod invocation;
pub mod json;
pub mod library_search;
pub mod local_ipc;

/// Signal numbers applications name when asking Lillux-owned process
/// authorities to signal; the OS spelling stays here.
#[cfg(unix)]
pub mod signal {
    pub const SIGKILL: i32 = libc::SIGKILL;
    pub const SIGTERM: i32 = libc::SIGTERM;
    pub const SIGUSR1: i32 = libc::SIGUSR1;
}
pub mod locks;
pub mod loopback;
pub mod network;
#[cfg(unix)]
pub mod nofollow;
pub mod pinned_tree;
pub mod platform;
pub mod process_control;
pub mod process_probe;
mod procfs;
pub mod program_pin;
pub mod progress;
/// Test support only: a spawn path without the fork barrier.
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod pty;
pub mod root_enclosure;
pub mod sandbox;
#[cfg(target_os = "linux")]
mod seal_retry;
pub mod sealed_secret_descriptor;
pub mod secure_fs;
pub mod shim_path;
pub mod signature;
pub mod stderr_tail;
pub mod subordinate_process;
pub mod task;
pub mod test_hooks;
pub mod time;
pub mod traversal_limit;
pub mod tree_entry;
#[cfg(unix)]
pub mod tty;
pub mod userns_probe;
pub mod vault;
#[cfg(target_os = "linux")]
pub mod workload_profile;

pub use character_device::{
    CharacterDeviceAccess, CharacterDeviceAuthority, CharacterDeviceIdentity, CharacterDeviceSet,
    CharacterDeviceSpec, resource_observation_contract_digest,
};
pub use custody::{
    Abandoned, AbandonedCustodyReport, Held, Settled, abandon, abandoned_custody, foreign_process,
    relinquish_in_foreign_process,
};
pub use digest::{DigestParseError, HASH_HEX_LEN, Sha256Digest};
pub use environment::take_environment_values;
pub use exec::InheritedReadonlyDocument;
#[cfg(target_os = "linux")]
pub use exec::protect_running_image_descriptors;
pub use exec::take_inherited_duplex_channel_from_env;
pub use exec::{
    AbortedProcess, AttachmentAbortError, AttachmentReleaseError, CooperativeChildTermination,
    DEFAULT_MAX_CAPTURE_BYTES, DeadlineDuplexStream, DuplexReadiness, ForkSensitiveDescriptorLease,
    InheritedDescriptorAuthority, InheritedDescriptorMapping, InheritedDuplexChannel,
    InheritedDuplexChannelChildAuthority, OutputLimitExceeded, PendingCooperativeChildTermination,
    ProcessAwaitingAttachment, ProcessCreationBusy, ProcessObservationError, ProcessStdoutReader,
    RunningProcess, SpawnResult, SubprocessLimits, SubprocessRequest, SubprocessResult,
    SupervisedLauncherAttachmentStatusPipe, SupervisedLauncherStatusPipe, SupervisedProcessStatus,
    TargetNotExecuted, configure_command_argv0, configure_inherited_descriptor_authorities,
    configure_inherited_fds, configure_owner_private_creation_mask, configure_subprocess_limits,
    disable_process_core_dumps, inherited_descriptor_coordinate, inherited_descriptor_path_for,
    inherited_duplex_channel_pair, protect_descriptor_from_exec, replace_current_process,
    sealed_executable_memfd, sealed_executable_memfd_from_reader, sealed_memfd,
    sealed_normalized_data_memfd, stdout_exclusive_file,
    supervised_launcher_attachment_status_pipe, supervised_launcher_status_pipe,
    validate_subprocess_limits,
};
pub use exec::{
    ForkSensitiveDescriptorLeaseRefused, current_thread_retains_fork_sensitive_descriptors,
    fork_exclusions_held_until_exit, in_forked_child, retain_fork_sensitive_descriptors_until,
    try_retain_fork_sensitive_descriptors,
};
pub use exec::{
    inherited_executable_path, take_inherited_descriptor_authority,
    take_inherited_descriptor_authority_from_env,
};
pub use platform::current_boot_id;
pub use sandbox::{
    HeldLinuxSandboxProcess, LinuxSandboxPipes, prepare_linux_sandbox, prepare_linux_sandbox_piped,
};

pub use atomic_fs::{
    AtomicMutationError, AtomicMutationResult, atomic_exchange_paths, atomic_write,
    atomic_write_private, atomic_write_with_mode, create_dir_exact_mode, open_append_exact_mode,
    remove_dir_all_durable, remove_empty_dir_durable, remove_file_durable, rename_path_durable,
    rename_path_noreplace_durable, sync_tree_durable,
};
#[cfg(all(unix, feature = "test-support"))]
pub use atomic_fs::{permission_mode_for_test, set_process_umask_for_test};
pub use cas::{
    CanonicalJsonError, CasPutOutcome, CasStore, StreamedBlobOutcome, atomic_write_batch,
    atomic_write_batch_in_pinned_root, canonical_json, canonical_json_bounded,
    canonical_json_bytes_bounded, sha256_hex, shard_path, valid_hash,
};
pub use guest_account::{GuestRuntimeAccount, effective_uid};
pub use host_service::{
    HostServiceAssociation, HostServiceController, HostServiceInstallation, HostServiceLaunch,
    HostServiceLogDirectoryRefused, HostServiceManager, HostServiceManagerRefusal,
    HostServicePolicy, HostServiceProbe, LogRootAdmission, MAXIMUM_CONTROLLER_OOM_SCORE_ADJ,
    MINIMUM_CONTROLLER_OOM_SCORE_ADJ, NodeHostResources, NodeHostResourcesRefusal,
    discover_host_service, exec_install_transaction, host_log_root_admission, host_service_manager,
    host_service_manager_for, install_host_service_profile, list_host_services,
    provision_host_service, retire_host_service, run_as_administrator,
    settle_host_service_profiles, validate_install_transaction,
};
pub use json::deserialize_json_str_stack_safe;
pub use local_ipc::{
    LocalConnectInterrupt, LocalDuplexStream, OwnerPrivateLocalDuplexListener, PeerCredentials,
    PeerPinMechanism, authenticated_unix_peer_from_stream, current_executable_sha256,
    current_process_credentials, peer_credentials_from_stream,
};
pub use locks::{
    ExactExclusiveFileLock, ExactExclusiveFileLockObservation, ExactLockHeld, ExclusiveFileLock,
    ExclusiveLockWitness, SharedFileLock, with_exclusive_file_lock,
};
pub use process_control::{
    CapacityAttempt, CapacityGate, CapacityGateError, CapacityRefusal, CapacityWait,
    CapacityWaiter, ControllerAccount, OciHookState, OciLifecycleGeneration, OciLifecycleIntent,
    OciPreparationPhase, OciPreparationProgress, ProcessHostLifetime, ProcessScope,
    ProcessScopeAllocateError, ProcessScopeAllocation, ProcessScopeCapability,
    ProcessScopeConfiguration, ProcessScopeLaunchError, ProcessScopeMemoryPolicy,
    ProcessScopeProvider, ProcessScopeQualification, ProcessScopeRecovery,
    ProcessScopeResourceLimits, QuiescedProcessScope, ResourceLimitedProcessScope,
    ScopeLimitsQualification, ScopeMemoryEvents, ScopeMemoryOutcome, ScopeMemoryVerdict,
    StrandedLeafFacts, require_administrator, subscribe_leaf_freed,
};
pub use process_control::{
    ExactProcessIdentity, ExactProcessRoot, GroupBasis, GroupPresence, ProcessEndError,
    QuiescedProcessGroup, QuiescedProcesses, capture_current_process_identity,
    capture_exact_process_identity, current_pid_namespace, diagnostic_process_is_live,
    diagnostic_process_matches_executable_name, group_presence, prepare_process_group_controller,
    quiesce_exact_process_group,
};
pub use secure_fs::{EmptyMountTargetReservation, EphemeralDescriptorFileLink};
pub use subordinate_process::{
    DetachedPinnedRequest, PinnedSubordinateProcessRequest, RootTerminalSubordinateFailure,
    SubordinateDiagnosticDrain, SubordinateDiagnosticDrainEnd, SubordinateProcess,
    SubordinateProcessDiagnostics, SubordinateProcessError, SubordinateProcessExit,
    SubordinateProcessInput, SubordinateProcessOutput, SubordinateProcessRequest,
    spawn_pinned_detached,
};
pub use tree_entry::{
    TreeEntryKind, TreeEntryObservation, create_directory_exact_mode, create_tree_symlink,
    observe_tree_entry_no_follow, open_tree_regular_file_no_follow, set_tree_directory_modes,
};

#[cfg(target_os = "linux")]
pub use exec::{
    DescriptorTransferBounds, InheritedDescriptorTransferChildAuthority,
    InheritedDescriptorTransferReceiver, InheritedDescriptorTransferSender,
    ReceivedDescriptorAuthority, ReceivedDescriptorTransfer, inherited_descriptor_transfer_pair,
    take_inherited_descriptor_transfer_sender,
};
#[cfg(unix)]
pub use secure_fs::PATH_MAX_BYTES;
pub use secure_fs::{
    AtomicRegularCreationFailure, AtomicRegularCreationPhase, CapturedRegularFile,
    ChildDirectoryCreationFailure, DirectoryIdentity, DirectoryIdentityComparison,
    DirectoryIdentityUnchecked, DirectoryTraversalBudget, FilesystemCapacity, FilesystemIdentity,
    IdentityStability, NoFollowDirectoryTree, OpenFileIdentity, OpenMountEntryKind,
    OpenRegularFileObservation, OpenedPath, PinnedDirectory, PinnedDirectoryEntry,
    PinnedDirectoryEntryMetadata, PinnedDirectoryIdentity, PinnedDirectoryLock, PinnedEntryType,
    PinnedRegularFile, PinnedRegularFileIdentity, ProcessScopedFlatDirectoryGeneration,
    StablePinnedRegularReader, TreeInventory, TreeInventoryEntry, canonicalize_existing_path,
    capture_optional_sealed_regular_file, collect_directory_tree_no_follow,
    collect_pinned_regular_files_no_follow_bounded, collect_regular_files_no_follow,
    current_user_home, digest_open_regular_file_stable_chunked_exact,
    digest_open_regular_file_stable_exact, ensure_open_regular_file_unchanged,
    first_inventory_difference, inherited_path_pin_of_open_regular_file,
    inherited_readable_duplicate_of_open_regular_file, inspect_optional_entry_no_follow,
    inventory_differences, is_not_a_regular_file_error, matches_pinned_regular_file_identity,
    matches_regular_file_identity, normalized_portable_mode, normalized_portable_regular_mode,
    observe_open_file_identity, observe_open_regular_file, open_mount_entry_kind,
    open_pinned_regular_file_no_follow, path_owner_ids, path_pin_open_regular_file,
    pin_canonical_mount_source, pinned_regular_file_identity,
    pinned_regular_file_identity_of_descriptor, protected_system_write_roots,
    read_open_regular_file_bounded, read_open_regular_file_exact_bounded,
    read_open_regular_file_stable_bounded, read_optional_regular_file_bounded_no_follow,
    read_optional_regular_file_no_follow, read_regular_file_bounded_no_follow,
    read_regular_file_no_follow, read_regular_file_to_string_no_follow, regular_file_is_owner_only,
    require_effective_user_owned_executable, require_effective_user_owned_regular,
    require_unwritable_by_effective_user, same_open_file_identity, set_open_regular_file_mode,
    visit_regular_files_no_follow, visit_regular_files_no_follow_bounded,
};
#[cfg(target_os = "linux")]
pub use secure_fs::{
    MAX_PREFIX_WALK_DEPTH, MAX_PREFIX_WALK_WORK, PrefixDirectoryCoverage, PrefixWalk,
    PrefixWalkBudget, PrefixWalkDecision, PrefixWalkDirectory, PrefixWalkEntry,
    PrefixWalkExhaustion,
};
pub use secure_fs::{
    PlainQuarantineLeftover, QUARANTINE_ORIGINAL_NAME_MAX, QuarantineLeftover,
    QuarantineNameTooLong, QuarantineNaming, QuarantineSettlement, is_quarantine_leftover_name,
    quarantine_name,
};
pub use secure_fs::{
    SecureTempClass, SecureTempOwnership, TempPurpose, classify_secure_temp_name,
    parse_secure_temp_name,
};

pub use sandbox::{
    LinuxOverlayMutation, LinuxOverlayMutationKind, LinuxOverlayPlaceholderReason,
    LinuxOverlayPlaceholderRefusal, LinuxOverlayTemplate, LinuxOverlayUnrepresentableReason,
    LinuxOverlayWorkspaceError, LinuxOverlayWorkspaceObservation, LinuxOverlayWorkspaceOperation,
    LinuxSandboxAggregateLimits, LinuxSandboxAppliedLaunchCommitments,
    LinuxSandboxAppliedLaunchReceipt, LinuxSandboxAppliedLaunchTarget, LinuxSandboxCharacterDevice,
    LinuxSandboxExecOutcome, LinuxSandboxExit, LinuxSandboxFixedParentView, LinuxSandboxInspection,
    LinuxSandboxLaunchFailure, LinuxSandboxLaunchStage, LinuxSandboxLifecycle, LinuxSandboxMount,
    LinuxSandboxMountAccess, LinuxSandboxMountPreparationCommitments,
    LinuxSandboxMountPreparationReceipt, LinuxSandboxNativeTerminalObservation,
    LinuxSandboxNetwork, LinuxSandboxOverlay, LinuxSandboxOverlayDescendantMount,
    LinuxSandboxProcFilesystem, LinuxSandboxProcess, LinuxSandboxRequest, LinuxSandboxTermination,
    MAX_CURRENT_EXECUTABLE_BYTES, MAX_ROOT_OVERLAY_TMPFS_BYTES, MAX_ROOT_OVERLAY_TMPFS_INODES,
    MAX_ROOT_OVERLAYS, RootOverlay, TmpfsLimits, create_linux_overlay_template,
    current_executable_digest, current_executable_path, enter_root_overlay_namespace,
    exit_with_linux_sandbox_status, inspect_linux_sandbox, launch_linux_sandbox,
    launch_linux_sandbox_with_loopback_ingress, linux_sandbox_mount_overlaps_managed_namespace,
    operate_linux_overlay_workspace, read_sealed_inherited_descriptor,
    read_sealed_inherited_descriptor_from_env, take_launch_placeholder_refusal,
    validate_connected_unix_stream_descriptor, validate_current_executable_descriptor,
    write_inherited_descriptor,
};

pub fn run(request: SubprocessRequest) -> SubprocessResult {
    exec::lib_run(request)
}

pub fn spawn(request: SubprocessRequest) -> Result<RunningProcess, SubprocessResult> {
    exec::lib_spawn(request)
}

#[cfg(target_os = "linux")]
pub fn spawn_exact_inheritance(
    request: SubprocessRequest,
) -> Result<RunningProcess, SubprocessResult> {
    exec::lib_spawn_exact_inheritance(request)
}

pub fn spawn_until(
    request: SubprocessRequest,
    deadline: time::MonotonicDeadline,
) -> Result<RunningProcess, SubprocessResult> {
    exec::lib_spawn_until(request, deadline)
}

#[cfg(target_os = "linux")]
pub fn spawn_exact_inheritance_until(
    request: SubprocessRequest,
    deadline: time::MonotonicDeadline,
) -> Result<RunningProcess, SubprocessResult> {
    exec::lib_spawn_exact_inheritance_until(request, deadline)
}

pub fn spawn_awaiting_attachment(
    request: SubprocessRequest,
) -> Result<ProcessAwaitingAttachment, SubprocessResult> {
    exec::lib_spawn_awaiting_attachment(request)
}

/// Carry the original process-local expiry through the existing held spawn.
/// This is no admission, cleanup or funding authority.
pub fn spawn_awaiting_attachment_until(
    request: SubprocessRequest,
    deadline: time::MonotonicDeadline,
) -> Result<ProcessAwaitingAttachment, SubprocessResult> {
    exec::lib_spawn_awaiting_attachment_until(request, deadline)
}

pub fn run_inherited_stdio(request: SubprocessRequest) -> SubprocessResult {
    exec::lib_run_inherited_stdio(request)
}

/// Run one interactive child in the caller's session through the fork barrier
/// and wait for it. See [`exec::lib_run_in_caller_session`].
#[cfg(unix)]
pub fn run_in_caller_session(
    request: SubprocessRequest,
) -> Result<std::process::ExitStatus, exec::CallerSessionError> {
    exec::lib_run_in_caller_session(request)
}

pub fn spawn_detached(
    cmd: &str,
    args: &[String],
    log: Option<&str>,
    envs: &[(String, String)],
) -> Result<SpawnResult, String> {
    exec::lib_spawn_detached(cmd, args, log, envs)
}

pub fn spawn_detached_from_executable(
    executable: &InheritedDescriptorAuthority,
    args: &[String],
    log: Option<&str>,
    envs: &[(String, String)],
) -> Result<SpawnResult, String> {
    exec::lib_spawn_detached_from_executable(executable, args, log, envs)
}

pub fn kill(pid: u32, grace: f64) -> Result<String, String> {
    exec::lib_kill(pid, grace)
}

pub fn is_alive(pid: u32) -> bool {
    exec::lib_is_alive(pid)
}

/// A production build carries no test-only controller spawn.
///
/// `ProcessScopeConfiguration::spawn_controller_with_inherited_document` is
/// compiled only under the `test-support` feature. This item exists, and its
/// doctest therefore runs, only when that feature is off, and the doctest must
/// fail to compile because the method is absent.
///
/// ```compile_fail
/// fn absent(configuration: &lillux::ProcessScopeConfiguration) {
///     let _ = configuration.spawn_controller_with_inherited_document;
/// }
/// ```
#[cfg(not(feature = "test-support"))]
pub const NO_TEST_CONTROLLER_SPAWN_IN_PRODUCTION: () = ();
