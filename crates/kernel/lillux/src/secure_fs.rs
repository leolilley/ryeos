//! Descriptor-relative, no-follow reads and deterministic directory walks.
//!
//! These helpers are for authoritative inputs whose trust must not be rebound
//! by swapping a symlink or ancestor between a pathname check and open.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{Context, Result, ensure};

/// What a qualification hook asks a planned removal to do between its move
/// into the second coordinate and the unlink there.
#[cfg(feature = "crash-qualification-test-support")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlannedRemovalCut {
    /// Unlink as usual.
    Proceed,
    /// Report the unlink as failed with the original still at the second
    /// coordinate, without attempting it.
    FailUnlink,
}

/// Called with the source and sink coordinates after a planned removal's move
/// succeeded and before its unlink. The hook may block forever to park the
/// process at that boundary.
#[cfg(feature = "crash-qualification-test-support")]
pub type PlannedRemovalHook = fn(&OsStr, &OsStr) -> PlannedRemovalCut;

#[cfg(feature = "crash-qualification-test-support")]
static PLANNED_REMOVAL_HOOK: std::sync::OnceLock<PlannedRemovalHook> = std::sync::OnceLock::new();

/// Called with the child name and its quarantine name after a conditional
/// removal's move and checks succeeded and before its unlink. The hook may
/// block forever to park the process at that boundary. It has its own slot, so
/// it never competes with the planned-removal hook for installation.
#[cfg(feature = "crash-qualification-test-support")]
pub type ConditionalRemovalHook = fn(&OsStr, &OsStr);

#[cfg(feature = "crash-qualification-test-support")]
static CONDITIONAL_REMOVAL_HOOK: std::sync::OnceLock<ConditionalRemovalHook> =
    std::sync::OnceLock::new();

/// Install the process-wide conditional-removal hook. The first installation
/// wins; later calls with another hook are ignored.
#[cfg(feature = "crash-qualification-test-support")]
pub fn install_conditional_removal_hook(hook: ConditionalRemovalHook) {
    CONDITIONAL_REMOVAL_HOOK.get_or_init(|| hook);
}

/// Install the process-wide planned-removal hook. The first installation
/// wins; later calls with another hook are ignored.
#[cfg(feature = "crash-qualification-test-support")]
pub fn install_planned_removal_hook(hook: PlannedRemovalHook) {
    PLANNED_REMOVAL_HOOK.get_or_init(|| hook);
}

mod filesystem_identity;
pub use filesystem_identity::{FilesystemIdentity, IdentityStability};
mod descriptor_observation;
pub use descriptor_observation::RetainedFileDescriptorObservation;
#[cfg(target_os = "linux")]
mod prefix_walk;
#[cfg(target_os = "linux")]
pub use prefix_walk::{
    MAX_PREFIX_WALK_DEPTH, MAX_PREFIX_WALK_WORK, PrefixDirectoryCoverage, PrefixWalk,
    PrefixWalkBudget, PrefixWalkDecision, PrefixWalkDirectory, PrefixWalkEntry,
    PrefixWalkExhaustion,
};

/// The platform's pathname bound in bytes, the terminating NUL included.
#[cfg(unix)]
pub const PATH_MAX_BYTES: u64 = libc::PATH_MAX as u64;

mod temp_name;
/// Owner token for the recovery marker Lillux itself publishes around a
/// conditional byte replacement.
const CONDITIONAL_RECOVERY_TEMP_PURPOSE: TempPurpose = TempPurpose::new("authoring");
/// Owner token for empty mount-target reservations.
const MOUNT_TARGET_TEMP_PURPOSE: TempPurpose = TempPurpose::new("mount-target");
/// Owner token for publications made by Lillux's own unit tests and its
/// test support.
#[cfg(any(test, feature = "test-support"))]
pub(crate) const TEST_TEMP_PURPOSE: TempPurpose = TempPurpose::new("test");
pub use temp_name::{
    SecureTempClass, SecureTempOwnership, TempPurpose, classify_secure_temp_name,
    parse_secure_temp_name,
};

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static FAIL_PLANNED_RESTORE_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_CHILD_REMOVE_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_CHILD_CREATE_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_ATOMIC_CREATE_PARENT_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BEFORE_CHILD_CREATE_OPEN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}
/// Namespace facts from a caller-prepublished quarantine operation. These
/// observations do not grant permission to replay a possibly committed effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlannedQuarantineStage {
    Unchanged,
    RestoredUnexpected,
    PreservedUnexpected,
    QuarantinedOriginal,
    UnlinkedOriginal,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlannedQuarantineDisposition {
    BeforeCommit,
    DurabilityUncertain,
    NamespaceChanged,
}
#[derive(Debug)]
pub struct PlannedQuarantineFailure {
    pub disposition: PlannedQuarantineDisposition,
    pub stage: PlannedQuarantineStage,
    pub quarantine_name: OsString,
    pub error: anyhow::Error,
}
impl std::fmt::Display for PlannedQuarantineFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "planned quarantine {:?}/{:?} at {}: {}",
            self.disposition,
            self.stage,
            self.quarantine_name.to_string_lossy(),
            self.error
        )
    }
}
impl std::error::Error for PlannedQuarantineFailure {}

/// Original empty-child removal custody. A changed namespace with uncertain
/// parent sync must not be replayed as a new pathname removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmptyChildRemovalStage {
    BeforeRemoval,
    RemovedPendingSync,
}
/// Actual same-operation empty-child removal and parent durability receipt.
/// The exact-child interpretation requires the caller-held namespace-writer
/// exclusion documented on `PinnedDirectory::remove_empty_child_if_same`.
/// This does not certify descriptor retirement, storage reclamation or refund,
/// or exclude an uncooperative same-UID process from replacing the coordinate.
/// Only the native removal/sync owner can construct it.
pub struct RemovedEmptyChild {
    process: u32,
    parent: PinnedDirectory,
    child: PinnedDirectory,
    name: OsString,
}
impl RemovedEmptyChild {
    /// Consume the original removal receipt without closing either descriptor.
    /// The recipient must retain the removed coordinate and both actual pins
    /// until its physical-disposal owner records their terminal observations.
    /// This move supplies no new exclusion, removal, refund or settlement proof.
    /// A foreign process or outstanding receipt alias retains the whole receipt.
    pub fn try_into_original_parts(
        self: Arc<Self>,
    ) -> std::result::Result<(PinnedDirectory, PinnedDirectory, OsString), Arc<Self>> {
        if self.process != std::process::id() {
            return Err(self);
        }
        match Arc::try_unwrap(self) {
            Ok(Self {
                process: _,
                parent,
                child,
                name,
            }) => Ok((parent, child, name)),
            Err(original) => Err(original),
        }
    }

    pub fn parent(&self) -> &PinnedDirectory {
        &self.parent
    }
    pub fn child(&self) -> &PinnedDirectory {
        &self.child
    }
    pub fn name(&self) -> &OsStr {
        &self.name
    }
}
impl std::fmt::Debug for RemovedEmptyChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemovedEmptyChild").finish_non_exhaustive()
    }
}

pub struct EmptyChildRemovalFailure {
    process: u32,
    error: anyhow::Error,
    retry_receipt: std::sync::Mutex<Option<std::sync::Arc<RemovedEmptyChild>>>,
    stage: EmptyChildRemovalStage,
    parent: PinnedDirectory,
    child: PinnedDirectory,
    name: OsString,
}
impl EmptyChildRemovalFailure {
    /// Resume THIS actual retained post-rmdir owner. Original failure and
    /// one memoized native receipt stay reachable through concurrent aliases.
    /// Caller must retain the original parent's namespace-writer exclusion
    /// through the absence observation and sync, including memoized receipt
    /// acknowledgement. This method supplies no lock or hostile-host fence.
    pub fn retry_sync(self: &std::sync::Arc<Self>) -> Result<std::sync::Arc<RemovedEmptyChild>> {
        let result = (|| -> Result<std::sync::Arc<RemovedEmptyChild>> {
            ensure!(
                self.process == std::process::id(),
                "original removal recovery belongs to another process"
            );
            ensure!(
                self.stage == EmptyChildRemovalStage::RemovedPendingSync,
                "original directory removal did not enter parent-sync stage"
            );
            let mut receipt = self.retry_receipt.try_lock().map_err(|_| {
                anyhow::anyhow!("original removal receipt custody busy or poisoned")
            })?;
            self.parent.ensure_path_binding()?;
            ensure!(
                self.parent.entry_no_follow(&self.name)?.is_none(),
                "original removed directory coordinate was replaced"
            );
            if let Some(original) = receipt.as_ref() {
                return Ok(original.clone());
            }
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::MetadataExt;
                let original = self.child.directory.metadata()?;
                ensure!(
                    original.is_dir() && original.nlink() == 0,
                    "original removed child inode is not unlinked"
                );
            }
            // Acquire receipt custody before the sync effect; no post-sync
            // descriptor allocation can lose the actual success.
            let candidate = std::sync::Arc::new(RemovedEmptyChild {
                process: self.process,
                parent: self.parent.try_clone()?,
                child: self.child.try_clone()?,
                name: self.name.clone(),
            });
            self.parent.sync()?;
            *receipt = Some(candidate.clone());
            Ok(candidate)
        })();
        result.map_err(|retry| {
            anyhow::Error::new(EmptyChildRemovalSyncFailure {
                original: self.clone(),
                retry,
            })
        })
    }
    pub fn stage(&self) -> EmptyChildRemovalStage {
        self.stage
    }
    pub fn parent(&self) -> &PinnedDirectory {
        &self.parent
    }
    pub fn child(&self) -> &PinnedDirectory {
        &self.child
    }
    pub fn name(&self) -> &OsStr {
        &self.name
    }
}
struct EmptyChildRemovalSyncFailure {
    original: std::sync::Arc<EmptyChildRemovalFailure>,
    retry: anyhow::Error,
}
impl std::fmt::Debug for EmptyChildRemovalSyncFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmptyChildRemovalSyncFailure")
            .field("original", &self.original)
            .field("retry", &self.retry)
            .finish()
    }
}
impl std::fmt::Display for EmptyChildRemovalSyncFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}; same-owner sync retry: {}",
            self.original, self.retry
        )
    }
}
impl std::error::Error for EmptyChildRemovalSyncFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.original.as_ref())
    }
}
impl std::fmt::Debug for EmptyChildRemovalFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmptyChildRemovalFailure")
            .field("stage", &self.stage)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Display for EmptyChildRemovalFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "original empty-child removal {:?}: {}",
            self.stage, self.error
        )
    }
}
impl std::error::Error for EmptyChildRemovalFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}

/// Mechanical result of materializing one immutable file into a private
/// execution root. Policy remains with the caller; Lillux owns only the
/// descriptor-safe filesystem operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateFileMaterialization {
    Reflink,
    Copied,
}

fn try_reflink_regular_file(source: &File, target: &File) -> Result<bool> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;

        // `_IOW(0x94, 9, int)` from linux/fs.h. Keep the syscall and its
        // platform vocabulary inside Lillux.
        const FICLONE: libc::c_ulong = 0x4004_9409;
        if unsafe { libc::ioctl(target.as_raw_fd(), FICLONE, source.as_raw_fd()) } == 0 {
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        if matches!(
            error.raw_os_error(),
            Some(libc::EOPNOTSUPP) | Some(libc::ENOTTY) | Some(libc::EXDEV) | Some(libc::EINVAL)
        ) {
            return Ok(false);
        }
        Err(error).context("reflink immutable file into private directory")
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (source, target);
        Ok(false)
    }
}

/// Digest exactly the admitted number of bytes from an already-open regular
/// inode and prove its descriptor identity remained stable.
///
/// The size check happens before body I/O, so replacing an admitted file with
/// a huge or sparse file cannot make verification perform work beyond the
/// sealed file size. A one-byte sentinel still detects growth during the read.
pub fn digest_open_regular_file_stable_exact(
    file: &File,
    expected_bytes: u64,
) -> Result<(String, std::fs::Metadata)> {
    for attempt in 0..2 {
        let before = file.metadata()?;
        if before.len() != expected_bytes {
            anyhow::bail!(
                "regular file size {} differs from admitted size {expected_bytes}",
                before.len()
            );
        }
        let digest = digest_open_regular_file_exact(file, expected_bytes)?;
        let after = file.metadata()?;
        if after.len() == expected_bytes && same_regular_file_observation(&before, &after) {
            return Ok((digest, after));
        }
        if attempt == 1 {
            anyhow::bail!("regular file changed repeatedly while its content was being verified");
        }
    }
    unreachable!("bounded stable exact-digest loop always returns")
}

/// Digest one exact open inode as a whole and in fixed-size chunks during the
/// same stable descriptor observation. The caller owns the chunk policy and
/// expected digests; Lillux owns bounded positional reads and change detection.
pub fn digest_open_regular_file_stable_chunked_exact(
    file: &File,
    expected_bytes: u64,
    chunk_size: u64,
) -> Result<(String, Vec<String>, std::fs::Metadata)> {
    if chunk_size == 0 {
        anyhow::bail!("regular file chunk size is zero");
    }
    for attempt in 0..2 {
        let before = file.metadata()?;
        if before.len() != expected_bytes {
            anyhow::bail!("regular file size differs from admitted size {expected_bytes}");
        }
        let (whole, chunks) =
            digest_open_regular_file_chunked_exact(file, expected_bytes, chunk_size)?;
        let after = file.metadata()?;
        if after.len() == expected_bytes && same_regular_file_observation(&before, &after) {
            return Ok((whole, chunks, after));
        }
        if attempt == 1 {
            anyhow::bail!("regular file changed repeatedly while its chunks were being verified");
        }
    }
    unreachable!("bounded stable chunked-digest loop always returns")
}

fn digest_open_regular_file_chunked_exact(
    file: &File,
    expected_bytes: u64,
    chunk_size: u64,
) -> Result<(String, Vec<String>)> {
    use sha2::Digest as _;
    let mut whole = sha2::Sha256::new();
    let mut chunk = sha2::Sha256::new();
    let mut chunks = Vec::new();
    let mut chunk_filled = 0u64;
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut remaining = expected_bytes;
    while remaining > 0 {
        let requested = usize::try_from(
            remaining
                .min(buffer.len() as u64)
                .min(chunk_size - chunk_filled),
        )
        .expect("bounded digest read always fits usize");
        let read =
            read_regular_file_at(file, &mut buffer[..requested], expected_bytes - remaining)?;
        if read == 0 {
            anyhow::bail!("regular file ended before admitted size {expected_bytes} was consumed");
        }
        whole.update(&buffer[..read]);
        chunk.update(&buffer[..read]);
        remaining -= read as u64;
        chunk_filled += read as u64;
        if chunk_filled == chunk_size {
            chunks.push(format!("{:x}", chunk.finalize()));
            chunk = sha2::Sha256::new();
            chunk_filled = 0;
        }
    }
    if chunk_filled > 0 {
        chunks.push(format!("{:x}", chunk.finalize()));
    }
    let mut sentinel = [0_u8; 1];
    if read_regular_file_at(file, &mut sentinel, expected_bytes)? != 0 {
        anyhow::bail!("regular file grew beyond admitted size {expected_bytes}");
    }
    Ok((format!("{:x}", whole.finalize()), chunks))
}

/// The portable project-snapshot form of one declared regular-file mode: a
/// mode with any execute bit is 0o755, every other mode is 0o644. A caller
/// that compares an observed file against a mode it declared in a delivery
/// normalizes the declaration with this before comparing it to
/// [`normalized_portable_regular_mode`].
pub fn normalized_portable_mode(mode: u32) -> u32 {
    if mode & 0o111 == 0 { 0o644 } else { 0o755 }
}

/// Normalize one descriptor-observed regular file to ryeos's portable
/// project-snapshot mode contract. OS-specific permission inspection remains
/// inside Lillux; callers consume only the stable 0o644/0o755 result.
pub fn normalized_portable_regular_mode(metadata: &std::fs::Metadata) -> Result<u32> {
    #[cfg(not(unix))]
    {
        let _ = metadata;
        anyhow::bail!("portable regular-file mode inspection is unavailable on this platform")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if !metadata.file_type().is_file() {
            anyhow::bail!("portable mode source is not a regular file");
        }
        Ok(normalized_portable_mode(metadata.permissions().mode()))
    }
}

/// Match raw descriptor observations against one exact regular-file contract.
///
/// OS file-type bits and permission masks are Lillux vocabulary. Higher
/// layers supply the observed descriptor facts and their content-addressed
/// expectations without interpreting platform constants themselves.
pub fn matches_regular_file_identity(
    observed_size: u64,
    observed_mode: u32,
    observed_file_type: u32,
    expected_size: u64,
    expected_mode: u32,
) -> bool {
    #[cfg(not(unix))]
    {
        let _ = (
            observed_size,
            observed_mode,
            observed_file_type,
            expected_size,
            expected_mode,
        );
        false
    }
    #[cfg(unix)]
    {
        observed_size == expected_size
            && observed_file_type == libc::S_IFREG
            && observed_mode & 0o7777 == expected_mode
    }
}

fn same_regular_file_observation(before: &std::fs::Metadata, after: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.len() == after.len()
            && before.mode() == after.mode()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
    }
    #[cfg(not(unix))]
    {
        before.len() == after.len()
            && before.permissions().readonly() == after.permissions().readonly()
            && before.modified().ok() == after.modified().ok()
    }
}

/// Opaque descriptor observation for a regular file. Platform identity and
/// timestamp fields stay inside Lillux; higher layers can bind a read to this
/// observation without interpreting OS metadata.
#[derive(Debug, Clone)]
pub struct OpenRegularFileObservation {
    metadata: std::fs::Metadata,
}

/// Stable platform identity and mutation-relevant metadata for one already-
/// open file. Ryeos may retain these values as an in-process fence, while all
/// raw metadata extraction and effective-user interpretation stay in Lillux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenFileIdentity {
    device: u64,
    inode: u64,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
    mode: u32,
    file_type: u32,
    owner: u32,
    link_count: u64,
}

impl OpenFileIdentity {
    pub fn device(self) -> u64 {
        self.device
    }

    pub fn inode(self) -> u64 {
        self.inode
    }

    pub fn size(self) -> u64 {
        self.size
    }

    pub fn modified_seconds(self) -> i64 {
        self.modified_seconds
    }

    pub fn modified_nanoseconds(self) -> i64 {
        self.modified_nanoseconds
    }

    pub fn changed_seconds(self) -> i64 {
        self.changed_seconds
    }

    pub fn changed_nanoseconds(self) -> i64 {
        self.changed_nanoseconds
    }

    pub fn mode(self) -> u32 {
        self.mode
    }

    pub fn file_type(self) -> u32 {
        self.file_type
    }

    pub fn owner(self) -> u32 {
        self.owner
    }

    /// How many directory entries name the file. Zero means the open file
    /// is an orphaned inode that no path reaches any more.
    pub fn link_count(self) -> u64 {
        self.link_count
    }

    pub fn is_executable(self) -> bool {
        self.mode & 0o111 != 0
    }

    pub fn is_group_or_other_writable(self) -> bool {
        self.mode & 0o022 != 0
    }
}

/// Portable class of an already-open mount-source descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMountEntryKind {
    Regular,
    Directory,
    UnixSocket,
}

/// Serializable, durable identity of an already-open directory: the identity
/// of its filesystem plus its inode. Platform coordinates remain opaque to
/// authoring and transaction layers; they may retain and compare this value
/// but never interpret its fields. It survives the filesystem being
/// re-attached under a different device number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedDirectoryIdentity {
    filesystem: FilesystemIdentity,
    inode: u64,
}

impl PinnedDirectoryIdentity {
    /// The filesystem this directory lives on, comparable but opaque.
    pub fn filesystem(&self) -> FilesystemIdentity {
        self.filesystem
    }

    /// Whether both directories live on the same filesystem.
    pub fn same_filesystem(&self, other: &Self) -> bool {
        self.filesystem == other.filesystem
    }

    /// The identity of the directory behind an open descriptor.
    #[cfg(unix)]
    pub(crate) fn of_directory_descriptor(directory: &File) -> Result<Self> {
        use std::os::unix::fs::MetadataExt as _;
        Ok(Self {
            filesystem: FilesystemIdentity::of_descriptor(directory)?,
            inode: directory.metadata()?.ino(),
        })
    }

    /// A stable text form for records that carry identities as strings.
    pub fn canonical_text(&self) -> Result<String> {
        serde_json::to_string(self).context("encode directory identity")
    }

    /// Whether this value names an inode at all; inode zero never does.
    pub fn names_an_inode(&self) -> bool {
        self.inode != 0
    }
}

/// Identity of an open directory within one boot of its host: the device and
/// inode its descriptor names, with the boot they were read in.
///
/// Within one boot `(dev, ino)` is unique among existing files on every
/// filesystem, and a directory held open cannot have its inode reused. Across
/// a reboot neither number is stable (devices are renumbered, and inodes are
/// not reliable on every filesystem), so a comparison across boots proves
/// nothing and is never made: see [`DirectoryIdentity::compare`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryIdentity {
    /// The kernel boot the numbers were read in; `None` where the host gives
    /// none.
    #[serde(deserialize_with = "deserialize_required_nullable_boot_id")]
    pub boot_id: Option<String>,
    pub dev: u64,
    pub ino: u64,
}

fn deserialize_required_nullable_boot_id<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    <Option<String> as serde::Deserialize>::deserialize(deserializer)
}

/// Why two directory identities were not compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryIdentityUnchecked {
    /// Both boot ids are known and differ: the numbers belong to different
    /// boots.
    DifferentBoot,
    /// One boot id, or both, is unknown.
    BootIdUnavailable,
}

impl DirectoryIdentityUnchecked {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DifferentBoot => "different_boot",
            Self::BootIdUnavailable => "boot_id_unavailable",
        }
    }
}

/// The result of comparing a stored directory identity with a current one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryIdentityComparison {
    /// Same boot, same device and inode.
    Same,
    /// Same boot, and the device or inode differs: the directory at the path
    /// is another directory.
    Replaced,
    /// The numbers are not comparable, so nothing is concluded.
    Unchecked(DirectoryIdentityUnchecked),
}

impl DirectoryIdentity {
    /// The identity of the directory behind a pinned directory's open
    /// descriptor (an `fstat` of the descriptor, not a walk of its path).
    pub fn of(directory: &PinnedDirectory) -> Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = directory;
            anyhow::bail!("secure directory identity is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let metadata = directory
                .directory
                .metadata()
                .context("observe the pinned directory's descriptor")?;
            Ok(Self {
                boot_id: crate::platform::current_boot_id(),
                dev: metadata.dev(),
                ino: metadata.ino(),
            })
        }
    }

    /// Compare this stored identity with the `current` one. The device and
    /// inode are compared only when both boot ids are known and equal.
    pub fn compare(&self, current: &Self) -> DirectoryIdentityComparison {
        match (&self.boot_id, &current.boot_id) {
            (Some(stored), Some(now)) if stored == now => {
                if self.dev == current.dev && self.ino == current.ino {
                    DirectoryIdentityComparison::Same
                } else {
                    DirectoryIdentityComparison::Replaced
                }
            }
            (Some(_), Some(_)) => {
                DirectoryIdentityComparison::Unchecked(DirectoryIdentityUnchecked::DifferentBoot)
            }
            _ => DirectoryIdentityComparison::Unchecked(
                DirectoryIdentityUnchecked::BootIdUnavailable,
            ),
        }
    }
}

/// Serializable stable identity of an already-open regular file. This omits
/// mutable size and timestamp observations so an outer recovery owner can bind
/// a durable child inode across legitimate in-place SQLite transactions while
/// still refusing pathname replacement or rollback through a copied inode.
/// Like [`PinnedDirectoryIdentity`] it names the filesystem's own identity, not
/// the kernel's attachment number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedRegularFileIdentity {
    filesystem: FilesystemIdentity,
    inode: u64,
}

impl PinnedRegularFileIdentity {
    /// The filesystem this file lives on, comparable but opaque.
    pub fn filesystem(&self) -> FilesystemIdentity {
        self.filesystem
    }

    /// Whether both files live on the same filesystem.
    pub fn same_filesystem(&self, other: &Self) -> bool {
        self.filesystem == other.filesystem
    }

    /// Whether this value names an inode at all; inode zero never does.
    pub fn names_an_inode(&self) -> bool {
        self.inode != 0
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RegularFileIdentity {
    filesystem: FilesystemIdentity,
    inode: u64,
}

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
impl PinnedDirectory {
    /// Test support: leave `target_name` as a conditional byte replacement
    /// that a process loss interrupted while replacing its bytes with
    /// `new_bytes`. The stage holds the new bytes, the recovery marker records
    /// the old and new files, and the target has been moved aside; with
    /// `committed`, the stage has also taken the target's name.
    pub fn plant_interrupted_conditional_replacement(
        &self,
        target_name: &OsStr,
        new_bytes: &[u8],
        committed: bool,
    ) -> Result<()> {
        use std::os::unix::ffi::OsStrExt as _;
        let stage_name = OsStr::new(".planted.stage");
        let quarantine_name = OsStr::new(".planted.quarantine");
        self.atomic_write_if_same(stage_name, None, new_bytes, 0o600, TEST_TEMP_PURPOSE)?;
        let old = self
            .open_regular(target_name, false)?
            .context("the planted replacement's target exists")?;
        let stage = self
            .open_regular(stage_name, false)?
            .context("the planted stage exists")?;
        let marker = serde_json::to_vec(&ConditionalByteReplacementRecovery {
            schema: 1,
            target_name: target_name.as_bytes().to_vec(),
            stage_name: stage_name.as_bytes().to_vec(),
            quarantine_name: quarantine_name.as_bytes().to_vec(),
            expected_target: regular_file_identity(&old)?,
            staged_target: regular_file_identity(&stage)?,
        })?;
        self.atomic_write_if_same(
            &Self::conditional_byte_recovery_name(target_name),
            None,
            &marker,
            0o600,
            TEST_TEMP_PURPOSE,
        )?;
        let c = |name: &OsStr| std::ffi::CString::new(name.as_bytes());
        rename_noreplace_between(
            &self.directory,
            &c(target_name)?,
            &self.directory,
            &c(quarantine_name)?,
        )?;
        if committed {
            rename_noreplace_between(
                &self.directory,
                &c(stage_name)?,
                &self.directory,
                &c(target_name)?,
            )?;
        }
        Ok(())
    }
}

/// The name prefix of the marker an interrupted conditional byte replacement
/// leaves beside its target.
const CONDITIONAL_BYTE_RECOVERY_PREFIX: &str = ".secure.authoring.recovery.";

#[cfg(target_os = "linux")]
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionalByteReplacementRecovery {
    schema: u8,
    target_name: Vec<u8>,
    stage_name: Vec<u8>,
    quarantine_name: Vec<u8>,
    expected_target: RegularFileIdentity,
    staged_target: RegularFileIdentity,
}

#[cfg(target_os = "linux")]
fn regular_file_identity(file: &File) -> Result<RegularFileIdentity> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        anyhow::bail!("descriptor is not a regular file");
    }
    Ok(RegularFileIdentity {
        filesystem: FilesystemIdentity::of_descriptor(file)?,
        inode: metadata.ino(),
    })
}

impl OpenRegularFileObservation {
    pub fn size(&self) -> u64 {
        self.metadata.len()
    }

    pub fn portable_mode(&self) -> Result<u32> {
        normalized_portable_regular_mode(&self.metadata)
    }

    pub fn is_executable(&self) -> Result<bool> {
        #[cfg(not(unix))]
        anyhow::bail!("regular-file executable inspection is unavailable on this platform");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            Ok(self.metadata.permissions().mode() & 0o111 != 0)
        }
    }

    /// Whether only root can change this file's bytes: root owns it and
    /// neither its group nor others may write it. The platform metadata
    /// interpretation stays here.
    pub fn is_changeable_only_by_root(&self) -> Result<bool> {
        #[cfg(not(unix))]
        anyhow::bail!("regular-file owner inspection is unavailable on this platform");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Ok(self.metadata.uid() == 0 && self.metadata.mode() & 0o022 == 0)
        }
    }

    /// Preserve the incumbent regular file's permission bits when publishing
    /// an authored replacement. The platform representation remains private.
    pub fn permission_mode(&self) -> Result<u32> {
        #[cfg(not(unix))]
        anyhow::bail!("regular-file permission inspection is unavailable on this platform");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if !self.metadata.file_type().is_file() {
                anyhow::bail!("permission source is not a regular file");
            }
            Ok(self.metadata.permissions().mode() & 0o777)
        }
    }

    /// Return the complete Unix permission class, including set-id/sticky
    /// bits, for policy code that must reject rather than preserve those
    /// special modes. Platform metadata interpretation remains in Lillux.
    pub fn full_permission_mode(&self) -> Result<u32> {
        #[cfg(not(unix))]
        anyhow::bail!("regular-file permission inspection is unavailable on this platform");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if !self.metadata.file_type().is_file() {
                anyhow::bail!("permission source is not a regular file");
            }
            Ok(self.metadata.permissions().mode() & 0o7777)
        }
    }

    pub fn matches_directory_entry(&self, entry: &PinnedDirectoryEntryMetadata) -> bool {
        #[cfg(not(unix))]
        {
            let _ = entry;
            false
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            self.metadata.file_type().is_file()
                && entry.entry_type == PinnedEntryType::Regular
                && self.metadata.dev() == entry.containing_device
                && self.metadata.ino() == entry.inode
        }
    }

    /// Compare an incumbent observation after its exact directory entry was
    /// moved into Lillux quarantine. The namespace move necessarily changes
    /// ctime, so the comparison retains inode, size, permissions, and mtime;
    /// callers separately compare the complete bytes before publication.
    pub fn matches_quarantined_incumbent(&self, before: &Self) -> bool {
        #[cfg(not(unix))]
        {
            let _ = before;
            false
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            self.metadata.file_type().is_file()
                && before.metadata.file_type().is_file()
                && self.metadata.dev() == before.metadata.dev()
                && self.metadata.ino() == before.metadata.ino()
                && self.metadata.len() == before.metadata.len()
                && self.metadata.mode() == before.metadata.mode()
                && self.metadata.mtime() == before.metadata.mtime()
                && self.metadata.mtime_nsec() == before.metadata.mtime_nsec()
        }
    }
}

pub fn observe_open_regular_file(file: &File) -> Result<OpenRegularFileObservation> {
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        anyhow::bail!("descriptor is not a regular file");
    }
    Ok(OpenRegularFileObservation { metadata })
}

/// Observe exact Unix file identity and mutation-relevant metadata without
/// exposing a metadata object for higher layers to reinterpret.
pub fn observe_open_file_identity(file: &File) -> Result<OpenFileIdentity> {
    #[cfg(not(unix))]
    {
        let _ = file;
        anyhow::bail!("open-file identity inspection is unavailable on this platform")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let metadata = file.metadata()?;
        Ok(OpenFileIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
            mode: metadata.mode(),
            file_type: metadata.mode() & libc::S_IFMT,
            owner: metadata.uid(),
            link_count: metadata.nlink(),
        })
    }
}

/// The longest pathname [`observe_open_file_path`] accepts for an open file.
/// Linux builds a descriptor's name, unlinked marker included, in a
/// `PATH_MAX` (4096-byte) buffer and fails the read when it does not fit, so
/// current kernels return at most 4095 bytes. The reader still checks the
/// bound itself instead of relying on that kernel detail.
pub const MAX_OPENED_PATH_BYTES: usize = 4096;

/// The kernel's current pathname for an open file. It names where the open
/// file is linked now, which follows renames made after the file was opened;
/// it is information about the file's location, not an identity of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedPath {
    /// The pathname as the kernel reports it, with the kernel's unlinked
    /// marker removed. A descriptor that names no filesystem object (a pipe,
    /// a socket, an anonymous inode) reports a name that is not absolute.
    pub path: PathBuf,
    /// The kernel marks the name as unlinked: the open file is no longer
    /// reachable under `path`. A file whose own name ends with the kernel's
    /// marker is reported the same way.
    pub unlinked: bool,
}

/// Read the kernel's current pathname for `file`, refusing a name longer
/// than [`MAX_OPENED_PATH_BYTES`]. Only Linux reports one.
pub fn observe_open_file_path(file: &File) -> Result<OpenedPath> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        anyhow::bail!("reading an open file's current pathname is unavailable on this platform")
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::ffi::OsStrExt as _;

        const UNLINKED_MARKER: &[u8] = b" (deleted)";
        let link = std::ffi::CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .context("name the open file's descriptor link")?;
        // One byte past the bound tells a name of exactly the bound from a
        // truncated longer one.
        let mut buffer = vec![0_u8; MAX_OPENED_PATH_BYTES + 1];
        // SAFETY: `link` is a NUL-terminated string that outlives the call,
        // and `buffer` is a live, writable allocation of exactly the length
        // passed; readlink writes at most that many bytes and no terminator.
        let read = unsafe {
            libc::readlink(
                link.as_ptr(),
                buffer.as_mut_ptr().cast::<libc::c_char>(),
                buffer.len(),
            )
        };
        let read = usize::try_from(read).map_err(|_| {
            anyhow::Error::new(std::io::Error::last_os_error())
                .context("read the open file's current pathname")
        })?;
        if read > MAX_OPENED_PATH_BYTES {
            anyhow::bail!(
                "the open file's current pathname is longer than {MAX_OPENED_PATH_BYTES} bytes"
            );
        }
        buffer.truncate(read);
        let (name, unlinked) = match buffer.strip_suffix(UNLINKED_MARKER) {
            Some(name) => (name, true),
            None => (buffer.as_slice(), false),
        };
        Ok(OpenedPath {
            path: PathBuf::from(OsStr::from_bytes(name)),
            unlinked,
        })
    }
}

pub fn pinned_regular_file_identity(file: &File) -> Result<PinnedRegularFileIdentity> {
    let identity = observe_open_file_identity(file)?;
    #[cfg(unix)]
    if identity.file_type != libc::S_IFREG {
        anyhow::bail!("descriptor is not a regular file");
    }
    Ok(PinnedRegularFileIdentity {
        filesystem: FilesystemIdentity::of_descriptor(file)?,
        inode: identity.inode,
    })
}

/// The durable identity of a regular file reached through a borrowed
/// descriptor that another owner holds, such as a database keeper. The
/// descriptor is duplicated only for the duration of the call.
#[cfg(unix)]
pub fn pinned_regular_file_identity_of_descriptor(
    descriptor: std::os::fd::BorrowedFd<'_>,
) -> Result<PinnedRegularFileIdentity> {
    let file = File::from(
        descriptor
            .try_clone_to_owned()
            .context("duplicate borrowed regular-file descriptor")?,
    );
    pinned_regular_file_identity(&file)
}

pub fn matches_pinned_regular_file_identity(
    file: &File,
    expected: PinnedRegularFileIdentity,
) -> Result<bool> {
    Ok(pinned_regular_file_identity(file)? == expected)
}

/// Require the exact open descriptor to remain a current-effective-user-owned
/// regular executable without group/other write authority.
pub fn require_effective_user_owned_executable(file: &File) -> Result<OpenFileIdentity> {
    #[cfg(not(unix))]
    {
        let _ = file;
        anyhow::bail!("owned executable inspection is unavailable on this platform")
    }
    #[cfg(unix)]
    {
        let identity = observe_open_file_identity(file)?;
        if identity.file_type != libc::S_IFREG
            || identity.owner != unsafe { libc::geteuid() }
            || !identity.is_executable()
            || identity.is_group_or_other_writable()
        {
            anyhow::bail!(
                "descriptor is not a current-user-owned executable regular file without group/other write bits (uid={}, mode={:#o})",
                identity.owner,
                identity.mode & 0o7777,
            );
        }
        Ok(identity)
    }
}

/// Require the exact open descriptor to remain a current-effective-user-owned
/// regular file without group/other write authority.
pub fn require_effective_user_owned_regular(file: &File) -> Result<OpenFileIdentity> {
    #[cfg(not(unix))]
    {
        let _ = file;
        anyhow::bail!("owned regular-file inspection is unavailable on this platform")
    }
    #[cfg(unix)]
    {
        let identity = observe_open_file_identity(file)?;
        if identity.file_type != libc::S_IFREG
            || identity.owner != unsafe { libc::geteuid() }
            || identity.is_group_or_other_writable()
        {
            anyhow::bail!(
                "descriptor is not a current-user-owned regular file without group/other write bits (uid={}, mode={:#o})",
                identity.owner,
                identity.mode & 0o7777,
            );
        }
        Ok(identity)
    }
}

/// `statfs` magic of FUSE filesystems: their bytes are served by a user-space
/// process, so permission bits say nothing about whether they can change.
#[cfg(target_os = "linux")]
const FUSE_SUPER_MAGIC: u32 = 0x6573_5546;

/// Prove that the current process cannot change the bytes of the exact open
/// regular file. The file is owned by root and carries no group/other write
/// bits, so the effective user can neither write it nor chmod itself into
/// writing it (POSIX ACL entries are bounded by the group bits). The kernel's
/// own effective-identity access check must also deny writing, which covers
/// capabilities such as `CAP_DAC_OVERRIDE`. A root effective user never
/// proves this, and a FUSE-backed file never does either.
///
/// Callers use this to run a verified host inode in place of a sealed copy:
/// the proof is about this process's authority, so a workload launched with
/// the same credentials inherits the same inability to modify the file.
pub fn require_unwritable_by_effective_user(file: &File) -> Result<OpenFileIdentity> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        anyhow::bail!("unwritable regular-file proof is unavailable on this platform")
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;

        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            anyhow::bail!("a root effective user can write every file; no unwritable proof");
        }
        let identity = observe_open_file_identity(file)?;
        if identity.file_type != libc::S_IFREG
            || identity.owner != 0
            || identity.is_group_or_other_writable()
        {
            anyhow::bail!(
                "descriptor is not a root-owned regular file without group/other write bits (uid={}, mode={:#o})",
                identity.owner,
                identity.mode & 0o7777,
            );
        }
        let mut stats = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: the descriptor is open for the call and the kernel fully
        // writes the exclusively borrowed output on success.
        if unsafe { libc::fstatfs(file.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("read filesystem type of open descriptor");
        }
        // SAFETY: fstatfs succeeded. Magic numbers are 32-bit; the field's
        // width and signedness differ by target.
        let filesystem_type = i128::from(unsafe { stats.assume_init() }.f_type) & 0xffff_ffff;
        if filesystem_type == i128::from(FUSE_SUPER_MAGIC) {
            anyhow::bail!("descriptor is on a FUSE filesystem served by a user-space process");
        }
        let path = std::ffi::CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .expect("descriptor path has no interior NUL");
        // SAFETY: the path is a valid C string; AT_EACCESS judges the
        // effective identity, which the kernel checks when it writes.
        if unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), libc::W_OK, libc::AT_EACCESS) }
            == 0
        {
            anyhow::bail!("the kernel grants this process write access to the descriptor");
        }
        let error = std::io::Error::last_os_error();
        if !matches!(
            error.raw_os_error(),
            Some(libc::EACCES | libc::EPERM | libc::EROFS)
        ) {
            return Err(error).context("judge write access to open descriptor");
        }
        if observe_open_file_identity(file)? != identity {
            anyhow::bail!("descriptor changed while its write authority was judged");
        }
        Ok(identity)
    }
}

/// Compare the inode identities of two already-open descriptors.
pub fn same_open_file_identity(left: &File, right: &File) -> Result<bool> {
    let left = observe_open_file_identity(left)?;
    let right = observe_open_file_identity(right)?;
    Ok(left.device == right.device && left.inode == right.inode)
}

/// Pin the inode behind an already-open regular file as a fresh
/// path-only descriptor. The pin grants no read or write access; the
/// original descriptor is left untouched. The pin must name the same inode.
pub fn path_pin_open_regular_file(file: &File) -> Result<File> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        anyhow::bail!("path-only descriptor pins are available only on Linux");
    }
    #[cfg(target_os = "linux")]
    {
        let expected = observe_open_file_identity(file)?;
        ensure!(
            file.metadata()?.is_file(),
            "path pin source is not a regular file"
        );
        let source = std::ffi::CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .context("descriptor pin path")?;
        // SAFETY: a valid NUL-terminated path; the returned descriptor is
        // owned exactly once below.
        let descriptor = unsafe { libc::open(source.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if descriptor < 0 {
            return Err(std::io::Error::last_os_error())
                .context("pin open regular file as path-only");
        }
        // SAFETY: `descriptor` is a newly opened descriptor owned by nobody else.
        let pin = unsafe { File::from_raw_fd(descriptor) };
        let actual = observe_open_file_identity(&pin)?;
        ensure!(
            actual.device == expected.device && actual.inode == expected.inode,
            "path pin names another inode"
        );
        Ok(pin)
    }
}

/// Register a readable duplicate of an already-open regular file as inherited
/// child authority. The duplicate names the same inode as `file`; the
/// original is left untouched, so a lease that owns `file` keeps its own
/// lifetime.
pub fn inherited_readable_duplicate_of_open_regular_file(
    file: &File,
) -> Result<crate::exec::InheritedDescriptorAuthority> {
    #[cfg(not(unix))]
    {
        let _ = file;
        anyhow::bail!("inherited descriptor authority is unavailable on this platform");
    }
    #[cfg(unix)]
    {
        ensure!(
            file.metadata()?.is_file(),
            "inherited duplicate source is not a regular file"
        );
        let lease = crate::exec::try_retain_fork_sensitive_descriptors()?;
        let duplicate = file
            .try_clone()
            .context("duplicate open regular file for inheritance")?;
        crate::exec::InheritedDescriptorAuthority::from_owned_file(duplicate, &lease)
            .map_err(anyhow::Error::msg)
    }
}

/// Register a path-only (`O_PATH`) pin of the inode behind an already-open
/// regular file as inherited authority, for use as a read-only mount source.
/// The pin names the same inode as `file`, grants no read or write access
/// and leaves the original descriptor untouched.
pub fn inherited_path_pin_of_open_regular_file(
    file: &File,
) -> Result<crate::exec::InheritedDescriptorAuthority> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        anyhow::bail!("path-only descriptor pins are available only on Linux");
    }
    #[cfg(target_os = "linux")]
    {
        ensure!(
            file.metadata()?.is_file(),
            "path pin source is not a regular file"
        );
        let expected = observe_open_file_identity(file)?;
        let source = std::ffi::CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .context("descriptor pin path")?;
        // The registration lease precedes the open: a descriptor created
        // before its lease would be inheritable by a concurrent fork.
        let lease = crate::exec::try_retain_fork_sensitive_descriptors()?;
        // SAFETY: a valid NUL-terminated path; the returned descriptor is
        // owned exactly once below.
        let descriptor = unsafe { libc::open(source.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if descriptor < 0 {
            return Err(std::io::Error::last_os_error())
                .context("pin open regular file as path-only");
        }
        // SAFETY: `descriptor` is a newly opened descriptor owned by nobody else.
        let pin = unsafe { File::from_raw_fd(descriptor) };
        let actual = observe_open_file_identity(&pin)?;
        ensure!(
            actual.device == expected.device && actual.inode == expected.inode,
            "path pin names another inode"
        );
        crate::exec::InheritedDescriptorAuthority::from_owned_file(pin, &lease)
            .map_err(anyhow::Error::msg)
    }
}

/// Classify an already-open descriptor admitted as a mount source.
pub fn open_mount_entry_kind(file: &File) -> Result<OpenMountEntryKind> {
    let metadata = file.metadata()?;
    let file_type = metadata.file_type();
    if file_type.is_file() {
        return Ok(OpenMountEntryKind::Regular);
    }
    if file_type.is_dir() {
        return Ok(OpenMountEntryKind::Directory);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        if file_type.is_socket() {
            return Ok(OpenMountEntryKind::UnixSocket);
        }
    }
    anyhow::bail!("open descriptor is not a regular file, directory, or Unix socket")
}

pub fn ensure_open_regular_file_unchanged(
    file: &File,
    before: &OpenRegularFileObservation,
) -> Result<()> {
    let after = file.metadata()?;
    if !same_regular_file_observation(&before.metadata, &after) {
        anyhow::bail!("regular file changed while its content was being observed");
    }
    Ok(())
}

/// Read one already-open regular file through an exact descriptor observation.
/// The caller supplies the admitted byte ceiling; Lillux proves size, identity,
/// timestamps, and permissions stayed fixed for the whole read.
/// Positional reads are mandatory: cloned descriptors share a seek cursor and
/// must not corrupt one another's verification when reused concurrently.
pub fn read_open_regular_file_stable_bounded(
    file: &File,
    before: &OpenRegularFileObservation,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    if before.size() > max_bytes {
        anyhow::bail!("regular file exceeds {max_bytes} bytes");
    }
    ensure_open_regular_file_unchanged(file, before)?;
    let expected = usize::try_from(before.size())
        .map_err(|_| anyhow::anyhow!("regular file size does not fit this platform"))?;
    let mut bytes = vec![0_u8; expected];
    let mut offset = 0;
    while offset < expected {
        let count = read_regular_file_at(file, &mut bytes[offset..], offset as u64)?;
        if count == 0 {
            anyhow::bail!("regular file ended before its observed length");
        }
        offset += count;
    }
    let mut sentinel = [0_u8; 1];
    if read_regular_file_at(file, &mut sentinel, before.size())? != 0 {
        anyhow::bail!("regular file grew while its content was being observed");
    }
    ensure_open_regular_file_unchanged(file, before)?;
    Ok(bytes)
}

fn read_regular_file_at(file: &File, bytes: &mut [u8], offset: u64) -> std::io::Result<usize> {
    loop {
        #[cfg(unix)]
        let result = std::os::unix::fs::FileExt::read_at(file, bytes, offset);
        #[cfg(windows)]
        let result = std::os::windows::fs::FileExt::seek_read(file, bytes, offset);
        #[cfg(not(any(unix, windows)))]
        let result = {
            let _ = (file, &bytes, offset);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "positional regular-file reads are unsupported",
            ))
        };
        match result {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn digest_open_regular_file_exact(file: &File, expected_bytes: u64) -> Result<String> {
    let mut digest = sha2::Sha256::new();
    use sha2::Digest as _;
    // This verifier is used from bounded runtime workers as well as ordinary
    // host threads. Keep the bounded I/O workspace on the heap: a 1 MiB stack
    // array can exhaust a correctly finite runtime stack before a single byte
    // is read, turning valid snapshot verification into a process abort.
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut remaining = expected_bytes;
    while remaining > 0 {
        let requested = usize::try_from(remaining.min(buffer.len() as u64))
            .expect("bounded digest chunk always fits usize");
        let read =
            read_regular_file_at(file, &mut buffer[..requested], expected_bytes - remaining)?;
        if read == 0 {
            anyhow::bail!("regular file ended before admitted size {expected_bytes} was consumed");
        }
        digest.update(&buffer[..read]);
        remaining -= read as u64;
        crate::progress::beat();
    }
    let mut sentinel = [0_u8; 1];
    if read_regular_file_at(file, &mut sentinel, expected_bytes)? != 0 {
        anyhow::bail!("regular file grew beyond admitted size {expected_bytes}");
    }
    Ok(format!("{:x}", digest.finalize()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedEntryType {
    Directory,
    Regular,
    Symlink,
    CharacterDevice,
    BlockDevice,
    Fifo,
    Socket,
    Other,
}

/// Classify the file-type bits of a no-follow inspection.
#[cfg(unix)]
fn entry_type_from_mode(mode: libc::mode_t) -> PinnedEntryType {
    match mode & libc::S_IFMT {
        libc::S_IFDIR => PinnedEntryType::Directory,
        libc::S_IFREG => PinnedEntryType::Regular,
        libc::S_IFLNK => PinnedEntryType::Symlink,
        libc::S_IFCHR => PinnedEntryType::CharacterDevice,
        libc::S_IFBLK => PinnedEntryType::BlockDevice,
        libc::S_IFIFO => PinnedEntryType::Fifo,
        libc::S_IFSOCK => PinnedEntryType::Socket,
        _ => PinnedEntryType::Other,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedDirectoryEntryMetadata {
    pub name: OsString,
    pub entry_type: PinnedEntryType,
    pub mode: u32,
    /// Device-node identity (`st_rdev`). Meaningful only for device entries.
    pub device_id: u64,
    /// `st_dev` identity of this entry. This is an inode identity component,
    /// not a reliable mount-boundary test: overlayfs can report a different
    /// device for an ordinary file and its containing directory.
    pub containing_device: u64,
    /// Inode number, for identity comparisons within one filesystem.
    pub inode: u64,
}

#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

#[cfg(target_os = "linux")]
fn mount_id_of_open_descriptor(file: &File) -> Result<u64> {
    let mut observation: libc::statx = unsafe { std::mem::zeroed() };
    let empty = c"";
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            empty.as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            &mut observation,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("observe exact mount identity");
    }
    ensure!(
        observation.stx_mask & libc::STATX_MNT_ID != 0,
        "kernel did not return an exact mount identity"
    );
    Ok(observation.stx_mnt_id)
}

#[cfg(unix)]
fn open_directory_no_follow(path: &Path) -> Result<Option<File>> {
    use std::path::Component;

    let start = if path.is_absolute() { "/" } else { "." };
    let start = std::ffi::CString::new(start).expect("static path contains no NUL");
    let descriptor = unsafe {
        libc::open(
            start.as_ptr(),
            libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC
                | libc::O_NONBLOCK,
        )
    };
    if descriptor < 0 {
        return Err(std::io::Error::last_os_error()).context("open secure traversal root");
    }
    let mut directory = unsafe { File::from_raw_fd(descriptor) };
    for component in path.components() {
        let component = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(component) => component,
            Component::ParentDir | Component::Prefix(_) => {
                anyhow::bail!(
                    "secure path contains an unsafe component: {}",
                    path.display()
                )
            }
        };
        let component = std::ffi::CString::new(component.as_bytes())?;
        let descriptor = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                component.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK,
            )
        };
        if descriptor < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(error).with_context(|| format!("open secure directory {}", path.display()));
        }
        directory = unsafe { File::from_raw_fd(descriptor) };
    }
    Ok(Some(directory))
}

#[cfg(unix)]
fn open_or_create_directory_no_follow(path: &Path) -> Result<File> {
    use std::path::Component;

    let start = if path.is_absolute() { "/" } else { "." };
    let start = std::ffi::CString::new(start).expect("static path contains no NUL");
    let descriptor = unsafe {
        libc::open(
            start.as_ptr(),
            libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC
                | libc::O_NONBLOCK,
        )
    };
    if descriptor < 0 {
        return Err(std::io::Error::last_os_error()).context("open secure traversal root");
    }
    let mut directory = unsafe { File::from_raw_fd(descriptor) };
    for component in path.components() {
        let component = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(component) => component,
            Component::ParentDir | Component::Prefix(_) => {
                anyhow::bail!(
                    "secure path contains an unsafe component: {}",
                    path.display()
                )
            }
        };
        let component = std::ffi::CString::new(component.as_bytes())?;
        let mut descriptor = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                component.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK,
            )
        };
        if descriptor < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error)
                    .with_context(|| format!("open secure directory {}", path.display()));
            }
            if unsafe { libc::mkdirat(directory.as_raw_fd(), component.as_ptr(), 0o777) } != 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(error)
                        .with_context(|| format!("create secure directory {}", path.display()));
                }
            }
            descriptor = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    component.as_ptr(),
                    libc::O_RDONLY
                        | libc::O_DIRECTORY
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC
                        | libc::O_NONBLOCK,
                )
            };
            if descriptor < 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("open newly-created secure directory {}", path.display())
                });
            }
            directory
                .sync_all()
                .with_context(|| format!("sync secure directory parent {}", path.display()))?;
        }
        directory = unsafe { File::from_raw_fd(descriptor) };
    }
    Ok(directory)
}

#[cfg(unix)]
fn open_regular_at(
    parent: &File,
    name: &std::ffi::CStr,
    display_path: &Path,
) -> Result<Option<File>> {
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if descriptor < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error)
            .with_context(|| format!("open secure regular file {}", display_path.display()));
    }
    let file = unsafe { File::from_raw_fd(descriptor) };
    if !file.metadata()?.file_type().is_file() {
        anyhow::bail!(
            "secure input is not a regular file: {}",
            display_path.display()
        );
    }
    Ok(Some(file))
}

#[cfg(unix)]
fn open_child_directory(
    parent: &File,
    name: &std::ffi::CStr,
    display_path: &Path,
) -> Result<Option<File>> {
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC
                | libc::O_NONBLOCK,
        )
    };
    if descriptor < 0 {
        let error = std::io::Error::last_os_error();
        if matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        ) {
            return Ok(None);
        }
        return Err(error)
            .with_context(|| format!("open secure child directory {}", display_path.display()));
    }
    Ok(Some(unsafe { File::from_raw_fd(descriptor) }))
}

#[cfg(target_os = "linux")]
fn directory_names_bounded(
    directory: &File,
    max_entries: Option<usize>,
) -> Result<Vec<std::ffi::OsString>> {
    directory_names_bounded_with_deadline(directory, max_entries, None)
}

#[cfg(target_os = "linux")]
fn directory_names_bounded_with_deadline(
    directory: &File,
    max_entries: Option<usize>,
    deadline: Option<crate::time::MonotonicDeadline>,
) -> Result<Vec<std::ffi::OsString>> {
    check_original_traversal_deadline(deadline)?;
    let (mut names, _reached_end) = read_directory_names(directory, max_entries, false, || {
        check_original_traversal_deadline(deadline)
    })?;
    check_original_traversal_deadline(deadline)?;
    names.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    check_original_traversal_deadline(deadline)?;
    Ok(names)
}

/// Read child names, excluding `.` and `..`, from an independent stream over
/// the retained directory inode, in stream order.
///
/// `checkpoint` runs before every stream read and its error ends the read.
/// With `limit`, reading stops once that many names are held. When
/// `look_past_limit` is false it stops without another read and the returned
/// flag is false. When true it reads on until it meets either one more name
/// (flag false; that name is discarded) or the end of the stream (flag true),
/// so a directory holding exactly `limit` names is known to be complete.
/// Without `limit` the flag is always true.
#[cfg(target_os = "linux")]
fn read_directory_names(
    directory: &File,
    limit: Option<usize>,
    look_past_limit: bool,
    mut checkpoint: impl FnMut() -> Result<()>,
) -> Result<(Vec<std::ffi::OsString>, bool)> {
    use std::os::unix::ffi::OsStringExt as _;

    struct DirectoryStream(*mut libc::DIR);
    impl Drop for DirectoryStream {
        fn drop(&mut self) {
            // SAFETY: fdopendir returned this sole owned DIR pointer.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }

    // Reopen `.` relative to the retained inode to obtain an independent
    // directory cursor. `dup` would share the original open-file offset, while
    // `/proc/self/fd/N` is unavailable when this trusted process deliberately
    // mounts a procfs for a child PID namespace in which it is not visible.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC
                | libc::O_NONBLOCK,
        )
    };
    if descriptor < 0 {
        return Err(std::io::Error::last_os_error())
            .context("reopen exact pinned directory for enumeration");
    }
    // SAFETY: fdopendir consumes the newly owned descriptor on success.
    let stream = unsafe { libc::fdopendir(descriptor) };
    if stream.is_null() {
        let error = std::io::Error::last_os_error();
        unsafe {
            libc::close(descriptor);
        }
        return Err(error).context("open exact pinned directory stream");
    }
    let stream = DirectoryStream(stream);
    let mut names = Vec::new();
    loop {
        checkpoint()?;
        let at_limit = limit.is_some_and(|maximum| names.len() >= maximum);
        if at_limit && !look_past_limit {
            return Ok((names, false));
        }
        // POSIX distinguishes end-of-directory from failure only through
        // errno when readdir returns null.
        unsafe {
            *libc::__errno_location() = 0;
        }
        // SAFETY: the retained DIR pointer has one owner and this operation is
        // serialized in the current call.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error().unwrap_or(0) != 0 {
                return Err(error).context("enumerate exact pinned directory");
            }
            return Ok((names, true));
        }
        // SAFETY: readdir returned a live dirent whose d_name is NUL-terminated.
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        if at_limit {
            return Ok((names, false));
        }
        names.push(std::ffi::OsString::from_vec(name.to_vec()));
    }
}

#[cfg(target_os = "linux")]
fn directory_names_with_limit(
    directory: &File,
    max_entries: usize,
) -> Result<Vec<std::ffi::OsString>> {
    let read_limit = max_entries.saturating_add(1);
    let names = directory_names_bounded(directory, Some(read_limit))?;
    if names.len() > max_entries {
        return Err(
            crate::traversal_limit::DirectoryLimitExceeded::entry_count(max_entries).into(),
        );
    }
    Ok(names)
}

fn check_original_traversal_deadline(
    deadline: Option<crate::time::MonotonicDeadline>,
) -> Result<()> {
    if deadline.is_some_and(|expiry| expiry.has_elapsed()) {
        anyhow::bail!(
            "original secure directory traversal deadline expired; disposal may be partial"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn directory_names_with_limit_until(
    directory: &File,
    max_entries: usize,
    deadline: crate::time::MonotonicDeadline,
) -> Result<Vec<std::ffi::OsString>> {
    let names = directory_names_bounded_with_deadline(
        directory,
        Some(max_entries.saturating_add(1)),
        Some(deadline),
    )?;
    if names.len() > max_entries {
        return Err(
            crate::traversal_limit::DirectoryLimitExceeded::entry_count(max_entries).into(),
        );
    }
    Ok(names)
}

#[cfg(target_os = "linux")]
fn directory_names(directory: &File) -> Result<Vec<std::ffi::OsString>> {
    directory_names_bounded(directory, None)
}

mod exclusive_file;
pub use exclusive_file::ExclusiveFileCreationFailure;
mod fixed_record;

/// A directory reached component-by-component with `O_NOFOLLOW`. Namespace
/// reads and mutations stay relative to this exact open directory inode.
#[derive(Debug)]
pub struct PinnedDirectory {
    path: PathBuf,
    directory: File,
    path_binding_required: bool,
}

/// A mkdir succeeded but opening or acknowledging the new child failed.
/// This owns the original parent and, when acquired, the child opened after mkdir.
/// Attribution to the mkdir-created inode requires caller-enforced namespace
/// exclusion: mkdir itself returns no child descriptor.
/// Names and observations alone never authorize adoption, retry or removal.
/// Drop closes descriptors without removing the uncertain namespace deposit.
pub struct ChildDirectoryCreationFailure {
    error: anyhow::Error,
    parent: PinnedDirectory,
    name: OsString,
    child: Option<PinnedDirectory>,
}
impl ChildDirectoryCreationFailure {
    pub fn original_parent(&self) -> &PinnedDirectory {
        &self.parent
    }
    pub fn child_name(&self) -> &OsStr {
        &self.name
    }
    pub fn opened_child(&self) -> Option<&PinnedDirectory> {
        self.child.as_ref()
    }
}
impl std::fmt::Debug for ChildDirectoryCreationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChildDirectoryCreationFailure")
            .field("error", &self.error)
            .field("name", &self.name)
            .field("has_opened_child", &self.child.is_some())
            .finish_non_exhaustive()
    }
}
impl std::fmt::Display for ChildDirectoryCreationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "created child acknowledgement failed; original custody retained: {}",
            self.error
        )
    }
}
impl std::error::Error for ChildDirectoryCreationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}

/// Last entered phase, not a permission to retry or proof of settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicRegularCreationPhase {
    TemporaryCreated,
    PublicationAttempted,
    NamespacePublished,
    CollisionCleanup,
}

/// Original descriptor custody when create-only file publication fails after
/// temporary inode acquisition. No name lookup replaces the original file.
/// Drop closes descriptors; uncertain names are left for explicit recovery.
pub struct AtomicRegularCreationFailure {
    error: anyhow::Error,
    parent: PinnedDirectory,
    target_name: OsString,
    temporary_name: OsString,
    file: File,
    phase: AtomicRegularCreationPhase,
}
impl AtomicRegularCreationFailure {
    pub fn original_parent(&self) -> &PinnedDirectory {
        &self.parent
    }
    pub fn original_file(&self) -> &File {
        &self.file
    }
    pub fn target_name(&self) -> &OsStr {
        &self.target_name
    }
    pub fn temporary_name(&self) -> &OsStr {
        &self.temporary_name
    }
    pub fn phase(&self) -> AtomicRegularCreationPhase {
        self.phase
    }
}
impl std::fmt::Debug for AtomicRegularCreationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtomicRegularCreationFailure")
            .field("error", &self.error)
            .field("target_name", &self.target_name)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}
impl std::fmt::Display for AtomicRegularCreationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "atomic create {:?} failed; original file custody retained: {}",
            self.phase, self.error
        )
    }
}
impl std::error::Error for AtomicRegularCreationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}

/// An empty regular mount target reserved in an explicitly owned directory.
/// The mounted source is separate: no source bytes are copied into this inode.
/// Callers retain this reservation until all processes using the mount retire.
/// Explicit `close` reports cleanup failure and retains ownership for retry;
/// Drop releases handles but deliberately leaves the namespace reservation:
/// destruction is not proof that processes using the mount have retired.
#[derive(Debug)]
pub struct EmptyMountTargetReservation {
    parent: PinnedDirectory,
    target: Option<PinnedRegularFile>,
}

impl EmptyMountTargetReservation {
    pub fn close(&mut self) -> Result<()> {
        if let Some(target) = &self.target {
            self.parent.remove_pinned_regular_if_same(target)?;
            self.target = None;
        }
        Ok(())
    }
}

/// Owner-private filesystem spelling for one inherited descriptor. Only the
/// symlink coordinate persists; the protected bytes remain in the descriptor
/// and disappear when its final owner closes.
#[derive(Debug)]
pub struct EphemeralDescriptorFileLink {
    parent: PinnedDirectory,
    name: OsString,
    target: Vec<u8>,
    source: crate::InheritedDescriptorAuthority,
    active: bool,
}

impl EphemeralDescriptorFileLink {
    pub fn source(&self) -> crate::InheritedDescriptorAuthority {
        self.source.clone()
    }

    pub fn close(mut self) -> Result<()> {
        self.remove_exact()?;
        self.active = false;
        Ok(())
    }

    fn remove_exact(&self) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            anyhow::bail!("ephemeral descriptor file links require Linux");
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt as _;
            if self.parent.read_symlink_target(&self.name, 64)?.as_deref()
                != Some(self.target.as_slice())
            {
                anyhow::bail!("ephemeral descriptor link changed before removal");
            }
            let name = std::ffi::CString::new(self.name.as_bytes())?;
            if unsafe { libc::unlinkat(self.parent.directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("remove exact ephemeral descriptor link");
            }
            self.parent.directory.sync_all()?;
            Ok(())
        }
    }
}

impl Drop for EphemeralDescriptorFileLink {
    fn drop(&mut self) {
        if self.active {
            let _ = self.remove_exact();
        }
    }
}

/// One direct child opened without following links. Mixed-tree walkers use
/// this instead of probing a directory-only API and treating a regular file
/// as a structural error.
#[derive(Debug)]
pub enum PinnedDirectoryEntry {
    Directory(PinnedDirectory),
    Regular(File),
}

/// Exact authority for one regular child opened from a [`PinnedDirectory`].
///
/// The descriptor, its direct-child coordinate, and its diagnostic pathname
/// form one inseparable authority object. The pathname is never sufficient
/// authority to reopen or mutate the entry, and the child name must not be
/// paired with an independently obtained descriptor. Callers therefore use
/// the typed read, observation, conversion, and directory-mutation methods
/// below instead of extracting and recombining the underlying fields.
#[derive(Debug)]
pub struct PinnedRegularFile {
    path: PathBuf,
    name: OsString,
    file: File,
}

/// Positional, bounded stream from one pinned regular inode. The expected
/// digest is supplied by the caller's authority, not learned from this file.
/// No pathname is reopened and no shared descriptor cursor is changed.
pub struct StablePinnedRegularReader {
    file: File,
    observation: OpenRegularFileObservation,
    length: u64,
    offset: u64,
    expected_sha256: String,
    digest: sha2::Sha256,
}

/// Positional stream borrowing an already registered inherited descriptor.
/// It creates no second descriptor that could escape the fork-child close
/// registry while a protected child is held before exec.
pub struct StableInheritedRegularReader<'a> {
    file: &'a File,
    observation: OpenRegularFileObservation,
    length: u64,
    offset: u64,
    expected_sha256: String,
    digest: sha2::Sha256,
}

fn validate_stable_stream_start(
    file: &File,
    expected_bytes: u64,
    expected_sha256: &str,
    maximum_bytes: u64,
) -> Result<OpenRegularFileObservation> {
    anyhow::ensure!(
        expected_bytes <= maximum_bytes,
        "pinned regular stream exceeds admitted byte bound"
    );
    anyhow::ensure!(
        expected_sha256.len() == 64
            && expected_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "pinned regular stream digest is invalid"
    );
    let observation = observe_open_regular_file(file)?;
    anyhow::ensure!(
        observation.size() == expected_bytes,
        "pinned regular stream length changed"
    );
    Ok(observation)
}

fn finish_stable_stream(
    file: &File,
    observation: &OpenRegularFileObservation,
    length: u64,
    offset: u64,
    expected_sha256: &str,
    digest: sha2::Sha256,
) -> Result<()> {
    anyhow::ensure!(
        offset == length,
        "pinned regular stream was not fully consumed"
    );
    ensure_open_regular_file_unchanged(file, observation)?;
    let mut sentinel = [0_u8; 1];
    anyhow::ensure!(
        read_regular_file_at(file, &mut sentinel, length)? == 0,
        "pinned regular stream grew during read"
    );
    use sha2::Digest as _;
    anyhow::ensure!(
        format!("{:x}", digest.finalize()) == expected_sha256,
        "pinned regular stream digest changed"
    );
    Ok(())
}

fn read_stable_stream_chunk(
    file: &File,
    observation: &OpenRegularFileObservation,
    length: u64,
    offset: &mut u64,
    digest: &mut sha2::Sha256,
    buffer: &mut [u8],
) -> std::io::Result<usize> {
    if buffer.is_empty() {
        return Ok(0);
    }
    ensure_open_regular_file_unchanged(file, observation).map_err(std::io::Error::other)?;
    if *offset == length {
        let mut sentinel = [0_u8; 1];
        if read_regular_file_at(file, &mut sentinel, length)? != 0 {
            return Err(std::io::Error::other(
                "pinned regular stream grew during read",
            ));
        }
        return Ok(0);
    }
    let request = usize::try_from((length - *offset).min(buffer.len() as u64))
        .expect("bounded buffer length fits usize");
    let count = read_regular_file_at(file, &mut buffer[..request], *offset)?;
    if count == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "pinned regular stream ended before admitted size",
        ));
    }
    ensure_open_regular_file_unchanged(file, observation).map_err(std::io::Error::other)?;
    use sha2::Digest as _;
    digest.update(&buffer[..count]);
    *offset += count as u64;
    Ok(count)
}

impl<'a> StableInheritedRegularReader<'a> {
    pub(crate) fn from_registered_file_exact(
        file: &'a File,
        expected_bytes: u64,
        expected_sha256: &str,
        maximum_bytes: u64,
    ) -> Result<Self> {
        let observation =
            validate_stable_stream_start(file, expected_bytes, expected_sha256, maximum_bytes)?;
        Ok(Self {
            file,
            observation,
            length: expected_bytes,
            offset: 0,
            expected_sha256: expected_sha256.to_owned(),
            digest: sha2::Sha256::default(),
        })
    }

    pub fn finish(self) -> Result<()> {
        finish_stable_stream(
            self.file,
            &self.observation,
            self.length,
            self.offset,
            &self.expected_sha256,
            self.digest,
        )
    }
}

impl Read for StableInheritedRegularReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        read_stable_stream_chunk(
            self.file,
            &self.observation,
            self.length,
            &mut self.offset,
            &mut self.digest,
            buffer,
        )
    }
}

impl StablePinnedRegularReader {
    pub(crate) fn from_open_file_exact(
        file: File,
        expected_bytes: u64,
        expected_sha256: &str,
        maximum_bytes: u64,
    ) -> Result<Self> {
        let observation =
            validate_stable_stream_start(&file, expected_bytes, expected_sha256, maximum_bytes)?;
        Ok(Self {
            file,
            observation,
            length: expected_bytes,
            offset: 0,
            expected_sha256: expected_sha256.to_owned(),
            digest: sha2::Sha256::default(),
        })
    }

    pub fn finish(self) -> Result<()> {
        finish_stable_stream(
            &self.file,
            &self.observation,
            self.length,
            self.offset,
            &self.expected_sha256,
            self.digest,
        )
    }
}

impl Read for StablePinnedRegularReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        read_stable_stream_chunk(
            &self.file,
            &self.observation,
            self.length,
            &mut self.offset,
            &mut self.digest,
            buffer,
        )
    }
}

/// One bounded stable read and its immutable descriptor projection. The source
/// may subsequently change; neither the retained bytes nor the sealed copy do.
/// Deliberately not Debug: captured host inputs may contain private data.
pub struct CapturedRegularFile {
    bytes: Vec<u8>,
    digest: String,
    authority: crate::InheritedDescriptorAuthority,
}

impl CapturedRegularFile {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn authority(&self) -> &crate::InheritedDescriptorAuthority {
        &self.authority
    }
}

/// Verify an absolute spelling inside an already-confined mount namespace.
/// Read-only mounts prevent entry replacement; the caller's confinement must
/// additionally prevent subsequent mount changes. This does not establish
/// immutability of bytes through aliases outside that namespace.
fn verified_read_only_namespace_path(path: &Path, held: &File) -> Result<PathBuf> {
    verified_namespace_path(path, held, NamespaceLeafAccess::ReadOnly)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NamespaceLeafAccess {
    ReadOnly,
    WritableDirectory,
}

fn verified_namespace_path(
    path: &Path,
    held: &File,
    leaf_access: NamespaceLeafAccess,
) -> Result<PathBuf> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, held, leaf_access);
        anyhow::bail!("verified namespace paths are unavailable on this platform");
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt as _;
        use std::path::Component;

        if !path.is_absolute() || path.as_os_str().as_bytes().len() >= libc::PATH_MAX as usize {
            anyhow::bail!("namespace path must be bounded, absolute and normalized");
        }
        let normalized = path.components().collect::<PathBuf>();
        if normalized.as_os_str().as_bytes() != path.as_os_str().as_bytes()
            || path
                .components()
                .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
        {
            anyhow::bail!("namespace path must be bounded, absolute and normalized");
        }
        let held_metadata = held.metadata()?;
        if leaf_access == NamespaceLeafAccess::WritableDirectory
            && (!held_metadata.is_dir() || path == Path::new("/"))
        {
            anyhow::bail!("writable namespace leaf must be a non-root pinned directory");
        }
        let mut directory = PinnedDirectory::open(Path::new("/"))?
            .ok_or_else(|| anyhow::anyhow!("namespace root disappeared"))?;
        require_namespace_mount_access(&directory.directory, NamespaceLeafAccess::ReadOnly)?;
        let mut components = path.components().skip(1).peekable();
        while let Some(Component::Normal(name)) = components.next() {
            if components.peek().is_none() && held_metadata.is_file() {
                let current = directory
                    .open_pinned_regular(name, false)?
                    .ok_or_else(|| anyhow::anyhow!("namespace file disappeared"))?;
                require_namespace_mount_access(&current.file, NamespaceLeafAccess::ReadOnly)?;
                require_same_namespace_object(held, &current.file)?;
                return Ok(path.to_path_buf());
            }
            directory = directory
                .open_child_directory(name)?
                .ok_or_else(|| anyhow::anyhow!("namespace directory disappeared"))?;
            require_namespace_mount_access(
                &directory.directory,
                if components.peek().is_none() {
                    leaf_access
                } else {
                    NamespaceLeafAccess::ReadOnly
                },
            )?;
        }
        require_same_namespace_object(held, &directory.directory)?;
        Ok(path.to_path_buf())
    }
}

#[cfg(target_os = "linux")]
fn require_namespace_mount_access(file: &File, access: NamespaceLeafAccess) -> Result<()> {
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    if unsafe { libc::fstatvfs(file.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("inspect namespace mount flags");
    }
    let read_only = unsafe { stats.assume_init() }.f_flag & libc::ST_RDONLY != 0;
    match access {
        NamespaceLeafAccess::ReadOnly if !read_only => {
            anyhow::bail!("namespace path traverses a writable mount");
        }
        NamespaceLeafAccess::WritableDirectory if read_only => {
            anyhow::bail!("namespace directory leaf is not mounted writable");
        }
        _ => {}
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn require_same_namespace_object(held: &File, current: &File) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let held = held.metadata()?;
    let current = current.metadata()?;
    if held.dev() != current.dev()
        || held.ino() != current.ino()
        || held.mode() & libc::S_IFMT != current.mode() & libc::S_IFMT
        || !(held.is_file() || held.is_dir())
    {
        anyhow::bail!("namespace path does not select the exact pinned object");
    }
    Ok(())
}

/// One process-scoped generation in a strict flat regular-file namespace.
///
/// Creation, stale-generation collection, advisory lock ownership, host-clock
/// naming, process coordinates, and exact descriptor-relative teardown stay
/// inside Lillux. Higher layers retain only the generation directory and put
/// their own semantic contents inside it.
#[derive(Debug)]
pub struct ProcessScopedFlatDirectoryGeneration {
    generations: PinnedDirectory,
    generation_name: OsString,
    directory: PinnedDirectory,
    _lifetime_lock: PinnedRegularFile,
}

/// Opaque wall-clock ordering coordinate for one descriptor-observed
/// filesystem modification time.
///
/// Callers may compare these values to choose an operational eviction order,
/// but cannot reinterpret the host clock as durable authority. Reading and
/// converting the platform timestamp remains inside Lillux.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FilesystemModificationTime(SystemTime);

impl ProcessScopedFlatDirectoryGeneration {
    /// Create a new generation below a descriptor-rooted relative namespace.
    /// Every component is owner-private and no symlink is followed.
    pub fn create_relative(root: &PinnedDirectory, components: &[&str]) -> Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = (root, components);
            anyhow::bail!("process-scoped directory generations require Unix file locking");
        }
        #[cfg(unix)]
        {
            use std::sync::atomic::{AtomicU64, Ordering};

            const MAX_NAMESPACE_COMPONENTS: usize = 32;
            const MAX_GENERATIONS: usize = 4_096;
            if components.is_empty() || components.len() > MAX_NAMESPACE_COMPONENTS {
                anyhow::bail!(
                    "process-scoped generation namespace must contain 1..={MAX_NAMESPACE_COMPONENTS} components"
                );
            }
            static NEXT_GENERATION: AtomicU64 = AtomicU64::new(0);
            let mut generations = root.try_clone()?;
            for component in components {
                generations = generations.open_or_create_child(OsStr::new(*component), 0o700)?;
            }
            generations.set_mode(0o700)?;

            // This file serializes generation publication with stale cleanup
            // across processes. The pinned file, not its pathname, retains the
            // advisory lock for this scope.
            let cleanup_lock = generations.open_pinned_regular_create(
                OsStr::new(".cleanup.lock"),
                true,
                false,
                0o600,
            )?;
            cleanup_lock.set_mode(0o600)?;
            cleanup_lock.lock_exclusive()?;

            let created_at = crate::time::timestamp_millis();
            let mut created = None;
            for _ in 0..1_024 {
                let sequence = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
                let name =
                    OsString::from(format!("{}-{created_at}-{sequence}", std::process::id()));
                match generations.create_child(&name, 0o700) {
                    Ok(directory) => {
                        created = Some((name, directory));
                        break;
                    }
                    Err(error)
                        if error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                            error.kind() == std::io::ErrorKind::AlreadyExists
                        }) => {}
                    Err(error) => return Err(error),
                }
            }
            let (generation_name, directory) = created.ok_or_else(|| {
                anyhow::anyhow!("could not reserve a unique directory generation")
            })?;
            let setup = (|| -> Result<PinnedRegularFile> {
                directory.set_mode(0o700)?;
                let lifetime_lock = directory.open_pinned_regular_create(
                    OsStr::new(".lifetime.lock"),
                    true,
                    true,
                    0o600,
                )?;
                lifetime_lock.set_mode(0o600)?;
                if !lifetime_lock.try_lock_exclusive()? {
                    anyhow::bail!("new directory-generation lifetime lock was already held");
                }

                let names = generations.entry_names_bounded(MAX_GENERATIONS + 1)?;
                if names.len() > MAX_GENERATIONS {
                    anyhow::bail!("flat generation namespace exceeds {MAX_GENERATIONS} entries");
                }
                for name in names {
                    if name == generation_name || name.as_os_str() == OsStr::new(".cleanup.lock") {
                        continue;
                    }
                    let Some(stale) = generations.open_child_directory(&name)? else {
                        anyhow::bail!(
                            "flat generation namespace contains unsupported entry {}",
                            generations.path().join(&name).display()
                        );
                    };
                    let _stale_lifetime_lock =
                        match stale.open_pinned_regular(OsStr::new(".lifetime.lock"), true)? {
                            Some(lock) if lock.try_lock_exclusive()? => Some(lock),
                            Some(_) => continue,
                            None => None,
                        };
                    remove_flat_directory_generation(&generations, &name, &stale)?;
                }
                Ok(lifetime_lock)
            })();
            let lifetime_lock = match setup {
                Ok(lock) => lock,
                Err(error) => {
                    return match remove_flat_directory_generation(
                        &generations,
                        &generation_name,
                        &directory,
                    ) {
                        Ok(()) => Err(error),
                        Err(cleanup) => Err(error.context(format!(
                            "new directory-generation cleanup also failed: {cleanup:#}"
                        ))),
                    };
                }
            };

            Ok(Self {
                generations,
                generation_name,
                directory,
                _lifetime_lock: lifetime_lock,
            })
        }
    }

    /// Exact newly-created generation directory retained for this process.
    pub fn directory(&self) -> &PinnedDirectory {
        &self.directory
    }
}

impl Drop for ProcessScopedFlatDirectoryGeneration {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Ok(Some(cleanup_lock)) = self
            .generations
            .open_pinned_regular(OsStr::new(".cleanup.lock"), true)
            && cleanup_lock.lock_exclusive().is_ok()
        {
            let _ = remove_flat_directory_generation(
                &self.generations,
                &self.generation_name,
                &self.directory,
            );
        }
    }
}

fn remove_flat_directory_generation(
    generations: &PinnedDirectory,
    name: &OsStr,
    directory: &PinnedDirectory,
) -> Result<()> {
    for entry in directory.regular_files()? {
        directory.remove_pinned_regular_if_same(&entry)?;
    }
    if !generations
        .remove_empty_child_if_same(name, directory)
        .map(|receipt| receipt.is_some())?
    {
        anyhow::bail!(
            "directory generation is not a flat regular-file namespace: {}",
            directory.path().display()
        );
    }
    Ok(())
}

impl PinnedRegularFile {
    /// Hand this exact inode's descriptor to a fork-closed lock, registered
    /// while the caller still holds the lease it took before opening. A lock
    /// held on it then never needs the fork window closed.
    #[cfg(unix)]
    pub fn into_fork_closed_lock(
        self,
        lease: &crate::exec::ForkSensitiveDescriptorLease,
    ) -> crate::locks::ForkClosedLockFile {
        crate::locks::ForkClosedLockFile::register(self.file, lease)
    }

    /// Open one exact bounded byte stream whose digest must match an
    /// independently admitted upload identity. The stream must be consumed
    /// and finished before its bytes can be treated as staged input.
    pub fn stable_reader_exact(
        &self,
        expected_bytes: u64,
        expected_sha256: &str,
        maximum_bytes: u64,
    ) -> Result<StablePinnedRegularReader> {
        StablePinnedRegularReader::from_open_file_exact(
            self.try_clone_descriptor()?,
            expected_bytes,
            expected_sha256,
            maximum_bytes,
        )
    }

    /// Require administrator-selected ownership of this exact file. Callers
    /// must separately protect its containing namespace; mode bits on a file
    /// alone cannot prevent replacement through a writable parent.
    pub fn require_owner(&self, owner: u32) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let metadata = self.file.metadata()?;
            if metadata.uid() != owner || metadata.mode() & 0o022 != 0 || metadata.nlink() != 1 {
                anyhow::bail!(
                    "pinned file has unsafe ownership, permissions or links: {}",
                    self.path.display()
                );
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = owner;
            anyhow::bail!("owned host files are unavailable on this platform")
        }
    }

    /// Fixed admission check of the exact pinned file owner, permissions and
    /// single-link custody. It never reopens or closes a regular data descriptor.
    pub fn require_owner_fixed(&self, owner: u32) -> std::result::Result<(), &'static str> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = owner;
            Err("fixed pinned file ownership requires Linux")
        }
        #[cfg(target_os = "linux")]
        {
            let mut metadata: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(self.file.as_raw_fd(), &mut metadata) } != 0 {
                return Err("pinned file ownership observation refused");
            }
            if metadata.st_uid != owner || metadata.st_mode & 0o022 != 0 || metadata.st_nlink != 1 {
                return Err("pinned file has unsafe ownership, permissions or links");
            }
            Ok(())
        }
    }

    /// Return the pathname recorded when this authority was opened.
    ///
    /// This is diagnostic context only. It does not prove that the namespace
    /// still selects this inode and must never be used to reopen the file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the direct-child coordinate retained with this authority.
    ///
    /// The name is useful for diagnostics and policy matching. Namespace
    /// mutations should accept the complete [`PinnedRegularFile`] so this
    /// coordinate cannot accidentally be paired with another descriptor.
    pub fn name(&self) -> &OsStr {
        &self.name
    }

    /// Read this exact already-open regular file under a hard byte ceiling.
    pub fn read_bounded(&self, max_bytes: u64) -> Result<Vec<u8>> {
        read_open_regular_file_bounded(self.file.try_clone()?, max_bytes)
            .with_context(|| format!("read pinned regular file {}", self.path.display()))
    }

    /// Read at most `max_bytes` from the start of this exact regular file,
    /// whatever its length: a bounded preview, not whole-file evidence.
    /// Memory grows only with the bytes actually read, and positional reads
    /// leave the shared descriptor cursor untouched.
    pub fn read_prefix(&self, max_bytes: usize) -> Result<Vec<u8>> {
        const CHUNK: usize = 64 * 1024;
        let mut bytes = Vec::new();
        while bytes.len() < max_bytes {
            let filled = bytes.len();
            let want = (max_bytes - filled).min(CHUNK);
            bytes.resize(filled + want, 0);
            let count = read_regular_file_at(&self.file, &mut bytes[filled..], filled as u64)
                .with_context(|| {
                    format!("read pinned regular file prefix {}", self.path.display())
                })?;
            bytes.truncate(filled + count);
            if count == 0 {
                break;
            }
        }
        Ok(bytes)
    }

    /// Observe the exact descriptor for a later stable conditional read.
    pub fn observation(&self) -> Result<OpenRegularFileObservation> {
        observe_open_regular_file(&self.file)
    }

    /// Return the age of this exact file inode's modification time. This is a
    /// diagnostic clock observation, never file identity or stale authority.
    pub fn modification_age(&self) -> Result<Option<crate::time::Duration>> {
        let metadata = self
            .file
            .metadata()
            .with_context(|| format!("inspect pinned regular file {}", self.path.display()))?;
        Ok(metadata
            .modified()
            .ok()
            .and_then(|modified| SystemTime::now().duration_since(modified).ok()))
    }

    /// Read this exact descriptor and prove it still matches a prior
    /// observation. The cloned raw descriptor remains internal to Lillux.
    pub fn read_stable_bounded(
        &self,
        observation: &OpenRegularFileObservation,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        let file = self.file.try_clone()?;
        read_open_regular_file_stable_bounded(&file, observation, max_bytes)
    }

    /// Read at most `max_bytes` from the start of this exact observed file.
    /// Unlike a complete bounded read, larger files are deliberately accepted.
    /// The caller must label the result as a prefix when observation.size()
    /// exceeds the ceiling. This observes mutable content, not an immutable
    /// snapshot or a digest proof. Positional reads do not move shared cursors.
    pub fn read_stable_prefix(
        &self,
        observation: &OpenRegularFileObservation,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        ensure_open_regular_file_unchanged(&self.file, observation)?;
        let length = usize::try_from(observation.size().min(max_bytes))
            .map_err(|_| anyhow::anyhow!("regular file prefix does not fit this platform"))?;
        let mut bytes = vec![0_u8; length];
        let mut offset = 0;
        while offset < length {
            let count = read_regular_file_at(&self.file, &mut bytes[offset..], offset as u64)?;
            if count == 0 {
                anyhow::bail!("regular file ended before its observed prefix length");
            }
            offset += count;
        }
        ensure_open_regular_file_unchanged(&self.file, observation)?;
        Ok(bytes)
    }

    /// Capture exactly this prior descriptor observation, refusing an
    /// unbounded or changed source. Path selection and policy remain with the
    /// caller; sealing does not attest that the original host file is immutable.
    pub fn capture_sealed_bounded(
        &self,
        observation: &OpenRegularFileObservation,
        max_bytes: u64,
    ) -> Result<CapturedRegularFile> {
        anyhow::ensure!(
            max_bytes > 0,
            "regular file capture requires a positive bound"
        );
        let bytes = self.read_stable_bounded(observation, max_bytes)?;
        let digest = crate::sha256_hex(&bytes);
        let authority =
            crate::sealed_memfd(c"lillux-captured-file", &bytes).map_err(anyhow::Error::msg)?;
        Ok(CapturedRegularFile {
            bytes,
            digest,
            authority,
        })
    }

    /// Digest this exact descriptor at the size committed by `observation`
    /// and prove that its identity and metadata remained stable throughout.
    /// The descriptor clone used by the digest implementation does not escape
    /// this typed authority boundary.
    pub fn digest_stable_exact(&self, observation: &OpenRegularFileObservation) -> Result<String> {
        let file = self.file.try_clone()?;
        let (digest, after) = digest_open_regular_file_stable_exact(&file, observation.size())?;
        if !same_regular_file_observation(&observation.metadata, &after) {
            anyhow::bail!(
                "pinned regular file changed while it was being digested: {}",
                self.path.display()
            );
        }
        Ok(digest)
    }

    /// Return the ordinary permission bits of this exact pinned inode.
    pub fn permission_mode(&self) -> Result<u32> {
        observe_open_regular_file(&self.file)?.permission_mode()
    }

    /// Apply an exact portable mode to this pinned regular inode.
    pub fn set_mode(&self, mode: u32) -> Result<()> {
        set_open_regular_file_mode(&self.file, mode)
            .with_context(|| format!("protect pinned regular file {}", self.path.display()))
    }

    /// Return the byte length observed from this exact descriptor.
    pub fn size(&self) -> Result<u64> {
        let metadata = self
            .file
            .metadata()
            .with_context(|| format!("inspect pinned regular file {}", self.path.display()))?;
        if !metadata.file_type().is_file() {
            anyhow::bail!("pinned descriptor is not a regular file");
        }
        Ok(metadata.len())
    }

    /// Acquire an exclusive advisory lock on this exact open inode.
    ///
    /// The lock is attached to the retained descriptor, never to a pathname
    /// reopened by the caller. Dropping this authority (and all descriptor
    /// clones made from it) releases the process's ownership as defined by the
    /// platform lock contract.
    pub fn lock_exclusive(&self) -> Result<()> {
        #[cfg(not(unix))]
        anyhow::bail!("regular-file advisory locking is unavailable on this platform");
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            if unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("lock pinned regular file {}", self.path.display()));
            }
            Ok(())
        }
    }

    /// Acquire a shared advisory lock on this exact open inode.
    ///
    /// The retained [`PinnedRegularFile`] is the lock authority. Dropping it
    /// (and every descriptor clone derived from it) releases the shared lease
    /// according to the platform lock contract.
    pub fn lock_shared(&self) -> Result<()> {
        #[cfg(not(unix))]
        anyhow::bail!("regular-file advisory locking is unavailable on this platform");
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            if unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_SH) } != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("shared-lock pinned regular file {}", self.path.display())
                });
            }
            Ok(())
        }
    }

    /// Attempt to acquire an exclusive advisory lock on this exact inode.
    /// Returns `false` only when another owner currently holds the lock.
    pub fn try_lock_exclusive(&self) -> Result<bool> {
        #[cfg(not(unix))]
        anyhow::bail!("regular-file advisory locking is unavailable on this platform");
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            if unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(true);
            }
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::WouldBlock {
                Ok(false)
            } else {
                Err(error).with_context(|| {
                    format!("try-lock pinned regular file {}", self.path.display())
                })
            }
        }
    }

    /// Refresh the modification time of this exact open inode to the host's
    /// current wall clock. This is an operational recency signal only; it must
    /// never participate in durable identity or authorization.
    pub fn refresh_modification_time(&self) -> Result<()> {
        self.file
            .set_modified(SystemTime::now())
            .with_context(|| format!("touch pinned regular file {}", self.path.display()))
    }

    /// Observe this exact inode's modification time as an opaque ordering
    /// coordinate. Filesystems that cannot report a modification time return
    /// `None`; callers can conservatively treat that as oldest.
    pub fn modification_time(&self) -> Result<Option<FilesystemModificationTime>> {
        let metadata = self
            .file
            .metadata()
            .with_context(|| format!("inspect pinned regular file {}", self.path.display()))?;
        Ok(metadata.modified().ok().map(FilesystemModificationTime))
    }

    /// Duplicate this exact open descriptor for a boundary whose own type
    /// retains descriptor authority (for example CAS ingestion or isolation).
    ///
    /// This is not a general namespace escape hatch: callers must not combine
    /// the returned descriptor with [`Self::name`] or [`Self::path`] to perform
    /// pathname operations. Such operations belong on `PinnedDirectory` and
    /// take the complete `PinnedRegularFile` authority instead.
    pub fn try_clone_descriptor(&self) -> Result<File> {
        self.file
            .try_clone()
            .with_context(|| format!("duplicate pinned regular file {}", self.path.display()))
    }

    /// Derive a child descriptor with one registered lifetime owner. The
    /// original remains a pinned byte source, never a plain inherited handle.
    pub fn inherited_descriptor_authority(
        &self,
    ) -> Result<crate::exec::InheritedDescriptorAuthority> {
        #[cfg(not(unix))]
        anyhow::bail!("inherited descriptor authority is unavailable on this platform");
        #[cfg(unix)]
        {
            let lease = crate::exec::try_retain_fork_sensitive_descriptors()?;
            let file = self.file.try_clone()?;
            crate::exec::InheritedDescriptorAuthority::from_owned_file(file, &lease)
                .map_err(anyhow::Error::msg)
        }
    }

    /// Require this already-open regular file to carry at least one executable
    /// mode bit. The check remains descriptor-relative and OS mechanics stay
    /// inside Lillux.
    pub fn require_executable(&self) -> Result<()> {
        let metadata = self
            .file
            .metadata()
            .with_context(|| format!("inspect pinned regular file {}", self.path.display()))?;
        if !metadata.is_file() {
            anyhow::bail!(
                "pinned executable is not a regular file: {}",
                self.path.display()
            );
        }
        #[cfg(not(unix))]
        anyhow::bail!("descriptor-relative executable-mode checks are unavailable");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if metadata.permissions().mode() & 0o111 == 0 {
                anyhow::bail!(
                    "pinned regular file has no executable bit: {}",
                    self.path.display()
                );
            }
            Ok(())
        }
    }

    /// Consume this exact file authority into a descriptor-rooted child path.
    ///
    /// For ordinary descendant processes in a sealed namespace, see
    /// [`Self::verified_read_only_namespace_path`].
    pub fn into_inherited_descriptor_path(
        self,
    ) -> Result<crate::exec::InheritedDescriptorAuthority> {
        crate::exec::inherited_descriptor_path(self.file).map_err(anyhow::Error::msg)
    }

    /// Transfer this exact pinned regular-file descriptor to an explicit
    /// close owner. This does not duplicate, reopen, close, or mutate the
    /// namespace entry. The consumed pin can no longer authorize file access;
    /// the returned descriptor is ownership transfer only, not close evidence
    /// or authority for the receiver's later effects.
    pub fn into_owned_close_descriptor(self) -> File {
        self.file
    }

    /// Prove that this absolute, no-follow spelling still selects this exact
    /// file and traverses only read-only mounts, including every ancestor.
    /// Unlike descriptor paths it survives ordinary descendants closing FDs.
    /// The caller must already confine mount changes (as Lillux's native
    /// sandbox does); this check does not seal mounts or immutable bytes.
    pub fn verified_read_only_namespace_path(&self) -> Result<PathBuf> {
        verified_read_only_namespace_path(&self.path, &self.file)
    }
}

/// Sequential reads remain bound to the exact inode retained by this typed
/// authority. Implementing `Read` and `Seek` avoids forcing archive and parser
/// consumers to extract a raw descriptor merely to consume bytes.
impl std::io::Read for PinnedRegularFile {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(buffer)
    }
}

impl std::io::Seek for PinnedRegularFile {
    fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
        self.file.seek(position)
    }
}

/// One entry of a bounded, no-follow tree inventory: what a later
/// inventory must match exactly for the tree to count as unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeInventoryEntry {
    Directory {
        mode: u32,
    },
    Regular {
        mode: u32,
        size: u64,
        sha256: String,
    },
    Symlink {
        target: Vec<u8>,
    },
}

/// A tree's inventory, keyed by `/`-joined relative path.
pub type TreeInventory = std::collections::BTreeMap<String, TreeInventoryEntry>;

/// The relative path that best names how two inventories differ, or `None`
/// when they are equal. A differing entry is present in one only, or
/// different. The first differing file or symlink, in path order, is named,
/// so a write names the file written rather than a directory it created on
/// the way; a directory is named only when no file or symlink differs.
pub fn first_inventory_difference(before: &TreeInventory, after: &TreeInventory) -> Option<String> {
    inventory_differences(before, after).into_iter().next()
}

/// Every path that differs between two inventories, in path order: files and
/// symlinks when any differ (so a write names the file written rather than a
/// directory it created on the way), otherwise the differing directories.
pub fn inventory_differences(before: &TreeInventory, after: &TreeInventory) -> Vec<String> {
    let mut paths: Vec<&String> = before.keys().chain(after.keys()).collect();
    paths.sort();
    paths.dedup();
    let differing: Vec<&String> = paths
        .into_iter()
        .filter(|path| before.get(*path) != after.get(*path))
        .collect();
    let is_directory = |path: &&String| {
        [before.get(*path), after.get(*path)]
            .into_iter()
            .flatten()
            .all(|entry| matches!(entry, TreeInventoryEntry::Directory { .. }))
    };
    let leaves: Vec<String> = differing
        .iter()
        .filter(|path| !is_directory(path))
        .map(|path| (*path).clone())
        .collect();
    if leaves.is_empty() {
        differing.into_iter().cloned().collect()
    } else {
        leaves
    }
}

/// Hard limits for one descriptor-relative directory traversal.
///
/// `max_entries` counts every observed child name, including directories and
/// entries later pruned by the caller. `max_depth` counts descendant directory
/// components below the opened root. The budget is enforced before a
/// directory's names are retained or a child directory is entered, so caller
/// callbacks are not the resource boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryTraversalBudget {
    pub max_entries: usize,
    pub max_depth: usize,
}

#[cfg(unix)]
struct DirectoryTraversalState {
    remaining_entries: usize,
    max_depth: usize,
}

impl DirectoryTraversalBudget {
    pub const fn new(max_entries: usize, max_depth: usize) -> Self {
        Self {
            max_entries,
            max_depth,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerPrivateTreeAction {
    Require,
    RequireEnclosed,
    Tighten,
}

/// Apply an exact portable mode to one already-opened regular-file inode.
///
/// Authority-sensitive callers use this after create because the process
/// umask may narrow the creation mode. The descriptor, rather than a pathname,
/// remains the mutation authority throughout.
pub fn set_open_regular_file_mode(file: &File, mode: u32) -> Result<()> {
    #[cfg(not(unix))]
    {
        let _ = (file, mode);
        anyhow::bail!("descriptor-relative regular-file permissions are unavailable")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        if mode & !0o777 != 0 {
            anyhow::bail!("regular-file mode contains non-portable bits: {mode:#o}");
        }
        let before = file.metadata()?;
        if !before.file_type().is_file() {
            anyhow::bail!("permission target is not a regular file");
        }
        if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("set descriptor-relative regular-file permissions");
        }
        let after = file.metadata()?;
        if !after.file_type().is_file() || after.mode() & 0o7777 != mode {
            anyhow::bail!(
                "descriptor-relative regular-file mode is {:#o}, expected {mode:#o}",
                after.mode() & 0o7777
            );
        }
        Ok(())
    }
}

/// RAII advisory lock for a pinned directory inode. Directory-scoped writers
/// use this without introducing lock-anchor files into closed namespaces.
#[derive(Debug, Clone)]
pub struct PinnedDirectoryLock {
    inner: Arc<PinnedDirectoryLockInner>,
}

#[derive(Debug)]
struct PinnedDirectoryLockInner {
    file: File,
}

/// Complete hidden file awaiting a batch durability barrier and create-only
/// publication. Dropping an unpublished value removes its temporary name.
pub(crate) struct PreparedAtomicCreate {
    directory: PinnedDirectory,
    temp_name: std::ffi::CString,
    target_name: std::ffi::CString,
    target_path: PathBuf,
    _temp_file: File,
    published: bool,
}

impl PreparedAtomicCreate {
    /// Publish the already-written hidden file without replacing authority.
    /// `false` means another writer won the target name; the caller must verify
    /// that winner's exact bytes.
    pub(crate) fn publish(mut self) -> Result<bool> {
        #[cfg(not(unix))]
        anyhow::bail!("secure prepared publication is unavailable on this platform");
        #[cfg(unix)]
        {
            match publish_temp_without_replacement(
                &self.directory.directory,
                &self.temp_name,
                &self.target_name,
                &self.target_path,
            ) {
                Ok(()) => {
                    self.published = true;
                    Ok(true)
                }
                Err(error) => {
                    if self
                        .directory
                        .open_regular(
                            self.target_path.file_name().ok_or_else(|| {
                                anyhow::anyhow!("prepared target has no filename")
                            })?,
                            false,
                        )?
                        .is_some()
                    {
                        Ok(false)
                    } else {
                        Err(error)
                    }
                }
            }
        }
    }
}

impl Drop for PreparedAtomicCreate {
    fn drop(&mut self) {
        #[cfg(unix)]
        if !self.published {
            unsafe {
                libc::unlinkat(
                    self.directory.directory.as_raw_fd(),
                    self.temp_name.as_ptr(),
                    0,
                );
            }
        }
    }
}

impl Drop for PinnedDirectoryLockInner {
    fn drop(&mut self) {
        // The explicit unlock acts on the shared open file description, so it
        // also releases the lock for any copy a forked child still holds
        // before its exec. That is why this descriptor needs no fork-barrier
        // registration: no child copy can keep a dropped lock held. It covers
        // this drop only. A descriptor handed out by
        // `try_into_owned_close_descriptor` skips this unlock, so a plain
        // close of it does not release while a forked copy exists.
        #[cfg(unix)]
        // SAFETY: flock on the descriptor this lock owns.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

impl PinnedDirectoryLock {
    /// Pointer identity of retained lock ownership, not an authorization check.
    /// Different retained owners are never merged merely because inodes match.
    pub fn same_retained_owner(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Observe the SAME retained namespace descriptor without duplicating,
    /// reopening, unlocking or transferring it. These are identity facts only:
    /// callers retain their original admission, process and funding checks;
    /// matching identities do not establish shared ownership or retirement.
    pub fn observe_retained_identity(&self) -> Result<OpenFileIdentity> {
        let identity = observe_open_file_identity(&self.inner.file)?;
        #[cfg(unix)]
        ensure!(
            identity.file_type == libc::S_IFDIR,
            "retained namespace lock descriptor is not a directory"
        );
        Ok(identity)
    }

    /// Transfer the actual exclusively owned locked descriptor to an explicit
    /// close owner. This neither unlocks nor closes it and creates no receipt.
    /// Shared leases refuse the transfer and return the unchanged actual owner.
    /// The recipient must retain the lock until its protected work is terminal;
    /// only an actual close result may serve as descriptor retirement evidence.
    pub fn try_into_owned_close_descriptor(self) -> std::result::Result<File, Self> {
        match Arc::try_unwrap(self.inner) {
            Ok(inner) => {
                // The lock destructor explicitly issues LOCK_UN. Suppress that
                // effect during ownership transfer: the SAME File must retain
                // its flock throughout finalizer custody. There are no other
                // fields/resources in this exclusively extracted inner owner.
                let inner = std::mem::ManuallyDrop::new(inner);
                // SAFETY: unique inner ownership was consumed above. Read its
                // File once; ManuallyDrop prevents a second drop or early unlock.
                Ok(unsafe { std::ptr::read(&inner.file) })
            }
            Err(inner) => Err(Self { inner }),
        }
    }

    /// Replace this process while retaining the SAME locked open description.
    /// Success never runs this guard's unlock destructor; failure keeps normal
    /// RAII cleanup. Do not implement this as spawn + dropping the guard: an
    /// explicit LOCK_UN would release the child's duplicated lock too.
    /// `locator_env` carries only a descriptor locator. The receiver must call
    /// require_inherited_exclusive_lock against its independently selected root.
    pub fn exec_command_with_lock(
        &self,
        command: &mut std::process::Command,
        locator_env: &str,
    ) -> Result<std::convert::Infallible> {
        if locator_env.is_empty() || locator_env.contains(['=', '\0']) {
            anyhow::bail!("invalid inherited lock locator name");
        }
        #[cfg(unix)]
        {
            let lease = crate::exec::try_retain_fork_sensitive_descriptors()?;
            let inherited = crate::exec::InheritedDescriptorAuthority::from_owned_file(
                self.inner.file.try_clone()?,
                &lease,
            )
            .map_err(anyhow::Error::msg)?;
            drop(lease);
            command.env(
                locator_env,
                inherited
                    .inherited_descriptor()
                    .map_err(anyhow::Error::msg)?
                    .to_string(),
            );
            crate::configure_inherited_descriptor_authorities(
                command,
                std::slice::from_ref(&inherited),
            )
            .map_err(anyhow::Error::msg)?;
            Err(crate::replace_current_process(command))
                .context("exec while retaining directory transaction lock")
        }
        #[cfg(not(unix))]
        {
            let _ = command;
            anyhow::bail!("inherited directory transaction locks are unavailable on this OS")
        }
    }

    /// Prove that this guard protects the exact directory inode selected by
    /// `directory`. Cloned guards share one underlying flock and release it
    /// only after the last guard is dropped.
    pub fn ensure_protects(&self, directory: &PinnedDirectory) -> Result<()> {
        #[cfg(not(unix))]
        {
            let _ = directory;
            anyhow::bail!("pinned directory lock identity is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;

            let locked = self.inner.file.metadata()?;
            let selected = directory.directory.metadata()?;
            if locked.dev() != selected.dev() || locked.ino() != selected.ino() {
                anyhow::bail!(
                    "pinned directory lock does not protect {}",
                    directory.path.display()
                );
            }
            Ok(())
        }
    }
}

impl PinnedDirectory {
    /// Transfer this actual directory descriptor to an explicit close owner.
    /// No duplicate, reopen, close or namespace mutation occurs. The consumed
    /// directory can no longer authorize descriptor-relative operations.
    /// This is ownership transfer only, never terminal/disposal evidence or an
    /// authority grant for the receiver's later effects.
    pub fn into_owned_close_descriptor(self) -> File {
        self.directory
    }

    /// Validate a transported flock without unlocking it on return. Identity
    /// alone is insufficient: an independent open must contend and the supplied
    /// open description must itself own exclusive access. A numeric descriptor
    /// or environment flag alone grants nothing. The caller retains the original
    /// inherited descriptor for its complete transaction lifetime.
    pub fn require_inherited_exclusive_lock(&self, descriptor: u32) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let descriptor =
                i32::try_from(descriptor).context("inherited lock descriptor is out of range")?;
            if descriptor <= libc::STDERR_FILENO {
                anyhow::bail!("inherited lock overlaps stdio");
            }
            let duplicate = unsafe { libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, 3) };
            if duplicate < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let candidate = unsafe { File::from_raw_fd(duplicate) };
            let held = candidate.metadata()?;
            let expected = self.directory.metadata()?;
            if !held.is_dir() || held.dev() != expected.dev() || held.ino() != expected.ino() {
                anyhow::bail!("inherited transaction lock names a different directory");
            }
            let probe = self.independent_lock_descriptor()?;
            if unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                // Closing this independently-open probe releases only its own
                // acquired lock. No candidate lock was held in this case.
                anyhow::bail!("selected directory has no inherited transaction owner");
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EWOULDBLOCK) {
                return Err(error).context("probe inherited transaction exclusion");
            }
            if unsafe { libc::flock(candidate.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("supplied descriptor does not own the transaction lock");
            }
            // File drops close duplicates only. Never LOCK_UN this shared OFD.
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = descriptor;
            anyhow::bail!("inherited directory transaction locks are unavailable on this OS")
        }
    }

    /// Select this exact directory for a child/controller exec. Do not turn a
    /// verified pin back into Command::current_dir(path): a mutable parent can
    /// replace that spelling between admission and exec.
    pub fn configure_command_cwd(&self, command: &mut std::process::Command) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::fd::{AsRawFd as _, FromRawFd as _};
            use std::os::unix::process::CommandExt as _;
            let mut directory = self.directory.try_clone()?;
            // A caller may have closed standard descriptors. Keep the cwd
            // authority above them so the child's piped stdio setup cannot
            // replace the descriptor before this pre-exec fchdir runs.
            if directory.as_raw_fd() <= libc::STDERR_FILENO {
                let duplicate =
                    unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
                if duplicate < 0 {
                    return Err(std::io::Error::last_os_error())
                        .context("move pinned cwd descriptor above stdio");
                }
                directory = unsafe { File::from_raw_fd(duplicate) };
            }
            // SAFETY: the hook owns the descriptor through exec; fchdir is
            // async-signal-safe and affects only the launching process.
            unsafe {
                command.pre_exec(move || {
                    if libc::fchdir(directory.as_raw_fd()) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = command;
            anyhow::bail!("descriptor-selected working directories are unavailable")
        }
    }

    /// Check this exact directory, not a pathname reopened after validation.
    pub fn require_owner(&self, owner: u32) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let metadata = self.directory.metadata()?;
            if metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
                anyhow::bail!(
                    "pinned directory has unsafe ownership or permissions: {}",
                    self.path.display()
                );
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = owner;
            anyhow::bail!("owned host directories are unavailable on this platform")
        }
    }

    /// Open an absolute host-configuration path only through directories owned
    /// by the selected administrator and not writable by others. Missing is
    /// distinct from an unsafe ancestor/symlink and never conceals that error.
    pub fn open_owned_hierarchy(path: &Path, owner: u32) -> Result<Option<Self>> {
        if !path.is_absolute() {
            anyhow::bail!("owned host hierarchy requires an absolute path");
        }
        let mut directory = Self::open(Path::new("/"))?
            .ok_or_else(|| anyhow::anyhow!("host filesystem root is unavailable"))?;
        directory.require_owner(owner)?;
        for component in path.components() {
            match component {
                std::path::Component::RootDir => continue,
                std::path::Component::Normal(name) => {
                    let Some(child) = directory.open_child_directory(name)? else {
                        return Ok(None);
                    };
                    child.require_owner(owner)?;
                    directory = child;
                }
                _ => anyhow::bail!("owned host hierarchy has a noncanonical component"),
            }
        }
        Ok(Some(directory))
    }

    /// Adopt an already-open directory descriptor as a descriptor-relative
    /// authority. `path` is diagnostic only; all subsequent traversal and
    /// mutation remains rooted in `directory`.
    pub fn from_open_directory(path: PathBuf, directory: File) -> Result<Self> {
        if !directory.metadata()?.is_dir() {
            anyhow::bail!("open authority is not a directory: {}", path.display());
        }
        Ok(Self {
            path,
            directory,
            path_binding_required: true,
        })
    }

    /// Retain an already-authenticated inherited directory descriptor.  The
    /// supplied path is diagnostic only and must never be reopened or treated
    /// as namespace authority.  Construction is crate-private so only typed
    /// Lillux descriptor adoption can select this mode.
    pub(crate) fn from_inherited_directory_descriptor(
        path: PathBuf,
        directory: File,
    ) -> Result<Self> {
        if !directory.metadata()?.is_dir() {
            anyhow::bail!("inherited authority is not a directory: {}", path.display());
        }
        Ok(Self {
            path,
            directory,
            path_binding_required: false,
        })
    }

    /// Adopt one exact directory descriptor deliberately mapped into this
    /// process by a trusted Lillux parent. `path` is diagnostic only.
    ///
    /// # Safety
    /// `fd` must be uniquely owned by the caller. No `File` or registered
    /// authority may still own the same descriptor coordinate.
    #[cfg(unix)]
    pub unsafe fn take_inherited_directory(path: PathBuf, fd: u32) -> Result<Self> {
        use std::os::fd::FromRawFd as _;

        anyhow::ensure!(fd > 2, "inherited directory overlaps standard I/O");
        let raw = i32::try_from(fd).context("inherited directory exceeds fd range")?;
        // Prove the transport coordinate is live before constructing an owned
        // File. `File::from_raw_fd` requires a valid descriptor; creating one
        // from an absent fixed coordinate can otherwise abort on Drop under
        // Rust's I/O-safety checks instead of returning a fail-closed error.
        if unsafe { libc::fcntl(raw, libc::F_GETFD) } < 0 {
            anyhow::bail!(
                "adopt inherited directory descriptor {fd}: {}",
                std::io::Error::last_os_error()
            );
        }
        // SAFETY: upheld by the caller; PinnedDirectory immediately becomes
        // the unique descriptor owner.
        let directory = unsafe { File::from_raw_fd(raw) };
        Self::from_inherited_directory_descriptor(path, directory)
    }

    #[cfg(not(unix))]
    pub unsafe fn take_inherited_directory(_path: PathBuf, _fd: u32) -> Result<Self> {
        anyhow::bail!("inherited directory authority is unavailable on this platform")
    }

    pub fn identity(&self) -> Result<PinnedDirectoryIdentity> {
        #[cfg(not(unix))]
        anyhow::bail!("secure directory identity is unavailable on this platform");
        #[cfg(unix)]
        PinnedDirectoryIdentity::of_directory_descriptor(&self.directory)
    }

    /// Prove that two already-pinned directory trees do not contain one
    /// another. Diagnostic pathnames are deliberately ignored: each ancestry
    /// walk starts from the held directory descriptor and opens only `..`
    /// relative to that descriptor until the filesystem root is reached.
    ///
    /// Distinct inode identities alone are not sufficient for a mount
    /// boundary. Mounting an ancestor of a private state directory would still
    /// expose that state to the child even though the two roots have different
    /// identities.
    pub fn require_disjoint_directory_tree(&self, other: &Self) -> Result<()> {
        #[cfg(not(unix))]
        {
            let _ = other;
            anyhow::bail!("descriptor-rooted directory ancestry is unavailable")
        }
        #[cfg(unix)]
        {
            if self.is_same_or_ancestor_of(other)? || other.is_same_or_ancestor_of(self)? {
                anyhow::bail!("pinned directory trees overlap by ancestry");
            }
            Ok(())
        }
    }

    #[cfg(unix)]
    fn is_same_or_ancestor_of(&self, candidate: &Self) -> Result<bool> {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        use std::os::unix::fs::MetadataExt as _;

        const MAX_ANCESTOR_DEPTH: usize = 4_096;
        let expected = self.directory.metadata()?;
        let mut current = candidate.directory.try_clone()?;
        for _ in 0..MAX_ANCESTOR_DEPTH {
            let observed = current.metadata()?;
            if observed.dev() == expected.dev() && observed.ino() == expected.ino() {
                return Ok(true);
            }
            let raw = unsafe {
                libc::openat(
                    current.as_raw_fd(),
                    c"..".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                )
            };
            if raw < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("walk pinned directory ancestry");
            }
            // SAFETY: openat returned a new owned descriptor.
            let parent = unsafe { File::from_raw_fd(raw) };
            let parent_identity = parent.metadata()?;
            if parent_identity.dev() == observed.dev() && parent_identity.ino() == observed.ino() {
                return Ok(false);
            }
            current = parent;
        }
        anyhow::bail!("pinned directory ancestry exceeds its structural bound")
    }

    /// Return the age of this exact directory inode's modification time.
    ///
    /// Wall-clock observation and subtraction stay inside Lillux. `None`
    /// means the filesystem does not expose a usable timestamp or reports a
    /// value in the future, so callers must not classify it as stale.
    pub fn modification_age(&self) -> Result<Option<crate::time::Duration>> {
        let metadata = self
            .directory
            .metadata()
            .with_context(|| format!("inspect pinned directory {}", self.path.display()))?;
        Ok(metadata
            .modified()
            .ok()
            .and_then(|modified| SystemTime::now().duration_since(modified).ok()))
    }

    /// Remove every entry below this exact pinned directory without following
    /// symlinks or crossing a mounted filesystem boundary. The directory
    /// itself remains open and is not removed. The caller must exclude
    /// concurrent namespace writers: identity and mount checks cannot make
    /// pathname unlink atomic with a prior observation.
    pub fn remove_contents_recursive(&self) -> Result<()> {
        #[cfg(not(unix))]
        {
            anyhow::bail!("descriptor-relative recursive removal is unavailable")
        }
        #[cfg(unix)]
        {
            self.remove_contents_same_mount()?;
            self.directory.sync_all()?;
            Ok(())
        }
    }

    /// Bounded variant of recursive removal for an untrusted or authored
    /// generation. The raw namespace budget is shared across every level and
    /// enforced before names are retained. The caller must exclude concurrent
    /// namespace writers for the same reason as `remove_contents_recursive`.
    pub fn remove_contents_recursive_bounded(
        &self,
        budget: DirectoryTraversalBudget,
    ) -> Result<()> {
        #[cfg(not(unix))]
        {
            let _ = budget;
            anyhow::bail!("descriptor-relative recursive removal is unavailable")
        }
        #[cfg(unix)]
        {
            let mut remaining = budget.max_entries;
            self.remove_contents_same_mount_bounded(&mut remaining, budget.max_depth, 0, None)?;
            self.directory.sync_all()?;
            Ok(())
        }
    }

    /// SAME retained inode, global entry/depth budget and original expiry.
    /// Errors preserve partial disposal uncertainty; kernel I/O is not hard-contained.
    #[cfg(target_os = "linux")]
    pub fn remove_contents_recursive_bounded_until(
        &self,
        budget: DirectoryTraversalBudget,
        deadline: crate::time::MonotonicDeadline,
    ) -> Result<()> {
        check_original_traversal_deadline(Some(deadline))?;
        let mut remaining = budget.max_entries;
        self.remove_contents_same_mount_bounded(
            &mut remaining,
            budget.max_depth,
            0,
            Some(deadline),
        )?;
        check_original_traversal_deadline(Some(deadline))?;
        self.directory.sync_all()?;
        check_original_traversal_deadline(Some(deadline))
    }

    #[cfg(unix)]
    fn remove_contents_same_mount_bounded(
        &self,
        remaining: &mut usize,
        max_depth: usize,
        depth: usize,
        deadline: Option<crate::time::MonotonicDeadline>,
    ) -> Result<()> {
        use std::os::unix::ffi::OsStrExt as _;

        check_original_traversal_deadline(deadline)?;
        if depth > max_depth {
            anyhow::bail!("recursive removal exceeds its directory depth bound");
        }
        let entries =
            self.entries_no_follow_with_limit_and_deadline(Some(*remaining), deadline, false)?;
        *remaining = remaining
            .checked_sub(entries.len())
            .ok_or_else(|| anyhow::anyhow!("recursive removal entry budget underflow"))?;
        for entry in entries {
            check_original_traversal_deadline(deadline)?;
            let name_c = std::ffi::CString::new(entry.name.as_bytes())?;
            if entry.entry_type == PinnedEntryType::Directory {
                if depth >= max_depth {
                    anyhow::bail!("recursive removal exceeds its directory depth bound");
                }
                #[cfg(target_os = "linux")]
                {
                    // Removing an empty directory requires access to its
                    // parent, not read access to the child. OverlayFS leaves
                    // mode-000 work directories: pin them without opening
                    // their contents, and let rmdir prove emptiness. Never
                    // chmod an entry or follow an alias to make cleanup pass.
                    let pinned = self
                        .open_mount_entry(&entry.name)?
                        .ok_or_else(|| anyhow::anyhow!("directory disappeared during removal"))?;
                    let child = Self {
                        path: self.path.join(&entry.name),
                        directory: pinned,
                        path_binding_required: self.path_binding_required,
                    };
                    let (device, inode) = child.raw_device_inode()?;
                    ensure!(
                        device == entry.containing_device && inode == entry.inode,
                        "directory changed identity during recursive removal"
                    );
                    self.ensure_open_child_same_mount(&child)?;
                    check_original_traversal_deadline(deadline)?;
                    if self
                        .remove_empty_child_if_same(&entry.name, &child)
                        .map(|receipt| receipt.is_some())?
                    {
                        #[cfg(all(test, target_os = "linux"))]
                        original_removal_step_control::checkpoint();
                        check_original_traversal_deadline(deadline)?;
                        continue;
                    }
                }
                let child = self
                    .open_child_directory(&entry.name)?
                    .ok_or_else(|| anyhow::anyhow!("directory disappeared during removal"))?;
                let (device, inode) = child.raw_device_inode()?;
                ensure!(
                    device == entry.containing_device && inode == entry.inode,
                    "directory changed identity during recursive removal"
                );
                self.ensure_open_child_same_mount(&child)?;
                child.remove_contents_same_mount_bounded(
                    remaining,
                    max_depth,
                    depth + 1,
                    deadline,
                )?;
                check_original_traversal_deadline(deadline)?;
                if !self
                    .remove_empty_child_if_same(&entry.name, &child)
                    .map(|receipt| receipt.is_some())?
                {
                    anyhow::bail!("directory remained non-empty: {}", child.path.display());
                }
            } else {
                self.ensure_entry_same_mount(&entry)?;
                check_original_traversal_deadline(deadline)?;
                let unlink_failed =
                    unsafe { libc::unlinkat(self.directory.as_raw_fd(), name_c.as_ptr(), 0) } != 0;
                if unlink_failed {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!(
                            "remove pinned entry {}",
                            self.path.join(&entry.name).display()
                        )
                    });
                }
            }
            #[cfg(all(test, target_os = "linux"))]
            original_removal_step_control::checkpoint();
        }
        check_original_traversal_deadline(deadline)?;
        self.directory.sync_all()?;
        check_original_traversal_deadline(deadline)
    }

    #[cfg(unix)]
    fn remove_contents_same_mount(&self) -> Result<()> {
        use std::os::unix::ffi::OsStrExt as _;

        for entry in self.entries_no_follow()? {
            let name_c = std::ffi::CString::new(entry.name.as_bytes())?;
            if entry.entry_type == PinnedEntryType::Directory {
                let child = self
                    .open_child_directory(&entry.name)?
                    .ok_or_else(|| anyhow::anyhow!("directory disappeared during removal"))?;
                let (device, inode) = child.raw_device_inode()?;
                ensure!(
                    device == entry.containing_device && inode == entry.inode,
                    "directory changed identity during recursive removal"
                );
                self.ensure_open_child_same_mount(&child)?;
                child.remove_contents_same_mount()?;
                if !self
                    .remove_empty_child_if_same(&entry.name, &child)
                    .map(|receipt| receipt.is_some())?
                {
                    anyhow::bail!("directory remained non-empty: {}", child.path.display());
                }
            } else {
                self.ensure_entry_same_mount(&entry)?;
                let unlink_failed =
                    unsafe { libc::unlinkat(self.directory.as_raw_fd(), name_c.as_ptr(), 0) } != 0;
                if unlink_failed {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!(
                            "remove pinned entry {}",
                            self.path.join(&entry.name).display()
                        )
                    });
                }
            }
        }
        self.directory.sync_all()?;
        Ok(())
    }

    pub fn open(path: &Path) -> Result<Option<Self>> {
        #[cfg(not(unix))]
        {
            let _ = path;
            anyhow::bail!("secure directory opening is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            Ok(open_directory_no_follow(path)?.map(|directory| Self {
                path: path.to_path_buf(),
                directory,
                path_binding_required: true,
            }))
        }
    }

    pub fn open_or_create(path: &Path) -> Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = path;
            anyhow::bail!("secure directory creation is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            Ok(Self {
                path: path.to_path_buf(),
                directory: open_or_create_directory_no_follow(path)?,
                path_binding_required: true,
            })
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The raw `(st_dev, st_ino)` of this descriptor. `st_dev` is the kernel's
    /// attachment number, so the pair is only valid for before/after checks
    /// within one process lifetime and must never be persisted; durable
    /// fences use [`PinnedDirectory::identity`].
    pub(crate) fn raw_device_inode(&self) -> Result<(u64, u64)> {
        #[cfg(not(unix))]
        anyhow::bail!("secure directory identity is unavailable on this platform");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let metadata = self.directory.metadata()?;
            Ok((metadata.dev(), metadata.ino()))
        }
    }

    /// The durable identity of a regular directory entry beneath this
    /// directory. The filesystem identity comes from this directory's own
    /// descriptor, which is a real directory fd. The entry is opened path-only
    /// and no-follow (needing no read permission and leaving no access time),
    /// must still be the observed inode, and must be on this directory's mount
    /// by mount id in the same call.
    pub fn regular_identity_of_entry(
        &self,
        entry: &PinnedDirectoryEntryMetadata,
    ) -> Result<PinnedRegularFileIdentity> {
        ensure!(
            entry.entry_type == PinnedEntryType::Regular,
            "directory entry is not a regular file"
        );
        #[cfg(not(target_os = "linux"))]
        {
            self.require_same_device(entry.containing_device)?;
            Ok(PinnedRegularFileIdentity {
                filesystem: self.filesystem_identity()?,
                inode: entry.inode,
            })
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::FromRawFd as _;
            use std::os::unix::ffi::OsStrExt as _;
            let name = std::ffi::CString::new(entry.name.as_bytes())?;
            let descriptor = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if descriptor < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("open directory entry path-only for its identity");
            }
            // SAFETY: openat returned a new descriptor that nothing else owns.
            let pin = unsafe { File::from_raw_fd(descriptor) };
            let identity = self.regular_identity_of_pin(&pin)?;
            ensure!(
                identity.inode == entry.inode,
                "directory entry changed identity before its durable identity was read"
            );
            Ok(identity)
        }
    }

    /// The durable identity of an already-open regular file pin of a child of
    /// this directory, including a path-only (`O_PATH`) pin from which the
    /// filesystem UUID cannot be read. The pin and this directory must be on
    /// the same mount, proved by mount id in the same call: on overlayfs a
    /// file can report another `st_dev` than its parent on one mount, so the
    /// device number would refuse a genuine child.
    pub fn regular_identity_of_pin(&self, pin: &File) -> Result<PinnedRegularFileIdentity> {
        #[cfg(not(unix))]
        {
            let _ = pin;
            anyhow::bail!("pinned regular-file identity is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            let observed = observe_open_file_identity(pin)?;
            ensure!(
                observed.file_type == libc::S_IFREG,
                "descriptor is not a regular file"
            );
            self.require_same_mount(pin)?;
            // `fstatfs` answers for a path-only descriptor, so the pin
            // names its own filesystem.
            Ok(PinnedRegularFileIdentity {
                filesystem: FilesystemIdentity::of_descriptor(pin)?,
                inode: observed.inode,
            })
        }
    }

    fn require_same_mount(&self, pin: &File) -> Result<()> {
        #[cfg(target_os = "linux")]
        ensure!(
            mount_id_of_open_descriptor(&self.directory)? == mount_id_of_open_descriptor(pin)?,
            "entry is not on the same mount as its parent directory"
        );
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            use std::os::unix::fs::MetadataExt as _;
            ensure!(
                self.directory.metadata()?.dev() == pin.metadata()?.dev(),
                "entry is not on the same filesystem as its parent directory"
            );
        }
        Ok(())
    }

    /// The durable identity named by an observation of a regular child of
    /// this directory taken from a descriptor that is still held, with the
    /// same-device requirement of a descriptor-less claim: with no descriptor
    /// to read a mount id from, the raw `st_dev` must equal this directory's.
    /// That can only refuse (never accept) a genuine child on an overlay whose
    /// layers report other device numbers; callers holding a descriptor use
    /// [`PinnedDirectory::regular_identity_of_pin`].
    pub fn regular_identity_of_observation(
        &self,
        observed: &OpenFileIdentity,
    ) -> Result<PinnedRegularFileIdentity> {
        #[cfg(not(unix))]
        {
            let _ = observed;
            anyhow::bail!("pinned regular-file identity is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            ensure!(
                observed.file_type == libc::S_IFREG,
                "descriptor is not a regular file"
            );
            self.require_same_device(observed.device)?;
            Ok(PinnedRegularFileIdentity {
                filesystem: self.filesystem_identity()?,
                inode: observed.inode,
            })
        }
    }

    /// The durable identity of a regular child of this directory known only by
    /// the raw coordinates another owner recorded when it retired the file,
    /// with the same descriptor-less same-device requirement as
    /// [`PinnedDirectory::regular_identity_of_observation`].
    pub fn regular_identity_of_coordinates(
        &self,
        device: u64,
        inode: u64,
    ) -> Result<PinnedRegularFileIdentity> {
        self.require_same_device(device)?;
        Ok(PinnedRegularFileIdentity {
            filesystem: self.filesystem_identity()?,
            inode,
        })
    }

    fn require_same_device(&self, device: u64) -> Result<()> {
        ensure!(
            self.raw_device_inode()?.0 == device,
            "entry is not on the same filesystem as its parent directory"
        );
        Ok(())
    }

    fn filesystem_identity(&self) -> Result<FilesystemIdentity> {
        FilesystemIdentity::of_descriptor(&self.directory)
    }

    /// Whether this open directory is the very inode a just-taken entry
    /// observation named. Both sides carry the kernel's attachment number, so
    /// this is a before/after check within one operation and never a durable
    /// comparison.
    pub fn matches_entry_metadata(&self, entry: &PinnedDirectoryEntryMetadata) -> Result<bool> {
        Ok(self.raw_device_inode()? == (entry.containing_device, entry.inode))
    }

    /// Capacity observed through this exact filesystem descriptor.
    ///
    /// Storage policy remains caller-owned; this is only the descriptor-safe
    /// primitive needed to enforce a caller's budget without resolving an
    /// ambient pathname after admission.
    pub fn filesystem_capacity(&self) -> Result<FilesystemCapacity> {
        #[cfg(not(unix))]
        anyhow::bail!("descriptor-relative filesystem capacity is unavailable on this platform");
        #[cfg(unix)]
        {
            let mut stats = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
            if unsafe { libc::fstatvfs(self.directory.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("read descriptor-relative filesystem capacity");
            }
            let stats = unsafe { stats.assume_init() };
            let fragment_size = stats.f_frsize.max(1);
            Ok(FilesystemCapacity {
                total_bytes: stats.f_blocks.saturating_mul(fragment_size),
                available_bytes: stats.f_bavail.saturating_mul(fragment_size),
                allocation_unit_bytes: fragment_size,
                available_files: stats.f_favail,
            })
        }
    }

    /// Linux descriptor-rooted child pathname for APIs (notably SQLite) that
    /// cannot accept an already-open directory handle. The child remains bound
    /// to this directory inode even if its ordinary pathname is replaced.
    pub fn descriptor_child_path(&self, name: &OsStr) -> Result<PathBuf> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            anyhow::bail!("descriptor-rooted paths are unavailable on this platform");
        }
        #[cfg(target_os = "linux")]
        {
            validate_child_name(name)?;
            Ok(PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd())).join(name))
        }
    }

    /// Linux descriptor-rooted pathname for APIs that must walk this exact
    /// already-open directory rather than resolving its ambient path again.
    pub fn descriptor_path(&self) -> Result<PathBuf> {
        #[cfg(not(target_os = "linux"))]
        {
            anyhow::bail!("descriptor-rooted paths are unavailable on this platform");
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            Ok(PathBuf::from(format!(
                "/proc/self/fd/{}",
                self.directory.as_raw_fd()
            )))
        }
    }

    /// Duplicate this exact open directory descriptor without resolving its
    /// pathname again.
    pub fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            path: self.path.clone(),
            directory: self.directory.try_clone()?,
            path_binding_required: self.path_binding_required,
        })
    }

    /// Duplicate the open descriptor for APIs that need to bind an operation
    /// to this exact directory inode without resolving its pathname again.
    pub fn try_clone_descriptor(&self) -> Result<File> {
        self.directory
            .try_clone()
            .with_context(|| format!("duplicate pinned directory {}", self.path.display()))
    }

    /// Prove that this pinned inode is still selected by the pathname through
    /// which it was opened. Callers use this immediately before publishing
    /// facts that attribute descriptor-read content to that stable path.
    pub fn ensure_path_binding(&self) -> Result<()> {
        if !self.path_binding_required {
            return Ok(());
        }
        let current = Self::open(&self.path)?.ok_or_else(|| {
            anyhow::anyhow!("pinned directory path disappeared: {}", self.path.display())
        })?;
        if !self.is_same_directory(&current)? {
            anyhow::bail!(
                "pinned directory path was rebound during the operation: {}",
                self.path.display()
            );
        }
        #[cfg(target_os = "linux")]
        ensure!(
            mount_id_of_open_descriptor(&self.directory)?
                == mount_id_of_open_descriptor(&current.directory)?,
            "pinned directory path changed mount during the operation: {}",
            self.path.display()
        );
        Ok(())
    }

    /// Re-anchor this path binding after the current process deliberately
    /// entered a new mount namespace. Every mount there has a new identity, so
    /// the original descriptor can no longer prove the path. Reopen the same
    /// path inside the current namespace, require the identical directory
    /// inode, and keep that descriptor: later checks then compare mounts
    /// within this namespace. A binding that is not re-anchored keeps
    /// refusing, and a path that now reaches another inode refuses here.
    pub fn rebind_in_current_mount_namespace(&mut self) -> Result<()> {
        if !self.path_binding_required {
            return Ok(());
        }
        let current = Self::open(&self.path)?.ok_or_else(|| {
            anyhow::anyhow!(
                "pinned directory path disappeared at mount namespace entry: {}",
                self.path.display()
            )
        })?;
        ensure!(
            self.is_same_directory(&current)?,
            "pinned directory path reaches another inode after mount namespace entry: {}",
            self.path.display()
        );
        self.directory = current.directory;
        Ok(())
    }

    /// Fixed-size path-binding check for an original admission checkpoint.
    /// This performs the same no-follow component traversal and exact inode /
    /// mount comparison as the ordinary check, without cloning path buffers or
    /// constructing dynamic refusals. It does not grant ownership or funding.
    /// Give up this binding's path proof because the current process
    /// deliberately entered a private root in which the path no longer
    /// resolves (a sandbox prepared for a guest, as opposed to a private
    /// source filesystem that keeps the host view). The open descriptor
    /// remains the sole authority for every later traversal and mutation;
    /// path proofs become no-ops instead of refusing a path that cannot exist.
    pub fn release_path_binding(&mut self) {
        self.path_binding_required = false;
    }

    pub fn ensure_path_binding_fixed(&self) -> std::result::Result<(), &'static str> {
        if !self.path_binding_required {
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err("fixed directory binding requires Linux");
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
            use std::os::unix::ffi::OsStrExt as _;
            if self.path.as_os_str().as_bytes().len() > 4096 {
                return Err("directory binding path exceeds fixed bound");
            }
            let flags = libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC
                | libc::O_NONBLOCK;
            let start = if self.path.is_absolute() { c"/" } else { c"." };
            let raw = unsafe { libc::open(start.as_ptr(), flags) };
            if raw < 0 {
                return Err("directory binding root open refused");
            }
            let mut current = unsafe { OwnedFd::from_raw_fd(raw) };
            for component in self.path.components() {
                let name = match component {
                    std::path::Component::RootDir | std::path::Component::CurDir => continue,
                    std::path::Component::Normal(name) => name.as_bytes(),
                    _ => return Err("directory binding has noncanonical component"),
                };
                if name.is_empty() || name.len() > 255 || name.contains(&0) {
                    return Err("directory binding component exceeds fixed bound");
                }
                let mut terminated = [0u8; 256];
                terminated[..name.len()].copy_from_slice(name);
                let raw =
                    unsafe { libc::openat(current.as_raw_fd(), terminated.as_ptr().cast(), flags) };
                if raw < 0 {
                    return Err("directory binding child open refused");
                }
                current = unsafe { OwnedFd::from_raw_fd(raw) };
            }
            fn identity(
                fd: i32,
            ) -> std::result::Result<(libc::dev_t, libc::ino_t, u64), &'static str> {
                let mut stat: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(fd, &mut stat) } != 0 {
                    return Err("directory binding inode observation refused");
                }
                let mut mount: libc::statx = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::statx(
                        fd,
                        c"".as_ptr(),
                        libc::AT_EMPTY_PATH,
                        libc::STATX_MNT_ID,
                        &mut mount,
                    )
                } != 0
                    || mount.stx_mask & libc::STATX_MNT_ID == 0
                {
                    return Err("directory binding mount observation refused");
                }
                Ok((stat.st_dev, stat.st_ino, mount.stx_mnt_id))
            }
            if identity(self.directory.as_raw_fd())? != identity(current.as_raw_fd())? {
                return Err("directory binding inode or mount changed");
            }
            Ok(())
        }
    }

    /// Prove this absolute, no-follow spelling selects this exact directory
    /// and traverses only read-only mounts, including every ancestor. The
    /// caller must already confine subsequent mount changes. Writable views
    /// intentionally cannot be converted to immutable namespace authority.
    pub fn verified_read_only_namespace_path(&self) -> Result<PathBuf> {
        verified_read_only_namespace_path(&self.path, &self.directory)
    }

    /// Prove a stable writable mountpoint selects this exact pinned directory.
    /// Every ancestor must be mounted read-only, and the final directory must
    /// be mounted writable. No component is followed through a symlink.
    ///
    /// The source's diagnostic path may differ from `destination`, or have
    /// been renamed: authority is the exact held directory, not that path.
    /// Only the leaf directory identity is stable; its contents remain mutable.
    /// The caller must already confine future mount changes and separately
    /// admit the destination. This method creates neither mounts nor grants.
    pub fn verified_writable_mount_namespace_path(&self, destination: &Path) -> Result<PathBuf> {
        verified_namespace_path(
            destination,
            &self.directory,
            NamespaceLeafAccess::WritableDirectory,
        )
    }

    /// Walk regular files beneath this exact pinned root. Every child is
    /// opened descriptor-relative without following links; `prune` receives
    /// canonical relative components and may skip a file or whole directory.
    pub fn visit_regular_files<P, V>(&self, mut prune: P, mut visit: V) -> Result<()>
    where
        P: FnMut(&Path, bool) -> Result<bool>,
        V: FnMut(&Path, File) -> Result<()>,
    {
        #[cfg(not(unix))]
        {
            let _ = (&mut prune, &mut visit);
            anyhow::bail!("descriptor-relative traversal is unavailable on this platform")
        }
        #[cfg(unix)]
        visit_from_open_directory(
            &self.path,
            Path::new(""),
            &self.directory,
            None,
            0,
            &mut prune,
            &mut visit,
        )
    }

    /// Bounded form of [`Self::visit_regular_files`]. The traversal budget is
    /// enforced inside Lillux and counts directories, regular files, pruned
    /// entries, and unsupported entries alike.
    pub fn visit_regular_files_bounded<P, V>(
        &self,
        budget: DirectoryTraversalBudget,
        mut prune: P,
        mut visit: V,
    ) -> Result<()>
    where
        P: FnMut(&Path, bool) -> Result<bool>,
        V: FnMut(&Path, File) -> Result<()>,
    {
        #[cfg(not(unix))]
        {
            let _ = (budget, &mut prune, &mut visit);
            anyhow::bail!("descriptor-relative traversal is unavailable on this platform")
        }
        #[cfg(unix)]
        {
            let mut state = DirectoryTraversalState {
                remaining_entries: budget.max_entries,
                max_depth: budget.max_depth,
            };
            visit_from_open_directory(
                &self.path,
                Path::new(""),
                &self.directory,
                Some(&mut state),
                0,
                &mut prune,
                &mut visit,
            )
        }
    }

    /// Copy this exact directory tree into an already-created empty pinned
    /// directory. Every source entry is opened descriptor-relative with
    /// no-follow semantics, every destination entry is created exclusively,
    /// and the source namespace is re-observed before returning. `exclude`
    /// owns product policy only; Lillux owns traversal, identity, metadata,
    /// and publication mechanics.
    pub fn copy_contents_to_filtered<P>(
        &self,
        destination: &PinnedDirectory,
        budget: DirectoryTraversalBudget,
        mut exclude: P,
    ) -> Result<()>
    where
        P: FnMut(&Path) -> Result<bool>,
    {
        #[cfg(not(unix))]
        {
            let _ = (destination, budget, &mut exclude);
            anyhow::bail!("descriptor-relative tree copying is unavailable on this platform")
        }
        #[cfg(unix)]
        {
            let mut state = DirectoryTraversalState {
                remaining_entries: budget.max_entries,
                max_depth: budget.max_depth,
            };
            copy_open_directory_filtered(
                self,
                destination,
                Path::new(""),
                0,
                &mut state,
                &mut exclude,
            )?;
            self.ensure_path_binding()?;
            destination.ensure_path_binding()?;
            Ok(())
        }
    }

    /// Enumerate immediate children from the pinned directory descriptor and
    /// classify each entry without following links.
    #[cfg(unix)]
    pub fn entries_no_follow(&self) -> Result<Vec<PinnedDirectoryEntryMetadata>> {
        self.entries_no_follow_with_limit(None)
    }

    /// [`Self::entries_no_follow`] for a directory other writers change while
    /// it is read: an entry removed between enumeration and inspection (a
    /// rename temporary renamed into place, say) is left out, as it is no
    /// longer there. Every other inspection failure is still an error.
    #[cfg(unix)]
    pub fn entries_no_follow_present(&self) -> Result<Vec<PinnedDirectoryEntryMetadata>> {
        self.entries_no_follow_with_limit_and_deadline(None, None, true)
    }

    /// Inventory this tree without following any link: each entry's kind and
    /// permission bits, a regular file's size and SHA-256, a symlink's target.
    /// It fails closed: an entry other than a directory, regular file or
    /// symlink, a non-UTF-8 name, or exceeding `budget` or `max_total_bytes`
    /// is an error, never a partial inventory.
    #[cfg(unix)]
    pub fn inventory_tree_bounded(
        &self,
        budget: DirectoryTraversalBudget,
        max_total_bytes: u64,
    ) -> Result<TreeInventory> {
        let mut inventory = TreeInventory::new();
        let mut total_bytes = 0_u64;
        let mut pending = vec![(self.try_clone()?, String::new(), 0_usize)];
        while let Some((directory, prefix, depth)) = pending.pop() {
            let remaining = budget.max_entries.saturating_sub(inventory.len());
            for entry in directory.entries_no_follow_bounded(remaining.saturating_add(1))? {
                if inventory.len() >= budget.max_entries {
                    anyhow::bail!("tree inventory exceeds {} entries", budget.max_entries);
                }
                let name = entry
                    .name
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("tree inventory found a non-UTF-8 name"))?
                    .to_owned();
                let relative = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}/{name}")
                };
                let mode = entry.mode & 0o7777;
                let recorded = match entry.entry_type {
                    PinnedEntryType::Directory => {
                        if depth + 1 > budget.max_depth {
                            anyhow::bail!("tree inventory exceeds depth {}", budget.max_depth);
                        }
                        let child =
                            directory
                                .open_child_directory(&entry.name)?
                                .ok_or_else(|| {
                                    anyhow::anyhow!("inventoried directory disappeared: {relative}")
                                })?;
                        pending.push((child, relative.clone(), depth + 1));
                        TreeInventoryEntry::Directory { mode }
                    }
                    PinnedEntryType::Regular => {
                        let file = directory
                            .open_pinned_regular(&entry.name, false)?
                            .ok_or_else(|| {
                                anyhow::anyhow!("inventoried file disappeared: {relative}")
                            })?;
                        let observation = file.observation()?;
                        let size = observation.size();
                        total_bytes = total_bytes.saturating_add(size);
                        if total_bytes > max_total_bytes {
                            anyhow::bail!("tree inventory exceeds {max_total_bytes} bytes");
                        }
                        TreeInventoryEntry::Regular {
                            mode,
                            size,
                            sha256: file.digest_stable_exact(&observation)?,
                        }
                    }
                    PinnedEntryType::Symlink => TreeInventoryEntry::Symlink {
                        target: directory
                            .read_symlink_target(&entry.name, 4096)?
                            .ok_or_else(|| {
                                anyhow::anyhow!("inventoried symlink disappeared: {relative}")
                            })?,
                    },
                    other => anyhow::bail!(
                        "tree inventory found an unclassifiable entry ({other:?}): {relative}"
                    ),
                };
                inventory.insert(relative, recorded);
            }
        }
        Ok(inventory)
    }

    /// Bounded immediate-child enumeration. The limit is enforced while
    /// directory entries are read, before a caller can allocate or filter an
    /// unbounded namespace.
    #[cfg(unix)]
    pub fn entries_no_follow_bounded(
        &self,
        max_entries: usize,
    ) -> Result<Vec<PinnedDirectoryEntryMetadata>> {
        self.entries_no_follow_with_limit(Some(max_entries))
    }

    #[cfg(unix)]
    fn entries_no_follow_with_limit(
        &self,
        max_entries: Option<usize>,
    ) -> Result<Vec<PinnedDirectoryEntryMetadata>> {
        self.entries_no_follow_with_limit_and_deadline(max_entries, None, false)
    }

    #[cfg(unix)]
    fn entries_no_follow_with_limit_and_deadline(
        &self,
        max_entries: Option<usize>,
        deadline: Option<crate::time::MonotonicDeadline>,
        skip_vanished: bool,
    ) -> Result<Vec<PinnedDirectoryEntryMetadata>> {
        check_original_traversal_deadline(deadline)?;
        let mut entries = Vec::new();
        let names = match (max_entries, deadline) {
            #[cfg(target_os = "linux")]
            (Some(max_entries), Some(deadline)) => {
                directory_names_with_limit_until(&self.directory, max_entries, deadline)?
            }
            (_, Some(_)) => anyhow::bail!(
                "original-expiry directory enumeration requires supported bounded Linux owner"
            ),
            (Some(max_entries), None) => directory_names_with_limit(&self.directory, max_entries)?,
            (None, None) => directory_names(&self.directory)?,
        };
        for name in names {
            check_original_traversal_deadline(deadline)?;
            let c_name = std::ffi::CString::new(name.as_bytes())?;
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    self.directory.as_raw_fd(),
                    c_name.as_ptr(),
                    &mut stat,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                let error = std::io::Error::last_os_error();
                if skip_vanished && error.kind() == std::io::ErrorKind::NotFound {
                    continue;
                }
                return Err(error).with_context(|| {
                    format!(
                        "inspect pinned directory entry {}",
                        self.path.join(&name).display()
                    )
                });
            }
            check_original_traversal_deadline(deadline)?;
            let entry_type = entry_type_from_mode(stat.st_mode);
            entries.push(PinnedDirectoryEntryMetadata {
                name,
                entry_type,
                mode: stat.st_mode,
                device_id: stat.st_rdev,
                containing_device: stat.st_dev,
                inode: stat.st_ino,
            });
        }
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        check_original_traversal_deadline(deadline)?;
        Ok(entries)
    }

    /// Inspect one immediate child without following it. This is the O(1)
    /// descriptor-relative counterpart to [`Self::entries_no_follow`].
    #[cfg(unix)]
    pub fn entry_no_follow(&self, name: &OsStr) -> Result<Option<PinnedDirectoryEntryMetadata>> {
        validate_child_name(name)?;
        let name_c = std::ffi::CString::new(name.as_bytes())?;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                name_c.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(error).with_context(|| {
                format!(
                    "inspect pinned directory entry {}",
                    self.path.join(name).display()
                )
            });
        }
        let entry_type = entry_type_from_mode(stat.st_mode);
        Ok(Some(PinnedDirectoryEntryMetadata {
            name: name.to_os_string(),
            entry_type,
            mode: stat.st_mode,
            device_id: stat.st_rdev,
            containing_device: stat.st_dev,
            inode: stat.st_ino,
        }))
    }

    #[cfg(unix)]
    pub fn ensure_entry_observation(&self, expected: &PinnedDirectoryEntryMetadata) -> Result<()> {
        let observed = self
            .entry_no_follow(&expected.name)?
            .ok_or_else(|| anyhow::anyhow!("pinned directory entry disappeared"))?;
        if &observed != expected {
            anyhow::bail!("pinned directory entry changed while it was being observed");
        }
        Ok(())
    }

    /// Require this exact no-follow child to remain on the parent's mount.
    /// On Linux, mount ID rather than `st_dev` is the boundary: overlayfs can
    /// report different devices for ordinary files and their parent directory
    /// even though both are on one mount. The held child descriptor is joined
    /// to the caller's entry observation before and after the mount check.
    #[cfg(unix)]
    pub fn ensure_entry_same_mount(&self, expected: &PinnedDirectoryEntryMetadata) -> Result<()> {
        self.ensure_entry_observation(expected)?;
        #[cfg(target_os = "linux")]
        {
            let name = std::ffi::CString::new(expected.name.as_bytes())?;
            let descriptor = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if descriptor < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("open exact no-follow child for mount observation");
            }
            let child = unsafe { File::from_raw_fd(descriptor) };
            let metadata = child.metadata()?;
            use std::os::unix::fs::MetadataExt as _;
            ensure!(
                metadata.dev() == expected.containing_device
                    && metadata.ino() == expected.inode
                    && metadata.mode() == expected.mode,
                "pinned directory child changed before mount observation"
            );
            ensure!(
                mount_id_of_open_descriptor(&self.directory)?
                    == mount_id_of_open_descriptor(&child)?,
                "pinned directory child crosses a mounted filesystem"
            );
        }
        #[cfg(not(target_os = "linux"))]
        {
            use std::os::unix::fs::MetadataExt as _;
            ensure!(
                expected.containing_device == self.directory.metadata()?.dev(),
                "pinned directory child crosses a mounted filesystem"
            );
        }
        self.ensure_entry_observation(expected)
    }

    /// Check the mount of the actual opened regular file, not a prior path
    /// observation that could be replaced before the caller consumes it.
    pub fn ensure_open_regular_same_mount(&self, file: &File) -> Result<()> {
        #[cfg(not(unix))]
        {
            let _ = file;
            anyhow::bail!("open regular-file mount admission is unavailable");
        }
        #[cfg(target_os = "linux")]
        ensure!(
            mount_id_of_open_descriptor(&self.directory)? == mount_id_of_open_descriptor(file)?,
            "opened regular file crosses a mounted filesystem"
        );
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            use std::os::unix::fs::MetadataExt as _;
            ensure!(
                self.directory.metadata()?.dev() == file.metadata()?.dev(),
                "opened regular file crosses a mounted filesystem"
            );
        }
        Ok(())
    }

    /// Check the mount of the exact child directory descriptor used for
    /// subsequent traversal.
    pub fn ensure_open_child_same_mount(&self, child: &PinnedDirectory) -> Result<()> {
        #[cfg(not(unix))]
        {
            let _ = child;
            anyhow::bail!("open child-directory mount admission is unavailable");
        }
        #[cfg(target_os = "linux")]
        ensure!(
            mount_id_of_open_descriptor(&self.directory)?
                == mount_id_of_open_descriptor(&child.directory)?,
            "opened child directory crosses a mounted filesystem"
        );
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            use std::os::unix::fs::MetadataExt as _;
            ensure!(
                self.directory.metadata()?.dev() == child.directory.metadata()?.dev(),
                "opened child directory crosses a mounted filesystem"
            );
        }
        Ok(())
    }

    /// Reassert owner-only access on this exact open directory. Path-opened
    /// authorities additionally prove that their original path still selects
    /// the same inode; inherited authorities have no ambient pathname to
    /// re-resolve and remain descriptor-rooted.
    ///
    /// This is the live-directory counterpart to the bounded tree validators
    /// below. It intentionally does not enumerate children: a process that
    /// owns a mutable state directory may create, replace, or remove entries
    /// concurrently, so such a traversal cannot honestly claim a stable tree
    /// snapshot. The pinned root remains the confidentiality boundary.
    pub fn tighten_owner_private_directory(&self) -> Result<()> {
        #[cfg(not(unix))]
        {
            anyhow::bail!("owner-private directory protection is unavailable on this platform")
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;

            self.set_mode(0o700)?;
            let metadata = self.directory.metadata()?;
            if !metadata.is_dir() || metadata.mode() & 0o7777 != 0o700 {
                anyhow::bail!("pinned directory is not exactly owner-private and accessible");
            }
            if self.path_binding_required {
                self.ensure_path_binding()?;
            }
            Ok(())
        }
    }

    /// Prove owner-only access on this exact open directory without changing
    /// permissions. Recovery and admission use this refusal-only form.
    pub fn require_owner_private_directory(&self) -> Result<()> {
        #[cfg(not(unix))]
        {
            anyhow::bail!("owner-private directory validation is unavailable on this platform")
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;

            let metadata = self.directory.metadata()?;
            if !metadata.is_dir()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o7777 != 0o700
            {
                anyhow::bail!("pinned directory is not exactly current-owner mode 0700");
            }
            if self.path_binding_required {
                self.ensure_path_binding()?;
            }
            Ok(())
        }
    }

    /// Fixed-refusal counterpart for an original native admission checkpoint.
    /// Validate this actual descriptor's current owner and exact 0700 mode,
    /// then preserve its inode/mount path binding without owned path copies.
    pub fn require_owner_private_directory_fixed(&self) -> std::result::Result<(), &'static str> {
        #[cfg(not(target_os = "linux"))]
        {
            Err("fixed owner-private directory validation requires Linux")
        }
        #[cfg(target_os = "linux")]
        {
            let mut metadata: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(self.directory.as_raw_fd(), &mut metadata) } != 0 {
                return Err("owner-private directory observation refused");
            }
            if metadata.st_mode & libc::S_IFMT != libc::S_IFDIR
                || metadata.st_uid != unsafe { libc::geteuid() }
                || metadata.st_mode & 0o7777 != 0o700
            {
                return Err("pinned directory is not exactly current-owner mode 0700");
            }
            self.ensure_path_binding_fixed()
        }
    }

    /// Validate one bounded owner-private tree without following links.
    ///
    /// Directory and regular-file permission interpretation, device/inode
    /// identity, and no-follow platform mechanics remain inside Lillux.
    /// Symlinks consume the namespace budget and retain exact no-follow inode
    /// identity, but their target and conventional mode bits are never read.
    /// Special entries and mounted-filesystem crossings fail closed. The
    /// returned count includes regular-file bytes only.
    pub fn require_owner_private_tree_bounded(
        &self,
        budget: DirectoryTraversalBudget,
        maximum_regular_bytes: u64,
    ) -> Result<u64> {
        self.owner_private_tree_bounded(
            budget,
            maximum_regular_bytes,
            OwnerPrivateTreeAction::Require,
        )
    }

    /// Validate one bounded opaque tree enclosed by an exact owner-private root.
    ///
    /// The opened root is the confidentiality boundary and must remain exactly
    /// mode 0700. Descendant directories and regular files must have the same
    /// owner as that root, but their group/other mode bits are workload state:
    /// they grant no access through an untraversable root and are not rewritten
    /// or treated as ryeos credential metadata. Links remain opaque and are
    /// never followed. Device, inode, namespace, hard-link, special-entry,
    /// depth, entry-count, and byte limits retain the strict tree walk above.
    pub fn require_owner_enclosed_tree_bounded(
        &self,
        budget: DirectoryTraversalBudget,
        maximum_regular_bytes: u64,
    ) -> Result<u64> {
        self.owner_private_tree_bounded(
            budget,
            maximum_regular_bytes,
            OwnerPrivateTreeAction::RequireEnclosed,
        )
    }

    /// Tighten one bounded tree to owner-private permissions without following
    /// links, returning its regular-file byte count.
    ///
    /// Directories become owner-only and owner-accessible. Regular files keep
    /// their owner permission class while group/other and special permission
    /// bits are removed. Symlinks remain opaque workload state. Identity,
    /// namespace, device, depth, entry-count, and byte limits are checked with
    /// the same guarantees as [`Self::require_owner_private_tree_bounded`].
    pub fn tighten_owner_private_tree_bounded(
        &self,
        budget: DirectoryTraversalBudget,
        maximum_regular_bytes: u64,
    ) -> Result<u64> {
        self.owner_private_tree_bounded(
            budget,
            maximum_regular_bytes,
            OwnerPrivateTreeAction::Tighten,
        )
    }

    fn owner_private_tree_bounded(
        &self,
        budget: DirectoryTraversalBudget,
        maximum_regular_bytes: u64,
        action: OwnerPrivateTreeAction,
    ) -> Result<u64> {
        #[cfg(not(unix))]
        {
            let _ = (budget, maximum_regular_bytes, action);
            anyhow::bail!("owner-private tree traversal is unavailable on this platform")
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;

            fn same_entry_identity(
                left: &PinnedDirectoryEntryMetadata,
                right: &PinnedDirectoryEntryMetadata,
            ) -> bool {
                left.name == right.name
                    && left.entry_type == right.entry_type
                    && left.containing_device == right.containing_device
                    && left.inode == right.inode
            }

            fn require_owner_accessible_directory(metadata: &std::fs::Metadata) -> Result<()> {
                if !metadata.is_dir() || metadata.mode() & 0o700 != 0o700 {
                    anyhow::bail!("owner-private tree directory is not owner-accessible");
                }
                Ok(())
            }

            fn require_owner_private_permissions(metadata: &std::fs::Metadata) -> Result<()> {
                if metadata.mode() & 0o077 != 0 {
                    anyhow::bail!("owner-private tree entry grants group or other permissions");
                }
                Ok(())
            }

            fn require_exact_owner_private_root(metadata: &std::fs::Metadata) -> Result<()> {
                if !metadata.is_dir() || metadata.mode() & 0o7777 != 0o700 {
                    anyhow::bail!("owner-enclosed tree root is not exactly mode 0700");
                }
                Ok(())
            }

            fn require_same_owner(metadata: &std::fs::Metadata, expected_owner: u32) -> Result<()> {
                if metadata.uid() != expected_owner {
                    anyhow::bail!("owner-enclosed tree entry has a different owner");
                }
                Ok(())
            }

            fn require_private_regular_identity(metadata: &std::fs::Metadata) -> Result<()> {
                if !metadata.is_file() || metadata.nlink() != 1 {
                    anyhow::bail!(
                        "owner-private tree regular file is not confined to one namespace link"
                    );
                }
                Ok(())
            }

            fn require_current_entry(
                parent: &PinnedDirectory,
                expected: &PinnedDirectoryEntryMetadata,
            ) -> Result<PinnedDirectoryEntryMetadata> {
                let current = parent
                    .entry_no_follow(&expected.name)?
                    .ok_or_else(|| anyhow::anyhow!("owner-private tree entry disappeared"))?;
                if !same_entry_identity(expected, &current) {
                    anyhow::bail!("owner-private tree entry changed identity");
                }
                Ok(current)
            }

            fn visit(
                directory: &PinnedDirectory,
                remaining_entries: &mut usize,
                max_depth: usize,
                depth: usize,
                maximum_regular_bytes: u64,
                regular_bytes: &mut u64,
                action: OwnerPrivateTreeAction,
                root_owner: u32,
            ) -> Result<()> {
                if depth > max_depth {
                    anyhow::bail!("owner-private tree reached its directory-depth ceiling");
                }
                let initial = directory.entries_no_follow_bounded(*remaining_entries)?;
                *remaining_entries = remaining_entries
                    .checked_sub(initial.len())
                    .ok_or_else(|| anyhow::anyhow!("owner-private tree entry budget underflow"))?;

                for entry in &initial {
                    directory.ensure_entry_same_mount(entry)?;
                    match entry.entry_type {
                        PinnedEntryType::Symlink => {
                            directory.ensure_entry_observation(entry)?;
                        }
                        PinnedEntryType::Directory => {
                            let child =
                                directory
                                    .open_child_directory(&entry.name)?
                                    .ok_or_else(|| {
                                        anyhow::anyhow!("owner-private tree directory disappeared")
                                    })?;
                            directory.ensure_open_child_same_mount(&child)?;
                            let (device, inode) = child.raw_device_inode()?;
                            if device != entry.containing_device || inode != entry.inode {
                                anyhow::bail!("owner-private tree directory changed identity");
                            }
                            let before = child.directory.metadata()?;
                            require_owner_accessible_directory(&before)?;
                            match action {
                                OwnerPrivateTreeAction::Require => {
                                    require_owner_private_permissions(&before)?;
                                }
                                OwnerPrivateTreeAction::RequireEnclosed => {
                                    require_same_owner(&before, root_owner)?;
                                }
                                OwnerPrivateTreeAction::Tighten => child.set_mode(0o700)?,
                            }
                            let current = require_current_entry(directory, entry)?;
                            let current_metadata = child.directory.metadata()?;
                            match action {
                                OwnerPrivateTreeAction::RequireEnclosed => {
                                    require_same_owner(&current_metadata, root_owner)?;
                                }
                                OwnerPrivateTreeAction::Require
                                | OwnerPrivateTreeAction::Tighten => {
                                    require_owner_private_permissions(&current_metadata)?;
                                    if current.mode & 0o077 != 0 {
                                        anyhow::bail!(
                                            "owner-private tree directory permissions changed in namespace"
                                        );
                                    }
                                }
                            }
                            visit(
                                &child,
                                remaining_entries,
                                max_depth,
                                depth + 1,
                                maximum_regular_bytes,
                                regular_bytes,
                                action,
                                root_owner,
                            )?;
                            let current = require_current_entry(directory, entry)?;
                            let after = child.directory.metadata()?;
                            require_owner_accessible_directory(&after)?;
                            match action {
                                OwnerPrivateTreeAction::RequireEnclosed => {
                                    require_same_owner(&after, root_owner)?;
                                }
                                OwnerPrivateTreeAction::Require
                                | OwnerPrivateTreeAction::Tighten => {
                                    require_owner_private_permissions(&after)?;
                                    if current.mode & 0o077 != 0 {
                                        anyhow::bail!(
                                            "owner-private tree directory permissions changed in namespace"
                                        );
                                    }
                                }
                            }
                        }
                        PinnedEntryType::Regular => {
                            let file =
                                directory.open_regular(&entry.name, false)?.ok_or_else(|| {
                                    anyhow::anyhow!("owner-private tree file disappeared")
                                })?;
                            directory.ensure_open_regular_same_mount(&file)?;
                            let before = observe_open_regular_file(&file)?;
                            if !before.matches_directory_entry(entry) {
                                anyhow::bail!("owner-private tree file changed identity");
                            }
                            let before_metadata = file.metadata()?;
                            require_private_regular_identity(&before_metadata)?;
                            match action {
                                OwnerPrivateTreeAction::Require => {
                                    require_owner_private_permissions(&before_metadata)?;
                                }
                                OwnerPrivateTreeAction::RequireEnclosed => {
                                    require_same_owner(&before_metadata, root_owner)?;
                                }
                                OwnerPrivateTreeAction::Tighten => {
                                    set_open_regular_file_mode(
                                        &file,
                                        before_metadata.mode() & 0o700,
                                    )?;
                                }
                            }
                            let after_metadata = file.metadata()?;
                            require_private_regular_identity(&after_metadata)?;
                            let current = require_current_entry(directory, entry)?;
                            match action {
                                OwnerPrivateTreeAction::RequireEnclosed => {
                                    require_same_owner(&after_metadata, root_owner)?;
                                }
                                OwnerPrivateTreeAction::Require
                                | OwnerPrivateTreeAction::Tighten => {
                                    require_owner_private_permissions(&after_metadata)?;
                                    if current.mode & 0o077 != 0 {
                                        anyhow::bail!(
                                            "owner-private tree file permissions changed in namespace"
                                        );
                                    }
                                }
                            }
                            *regular_bytes =
                                regular_bytes.checked_add(after_metadata.len()).ok_or_else(
                                    || anyhow::anyhow!("owner-private tree byte count overflow"),
                                )?;
                            if *regular_bytes > maximum_regular_bytes {
                                anyhow::bail!("owner-private tree reached its byte ceiling");
                            }
                        }
                        _ => anyhow::bail!("owner-private tree contains a special entry"),
                    }
                }

                let final_entries = directory.entries_no_follow_bounded(initial.len())?;
                if final_entries.len() != initial.len()
                    || initial
                        .iter()
                        .zip(&final_entries)
                        .any(|(before, after)| !same_entry_identity(before, after))
                {
                    anyhow::bail!("owner-private tree namespace changed during traversal");
                }
                Ok(())
            }

            let metadata = self.directory.metadata()?;
            require_owner_accessible_directory(&metadata)?;
            match action {
                OwnerPrivateTreeAction::Require => {
                    require_owner_private_permissions(&metadata)?;
                }
                OwnerPrivateTreeAction::RequireEnclosed => {
                    require_exact_owner_private_root(&metadata)?;
                }
                OwnerPrivateTreeAction::Tighten => self.set_mode(0o700)?,
            }
            let root_owner = self.directory.metadata()?.uid();
            let mut remaining_entries = budget.max_entries;
            let mut regular_bytes = 0;
            visit(
                self,
                &mut remaining_entries,
                budget.max_depth,
                0,
                maximum_regular_bytes,
                &mut regular_bytes,
                action,
                root_owner,
            )?;
            let final_root = self.directory.metadata()?;
            require_owner_accessible_directory(&final_root)?;
            match action {
                OwnerPrivateTreeAction::RequireEnclosed => {
                    require_exact_owner_private_root(&final_root)?;
                    require_same_owner(&final_root, root_owner)?;
                }
                OwnerPrivateTreeAction::Require | OwnerPrivateTreeAction::Tighten => {
                    require_owner_private_permissions(&final_root)?;
                }
            }
            self.ensure_path_binding()?;
            Ok(regular_bytes)
        }
    }

    /// Read a bounded extended-attribute value from the pinned directory.
    #[cfg(target_os = "linux")]
    pub fn xattr(&self, name: &std::ffi::CStr, max_bytes: usize) -> Result<Option<Vec<u8>>> {
        let size = unsafe {
            libc::fgetxattr(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        if size < 0 {
            let error = std::io::Error::last_os_error();
            if error
                .raw_os_error()
                .is_some_and(|code| code == libc::ENODATA || code == libc::ENOTSUP)
            {
                return Ok(None);
            }
            return Err(error).context("read pinned directory extended attribute size");
        }
        let size = usize::try_from(size).context("extended attribute size overflow")?;
        if size > max_bytes {
            anyhow::bail!("extended attribute exceeds {max_bytes} bytes");
        }
        let mut value = vec![0_u8; size];
        let read = unsafe {
            libc::fgetxattr(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
            )
        };
        if read < 0 {
            return Err(std::io::Error::last_os_error())
                .context("read pinned directory extended attribute");
        }
        value.truncate(usize::try_from(read).context("extended attribute length overflow")?);
        Ok(Some(value))
    }

    /// The owner, group and permission bits (`0o7777`) of this exact open
    /// directory inode, read from its descriptor.
    pub fn owner_group_mode(&self) -> Result<(u32, u32, u32)> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let metadata = self
                .directory
                .metadata()
                .with_context(|| format!("inspect pinned directory {}", self.path.display()))?;
            Ok((metadata.uid(), metadata.gid(), metadata.mode() & 0o7777))
        }
        #[cfg(not(unix))]
        {
            anyhow::bail!("pinned directory ownership is unavailable on this platform")
        }
    }

    /// Set the owner and group of this exact open directory inode through
    /// its descriptor (`fchown`), never by pathname.
    pub fn set_owner_group(&self, owner: u32, group: u32) -> Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::fchown(&self.directory, Some(owner), Some(group))
                .with_context(|| format!("set owner of pinned directory {}", self.path.display()))
        }
        #[cfg(not(unix))]
        {
            let _ = (owner, group);
            anyhow::bail!("pinned directory ownership is unavailable on this platform")
        }
    }

    /// The ordinary permission bits of this exact open directory inode.
    pub fn permission_mode(&self) -> Result<u32> {
        #[cfg(not(unix))]
        anyhow::bail!("pinned directory permissions are unavailable on this platform");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            Ok(self
                .directory
                .metadata()
                .with_context(|| format!("inspect pinned directory {}", self.path.display()))?
                .permissions()
                .mode()
                & 0o777)
        }
    }

    /// Set permissions on this exact open directory inode.
    pub fn set_mode(&self, mode: u32) -> Result<()> {
        #[cfg(not(unix))]
        {
            let _ = mode;
            anyhow::bail!("pinned directory permissions are unavailable on this platform");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            self.directory
                .set_permissions(std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("protect pinned directory {}", self.path.display()))
        }
    }

    #[cfg(unix)]
    fn independent_lock_descriptor(&self) -> Result<File> {
        // dup/try_clone shares an open-file-description, so two acquisitions
        // on the same PinnedDirectory would both succeed and either unlock
        // would release the other's gate. Open "." relative to the retained
        // descriptor: a new lock description for the exact same inode, never
        // an ambient reopen of self.path(). Cloning an acquired guard remains
        // intentionally shared through its existing Arc.
        open_child_directory(&self.directory, c".", &self.path)?
            .context("pinned directory disappeared while opening its lock description")
    }

    /// Serialize cooperating mutations of this exact directory namespace.
    pub fn lock_exclusive(&self) -> Result<PinnedDirectoryLock> {
        #[cfg(not(unix))]
        anyhow::bail!("pinned directory locking is unavailable on this platform");
        #[cfg(unix)]
        {
            let file = self.independent_lock_descriptor()?;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("lock pinned directory {}", self.path.display()));
            }
            Ok(PinnedDirectoryLock {
                inner: Arc::new(PinnedDirectoryLockInner { file }),
            })
        }
    }

    /// Attempt to serialize cooperating mutations of this exact directory
    /// namespace. `Ok(None)` is exclusively the ordinary contention result;
    /// callers do not need to interpret a native lock error or descriptor.
    pub fn try_lock_exclusive(&self) -> Result<Option<PinnedDirectoryLock>> {
        #[cfg(not(unix))]
        anyhow::bail!("pinned directory locking is unavailable on this platform");
        #[cfg(unix)]
        {
            let file = self.independent_lock_descriptor()?;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Some(PinnedDirectoryLock {
                    inner: Arc::new(PinnedDirectoryLockInner { file }),
                }));
            }
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::WouldBlock
                || error.raw_os_error() == Some(libc::EWOULDBLOCK)
            {
                Ok(None)
            } else {
                Err(error).with_context(|| format!("lock pinned directory {}", self.path.display()))
            }
        }
    }

    /// Serialize cooperating mutations of this exact directory namespace,
    /// failing after a bounded monotonic wait. The lock is held on the pinned
    /// directory inode itself and creates no namespace entry.
    pub fn lock_exclusive_with_timeout(
        &self,
        timeout: crate::time::Duration,
    ) -> Result<PinnedDirectoryLock> {
        #[cfg(not(unix))]
        {
            let _ = timeout;
            anyhow::bail!("pinned directory locking is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            let file = self.independent_lock_descriptor()?;
            let started = crate::time::MonotonicTimer::start();
            loop {
                if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                    return Ok(PinnedDirectoryLock {
                        inner: Arc::new(PinnedDirectoryLockInner { file }),
                    });
                }
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::WouldBlock {
                    return Err(error)
                        .with_context(|| format!("lock pinned directory {}", self.path.display()));
                }
                let elapsed = started.elapsed();
                if elapsed >= timeout {
                    let holder = crate::locks::linux_flock_holder_pid(&file)
                        .map(|pid| pid.to_string())
                        .unwrap_or_else(|| "unknown".to_string());
                    anyhow::bail!(
                        "timed out after {:.1}s waiting to lock pinned directory {} (holder pid: {holder})",
                        timeout.as_secs_f64(),
                        self.path.display()
                    );
                }
                std::thread::sleep(
                    crate::time::Duration::from_millis(50).min(timeout.saturating_sub(elapsed)),
                );
            }
        }
    }

    /// Compare the concrete directory inodes behind two independently pinned
    /// paths. This lets lock holders prove that the namespace used for a later
    /// mutation is still the directory in which the held lock was acquired.
    pub fn is_same_directory(&self, other: &Self) -> Result<bool> {
        #[cfg(not(unix))]
        {
            let _ = other;
            anyhow::bail!("secure directory identity is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let left = self.directory.metadata()?;
            let right = other.directory.metadata()?;
            Ok(left.dev() == right.dev() && left.ino() == right.ino())
        }
    }

    /// Open or create one child directory relative to this exact parent inode.
    pub fn open_or_create_child(&self, name: &OsStr, mode: u32) -> Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = (name, mode);
            anyhow::bail!("secure child-directory creation is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            validate_child_name(name)?;
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let path = self.path.join(name);
            if let Some(directory) = open_child_directory(&self.directory, &name_c, &path)? {
                return Ok(Self {
                    path,
                    directory,
                    path_binding_required: self.path_binding_required,
                });
            }
            if unsafe { libc::mkdirat(self.directory.as_raw_fd(), name_c.as_ptr(), mode) } != 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(error).with_context(|| {
                        format!("create secure child directory {}", path.display())
                    });
                }
            }
            self.directory.sync_all()?;
            let directory =
                open_child_directory(&self.directory, &name_c, &path)?.ok_or_else(|| {
                    anyhow::anyhow!("secure child directory disappeared: {}", path.display())
                })?;
            Ok(Self {
                path,
                directory,
                path_binding_required: self.path_binding_required,
            })
        }
    }

    /// Create one new child directory relative to this exact parent inode.
    /// The caller must exclude namespace replacement through mkdir/open/sync
    /// before treating the returned descriptor as the inode created by mkdir.
    /// Post-mkdir errors retain custody and never authorize automatic replay.
    pub fn create_child(&self, name: &OsStr, mode: u32) -> Result<Self> {
        #[cfg(not(unix))]
        {
            let _ = (name, mode);
            anyhow::bail!("secure child-directory creation is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            validate_child_name(name)?;
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let path = self.path.join(name);
            // Retain parent custody before the first namespace effect.
            let original_parent = self.try_clone()?;
            if unsafe { libc::mkdirat(self.directory.as_raw_fd(), name_c.as_ptr(), mode) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("create secure child directory {}", path.display()));
            }
            #[cfg(all(test, target_os = "linux"))]
            if let Some(before_open) =
                BEFORE_CHILD_CREATE_OPEN.with(|slot| slot.borrow_mut().take())
            {
                before_open();
            }
            let mut child = None;
            let acknowledged = (|| -> Result<()> {
                let directory =
                    open_child_directory(&self.directory, &name_c, &path)?.ok_or_else(|| {
                        anyhow::anyhow!("created child disappeared: {}", path.display())
                    })?;
                // Move the actual open descriptor into custody BEFORE sync.
                child = Some(Self {
                    path,
                    directory,
                    path_binding_required: self.path_binding_required,
                });
                #[cfg(all(test, target_os = "linux"))]
                if FAIL_CHILD_CREATE_SYNC.with(|slot| slot.replace(false)) {
                    anyhow::bail!("injected child creation acknowledgement failure");
                }
                self.directory.sync_all()?;
                Ok(())
            })();
            match acknowledged {
                Ok(()) => child.context("created child custody missing after acknowledgement"),
                Err(error) => Err(anyhow::Error::new(ChildDirectoryCreationFailure {
                    error,
                    parent: original_parent,
                    name: name.to_os_string(),
                    child,
                })),
            }
        }
    }

    /// Create one collision-resistant private staging child. Process identity,
    /// entropy, retry, and exact descriptor reopening remain Lillux mechanics;
    /// the caller supplies only a diagnostic namespace prefix and mode.
    pub fn create_unique_child(&self, prefix: &str, mode: u32) -> Result<(OsString, Self)> {
        const MAX_ATTEMPTS: usize = 1_024;
        if prefix.is_empty()
            || prefix.len() > 160
            || prefix.bytes().any(|byte| matches!(byte, 0 | b'/'))
        {
            anyhow::bail!("unique child prefix is not a bounded direct-child name");
        }
        for _ in 0..MAX_ATTEMPTS {
            let name = OsString::from(format!(
                "{prefix}.{}.{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            match self.create_child(&name, mode) {
                Ok(child) => return Ok((name, child)),
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists) => {
                }
                Err(error) => return Err(error),
            }
        }
        anyhow::bail!("could not reserve a unique private staging child")
    }

    /// Atomically exchange two directory children only while both names still
    /// bind the exact pinned directory identities supplied by the caller.
    /// The post-exchange check proves the visible names reversed exactly; a
    /// durability error is reported as committed rather than inviting retry.
    pub fn exchange_child_directories_if_same(
        &self,
        left_name: &OsStr,
        left: &PinnedDirectory,
        right_name: &OsStr,
        right: &PinnedDirectory,
    ) -> crate::atomic_fs::AtomicMutationResult<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (left_name, left, right_name, right);
            return Err(crate::atomic_fs::AtomicMutationError::before(
                anyhow::anyhow!("conditional directory exchange requires Linux renameat2"),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::ffi::OsStrExt as _;

            validate_child_name(left_name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            validate_child_name(right_name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let left_c = std::ffi::CString::new(left_name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let right_c = std::ffi::CString::new(right_name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            ensure_directory_child_identity(
                &self.directory,
                &left_c,
                left.raw_device_inode()
                    .map_err(crate::atomic_fs::AtomicMutationError::before)?,
                &self.path.join(left_name),
            )
            .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            ensure_directory_child_identity(
                &self.directory,
                &right_c,
                right
                    .raw_device_inode()
                    .map_err(crate::atomic_fs::AtomicMutationError::before)?,
                &self.path.join(right_name),
            )
            .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            if unsafe {
                libc::renameat2(
                    self.directory.as_raw_fd(),
                    left_c.as_ptr(),
                    self.directory.as_raw_fd(),
                    right_c.as_ptr(),
                    libc::RENAME_EXCHANGE,
                )
            } != 0
            {
                return Err(crate::atomic_fs::AtomicMutationError::before(
                    std::io::Error::last_os_error(),
                ));
            }
            if let Err(error) = ensure_directory_child_identity(
                &self.directory,
                &left_c,
                right
                    .raw_device_inode()
                    .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?,
                &self.path.join(left_name),
            )
            .and_then(|_| {
                ensure_directory_child_identity(
                    &self.directory,
                    &right_c,
                    left.raw_device_inode()?,
                    &self.path.join(right_name),
                )
            }) {
                return Err(crate::atomic_fs::AtomicMutationError::namespace_changed(
                    error.context(
                        "conditional directory exchange committed an unexpected namespace",
                    ),
                ));
            }
            self.directory
                .sync_all()
                .map_err(crate::atomic_fs::AtomicMutationError::durability)
        }
    }

    /// Move one exact observed child into another pinned directory without
    /// replacing a destination entry. `Ok(false)` means the destination name
    /// was already occupied and no namespace mutation occurred.
    pub fn move_child_if_same_noreplace_to(
        &self,
        entry: &PinnedDirectoryEntryMetadata,
        destination: &PinnedDirectory,
    ) -> crate::atomic_fs::AtomicMutationResult<bool> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (entry, destination);
            return Err(crate::atomic_fs::AtomicMutationError::before(
                anyhow::anyhow!("conditional child move requires Linux renameat2"),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::ffi::OsStrExt as _;

            self.ensure_entry_observation(entry)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            if destination
                .entry_no_follow(&entry.name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?
                .is_some()
            {
                return Ok(false);
            }
            let name = std::ffi::CString::new(entry.name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            if unsafe {
                libc::renameat2(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    destination.directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } != 0
            {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EEXIST)
                    && destination
                        .entry_no_follow(&entry.name)
                        .map_err(crate::atomic_fs::AtomicMutationError::before)?
                        .is_some()
                {
                    return Ok(false);
                }
                return Err(crate::atomic_fs::AtomicMutationError::before(error));
            }
            destination
                .ensure_entry_observation(entry)
                .map_err(|error| {
                    crate::atomic_fs::AtomicMutationError::namespace_changed(
                        error.context("conditional child move published an unexpected identity"),
                    )
                })?;
            self.directory
                .sync_all()
                .and_then(|_| destination.directory.sync_all())
                .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
            Ok(true)
        }
    }

    /// Deterministically enumerate names relative to this exact directory
    /// inode. Callers must subsequently open each name through this handle;
    /// names alone are never authority for a pathname-based operation.
    pub fn entry_names(&self) -> Result<Vec<OsString>> {
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("pinned directory enumeration is unavailable on this platform");
        #[cfg(target_os = "linux")]
        directory_names_bounded(&self.directory, None)
    }

    /// Enumerate at most `max_entries` names from this exact directory inode.
    /// The returned subset is sorted, but it is intentionally not a global
    /// lexical prefix: callers use this for bounded, repeatable housekeeping
    /// where deleting observed entries allows later passes to make progress.
    pub fn entry_names_bounded(&self, max_entries: usize) -> Result<Vec<OsString>> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = max_entries;
            anyhow::bail!("pinned directory enumeration is unavailable on this platform");
        }
        #[cfg(target_os = "linux")]
        directory_names_bounded(&self.directory, Some(max_entries))
    }

    /// Open one existing child directory relative to this pinned directory.
    /// No component is followed through a symlink.
    /// Read one child symlink's target without following it.
    ///
    /// Descriptor-relative `readlinkat`, so the lookup cannot be redirected by
    /// swapping a path component after classification. Callers that record a
    /// symlink as content need its target bytes: a digest of the target proves
    /// what was observed but cannot reconstruct the link.
    pub fn read_symlink_target(&self, name: &OsStr, max_bytes: usize) -> Result<Option<Vec<u8>>> {
        #[cfg(not(unix))]
        {
            let _ = (name, max_bytes);
            anyhow::bail!("descriptor-relative symlink reading is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            validate_child_name(name)?;
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            // One extra byte distinguishes "exactly at the bound" from
            // "truncated", so an oversized target fails rather than being
            // silently shortened into a different link.
            let mut buffer = vec![0u8; max_bytes.saturating_add(1)];
            let written = unsafe {
                libc::readlinkat(
                    self.directory.as_raw_fd(),
                    name_c.as_ptr(),
                    buffer.as_mut_ptr() as *mut libc::c_char,
                    buffer.len(),
                )
            };
            if written < 0 {
                let error = std::io::Error::last_os_error();
                return match error.raw_os_error() {
                    Some(libc::ENOENT) => Ok(None),
                    Some(libc::EINVAL) => Ok(None),
                    _ => Err(error).with_context(|| {
                        format!("read symlink target {}", self.path.join(name).display())
                    }),
                };
            }
            let written = written as usize;
            if written > max_bytes {
                anyhow::bail!(
                    "symlink target at {} exceeds {max_bytes} bytes",
                    self.path.join(name).display()
                );
            }
            buffer.truncate(written);
            Ok(Some(buffer))
        }
    }

    /// Create one symlink relative to this exact directory without replacing
    /// an existing entry. The target is opaque bytes: it is never resolved or
    /// followed while the realization is assembled.
    pub fn create_symlink(&self, name: &OsStr, target: &[u8]) -> Result<()> {
        #[cfg(not(unix))]
        {
            let _ = (name, target);
            anyhow::bail!("descriptor-relative symlink creation is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            validate_child_name(name)?;
            if target.is_empty() {
                anyhow::bail!("symlink target must not be empty");
            }
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let target_c = std::ffi::CString::new(target)?;
            if unsafe {
                libc::symlinkat(
                    target_c.as_ptr(),
                    self.directory.as_raw_fd(),
                    name_c.as_ptr(),
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("create secure symlink {}", self.path.join(name).display())
                });
            }
            self.directory.sync_all()?;
            Ok(())
        }
    }

    /// Remove one symlink child only when it still names exactly `expected`.
    /// `Ok(false)` means no entry exists under `name`. Another entry type, or
    /// a link naming anything else, is refused and left in place. The caller
    /// must exclude concurrent writers of this coordinate: the target read
    /// and the unlink are not one atomic compare-and-remove.
    pub fn remove_symlink_if_target(&self, name: &OsStr, expected: &[u8]) -> Result<bool> {
        #[cfg(not(unix))]
        {
            let _ = (name, expected);
            anyhow::bail!("descriptor-relative symlink removal is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            let Some(entry) = self.entry_no_follow(name)? else {
                return Ok(false);
            };
            if entry.entry_type != PinnedEntryType::Symlink {
                anyhow::bail!(
                    "{} is not a symlink; refusing to remove it",
                    self.path.join(name).display()
                );
            }
            let actual = self
                .read_symlink_target(name, expected.len() + 1)?
                .ok_or_else(|| {
                    anyhow::anyhow!("symlink {} disappeared", self.path.join(name).display())
                })?;
            if actual != expected {
                anyhow::bail!(
                    "symlink {} names another target; refusing to remove it",
                    self.path.join(name).display()
                );
            }
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            if unsafe { libc::unlinkat(self.directory.as_raw_fd(), name_c.as_ptr(), 0) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("remove symlink {}", self.path.join(name).display()));
            }
            self.directory.sync_all()?;
            Ok(true)
        }
    }

    /// Whether some process holds the named FIFO child open for reading,
    /// probed by a non-blocking write-only open that writes nothing. `None`
    /// means no entry exists under `name`; any other entry type is refused.
    pub fn fifo_has_reader(&self, name: &OsStr) -> Result<Option<bool>> {
        #[cfg(not(unix))]
        {
            let _ = name;
            anyhow::bail!("descriptor-relative FIFO probing is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            let Some(entry) = self.entry_no_follow(name)? else {
                return Ok(None);
            };
            if entry.entry_type != PinnedEntryType::Fifo {
                anyhow::bail!("{} is not a FIFO", self.path.join(name).display());
            }
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let fd = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    name_c.as_ptr(),
                    libc::O_WRONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd >= 0 {
                // Closing a writer that wrote nothing delivers no data.
                drop(unsafe { File::from_raw_fd(fd) });
                return Ok(Some(true));
            }
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::ENXIO) => Ok(Some(false)),
                Some(libc::ENOENT) => Ok(None),
                _ => Err(error)
                    .with_context(|| format!("probe FIFO {}", self.path.join(name).display())),
            }
        }
    }

    /// Write `bytes` to the FIFO `child/name` below this directory, opened
    /// write-only and non-blocking, relative to the pinned descriptor and not
    /// following a final symlink. Only the final entry's read and write
    /// access is needed, so a `child` directory that grants traversal alone
    /// is enough. `Ok(false)` means no process holds the FIFO open for
    /// reading, so nothing was written; the entry must be a FIFO.
    pub fn write_fifo_nonblocking(
        &self,
        child: &OsStr,
        name: &OsStr,
        bytes: &[u8],
    ) -> Result<bool> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (child, name, bytes);
            anyhow::bail!("descriptor-relative FIFO writes require Linux");
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::FileTypeExt as _;
            validate_child_name(child)?;
            validate_child_name(name)?;
            let relative = Path::new(child).join(name);
            // The child is pinned path-only, so search permission on it is
            // enough, and a symlink in its place is refused instead of
            // followed.
            let child_c = std::ffi::CString::new(child.as_bytes())?;
            let child_fd = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    child_c.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if child_fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("pin directory {}", self.path.join(child).display()));
            }
            let child_pin = unsafe { std::os::fd::OwnedFd::from_raw_fd(child_fd) };
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let fd = unsafe {
                libc::openat(
                    child_pin.as_raw_fd(),
                    name_c.as_ptr(),
                    libc::O_WRONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                let error = std::io::Error::last_os_error();
                return match error.raw_os_error() {
                    Some(libc::ENXIO) => Ok(false),
                    _ => Err(error).with_context(|| {
                        format!(
                            "open FIFO {} for writing",
                            self.path.join(&relative).display()
                        )
                    }),
                };
            }
            let mut file = unsafe { File::from_raw_fd(fd) };
            if !file.metadata()?.file_type().is_fifo() {
                anyhow::bail!("{} is not a FIFO", self.path.join(&relative).display());
            }
            file.write_all(bytes)
                .with_context(|| format!("write FIFO {}", self.path.join(&relative).display()))?;
            Ok(true)
        }
    }

    /// Publish one reserved child name as an ephemeral view of an exact
    /// inherited regular-file descriptor. The target contains only the
    /// process-local descriptor coordinate; file bytes never enter the
    /// filesystem. This operation never infers ownership from a symlink target:
    /// only the live returned handle may remove the entry it created.
    pub fn install_ephemeral_descriptor_file_link(
        &self,
        name: &OsStr,
        source: &crate::InheritedDescriptorAuthority,
    ) -> Result<EphemeralDescriptorFileLink> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (name, source);
            anyhow::bail!("ephemeral descriptor file links require Linux");
        }
        #[cfg(target_os = "linux")]
        {
            validate_child_name(name)?;
            source.regular_file_observation()?;
            let descriptor = source.inherited_descriptor().map_err(anyhow::Error::msg)?;
            let target = format!("/proc/self/fd/{descriptor}").into_bytes();
            if self.entry_no_follow(name)?.is_some() {
                anyhow::bail!("ephemeral descriptor link destination is already occupied");
            }
            self.create_symlink(name, &target)?;
            if self.read_symlink_target(name, 64)?.as_deref() != Some(target.as_slice()) {
                anyhow::bail!("ephemeral descriptor link changed during publication");
            }
            Ok(EphemeralDescriptorFileLink {
                parent: self.try_clone()?,
                name: name.to_os_string(),
                target,
                source: source.clone(),
                active: true,
            })
        }
    }

    /// Read one exact ephemeral descriptor-file link published by
    /// [`Self::install_ephemeral_descriptor_file_link`].
    ///
    /// Unlike an ordinary no-follow file read, this capability intentionally
    /// accepts one descriptor-relative symlink whose target has the canonical
    /// `/proc/self/fd/N` shape. The inherited target must still be an immutable
    /// sealed regular file and the read remains byte-bounded. Callers receive
    /// bytes, never a raw descriptor or ambient pathname authority.
    pub fn read_ephemeral_descriptor_file_link(
        &self,
        name: &OsStr,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (name, max_bytes);
            anyhow::bail!("ephemeral descriptor file links require Linux");
        }
        #[cfg(target_os = "linux")]
        {
            const PREFIX: &str = "/proc/self/fd/";
            let target = self
                .read_symlink_target(name, 64)?
                .ok_or_else(|| anyhow::anyhow!("ephemeral descriptor file link is missing"))?;
            let target = std::str::from_utf8(&target)
                .context("ephemeral descriptor file link target is not UTF-8")?;
            let coordinate = target.strip_prefix(PREFIX).ok_or_else(|| {
                anyhow::anyhow!("ephemeral descriptor file link target is invalid")
            })?;
            let descriptor = coordinate
                .parse::<u32>()
                .context("ephemeral descriptor file link coordinate is invalid")?;
            if descriptor <= libc::STDERR_FILENO as u32 || target != format!("{PREFIX}{descriptor}")
            {
                anyhow::bail!("ephemeral descriptor file link target is not canonical");
            }
            crate::sandbox::read_sealed_inherited_descriptor(descriptor, max_bytes)
                .map_err(anyhow::Error::msg)
                .context("read sealed ephemeral descriptor file")
        }
    }

    pub fn open_child_directory(&self, name: &OsStr) -> Result<Option<Self>> {
        #[cfg(not(unix))]
        {
            let _ = name;
            anyhow::bail!("secure child-directory opening is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            validate_child_name(name)?;
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let path = self.path.join(name);
            if let Some(directory) = open_child_directory(&self.directory, &name_c, &path)? {
                return Ok(Some(Self {
                    path,
                    directory,
                    path_binding_required: self.path_binding_required,
                }));
            }
            if open_regular_at(&self.directory, &name_c, &path)?.is_some() {
                anyhow::bail!(
                    "secure child expected to be a directory but is a regular file: {}",
                    path.display()
                );
            }
            Ok(None)
        }
    }

    /// Open one direct child as either a pinned directory or regular file.
    /// Missing entries return `None`; links and special files fail closed.
    pub fn open_entry(&self, name: &OsStr, writable: bool) -> Result<Option<PinnedDirectoryEntry>> {
        #[cfg(not(unix))]
        {
            let _ = (name, writable);
            anyhow::bail!("secure mixed-entry opening is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            validate_child_name(name)?;
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let path = self.path.join(name);
            if let Some(directory) = open_child_directory(&self.directory, &name_c, &path)? {
                return Ok(Some(PinnedDirectoryEntry::Directory(Self {
                    path,
                    directory,
                    path_binding_required: self.path_binding_required,
                })));
            }
            open_regular_at_flags(
                &self.directory,
                &name_c,
                &path,
                if writable {
                    libc::O_RDWR
                } else {
                    libc::O_RDONLY
                },
                0,
                0,
            )
            .map(|file| file.map(PinnedDirectoryEntry::Regular))
        }
    }

    /// Open one existing regular child relative to this pinned directory.
    pub fn open_regular(&self, name: &OsStr, writable: bool) -> Result<Option<File>> {
        #[cfg(not(unix))]
        {
            let _ = (name, writable);
            anyhow::bail!("secure regular-file opening is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            validate_child_name(name)?;
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            open_regular_at_flags(
                &self.directory,
                &name_c,
                &self.path.join(name),
                if writable {
                    libc::O_RDWR
                } else {
                    libc::O_RDONLY
                },
                0,
                0,
            )
        }
    }

    /// Open one existing regular child and retain both its descriptor and its
    /// descriptor-relative diagnostic identity.
    pub fn open_pinned_regular(
        &self,
        name: &OsStr,
        writable: bool,
    ) -> Result<Option<PinnedRegularFile>> {
        let file = self.open_regular(name, writable)?;
        Ok(file.map(|file| PinnedRegularFile {
            path: self.path.join(name),
            name: name.to_os_string(),
            file,
        }))
    }

    /// Open one normalized regular-file descendant without following any
    /// component through a symlink. The returned authority retains the exact
    /// file descriptor and its descriptor-relative coordinate; callers do not
    /// need to reconstruct traversal from raw `openat` operations.
    pub fn open_pinned_regular_descendant(
        &self,
        relative: &Path,
        writable: bool,
    ) -> Result<Option<PinnedRegularFile>> {
        #[cfg(not(unix))]
        {
            let _ = (relative, writable);
            anyhow::bail!("descriptor-relative descendant opening is unavailable")
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;

            let mut components = relative.components().peekable();
            let mut directory = self
                .directory
                .try_clone()
                .with_context(|| format!("clone pinned directory {}", self.path.display()))?;
            let mut display = self.path.clone();
            while let Some(component) = components.next() {
                let std::path::Component::Normal(name) = component else {
                    anyhow::bail!(
                        "pinned regular descendant path is not normalized: {}",
                        relative.display()
                    );
                };
                if components.peek().is_none() {
                    let name_c = std::ffi::CString::new(name.as_bytes())?;
                    let file = open_regular_at_flags(
                        &directory,
                        &name_c,
                        &display.join(name),
                        if writable {
                            libc::O_RDWR
                        } else {
                            libc::O_RDONLY
                        },
                        0,
                        0,
                    )?;
                    return Ok(file.map(|file| PinnedRegularFile {
                        path: display.join(name),
                        name: name.to_os_string(),
                        file,
                    }));
                }
                let name_c = std::ffi::CString::new(name.as_bytes())?;
                let child_path = display.join(name);
                let Some(child) = open_child_directory(&directory, &name_c, &child_path)? else {
                    return Ok(None);
                };
                directory = child;
                display = child_path;
            }
            anyhow::bail!("pinned regular descendant path is empty")
        }
    }

    /// Consume this exact directory authority into a descriptor-rooted child
    /// path without reopening its ambient namespace name.
    pub fn into_inherited_descriptor_path(
        self,
    ) -> Result<crate::exec::InheritedDescriptorAuthority> {
        crate::exec::inherited_descriptor_path(self.directory).map_err(anyhow::Error::msg)
    }

    pub fn inherited_descriptor_authority(
        &self,
    ) -> Result<crate::exec::InheritedDescriptorAuthority> {
        #[cfg(not(unix))]
        anyhow::bail!("inherited descriptor authority is unavailable on this platform");
        #[cfg(unix)]
        {
            let lease = crate::exec::try_retain_fork_sensitive_descriptors()?;
            let file = self.directory.try_clone()?;
            crate::exec::InheritedDescriptorAuthority::from_owned_file(file, &lease)
                .map_err(anyhow::Error::msg)
        }
    }

    /// Open and register an exact child mount descriptor before another
    /// attachment may fork. Ordinary byte-stream callers keep open_regular.
    pub fn open_inherited_mount_entry(
        &self,
        name: &OsStr,
    ) -> Result<Option<crate::exec::InheritedDescriptorAuthority>> {
        #[cfg(not(unix))]
        {
            let _ = name;
            anyhow::bail!("inherited mount authority is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            let lease = crate::exec::try_retain_fork_sensitive_descriptors()?;
            self.open_mount_entry(name)?
                .map(|file| {
                    crate::exec::InheritedDescriptorAuthority::from_owned_file(file, &lease)
                        .map_err(anyhow::Error::msg)
                })
                .transpose()
        }
    }

    pub fn open_inherited_regular(
        &self,
        name: &OsStr,
        writable: bool,
    ) -> Result<Option<crate::exec::InheritedDescriptorAuthority>> {
        #[cfg(not(unix))]
        {
            let _ = (name, writable);
            anyhow::bail!("inherited descriptor authority is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            let lease = crate::exec::try_retain_fork_sensitive_descriptors()?;
            self.open_regular(name, writable)?
                .map(|file| {
                    crate::exec::InheritedDescriptorAuthority::from_owned_file(file, &lease)
                        .map_err(anyhow::Error::msg)
                })
                .transpose()
        }
    }

    /// Pin one direct child as an `O_PATH` mount source. Regular files,
    /// directories, and Unix sockets are accepted; links and special devices
    /// are rejected. The returned descriptor remains bound to the exact entry
    /// inode even if its ordinary pathname is later replaced.
    pub fn open_mount_entry(&self, name: &OsStr) -> Result<Option<File>> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            anyhow::bail!("descriptor-pinned mount entries are available only on Linux");
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::FileTypeExt as _;

            validate_child_name(name)?;
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let descriptor = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    name_c.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if descriptor < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::NotFound {
                    return Ok(None);
                }
                return Err(error).with_context(|| {
                    format!("pin secure mount entry {}", self.path.join(name).display())
                });
            }
            let file = unsafe { File::from_raw_fd(descriptor) };
            let file_type = file.metadata()?.file_type();
            if !(file_type.is_file() || file_type.is_dir() || file_type.is_socket()) {
                anyhow::bail!(
                    "secure mount entry is not a regular file, directory, or Unix socket: {}",
                    self.path.join(name).display()
                );
            }
            Ok(Some(file))
        }
    }

    /// Create and publish one regular file without replacing an existing
    /// entry. A successful create returns the still-open exact inode; `None`
    /// means another entry already owns the target name. Errors after file
    /// acquisition retain the original parent/file in AtomicRegularCreationFailure.
    /// Caller-enforced namespace exclusion is required to attribute the named
    /// publication to that original inode through rename and acknowledgement.
    pub fn atomic_create_regular(
        &self,
        name: &OsStr,
        bytes: &[u8],
        mode: u32,
        purpose: TempPurpose,
    ) -> Result<Option<File>> {
        #[cfg(not(unix))]
        {
            let _ = (name, bytes, mode, purpose);
            anyhow::bail!("secure atomic creation is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            validate_child_name(name)?;
            // Occupancy is metadata only. Opening and dropping an incumbent
            // data descriptor can release this process's POSIX locks if the
            // name aliases a SQLite role; regular-file refusal must precede
            // any acquisition of that incumbent.
            let occupied = || -> Result<bool> {
                let Some(entry) = self.entry_no_follow(name)? else {
                    return Ok(false);
                };
                anyhow::ensure!(
                    entry.entry_type == PinnedEntryType::Regular,
                    "secure atomic creation target is not a regular file: {}",
                    self.path.join(name).display()
                );
                Ok(true)
            };
            if occupied()? {
                return Ok(None);
            }
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let temp_name = temp_name::next_secure_temp_name(purpose)?;
            let target_coordinate = name.to_os_string();
            let temporary_coordinate = OsString::from(temp_name.to_string_lossy().into_owned());
            // Acquire parent custody BEFORE the first file effect.
            let original_parent = self.try_clone()?;
            let descriptor = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    temp_name.as_ptr(),
                    libc::O_RDWR
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    mode,
                )
            };
            if descriptor < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("create secure temp in {}", self.path.display()));
            }
            let mut temp = unsafe { File::from_raw_fd(descriptor) };
            let mut phase = AtomicRegularCreationPhase::TemporaryCreated;
            let result = (|| -> Result<bool> {
                temp.write_all(bytes)?;
                temp.set_permissions(std::fs::Permissions::from_mode(mode))?;
                temp.sync_all()?;
                crate::test_hooks::atomic_create_hook_point(purpose, name)?;
                phase = AtomicRegularCreationPhase::PublicationAttempted;
                match publish_temp_without_replacement(
                    &self.directory,
                    &temp_name,
                    &name_c,
                    &self.path.join(name),
                ) {
                    Ok(()) => {
                        phase = AtomicRegularCreationPhase::NamespacePublished;
                        #[cfg(all(test, target_os = "linux"))]
                        if FAIL_ATOMIC_CREATE_PARENT_SYNC.with(|slot| slot.replace(false)) {
                            anyhow::bail!("injected atomic publication parent-sync failure");
                        }
                        self.directory.sync_all()?;
                        Ok(true)
                    }
                    Err(error)
                        if occupied()?
                            && error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                                error.kind() == std::io::ErrorKind::AlreadyExists
                            }) =>
                    {
                        Ok(false)
                    }
                    Err(error) => Err(error),
                }
            })();
            let acknowledged = match result {
                Ok(true) => return Ok(Some(temp)),
                Ok(false) => {
                    phase = AtomicRegularCreationPhase::CollisionCleanup;
                    // Only dispose this exact unpublished inode; report any
                    // removal/durability uncertainty with its original pin.
                    self.remove_if_same(&temporary_coordinate, &temp)
                }
                Err(error) => Err(error),
            };
            match acknowledged {
                Ok(()) => Ok(None),
                Err(error) => Err(anyhow::Error::new(AtomicRegularCreationFailure {
                    error,
                    parent: original_parent,
                    target_name: target_coordinate,
                    temporary_name: temporary_coordinate,
                    file: temp,
                    phase,
                })),
            }
        }
    }

    /// Typed counterpart to [`Self::atomic_create_regular`]. The returned
    /// child coordinate and exact created inode remain one Lillux authority.
    pub fn atomic_create_pinned_regular(
        &self,
        name: &OsStr,
        bytes: &[u8],
        mode: u32,
        purpose: TempPurpose,
    ) -> Result<Option<PinnedRegularFile>> {
        Ok(self
            .atomic_create_regular(name, bytes, mode, purpose)?
            .map(|file| PinnedRegularFile {
                path: self.path.join(name),
                name: name.to_os_string(),
                file,
            }))
    }

    /// Reserve a previously absent mount target in an owner-private directory.
    /// Never adopts an incumbent, including an empty file from an older run.
    /// A process crash leaves ordinary retained state; callers must not infer
    /// recovery ownership from its name, mode or contents.
    pub fn reserve_empty_mount_target(&self, name: &OsStr) -> Result<EmptyMountTargetReservation> {
        self.require_owner_private_directory()?;
        // Acquire the cleanup owner before publishing anything.
        let parent = self.try_clone()?;
        let target = self
            .atomic_create_pinned_regular(name, b"", 0o400, MOUNT_TARGET_TEMP_PURPOSE)?
            .context("mount target reservation destination is already occupied")?;
        Ok(EmptyMountTargetReservation {
            parent,
            target: Some(target),
        })
    }

    /// Stream and publish one bounded regular file without replacing an
    /// existing entry. The temporary inode is created relative to this pinned
    /// directory, fsynced, and renamed without replacement. A body exceeding
    /// `maximum_bytes` is rejected before namespace publication.
    pub fn atomic_create_regular_from_reader<R: Read>(
        &self,
        name: &OsStr,
        reader: &mut R,
        maximum_bytes: u64,
        mode: u32,
        purpose: TempPurpose,
    ) -> Result<Option<(File, u64)>> {
        #[cfg(not(unix))]
        {
            let _ = (name, reader, maximum_bytes, mode, purpose);
            anyhow::bail!("secure streamed atomic creation is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            if maximum_bytes == 0 {
                anyhow::bail!("secure streamed atomic creation requires a positive byte bound");
            }
            validate_child_name(name)?;
            if self.open_regular(name, false)?.is_some() {
                return Ok(None);
            }
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let temp_name = temp_name::next_secure_temp_name(purpose)?;
            let descriptor = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    temp_name.as_ptr(),
                    libc::O_RDWR
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    mode,
                )
            };
            if descriptor < 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("create secure streamed temp in {}", self.path.display())
                });
            }
            let mut temp = unsafe { File::from_raw_fd(descriptor) };
            let result = (|| -> Result<Option<u64>> {
                let sentinel_bound = maximum_bytes
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("streamed byte bound overflow"))?;
                let copied = std::io::copy(&mut reader.take(sentinel_bound), &mut temp)?;
                if copied > maximum_bytes {
                    anyhow::bail!(
                        "secure streamed regular file exceeds the {maximum_bytes}-byte bound"
                    );
                }
                temp.set_permissions(std::fs::Permissions::from_mode(mode))?;
                temp.sync_all()?;
                crate::test_hooks::atomic_create_hook_point(purpose, name)?;
                match publish_temp_without_replacement(
                    &self.directory,
                    &temp_name,
                    &name_c,
                    &self.path.join(name),
                ) {
                    Ok(()) => {
                        self.directory.sync_all()?;
                        Ok(Some(copied))
                    }
                    Err(error)
                        if self.open_regular(name, false)?.is_some()
                            && error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                                error.kind() == std::io::ErrorKind::AlreadyExists
                            }) =>
                    {
                        Ok(None)
                    }
                    Err(error) => Err(error),
                }
            })();
            match result {
                Ok(Some(copied)) => Ok(Some((temp, copied))),
                Ok(None) => {
                    unsafe {
                        libc::unlinkat(self.directory.as_raw_fd(), temp_name.as_ptr(), 0);
                    }
                    Ok(None)
                }
                Err(error) => {
                    unsafe {
                        libc::unlinkat(self.directory.as_raw_fd(), temp_name.as_ptr(), 0);
                    }
                    Err(error)
                }
            }
        }
    }

    /// Stream and publish one bounded regular file while retaining its typed
    /// descriptor authority. This is the pinned counterpart to
    /// [`Self::atomic_create_regular_from_reader`]; callers that pass the
    /// result across an authority boundary do not need to erase the exact
    /// inode into a bare [`File`] or reopen its ambient pathname.
    pub fn atomic_create_pinned_regular_from_reader<R: Read>(
        &self,
        name: &OsStr,
        reader: &mut R,
        maximum_bytes: u64,
        mode: u32,
        purpose: TempPurpose,
    ) -> Result<Option<(PinnedRegularFile, u64)>> {
        let Some((mut file, copied)) =
            self.atomic_create_regular_from_reader(name, reader, maximum_bytes, mode, purpose)?
        else {
            return Ok(None);
        };
        file.rewind()?;
        Ok(Some((
            PinnedRegularFile {
                path: self.path.join(name),
                name: name.to_os_string(),
                file,
            },
            copied,
        )))
    }

    /// Open or create one regular child while retaining this directory inode.
    pub fn open_regular_create(
        &self,
        name: &OsStr,
        writable: bool,
        create_new: bool,
        mode: u32,
    ) -> Result<File> {
        #[cfg(not(unix))]
        {
            let _ = (name, writable, create_new, mode);
            anyhow::bail!("secure regular-file creation is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            validate_child_name(name)?;
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let create_flags = libc::O_CREAT | if create_new { libc::O_EXCL } else { 0 };
            open_regular_at_flags(
                &self.directory,
                &name_c,
                &self.path.join(name),
                if writable {
                    libc::O_RDWR
                } else {
                    libc::O_RDONLY
                },
                create_flags,
                mode,
            )?
            .ok_or_else(|| anyhow::anyhow!("created regular file disappeared"))
        }
    }

    /// Open or create one regular child as an exact typed authority.
    ///
    /// This is the create counterpart to [`Self::open_pinned_regular`]. It is
    /// intended for descriptor-scoped leases and locks whose OS mechanics
    /// must not escape into the caller.
    pub fn open_pinned_regular_create(
        &self,
        name: &OsStr,
        writable: bool,
        create_new: bool,
        mode: u32,
    ) -> Result<PinnedRegularFile> {
        let file = self.open_regular_create(name, writable, create_new, mode)?;
        Ok(PinnedRegularFile {
            path: self.path.join(name),
            name: name.to_os_string(),
            file,
        })
    }

    /// Materialize one already-open immutable regular file as a new child.
    ///
    /// A descriptor-to-descriptor reflink is attempted first. When that
    /// filesystem operation is unavailable, the caller-owned aggregate copy
    /// allowance is charged before any bytes are copied. The source and target
    /// identities are revalidated before return.
    pub fn materialize_private_regular_child(
        &self,
        name: &OsStr,
        source: &File,
        expected_size: u64,
        mode: u32,
        remaining_copy_bytes: &mut u64,
    ) -> Result<PrivateFileMaterialization> {
        let source_observation = observe_open_regular_file(source)?;
        if source_observation.size() != expected_size {
            anyhow::bail!(
                "private materialization source size {} differs from admitted size {expected_size}",
                source_observation.size()
            );
        }
        let mut target = self.open_regular_create(name, true, true, 0o600)?;
        let result = (|| {
            let outcome = if try_reflink_regular_file(source, &target)? {
                PrivateFileMaterialization::Reflink
            } else {
                if expected_size > *remaining_copy_bytes {
                    anyhow::bail!(
                        "private materialization fallback copy requires {expected_size} bytes but only {} bytes remain",
                        *remaining_copy_bytes
                    );
                }
                target.set_len(0)?;
                target.rewind()?;
                let mut source = source.try_clone()?;
                source.rewind()?;
                let copied = std::io::copy(
                    &mut source.take(expected_size.saturating_add(1)),
                    &mut target,
                )?;
                if copied != expected_size {
                    anyhow::bail!(
                        "private materialization source changed size while copying: expected {expected_size}, copied {copied}"
                    );
                }
                *remaining_copy_bytes -= expected_size;
                PrivateFileMaterialization::Copied
            };
            ensure_open_regular_file_unchanged(source, &source_observation)?;
            if target.metadata()?.len() != expected_size {
                anyhow::bail!("private materialization target has the wrong size");
            }
            set_open_regular_file_mode(&target, mode)?;
            self.ensure_regular_entry_matches(name, Some(&target))?;
            Ok(outcome)
        })();
        if result.is_err() {
            let _ = self.remove_if_same(name, &target);
        }
        result
    }

    /// Publish an already-open regular file from another pinned directory as a
    /// create-only hard link. This is used to promote a fully written CAS
    /// staging file after its content address is known. `false` means the
    /// target name already exists and must be verified by the caller.
    pub fn publish_regular_link_from(
        &self,
        target_name: &OsStr,
        source_directory: &PinnedDirectory,
        source_name: &OsStr,
        expected_source: &File,
    ) -> Result<bool> {
        #[cfg(not(unix))]
        {
            let _ = (target_name, source_directory, source_name, expected_source);
            anyhow::bail!("secure linked publication is unavailable on this platform")
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;

            validate_child_name(target_name)?;
            validate_child_name(source_name)?;
            let source_name_c = std::ffi::CString::new(source_name.as_bytes())?;
            let target_name_c = std::ffi::CString::new(target_name.as_bytes())?;
            ensure_entry_matches(
                &source_directory.directory,
                &source_name_c,
                Some(expected_source),
                &source_directory.path.join(source_name),
            )?;
            if unsafe {
                libc::linkat(
                    source_directory.directory.as_raw_fd(),
                    source_name_c.as_ptr(),
                    self.directory.as_raw_fd(),
                    target_name_c.as_ptr(),
                    0,
                )
            } != 0
            {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    return Ok(false);
                }
                return Err(error).with_context(|| {
                    format!(
                        "publish secure staged file {} as {}",
                        source_directory.path.join(source_name).display(),
                        self.path.join(target_name).display()
                    )
                });
            }
            self.directory.sync_all()?;
            source_directory.remove_if_same(source_name, expected_source)?;
            Ok(true)
        }
    }

    /// Create a hard link from one exact named regular file in a pinned source
    /// directory under one validated child name of this exact directory inode.
    /// Both directory descriptors and the expected source file stay pinned for
    /// the entire operation, so neither side can be rebound by replacing an
    /// ambient pathname.
    ///
    /// An existing destination is accepted only when it is the same regular
    /// inode as `source`.
    pub fn link_regular_from(
        &self,
        target_name: &OsStr,
        source_directory: &PinnedDirectory,
        source_name: &OsStr,
        expected_source: &File,
    ) -> Result<()> {
        #[cfg(not(unix))]
        {
            let _ = (target_name, source_directory, source_name, expected_source);
            anyhow::bail!("secure hard linking is unavailable on this platform")
        }
        #[cfg(unix)]
        {
            validate_child_name(target_name)?;
            validate_child_name(source_name)?;
            let source_name_c = std::ffi::CString::new(source_name.as_bytes())?;
            let target_name_c = std::ffi::CString::new(target_name.as_bytes())?;
            ensure_entry_matches(
                &source_directory.directory,
                &source_name_c,
                Some(expected_source),
                &source_directory.path.join(source_name),
            )?;
            if unsafe {
                libc::linkat(
                    source_directory.directory.as_raw_fd(),
                    source_name_c.as_ptr(),
                    self.directory.as_raw_fd(),
                    target_name_c.as_ptr(),
                    0,
                )
            } != 0
            {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(error).with_context(|| {
                        format!(
                            "link secure regular file {} into {}",
                            source_directory.path.join(source_name).display(),
                            self.path.join(target_name).display()
                        )
                    });
                }
                let existing = self.open_regular(target_name, false)?.ok_or_else(|| {
                    anyhow::anyhow!(
                        "existing hard-link destination is not a regular file: {}",
                        self.path.join(target_name).display()
                    )
                })?;
                use std::os::unix::fs::MetadataExt as _;
                let source_metadata = expected_source.metadata()?;
                let existing_metadata = existing.metadata()?;
                if !existing_metadata.file_type().is_file()
                    || source_metadata.dev() != existing_metadata.dev()
                    || source_metadata.ino() != existing_metadata.ino()
                {
                    anyhow::bail!(
                        "destination conflicts with pinned source inode: {}",
                        self.path.join(target_name).display()
                    );
                }
            }
            self.directory.sync_all()?;
            Ok(())
        }
    }

    /// Publish one exact pinned child directory under another name in this
    /// same parent without replacing an existing entry. The parent descriptor
    /// and expected source inode are retained across the whole operation.
    pub fn rename_child_directory_noreplace(
        &self,
        source_name: &OsStr,
        target_name: &OsStr,
        expected_source: &Self,
    ) -> crate::atomic_fs::AtomicMutationResult<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (source_name, target_name, expected_source);
            return Err(crate::atomic_fs::AtomicMutationError::before(
                anyhow::anyhow!(
                    "descriptor-relative no-replace rename is unavailable on this platform"
                ),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt as _;

            validate_child_name(source_name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            validate_child_name(target_name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let source_name_c = std::ffi::CString::new(source_name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let target_name_c = std::ffi::CString::new(target_name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let current = self
                .open_child_directory(source_name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?
                .ok_or_else(|| anyhow::anyhow!("rename source directory disappeared"))
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let current_metadata = current
                .directory
                .metadata()
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let expected_metadata = expected_source
                .directory
                .metadata()
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            if current_metadata.dev() != expected_metadata.dev()
                || current_metadata.ino() != expected_metadata.ino()
            {
                return Err(crate::atomic_fs::AtomicMutationError::before(
                    anyhow::anyhow!(
                        "rename source directory changed before publication: {}",
                        self.path.join(source_name).display()
                    ),
                ));
            }
            if unsafe {
                libc::renameat2(
                    self.directory.as_raw_fd(),
                    source_name_c.as_ptr(),
                    self.directory.as_raw_fd(),
                    target_name_c.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } != 0
            {
                return Err(crate::atomic_fs::AtomicMutationError::before(
                    anyhow::Error::new(std::io::Error::last_os_error()).context(format!(
                        "publish pinned directory {} as {}",
                        self.path.join(source_name).display(),
                        self.path.join(target_name).display()
                    )),
                ));
            }
            self.directory
                .sync_all()
                .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
            Ok(())
        }
    }

    /// Move one exact pinned regular child to a new name in the same directory
    /// without replacing any existing entry. Namespace publication is atomic;
    /// callers can therefore recover a crash by observing either source or
    /// destination, never a link-then-unlink intermediate state.
    pub fn rename_regular_child_noreplace_atomic(
        &self,
        source_name: &OsStr,
        target_name: &OsStr,
        expected_source: &File,
    ) -> crate::atomic_fs::AtomicMutationResult<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (source_name, target_name, expected_source);
            return Err(crate::atomic_fs::AtomicMutationError::before(
                anyhow::anyhow!(
                    "descriptor-relative no-replace regular rename is unavailable on this platform"
                ),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            validate_child_name(source_name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            validate_child_name(target_name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let source_name_c = std::ffi::CString::new(source_name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let target_name_c = std::ffi::CString::new(target_name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            ensure_entry_matches(
                &self.directory,
                &source_name_c,
                Some(expected_source),
                &self.path.join(source_name),
            )
            .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            if unsafe {
                libc::renameat2(
                    self.directory.as_raw_fd(),
                    source_name_c.as_ptr(),
                    self.directory.as_raw_fd(),
                    target_name_c.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } != 0
            {
                return Err(crate::atomic_fs::AtomicMutationError::before(
                    anyhow::Error::new(std::io::Error::last_os_error()).context(format!(
                        "preserve pinned regular file {} as {}",
                        self.path.join(source_name).display(),
                        self.path.join(target_name).display()
                    )),
                ));
            }
            self.directory
                .sync_all()
                .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
            Ok(())
        }
    }

    /// Move one exact regular entry from `source_directory` into this pinned
    /// directory, atomically replacing an existing regular target. Both parent
    /// descriptors and the source inode remain pinned through the mutation.
    pub fn rename_regular_from(
        &self,
        target_name: &OsStr,
        source_directory: &PinnedDirectory,
        source_name: &OsStr,
        expected_source: &File,
    ) -> Result<()> {
        self.rename_regular_from_atomic(target_name, source_directory, source_name, expected_source)
            .map_err(Into::into)
    }

    /// Commit-aware form of [`Self::rename_regular_from`].
    pub fn rename_regular_from_atomic(
        &self,
        target_name: &OsStr,
        source_directory: &PinnedDirectory,
        source_name: &OsStr,
        expected_source: &File,
    ) -> crate::atomic_fs::AtomicMutationResult<()> {
        #[cfg(not(unix))]
        {
            let _ = (target_name, source_directory, source_name, expected_source);
            return Err(crate::atomic_fs::AtomicMutationError::before(
                anyhow::anyhow!(
                    "descriptor-relative regular rename is unavailable on this platform"
                ),
            ));
        }
        #[cfg(unix)]
        {
            validate_child_name(target_name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            validate_child_name(source_name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let source_name_c = std::ffi::CString::new(source_name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let target_name_c = std::ffi::CString::new(target_name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            ensure_entry_matches(
                &source_directory.directory,
                &source_name_c,
                Some(expected_source),
                &source_directory.path.join(source_name),
            )
            .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            if matches!(
                self.open_entry(target_name, false)
                    .map_err(crate::atomic_fs::AtomicMutationError::before)?,
                Some(PinnedDirectoryEntry::Directory(_))
            ) {
                return Err(crate::atomic_fs::AtomicMutationError::before(
                    anyhow::anyhow!(
                        "regular rename target is a directory: {}",
                        self.path.join(target_name).display()
                    ),
                ));
            }
            if unsafe {
                libc::renameat(
                    source_directory.directory.as_raw_fd(),
                    source_name_c.as_ptr(),
                    self.directory.as_raw_fd(),
                    target_name_c.as_ptr(),
                )
            } != 0
            {
                return Err(crate::atomic_fs::AtomicMutationError::before(
                    anyhow::Error::new(std::io::Error::last_os_error()).context(format!(
                        "move pinned regular file {} to {}",
                        source_directory.path.join(source_name).display(),
                        self.path.join(target_name).display()
                    )),
                ));
            }
            source_directory
                .directory
                .sync_all()
                .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
            if !self
                .is_same_directory(source_directory)
                .map_err(crate::atomic_fs::AtomicMutationError::durability)?
            {
                self.directory
                    .sync_all()
                    .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
            }
            Ok(())
        }
    }

    /// Replace an expected regular target, or create an expected-absent
    /// target, without ever overwriting an unexpected namespace entry.
    /// Existing targets are first moved to a private quarantine name and
    /// verified by inode before the source is published with NOREPLACE.
    pub fn replace_regular_from_if_matches_atomic<V>(
        &self,
        target_name: &OsStr,
        expected_target: Option<&File>,
        validate_expected_target: V,
        source_directory: &PinnedDirectory,
        source_name: &OsStr,
        expected_source: &File,
    ) -> crate::atomic_fs::AtomicMutationResult<()>
    where
        V: FnOnce(&File) -> Result<()>,
    {
        self.replace_regular_from_if_matches_named_atomic(
            QuarantineNaming::Recorded,
            target_name,
            expected_target,
            validate_expected_target,
            source_directory,
            source_name,
            expected_source,
        )
    }

    /// [`Self::replace_regular_from_if_matches_atomic`] for a person's own
    /// content: any legal name is accepted and a leftover records nothing.
    pub fn replace_regular_from_if_matches_plain_atomic<V>(
        &self,
        target_name: &OsStr,
        expected_target: Option<&File>,
        validate_expected_target: V,
        source_directory: &PinnedDirectory,
        source_name: &OsStr,
        expected_source: &File,
    ) -> crate::atomic_fs::AtomicMutationResult<()>
    where
        V: FnOnce(&File) -> Result<()>,
    {
        self.replace_regular_from_if_matches_named_atomic(
            QuarantineNaming::Plain,
            target_name,
            expected_target,
            validate_expected_target,
            source_directory,
            source_name,
            expected_source,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn replace_regular_from_if_matches_named_atomic<V>(
        &self,
        naming: QuarantineNaming,
        target_name: &OsStr,
        expected_target: Option<&File>,
        validate_expected_target: V,
        source_directory: &PinnedDirectory,
        source_name: &OsStr,
        expected_source: &File,
    ) -> crate::atomic_fs::AtomicMutationResult<()>
    where
        V: FnOnce(&File) -> Result<()>,
    {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                naming,
                target_name,
                expected_target,
                validate_expected_target,
                source_directory,
                source_name,
                expected_source,
            );
            return Err(crate::atomic_fs::AtomicMutationError::before(
                anyhow::anyhow!("conditional regular replacement requires Linux renameat2"),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            validate_child_name(target_name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            validate_child_name(source_name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let target_name_c = std::ffi::CString::new(target_name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let source_name_c = std::ffi::CString::new(source_name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            ensure_entry_matches(
                &source_directory.directory,
                &source_name_c,
                Some(expected_source),
                &source_directory.path.join(source_name),
            )
            .map_err(crate::atomic_fs::AtomicMutationError::before)?;

            let Some(expected_target) = expected_target else {
                rename_noreplace_between(
                    &source_directory.directory,
                    &source_name_c,
                    &self.directory,
                    &target_name_c,
                )
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
                source_directory
                    .directory
                    .sync_all()
                    .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
                if !self
                    .is_same_directory(source_directory)
                    .map_err(crate::atomic_fs::AtomicMutationError::durability)?
                {
                    self.directory
                        .sync_all()
                        .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
                }
                return Ok(());
            };

            let (quarantine_name, quarantine_name_c) =
                self.move_regular_to_unique_quarantine(naming, &target_name_c)?;
            let identity_check = ensure_entry_matches(
                &self.directory,
                &quarantine_name_c,
                Some(expected_target),
                &self.path.join(&quarantine_name),
            );
            if let Err(error) = identity_check {
                return match restore_quarantined_regular(
                    &self.directory,
                    &quarantine_name_c,
                    &target_name_c,
                ) {
                    Ok(()) => Err(crate::atomic_fs::AtomicMutationError::before(
                        error.context("conditional replace target changed before commit"),
                    )),
                    Err(restore) => Err(crate::atomic_fs::AtomicMutationError::namespace_changed(
                        anyhow::anyhow!(
                            "conditional replace refused an unexpected target; it remains preserved as {} because restoration raced: {error:#}; {restore:#}",
                            self.path.join(&quarantine_name).display()
                        ),
                    )),
                };
            }
            if let Err(error) = validate_expected_target(expected_target) {
                return match restore_quarantined_regular(
                    &self.directory,
                    &quarantine_name_c,
                    &target_name_c,
                ) {
                    Ok(()) => Err(crate::atomic_fs::AtomicMutationError::before(
                        error.context("conditional replace target content changed before commit"),
                    )),
                    Err(restore) => Err(crate::atomic_fs::AtomicMutationError::namespace_changed(
                        anyhow::anyhow!(
                            "conditional replace refused changed target content; it remains preserved as {} because restoration raced: {error:#}; {restore:#}",
                            self.path.join(&quarantine_name).display()
                        ),
                    )),
                };
            }

            if let Err(error) = rename_noreplace_between(
                &source_directory.directory,
                &source_name_c,
                &self.directory,
                &target_name_c,
            ) {
                return match restore_quarantined_regular(
                    &self.directory,
                    &quarantine_name_c,
                    &target_name_c,
                ) {
                    Ok(()) => Err(crate::atomic_fs::AtomicMutationError::before(
                        anyhow::Error::new(error)
                            .context("conditional replace target was occupied before publication"),
                    )),
                    Err(restore) => Err(crate::atomic_fs::AtomicMutationError::namespace_changed(
                        anyhow::anyhow!(
                            "conditional replace did not publish; the verified prior target remains preserved as {} because restoration raced: {error:#}; {restore:#}",
                            self.path.join(&quarantine_name).display()
                        ),
                    )),
                };
            }
            if unsafe { libc::unlinkat(self.directory.as_raw_fd(), quarantine_name_c.as_ptr(), 0) }
                != 0
            {
                return Err(crate::atomic_fs::AtomicMutationError::durability(
                    anyhow::Error::new(std::io::Error::last_os_error()).context(format!(
                        "remove replaced target quarantine {}",
                        self.path.join(quarantine_name).display()
                    )),
                ));
            }
            source_directory
                .directory
                .sync_all()
                .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
            if !self
                .is_same_directory(source_directory)
                .map_err(crate::atomic_fs::AtomicMutationError::durability)?
            {
                self.directory
                    .sync_all()
                    .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
            }
            Ok(())
        }
    }

    #[cfg(target_os = "linux")]
    fn move_regular_to_unique_quarantine(
        &self,
        naming: QuarantineNaming,
        source_name: &std::ffi::CStr,
    ) -> crate::atomic_fs::AtomicMutationResult<(OsString, std::ffi::CString)> {
        for _ in 0..16 {
            let name = QuarantineLeftover::new_name(
                naming,
                source_name.to_bytes(),
                std::process::id(),
                crate::atomic_fs::next_temp_sequence(),
            )
            .map_err(|error| {
                crate::atomic_fs::AtomicMutationError::before(anyhow::Error::new(error))
            })?;
            let name_c = std::ffi::CString::new(name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            match rename_noreplace_between(&self.directory, source_name, &self.directory, &name_c) {
                Ok(()) => return Ok((name, name_c)),
                Err(error) if error.raw_os_error() == Some(libc::EEXIST) => continue,
                Err(error) => {
                    return Err(crate::atomic_fs::AtomicMutationError::before(error));
                }
            }
        }
        Err(crate::atomic_fs::AtomicMutationError::before(
            anyhow::anyhow!("could not reserve a unique regular-file quarantine name"),
        ))
    }

    /// Regular entries whose name is exactly a quarantine leftover (see
    /// [`QuarantineLeftover`]). A near-miss name is not listed, so the
    /// caller's strict scan still refuses it.
    pub fn quarantine_leftovers(&self) -> Result<Vec<QuarantineLeftover>> {
        let mut found = Vec::new();
        for entry in self.entries_no_follow()? {
            if entry.entry_type == PinnedEntryType::Regular
                && let Some(leftover) = QuarantineLeftover::parse(&entry.name)
            {
                found.push(leftover);
            }
        }
        found.sort_by_key(|leftover| (leftover.pid, leftover.sequence));
        Ok(found)
    }

    /// Read-only: every quarantine leftover in this directory and below, with
    /// its path (links are not followed; depth is bounded). Nothing is moved.
    pub fn quarantine_leftovers_tree(&self) -> Result<Vec<(PathBuf, QuarantineLeftover)>> {
        const MAX_DEPTH: usize = 12;
        fn walk(
            directory: &PinnedDirectory,
            depth: usize,
            found: &mut Vec<(PathBuf, QuarantineLeftover)>,
        ) -> Result<()> {
            for leftover in directory.quarantine_leftovers()? {
                found.push((directory.path().join(leftover.name()), leftover));
            }
            for entry in directory.entries_no_follow()? {
                if entry.entry_type != PinnedEntryType::Directory {
                    continue;
                }
                anyhow::ensure!(
                    depth < MAX_DEPTH,
                    "{} is nested deeper than {MAX_DEPTH} directories",
                    directory.path().join(&entry.name).display()
                );
                if let Some(child) = directory.open_child_directory(&entry.name)? {
                    walk(&child, depth + 1, found)?;
                }
            }
            Ok(())
        }
        let mut found = Vec::new();
        walk(self, 0, &mut found)?;
        Ok(found)
    }

    /// [`Self::settle_quarantine_leftovers`] over this directory and every
    /// directory below it (links are not followed; depth is bounded).
    pub fn settle_quarantine_leftovers_tree(&self, max_bytes: u64) -> Result<QuarantineSettlement> {
        const MAX_DEPTH: usize = 12;
        fn walk(
            directory: &PinnedDirectory,
            max_bytes: u64,
            depth: usize,
            report: &mut QuarantineSettlement,
        ) -> Result<()> {
            let here = directory.settle_quarantine_leftovers(max_bytes)?;
            report.restored.extend(here.restored);
            report.removed.extend(here.removed);
            for entry in directory.entries_no_follow()? {
                if entry.entry_type != PinnedEntryType::Directory {
                    continue;
                }
                anyhow::ensure!(
                    depth < MAX_DEPTH,
                    "{} is nested deeper than {MAX_DEPTH} directories",
                    directory.path().join(&entry.name).display()
                );
                if let Some(child) = directory.open_child_directory(&entry.name)? {
                    walk(&child, max_bytes, depth + 1, report)?;
                }
            }
            Ok(())
        }
        let mut report = QuarantineSettlement::default();
        walk(self, max_bytes, 0, &mut report)?;
        Ok(report)
    }

    /// Rename a leftover back to `target` without replacing anything.
    /// `Ok(false)` means `target` is occupied and nothing changed.
    pub fn restore_quarantine_leftover(
        &self,
        leftover: &QuarantineLeftover,
        target: &OsStr,
    ) -> Result<bool> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (leftover, target);
            anyhow::bail!("quarantine restore requires Linux renameat2");
        }
        #[cfg(target_os = "linux")]
        {
            validate_child_name(target)?;
            let from = std::ffi::CString::new(leftover.name.as_bytes())?;
            let to = std::ffi::CString::new(target.as_bytes())?;
            match rename_noreplace_between(&self.directory, &from, &self.directory, &to) {
                Ok(()) => {
                    self.directory.sync_all()?;
                    Ok(true)
                }
                Err(error) if error.raw_os_error() == Some(libc::EEXIST) => Ok(false),
                Err(error) => Err(anyhow::Error::new(error).context("restore quarantine leftover")),
            }
        }
    }

    /// Settle every leftover whose name records its original. Restoring is
    /// what the live failure path does, so it is always safe: the leftover is
    /// renamed back (never replacing anything). When the original name is now
    /// occupied, the leftover is removed only if the occupant is byte
    /// identical; otherwise this refuses naming both paths and keeps the
    /// leftover. A short-form (old build) leftover refuses with [`PlainQuarantineLeftover`]. Files over
    /// `max_bytes` are refused without being read whole. The caller proves no
    /// other process is using the directory.
    pub fn settle_quarantine_leftovers(&self, max_bytes: u64) -> Result<QuarantineSettlement> {
        let mut report = QuarantineSettlement::default();
        for leftover in self.quarantine_leftovers()? {
            let path = self.path.join(leftover.name());
            let Some(original) = leftover.original() else {
                return Err(anyhow::Error::new(PlainQuarantineLeftover { path }));
            };
            if self.restore_quarantine_leftover(&leftover, original)? {
                report.restored.push(path);
                continue;
            }
            let canonical = self.path.join(original);
            let mine = self.read_bounded_by_name(leftover.name(), max_bytes)?;
            let theirs = self.read_bounded_by_name(original, max_bytes)?;
            if mine == theirs {
                self.remove_quarantine_leftover(&leftover)?;
                report.removed.push(path);
            } else {
                anyhow::bail!(
                    "quarantine leftover {} differs from {}; resolve by hand",
                    path.display(),
                    canonical.display()
                );
            }
        }
        Ok(report)
    }

    fn read_bounded_by_name(&self, name: &OsStr, max_bytes: u64) -> Result<Vec<u8>> {
        use std::io::Read as _;
        let path = self.path.join(name);
        let file = self
            .open_regular(name, false)?
            .ok_or_else(|| anyhow::anyhow!("{} vanished while settling", path.display()))?;
        let mut bytes = Vec::new();
        (&file)
            .take(max_bytes + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("read {}", path.display()))?;
        anyhow::ensure!(
            bytes.len() as u64 <= max_bytes,
            "{} is larger than {max_bytes} bytes; refusing to settle it",
            path.display()
        );
        Ok(bytes)
    }

    /// Unlink a leftover (no-follow, by name in the pinned directory).
    pub fn remove_quarantine_leftover(&self, leftover: &QuarantineLeftover) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = leftover;
            anyhow::bail!("quarantine removal requires Linux");
        }
        #[cfg(target_os = "linux")]
        {
            let name = std::ffi::CString::new(leftover.name.as_bytes())?;
            if unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
                return Err(anyhow::Error::new(std::io::Error::last_os_error())
                    .context("remove quarantine leftover"));
            }
            self.directory.sync_all()?;
            Ok(())
        }
    }

    /// Enumerate a strict flat namespace and return open handles for every
    /// regular entry. Directories, links, sockets, and devices are errors.
    pub fn regular_files(&self) -> Result<Vec<PinnedRegularFile>> {
        self.regular_files_with_limit(None)
    }

    /// Bounded strict flat regular-file enumeration.
    pub fn regular_files_bounded(&self, max_entries: usize) -> Result<Vec<PinnedRegularFile>> {
        self.regular_files_with_limit(Some(max_entries))
    }

    fn regular_files_with_limit(
        &self,
        max_entries: Option<usize>,
    ) -> Result<Vec<PinnedRegularFile>> {
        #[cfg(not(unix))]
        anyhow::bail!("secure directory enumeration is unavailable on this platform");
        #[cfg(unix)]
        {
            let mut entries = Vec::new();
            let names = match max_entries {
                Some(max_entries) => directory_names_with_limit(&self.directory, max_entries)?,
                None => directory_names(&self.directory)?,
            };
            for name in names {
                validate_child_name(&name)?;
                let name_c = std::ffi::CString::new(name.as_bytes())?;
                let path = self.path.join(&name);
                let file = open_regular_at(&self.directory, &name_c, &path)?
                    .ok_or_else(|| anyhow::anyhow!("secure directory entry disappeared"))?;
                entries.push(PinnedRegularFile { path, name, file });
            }
            Ok(entries)
        }
    }

    /// Atomically publish bytes relative to this pinned directory. `expected`
    /// binds replacement to the exact previously-opened inode; `None` requires
    /// the name to remain absent.
    pub fn atomic_write_if_same(
        &self,
        name: &OsStr,
        expected: Option<&File>,
        bytes: &[u8],
        mode: u32,
        purpose: TempPurpose,
    ) -> Result<()> {
        #[cfg(not(unix))]
        {
            let _ = (name, expected, bytes, mode, purpose);
            anyhow::bail!("secure atomic publication is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            validate_child_name(name)?;
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let temp_name = temp_name::next_secure_temp_name(purpose)?;
            let descriptor = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    temp_name.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    mode,
                )
            };
            if descriptor < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("create secure temp in {}", self.path.display()));
            }
            let mut temp = unsafe { File::from_raw_fd(descriptor) };
            let result = (|| -> Result<()> {
                if unsafe { libc::fchmod(temp.as_raw_fd(), mode) } != 0 {
                    return Err(std::io::Error::last_os_error())
                        .context("set exact secure temporary-file permissions");
                }
                temp.write_all(bytes)?;
                temp.sync_all()?;
                crate::test_hooks::atomic_create_hook_point(purpose, name)?;
                match expected {
                    None => publish_temp_without_replacement(
                        &self.directory,
                        &temp_name,
                        &name_c,
                        &self.path.join(name),
                    )?,
                    Some(expected) => {
                        ensure_entry_matches(
                            &self.directory,
                            &name_c,
                            Some(expected),
                            &self.path.join(name),
                        )?;
                        if unsafe {
                            libc::renameat(
                                self.directory.as_raw_fd(),
                                temp_name.as_ptr(),
                                self.directory.as_raw_fd(),
                                name_c.as_ptr(),
                            )
                        } != 0
                        {
                            return Err(std::io::Error::last_os_error()).with_context(|| {
                                format!("publish secure file {}", self.path.join(name).display())
                            });
                        }
                    }
                }
                self.directory.sync_all()?;
                Ok(())
            })();
            if result.is_err() {
                unsafe {
                    libc::unlinkat(self.directory.as_raw_fd(), temp_name.as_ptr(), 0);
                }
            }
            result
        }
    }

    /// Typed counterpart to [`Self::atomic_write_if_same`]. The incumbent's
    /// raw descriptor never leaves Lillux.
    pub fn atomic_write_pinned_if_same(
        &self,
        name: &OsStr,
        expected: Option<&PinnedRegularFile>,
        bytes: &[u8],
        mode: u32,
        purpose: TempPurpose,
    ) -> Result<()> {
        self.atomic_write_if_same(
            name,
            expected.map(|entry| &entry.file),
            bytes,
            mode,
            purpose,
        )
    }

    /// Stage complete replacement bytes inside this exact directory, then
    /// publish them through the quarantine/NOREPLACE conditional boundary.
    /// The validation closure runs against the quarantined incumbent at the
    /// namespace linearization point. A durable same-directory recovery
    /// record makes a process or power loss during the quarantine interval
    /// recover to the exact old or new value on the next authoring attempt.
    /// Failures retain the typed atomic phase.
    pub fn replace_bytes_if_matches_atomic<V>(
        &self,
        name: &OsStr,
        expected: Option<&File>,
        validate_expected: V,
        bytes: &[u8],
        mode: u32,
    ) -> crate::atomic_fs::AtomicMutationResult<()>
    where
        V: FnOnce(&File) -> Result<()>,
    {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (name, expected, validate_expected, bytes, mode);
            return Err(crate::atomic_fs::AtomicMutationError::before(
                anyhow::anyhow!("conditional byte replacement requires Linux renameat2"),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            validate_child_name(name).map_err(crate::atomic_fs::AtomicMutationError::before)?;
            if let Err(error) = self.recover_conditional_byte_replacement(name) {
                return Err(crate::atomic_fs::AtomicMutationError::before(
                    anyhow::anyhow!(
                        "a prior conditional authoring transaction requires recovery before this replacement can begin: {error}"
                    ),
                ));
            }
            let sequence = crate::atomic_fs::next_temp_sequence();
            let temp_name = OsString::from(format!(
                ".secure.authoring.{}.{}",
                std::process::id(),
                sequence
            ));
            let temp_name_c = std::ffi::CString::new(temp_name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let descriptor = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    temp_name_c.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if descriptor < 0 {
                return Err(crate::atomic_fs::AtomicMutationError::before(
                    anyhow::Error::new(std::io::Error::last_os_error())
                        .context("create conditional authoring stage"),
                ));
            }
            let mut staged = unsafe { File::from_raw_fd(descriptor) };
            let prepare = (|| -> Result<()> {
                if unsafe { libc::fchmod(staged.as_raw_fd(), mode) } != 0 {
                    return Err(std::io::Error::last_os_error())
                        .context("set exact authoring-stage permissions");
                }
                staged.write_all(bytes)?;
                staged.sync_all()?;
                Ok(())
            })();
            if let Err(error) = prepare {
                unsafe {
                    libc::unlinkat(self.directory.as_raw_fd(), temp_name_c.as_ptr(), 0);
                }
                return Err(crate::atomic_fs::AtomicMutationError::before(error));
            }
            let result = match expected {
                None => self.replace_regular_from_if_matches_atomic(
                    name,
                    None,
                    validate_expected,
                    self,
                    &temp_name,
                    &staged,
                ),
                Some(expected) => self.replace_staged_bytes_with_recovery(
                    name,
                    expected,
                    validate_expected,
                    &temp_name,
                    &staged,
                ),
            };
            if result.is_err() {
                unsafe {
                    libc::unlinkat(self.directory.as_raw_fd(), temp_name_c.as_ptr(), 0);
                }
            }
            result
        }
    }

    /// Typed counterpart to [`Self::replace_bytes_if_matches_atomic`] that
    /// keeps ordinary OS file descriptors inside Lillux.
    pub fn replace_pinned_bytes_if_matches_atomic<V>(
        &self,
        name: &OsStr,
        expected: Option<&PinnedRegularFile>,
        validate_expected: V,
        bytes: &[u8],
        mode: u32,
    ) -> crate::atomic_fs::AtomicMutationResult<()>
    where
        V: FnOnce(&PinnedRegularFile) -> Result<()>,
    {
        let diagnostic_path = self.path.join(name);
        let diagnostic_name = name.to_os_string();
        self.replace_bytes_if_matches_atomic(
            name,
            expected.map(|file| &file.file),
            move |file| {
                let pinned = PinnedRegularFile {
                    path: diagnostic_path,
                    name: diagnostic_name,
                    file: file.try_clone()?,
                };
                validate_expected(&pinned)
            },
            bytes,
            mode,
        )
    }

    /// Recover an interrupted conditional byte replacement for one exact child
    /// name without beginning another mutation. Higher-level durable jobs call
    /// this before strict namespace classification so the Lillux-owned recovery
    /// marker is never mistaken for workload state after a process or power
    /// loss.
    pub fn recover_conditional_byte_replacement_atomic(
        &self,
        target_name: &OsStr,
    ) -> crate::atomic_fs::AtomicMutationResult<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = target_name;
            Err(crate::atomic_fs::AtomicMutationError::before(
                anyhow::anyhow!("conditional byte replacement requires Linux renameat2"),
            ))
        }
        #[cfg(target_os = "linux")]
        {
            validate_child_name(target_name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            self.recover_conditional_byte_replacement(target_name)
        }
    }

    /// Whether `name` is the recovery marker an interrupted conditional byte
    /// replacement leaves in its directory.
    pub fn is_conditional_byte_recovery_marker(name: &OsStr) -> bool {
        name.to_str()
            .is_some_and(|name| name.starts_with(CONDITIONAL_BYTE_RECOVERY_PREFIX))
    }

    /// Recover every interrupted conditional byte replacement in this
    /// directory, taking its exclusive lock so a live replacement is never
    /// taken for an interrupted one. Each recovery marker names its target, so
    /// a replacement interrupted after the target was moved aside is restored
    /// too. A store calls this before it classifies its entries, so a process
    /// or power loss inside a replacement never leaves a name the store must
    /// refuse. A caller that already holds the directory's lock calls
    /// [`Self::recover_conditional_byte_replacements_held`] instead: a second
    /// lock description in one process waits for the first. Returns the
    /// targets recovered.
    pub fn recover_conditional_byte_replacements_atomic(
        &self,
    ) -> crate::atomic_fs::AtomicMutationResult<Vec<OsString>> {
        let _lock = self
            .lock_exclusive()
            .map_err(crate::atomic_fs::AtomicMutationError::before)?;
        self.recover_conditional_byte_replacements_held()
    }

    /// [`Self::recover_conditional_byte_replacements_atomic`] for a caller
    /// that holds this directory's exclusive lock.
    pub fn recover_conditional_byte_replacements_held(
        &self,
    ) -> crate::atomic_fs::AtomicMutationResult<Vec<OsString>> {
        #[cfg(not(target_os = "linux"))]
        {
            Err(crate::atomic_fs::AtomicMutationError::before(
                anyhow::anyhow!("conditional byte replacement requires Linux renameat2"),
            ))
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let entries = self
                .entries_no_follow()
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let mut recovered = Vec::new();
            for entry in entries {
                if entry.entry_type != PinnedEntryType::Regular
                    || !Self::is_conditional_byte_recovery_marker(&entry.name)
                {
                    continue;
                }
                let Some(marker) = self
                    .open_regular(&entry.name, false)
                    .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?
                else {
                    continue;
                };
                let observation = observe_open_regular_file(&marker)
                    .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
                let bytes = read_open_regular_file_stable_bounded(&marker, &observation, 16 * 1024)
                    .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
                let record: ConditionalByteReplacementRecovery = serde_json::from_slice(&bytes)
                    .context("decode conditional authoring recovery record")
                    .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
                let target = OsString::from_vec(record.target_name);
                if Self::conditional_byte_recovery_name(&target) != entry.name {
                    return Err(crate::atomic_fs::AtomicMutationError::namespace_changed(
                        anyhow::anyhow!(
                            "a conditional authoring recovery marker does not name its own target"
                        ),
                    ));
                }
                validate_child_name(&target)
                    .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
                self.recover_conditional_byte_replacement(&target)?;
                recovered.push(target);
            }
            Ok(recovered)
        }
    }

    #[cfg(target_os = "linux")]
    fn conditional_byte_recovery_name(name: &OsStr) -> OsString {
        use std::os::unix::ffi::OsStrExt as _;
        let digest = crate::sha256_hex(name.as_bytes());
        OsString::from(format!(
            "{CONDITIONAL_BYTE_RECOVERY_PREFIX}{}",
            &digest[..32]
        ))
    }

    #[cfg(target_os = "linux")]
    fn regular_identity_at(&self, name: &OsStr) -> Result<Option<RegularFileIdentity>> {
        use std::os::fd::FromRawFd as _;
        use std::os::unix::ffi::OsStrExt as _;
        let Some(entry) = self.entry_no_follow(name)? else {
            return Ok(None);
        };
        if entry.entry_type != PinnedEntryType::Regular {
            anyhow::bail!("conditional authoring recovery encountered a non-regular entry");
        }
        // Path-only: no read permission is needed and no access time is
        // touched; the filesystem identity comes from this directory.
        let c_name = std::ffi::CString::new(name.as_bytes())?;
        let descriptor = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(std::io::Error::last_os_error())
                .context("open conditional authoring recovery entry");
        }
        // SAFETY: openat returned a new descriptor that nothing else owns.
        let file = unsafe { File::from_raw_fd(descriptor) };
        let identity = self.regular_identity_of_pin(&file)?;
        if identity.inode != entry.inode {
            anyhow::bail!("conditional authoring recovery entry changed identity");
        }
        Ok(Some(RegularFileIdentity {
            filesystem: identity.filesystem,
            inode: identity.inode,
        }))
    }

    #[cfg(target_os = "linux")]
    fn unlink_regular_identity(&self, name: &OsStr, expected: RegularFileIdentity) -> Result<()> {
        use std::os::unix::ffi::OsStrExt as _;
        if self.regular_identity_at(name)? != Some(expected) {
            anyhow::bail!("conditional authoring recovery entry changed identity");
        }
        let name = std::ffi::CString::new(name.as_bytes())?;
        if unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("remove exact conditional authoring recovery entry");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn recover_conditional_byte_replacement(
        &self,
        target_name: &OsStr,
    ) -> crate::atomic_fs::AtomicMutationResult<()> {
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

        let marker_name = Self::conditional_byte_recovery_name(target_name);
        let Some(marker) = self
            .open_regular(&marker_name, false)
            .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?
        else {
            return Ok(());
        };
        let marker_observation = observe_open_regular_file(&marker)
            .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
        let marker_identity = regular_file_identity(&marker)
            .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
        let bytes = read_open_regular_file_stable_bounded(&marker, &marker_observation, 16 * 1024)
            .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
        let recovery: ConditionalByteReplacementRecovery = serde_json::from_slice(&bytes)
            .context("decode conditional authoring recovery record")
            .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
        if recovery.schema != 1 || recovery.target_name.as_slice() != target_name.as_bytes() {
            return Err(crate::atomic_fs::AtomicMutationError::namespace_changed(
                anyhow::anyhow!("conditional authoring recovery record is not canonical"),
            ));
        }
        let stage_name = OsString::from_vec(recovery.stage_name.clone());
        let quarantine_name = OsString::from_vec(recovery.quarantine_name.clone());
        let target = self
            .regular_identity_at(target_name)
            .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
        let stage = self
            .regular_identity_at(&stage_name)
            .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
        let quarantine = self
            .regular_identity_at(&quarantine_name)
            .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;

        match (target, stage, quarantine) {
            (Some(target), _, Some(old))
                if target == recovery.staged_target && old == recovery.expected_target =>
            {
                self.unlink_regular_identity(&quarantine_name, old)
                    .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
            }
            (Some(target), _, None) if target == recovery.staged_target => {}
            (Some(target), Some(stage), None)
                if target == recovery.expected_target && stage == recovery.staged_target =>
            {
                self.unlink_regular_identity(&stage_name, stage)
                    .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
            }
            (Some(target), None, None) if target == recovery.expected_target => {}
            (None, Some(stage), Some(old))
                if stage == recovery.staged_target && old == recovery.expected_target =>
            {
                let quarantine_c = std::ffi::CString::new(recovery.quarantine_name)
                    .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
                let target_c = std::ffi::CString::new(recovery.target_name)
                    .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
                rename_noreplace_between(
                    &self.directory,
                    &quarantine_c,
                    &self.directory,
                    &target_c,
                )
                .map_err(|error| {
                    crate::atomic_fs::AtomicMutationError::namespace_changed(
                        anyhow::Error::new(error)
                            .context("restore interrupted conditional authoring target"),
                    )
                })?;
                self.unlink_regular_identity(&stage_name, stage)
                    .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?;
            }
            _ => {
                return Err(crate::atomic_fs::AtomicMutationError::namespace_changed(
                    anyhow::anyhow!(
                        "conditional authoring recovery found an ambiguous target/stage/quarantine state"
                    ),
                ));
            }
        }
        self.unlink_regular_identity(&marker_name, marker_identity)
            .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
        self.directory
            .sync_all()
            .map_err(crate::atomic_fs::AtomicMutationError::durability)
    }

    #[cfg(target_os = "linux")]
    fn replace_staged_bytes_with_recovery<V>(
        &self,
        target_name: &OsStr,
        expected_target: &File,
        validate_expected_target: V,
        stage_name: &OsStr,
        staged: &File,
    ) -> crate::atomic_fs::AtomicMutationResult<()>
    where
        V: FnOnce(&File) -> Result<()>,
    {
        use std::os::unix::ffi::OsStrExt as _;

        let expected_identity = regular_file_identity(expected_target)
            .map_err(crate::atomic_fs::AtomicMutationError::before)?;
        let staged_identity =
            regular_file_identity(staged).map_err(crate::atomic_fs::AtomicMutationError::before)?;
        let target_name_c = std::ffi::CString::new(target_name.as_bytes())
            .map_err(crate::atomic_fs::AtomicMutationError::before)?;
        let stage_name_c = std::ffi::CString::new(stage_name.as_bytes())
            .map_err(crate::atomic_fs::AtomicMutationError::before)?;
        ensure_entry_matches(
            &self.directory,
            &stage_name_c,
            Some(staged),
            &self.path.join(stage_name),
        )
        .map_err(crate::atomic_fs::AtomicMutationError::before)?;
        ensure_entry_matches(
            &self.directory,
            &target_name_c,
            Some(expected_target),
            &self.path.join(target_name),
        )
        .map_err(crate::atomic_fs::AtomicMutationError::before)?;

        let mut reserved_quarantine = None;
        for _ in 0..16 {
            let name = OsString::from(format!(
                ".secure.authoring.quarantine.{}.{}",
                std::process::id(),
                crate::atomic_fs::next_temp_sequence()
            ));
            if self
                .entry_no_follow(&name)
                .map_err(crate::atomic_fs::AtomicMutationError::before)?
                .is_none()
            {
                let name_c = std::ffi::CString::new(name.as_bytes())
                    .map_err(crate::atomic_fs::AtomicMutationError::before)?;
                reserved_quarantine = Some((name, name_c));
                break;
            }
        }
        let (quarantine_name, quarantine_name_c) = reserved_quarantine.ok_or_else(|| {
            crate::atomic_fs::AtomicMutationError::before(anyhow::anyhow!(
                "could not reserve conditional authoring quarantine name"
            ))
        })?;
        let marker_name = Self::conditional_byte_recovery_name(target_name);
        let recovery = ConditionalByteReplacementRecovery {
            schema: 1,
            target_name: target_name.as_bytes().to_vec(),
            stage_name: stage_name.as_bytes().to_vec(),
            quarantine_name: quarantine_name.as_bytes().to_vec(),
            expected_target: expected_identity,
            staged_target: staged_identity,
        };
        let recovery_bytes =
            serde_json::to_vec(&recovery).map_err(crate::atomic_fs::AtomicMutationError::before)?;
        self.atomic_write_if_same(
            &marker_name,
            None,
            &recovery_bytes,
            0o600,
            CONDITIONAL_RECOVERY_TEMP_PURPOSE,
        )
        .map_err(crate::atomic_fs::AtomicMutationError::before)?;

        let fail_before =
            |error: anyhow::Error| match self.recover_conditional_byte_replacement(target_name) {
                Ok(()) => crate::atomic_fs::AtomicMutationError::before(error),
                Err(recovery) => crate::atomic_fs::AtomicMutationError::namespace_changed(
                    anyhow::anyhow!("{error:#}; recovery failed: {recovery:#}"),
                ),
            };
        if let Err(error) = rename_noreplace_between(
            &self.directory,
            &target_name_c,
            &self.directory,
            &quarantine_name_c,
        ) {
            return Err(fail_before(
                anyhow::Error::new(error).context("quarantine conditional authoring target"),
            ));
        }
        if self
            .regular_identity_at(&quarantine_name)
            .map_err(crate::atomic_fs::AtomicMutationError::namespace_changed)?
            != Some(expected_identity)
        {
            return Err(fail_before(anyhow::anyhow!(
                "conditional authoring target changed before commit"
            )));
        }
        if let Err(error) = validate_expected_target(expected_target) {
            return Err(fail_before(error.context(
                "conditional authoring target content changed before commit",
            )));
        }
        if let Err(error) = rename_noreplace_between(
            &self.directory,
            &stage_name_c,
            &self.directory,
            &target_name_c,
        ) {
            return Err(fail_before(
                anyhow::Error::new(error).context("publish conditional authoring target"),
            ));
        }
        self.directory
            .sync_all()
            .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
        self.unlink_regular_identity(&quarantine_name, expected_identity)
            .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
        let marker = self
            .open_regular(&marker_name, false)
            .map_err(crate::atomic_fs::AtomicMutationError::durability)?
            .ok_or_else(|| {
                crate::atomic_fs::AtomicMutationError::durability(anyhow::anyhow!(
                    "conditional authoring recovery marker disappeared after commit"
                ))
            })?;
        let marker_identity = regular_file_identity(&marker)
            .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
        self.unlink_regular_identity(&marker_name, marker_identity)
            .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
        self.directory
            .sync_all()
            .map_err(crate::atomic_fs::AtomicMutationError::durability)
    }

    /// Write a complete hidden regular file for a later batch durability
    /// barrier and create-only publication. `None` means the target name
    /// already exists; the caller must verify that entry's exact bytes.
    pub(crate) fn prepare_atomic_create(
        &self,
        name: &OsStr,
        bytes: &[u8],
        mode: u32,
        purpose: TempPurpose,
    ) -> Result<Option<PreparedAtomicCreate>> {
        #[cfg(not(unix))]
        {
            let _ = (name, bytes, mode, purpose);
            anyhow::bail!("secure prepared publication is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            validate_child_name(name)?;
            if self.open_regular(name, false)?.is_some() {
                return Ok(None);
            }
            let directory = self.try_clone()?;
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let temp_name = temp_name::next_secure_temp_name(purpose)?;
            let descriptor = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    temp_name.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    mode,
                )
            };
            if descriptor < 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("create secure batch temp in {}", self.path.display())
                });
            }
            let mut temp = unsafe { File::from_raw_fd(descriptor) };
            if let Err(error) = temp.write_all(bytes) {
                unsafe {
                    libc::unlinkat(self.directory.as_raw_fd(), temp_name.as_ptr(), 0);
                }
                return Err(error).context("write secure batch temp");
            }
            if let Err(error) = crate::test_hooks::atomic_create_hook_point(purpose, name) {
                unsafe {
                    libc::unlinkat(self.directory.as_raw_fd(), temp_name.as_ptr(), 0);
                }
                return Err(error);
            }
            Ok(Some(PreparedAtomicCreate {
                directory,
                temp_name,
                target_name: name_c,
                target_path: self.path.join(name),
                _temp_file: temp,
                published: false,
            }))
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn sync_filesystem(&self) -> Result<()> {
        if unsafe { libc::syncfs(self.directory.as_raw_fd()) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("sync filesystem for {}", self.path.display()));
        }
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn filesystem_device(&self) -> Result<u64> {
        use std::os::unix::fs::MetadataExt;
        Ok(self.directory.metadata()?.dev())
    }

    /// Remove an exact previously-opened regular child and sync its directory.
    pub fn remove_if_same(&self, name: &OsStr, expected: &File) -> Result<()> {
        self.remove_if_same_atomic(name, expected)
            .map_err(Into::into)
    }

    /// Remove the child represented by one complete pinned-file authority.
    ///
    /// Keeping the coordinate and expected inode inside the same typed object
    /// prevents higher layers from accidentally authorizing removal with a
    /// name obtained from one lookup and a descriptor obtained from another.
    pub fn remove_pinned_regular_if_same(&self, expected: &PinnedRegularFile) -> Result<()> {
        self.remove_if_same(expected.name(), &expected.file)
    }

    /// Commit-aware form of [`Self::remove_if_same`].
    pub fn remove_if_same_atomic(
        &self,
        name: &OsStr,
        expected: &File,
    ) -> crate::atomic_fs::AtomicMutationResult<()> {
        self.remove_if_same_validated_atomic(name, expected, |_| Ok(()))
    }

    /// Conditionally remove an inode after a caller-supplied content/policy
    /// check at the quarantine linearization boundary.
    pub fn remove_if_same_validated_atomic<V>(
        &self,
        name: &OsStr,
        expected: &File,
        validate_expected: V,
    ) -> crate::atomic_fs::AtomicMutationResult<()>
    where
        V: FnOnce(&File) -> Result<()>,
    {
        self.remove_if_same_validated_named_atomic(
            QuarantineNaming::Recorded,
            name,
            expected,
            validate_expected,
        )
    }

    /// [`Self::remove_if_same_validated_atomic`] for a person's own content.
    pub fn remove_if_same_validated_plain_atomic<V>(
        &self,
        name: &OsStr,
        expected: &File,
        validate_expected: V,
    ) -> crate::atomic_fs::AtomicMutationResult<()>
    where
        V: FnOnce(&File) -> Result<()>,
    {
        self.remove_if_same_validated_named_atomic(
            QuarantineNaming::Plain,
            name,
            expected,
            validate_expected,
        )
    }

    /// [`Self::remove_if_same_atomic`] for a person's own content.
    pub fn remove_if_same_plain_atomic(
        &self,
        name: &OsStr,
        expected: &File,
    ) -> crate::atomic_fs::AtomicMutationResult<()> {
        self.remove_if_same_validated_plain_atomic(name, expected, |_| Ok(()))
    }

    fn remove_if_same_validated_named_atomic<V>(
        &self,
        naming: QuarantineNaming,
        name: &OsStr,
        expected: &File,
        validate_expected: V,
    ) -> crate::atomic_fs::AtomicMutationResult<()>
    where
        V: FnOnce(&File) -> Result<()>,
    {
        #[cfg(not(unix))]
        {
            let _ = (naming, name, expected);
            return Err(crate::atomic_fs::AtomicMutationError::before(
                anyhow::anyhow!("secure file removal is unavailable on this platform"),
            ));
        }
        #[cfg(unix)]
        {
            validate_child_name(name).map_err(crate::atomic_fs::AtomicMutationError::before)?;
            let name_c = std::ffi::CString::new(name.as_bytes())
                .map_err(crate::atomic_fs::AtomicMutationError::before)?;
            #[cfg(not(target_os = "linux"))]
            return Err(crate::atomic_fs::AtomicMutationError::before(
                anyhow::anyhow!("conditional regular removal requires Linux renameat2"),
            ));
            #[cfg(target_os = "linux")]
            let (quarantine_name, quarantine_name_c) =
                self.move_regular_to_unique_quarantine(naming, &name_c)?;
            #[cfg(target_os = "linux")]
            if let Err(error) = ensure_entry_matches(
                &self.directory,
                &quarantine_name_c,
                Some(expected),
                &self.path.join(&quarantine_name),
            ) {
                return match restore_quarantined_regular(
                    &self.directory,
                    &quarantine_name_c,
                    &name_c,
                ) {
                    Ok(()) => Err(crate::atomic_fs::AtomicMutationError::before(
                        error.context("conditional remove target changed before commit"),
                    )),
                    Err(restore) => Err(crate::atomic_fs::AtomicMutationError::namespace_changed(
                        anyhow::anyhow!(
                            "conditional remove refused an unexpected target; it remains preserved as {} because restoration raced: {error:#}; {restore:#}",
                            self.path.join(&quarantine_name).display()
                        ),
                    )),
                };
            }
            #[cfg(target_os = "linux")]
            if let Err(error) = validate_expected(expected) {
                return match restore_quarantined_regular(
                    &self.directory,
                    &quarantine_name_c,
                    &name_c,
                ) {
                    Ok(()) => Err(crate::atomic_fs::AtomicMutationError::before(
                        error.context("conditional remove target content changed before commit"),
                    )),
                    Err(restore) => Err(crate::atomic_fs::AtomicMutationError::namespace_changed(
                        anyhow::anyhow!(
                            "conditional remove refused changed target content; it remains preserved as {} because restoration raced: {error:#}; {restore:#}",
                            self.path.join(&quarantine_name).display()
                        ),
                    )),
                };
            }
            #[cfg(all(target_os = "linux", feature = "crash-qualification-test-support"))]
            if let Some(hook) = CONDITIONAL_REMOVAL_HOOK.get() {
                hook(name, &quarantine_name);
            }
            #[cfg(target_os = "linux")]
            if unsafe { libc::unlinkat(self.directory.as_raw_fd(), quarantine_name_c.as_ptr(), 0) }
                != 0
            {
                return Err(crate::atomic_fs::AtomicMutationError::durability(
                    anyhow::Error::new(std::io::Error::last_os_error()).context(format!(
                        "remove secure file quarantine {}",
                        self.path.join(quarantine_name).display()
                    )),
                ));
            }
            self.directory
                .sync_all()
                .map_err(crate::atomic_fs::AtomicMutationError::durability)?;
            Ok(())
        }
    }

    #[cfg(target_os = "linux")]
    fn sync_directory_after_planned_restore(&self) -> std::io::Result<()> {
        #[cfg(test)]
        if FAIL_PLANNED_RESTORE_SYNC.with(|flag| flag.replace(false)) {
            return Err(std::io::Error::other(
                "injected planned restore directory-sync failure",
            ));
        }
        self.directory.sync_all()
    }

    /// Move only the exact retained original into a prepublished coordinate.
    /// NOREPLACE preserves any quarantine occupant; mismatches restore without
    /// replacing a public-name occupant. Expected File remains caller-owned.
    pub fn quarantine_if_same_planned_atomic(
        &self,
        name: &OsStr,
        expected: &File,
        quarantine: &OsStr,
    ) -> std::result::Result<(), PlannedQuarantineFailure> {
        let fail = |disposition, stage, error| PlannedQuarantineFailure {
            disposition,
            stage,
            quarantine_name: quarantine.to_os_string(),
            error,
        };
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (name, expected);
            return Err(fail(
                PlannedQuarantineDisposition::BeforeCommit,
                PlannedQuarantineStage::Unchanged,
                anyhow::anyhow!("planned quarantine requires Linux"),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let prepare = (|| -> Result<_> {
                validate_child_name(name)?;
                validate_child_name(quarantine)?;
                ensure!(
                    name != quarantine,
                    "quarantine must differ from public coordinate"
                );
                ensure!(
                    expected.metadata()?.is_file(),
                    "expected quarantine object is not regular"
                );
                Ok((
                    std::ffi::CString::new(name.as_bytes())?,
                    std::ffi::CString::new(quarantine.as_bytes())?,
                ))
            })();
            let (name_c, quarantine_c) = prepare.map_err(|error| {
                fail(
                    PlannedQuarantineDisposition::BeforeCommit,
                    PlannedQuarantineStage::Unchanged,
                    error,
                )
            })?;
            rename_noreplace_between(&self.directory, &name_c, &self.directory, &quarantine_c)
                .map_err(|error| {
                    fail(
                        PlannedQuarantineDisposition::BeforeCommit,
                        PlannedQuarantineStage::Unchanged,
                        error.into(),
                    )
                })?;
            if let Err(error) = ensure_entry_matches(
                &self.directory,
                &quarantine_c,
                Some(expected),
                &self.path.join(quarantine),
            ) {
                return match rename_noreplace_between(
                    &self.directory,
                    &quarantine_c,
                    &self.directory,
                    &name_c,
                ) {
                    Err(restore) => Err(fail(
                        PlannedQuarantineDisposition::NamespaceChanged,
                        PlannedQuarantineStage::PreservedUnexpected,
                        anyhow::anyhow!(
                            "unexpected object preserved at quarantine; restore rename failed: {error:#}; {restore:#}"
                        ),
                    )),
                    Ok(()) => match self.sync_directory_after_planned_restore() {
                        Ok(()) => Err(fail(
                            PlannedQuarantineDisposition::BeforeCommit,
                            PlannedQuarantineStage::RestoredUnexpected,
                            error,
                        )),
                        Err(sync) => Err(fail(
                            PlannedQuarantineDisposition::DurabilityUncertain,
                            PlannedQuarantineStage::RestoredUnexpected,
                            anyhow::anyhow!(
                                "unexpected object restored to public name, durability uncertain: {error:#}; {sync:#}"
                            ),
                        )),
                    },
                };
            }
            self.directory.sync_all().map_err(|error| {
                fail(
                    PlannedQuarantineDisposition::DurabilityUncertain,
                    PlannedQuarantineStage::QuarantinedOriginal,
                    error.into(),
                )
            })
        }
    }

    /// Planned counterpart of remove_if_same_atomic. Every effect coordinate
    /// is known before mutation, so interrupted operations remain enumerable.
    pub fn remove_if_same_planned_atomic(
        &self,
        name: &OsStr,
        expected: &File,
        quarantine: &OsStr,
    ) -> std::result::Result<(), PlannedQuarantineFailure> {
        self.quarantine_if_same_planned_atomic(name, expected, quarantine)?;
        #[cfg(target_os = "linux")]
        {
            #[cfg(feature = "crash-qualification-test-support")]
            if let Some(hook) = PLANNED_REMOVAL_HOOK.get()
                && hook(name, quarantine) == PlannedRemovalCut::FailUnlink
            {
                return Err(PlannedQuarantineFailure {
                    disposition: PlannedQuarantineDisposition::DurabilityUncertain,
                    stage: PlannedQuarantineStage::QuarantinedOriginal,
                    quarantine_name: quarantine.to_os_string(),
                    error: anyhow::anyhow!("injected failure after planned move, before unlink"),
                });
            }
            let name_c = std::ffi::CString::new(quarantine.as_bytes()).expect("validated child");
            if unsafe { libc::unlinkat(self.directory.as_raw_fd(), name_c.as_ptr(), 0) } != 0 {
                return Err(PlannedQuarantineFailure {
                    disposition: PlannedQuarantineDisposition::DurabilityUncertain,
                    stage: PlannedQuarantineStage::QuarantinedOriginal,
                    quarantine_name: quarantine.to_os_string(),
                    error: std::io::Error::last_os_error().into(),
                });
            }
            self.directory
                .sync_all()
                .map_err(|error| PlannedQuarantineFailure {
                    disposition: PlannedQuarantineDisposition::DurabilityUncertain,
                    stage: PlannedQuarantineStage::UnlinkedOriginal,
                    quarantine_name: quarantine.to_os_string(),
                    error: error.into(),
                })
        }
        #[cfg(not(target_os = "linux"))]
        unreachable!("quarantine operation refused unsupported platform")
    }

    /// Move the exact retained regular O_PATH owner into a prepublished coordinate.
    /// All identity observations use metadata handles; no data descriptor is opened.
    /// The caller retains namespace exclusion, funding, the expected owner and a
    /// durable recovery plan for this chosen coordinate across every partial stage.
    /// This method supplies no cleanup authority or permission to replay an effect.
    pub fn quarantine_metadata_regular_if_same_planned_atomic(
        &self,
        name: &OsStr,
        expected: &File,
        quarantine: &OsStr,
    ) -> std::result::Result<(), PlannedQuarantineFailure> {
        let fail = |disposition, stage, error| PlannedQuarantineFailure {
            disposition,
            stage,
            quarantine_name: quarantine.to_os_string(),
            error,
        };
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (name, expected);
            return Err(fail(
                PlannedQuarantineDisposition::BeforeCommit,
                PlannedQuarantineStage::Unchanged,
                anyhow::anyhow!("planned quarantine requires Linux"),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let prepare = (|| -> Result<_> {
                validate_child_name(name)?;
                validate_child_name(quarantine)?;
                ensure!(
                    name != quarantine,
                    "quarantine must differ from public coordinate"
                );
                let flags = unsafe { libc::fcntl(expected.as_raw_fd(), libc::F_GETFL) };
                ensure!(
                    flags >= 0 && flags & libc::O_PATH != 0,
                    "metadata quarantine requires an actual O_PATH descriptor"
                );
                ensure!(
                    expected.metadata()?.is_file(),
                    "expected quarantine object is not regular"
                );
                Ok((
                    std::ffi::CString::new(name.as_bytes())?,
                    std::ffi::CString::new(quarantine.as_bytes())?,
                ))
            })();
            let (name_c, quarantine_c) = prepare.map_err(|error| {
                fail(
                    PlannedQuarantineDisposition::BeforeCommit,
                    PlannedQuarantineStage::Unchanged,
                    error,
                )
            })?;
            rename_noreplace_between(&self.directory, &name_c, &self.directory, &quarantine_c)
                .map_err(|error| {
                    fail(
                        PlannedQuarantineDisposition::BeforeCommit,
                        PlannedQuarantineStage::Unchanged,
                        error.into(),
                    )
                })?;
            let identity_check = (|| -> Result<()> {
                use std::os::unix::fs::MetadataExt;
                let current = self
                    .open_mount_entry(quarantine)?
                    .context("metadata quarantine object disappeared")?;
                let current = current.metadata()?;
                let expected = expected.metadata()?;
                ensure!(
                    current.is_file(),
                    "metadata quarantine object is not regular"
                );
                ensure!(
                    current.dev() == expected.dev() && current.ino() == expected.ino(),
                    "metadata quarantine target changed before mutation"
                );
                Ok(())
            })();
            if let Err(error) = identity_check {
                return match rename_noreplace_between(
                    &self.directory,
                    &quarantine_c,
                    &self.directory,
                    &name_c,
                ) {
                    Err(restore) => Err(fail(
                        PlannedQuarantineDisposition::NamespaceChanged,
                        PlannedQuarantineStage::PreservedUnexpected,
                        anyhow::anyhow!(
                            "unexpected object preserved at quarantine; restore rename failed: {error:#}; {restore:#}"
                        ),
                    )),
                    Ok(()) => match self.sync_directory_after_planned_restore() {
                        Ok(()) => Err(fail(
                            PlannedQuarantineDisposition::BeforeCommit,
                            PlannedQuarantineStage::RestoredUnexpected,
                            error,
                        )),
                        Err(sync) => Err(fail(
                            PlannedQuarantineDisposition::DurabilityUncertain,
                            PlannedQuarantineStage::RestoredUnexpected,
                            anyhow::anyhow!(
                                "unexpected object restored to public name, durability uncertain: {error:#}; {sync:#}"
                            ),
                        )),
                    },
                };
            }
            self.directory.sync_all().map_err(|error| {
                fail(
                    PlannedQuarantineDisposition::DurabilityUncertain,
                    PlannedQuarantineStage::QuarantinedOriginal,
                    error.into(),
                )
            })
        }
    }

    /// Planned metadata-only removal with the same custody and recovery requirements
    /// as quarantine_metadata_regular_if_same_planned_atomic. The expected O_PATH
    /// owner stays caller-owned; late sync refusal reports the actual unlink stage.
    pub fn remove_metadata_regular_if_same_planned_atomic(
        &self,
        name: &OsStr,
        expected: &File,
        quarantine: &OsStr,
    ) -> std::result::Result<(), PlannedQuarantineFailure> {
        self.quarantine_metadata_regular_if_same_planned_atomic(name, expected, quarantine)?;
        #[cfg(target_os = "linux")]
        {
            let name_c = std::ffi::CString::new(quarantine.as_bytes()).expect("validated child");
            if unsafe { libc::unlinkat(self.directory.as_raw_fd(), name_c.as_ptr(), 0) } != 0 {
                return Err(PlannedQuarantineFailure {
                    disposition: PlannedQuarantineDisposition::DurabilityUncertain,
                    stage: PlannedQuarantineStage::QuarantinedOriginal,
                    quarantine_name: quarantine.to_os_string(),
                    error: std::io::Error::last_os_error().into(),
                });
            }
            self.directory
                .sync_all()
                .map_err(|error| PlannedQuarantineFailure {
                    disposition: PlannedQuarantineDisposition::DurabilityUncertain,
                    stage: PlannedQuarantineStage::UnlinkedOriginal,
                    quarantine_name: quarantine.to_os_string(),
                    error: error.into(),
                })
        }
        #[cfg(not(target_os = "linux"))]
        unreachable!("quarantine operation refused unsupported platform")
    }

    /// Unlink one regular child while it is still the inode `expected`
    /// names, then sync this directory. Returns `false`, with nothing
    /// changed, when the child is already absent.
    ///
    /// This is for a name that is itself debris or a quarantine: there is no
    /// public coordinate to preserve, so no intermediate name is created.
    /// The identity check and the unlink are not one atomic step; the caller
    /// must hold exclusion over every cooperating writer of this namespace
    /// for the whole call, as for [`Self::remove_empty_child_if_same`].
    pub fn unlink_regular_if_same(&self, name: &OsStr, expected: &File) -> Result<bool> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (name, expected);
            anyhow::bail!("identity-checked unlink requires Linux");
        }
        #[cfg(target_os = "linux")]
        {
            validate_child_name(name)?;
            ensure!(
                expected.metadata()?.is_file(),
                "identity-checked unlink expects a regular file"
            );
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let path = self.path.join(name);
            if self.entry_no_follow(name)?.is_none() {
                return Ok(false);
            }
            ensure_entry_matches(&self.directory, &name_c, Some(expected), &path)?;
            if unsafe { libc::unlinkat(self.directory.as_raw_fd(), name_c.as_ptr(), 0) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("unlink {}", path.display()));
            }
            self.directory
                .sync_all()
                .with_context(|| format!("sync directory after unlinking {}", path.display()))?;
            Ok(true)
        }
    }

    /// Journal callers retain one typed coordinate/identity authority; no
    /// protected SQLite descriptor is exported through this generic method.
    pub fn remove_pinned_regular_planned_atomic(
        &self,
        expected: &PinnedRegularFile,
        quarantine: &OsStr,
    ) -> std::result::Result<(), PlannedQuarantineFailure> {
        self.remove_if_same_planned_atomic(expected.name(), &expected.file, quarantine)
    }

    /// Revalidate an expected regular child identity (or expected absence)
    /// immediately before a later descriptor-relative mutation.
    pub fn ensure_regular_entry_matches(
        &self,
        name: &OsStr,
        expected: Option<&File>,
    ) -> Result<()> {
        #[cfg(not(unix))]
        {
            let _ = (name, expected);
            anyhow::bail!("secure regular identity validation is unavailable on this platform")
        }
        #[cfg(unix)]
        {
            validate_child_name(name)?;
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            ensure_entry_matches(&self.directory, &name_c, expected, &self.path.join(name))
        }
    }

    /// Compare a required regular entry to this actual retained descriptor
    /// without opening/closing a data FD (which can disturb SQLite POSIX locks).
    /// Names and refusals use fixed storage. No absence grants are produced.
    pub fn require_regular_entry_descriptor_fixed(
        &self,
        name: &OsStr,
        expected: &File,
    ) -> std::result::Result<(), &'static str> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (name, expected);
            Err("fixed regular entry check requires Linux")
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt as _;
            let mut components = Path::new(name).components();
            if !matches!(components.next(), Some(std::path::Component::Normal(_)))
                || components.next().is_some()
            {
                return Err("regular entry name is not one normal component");
            }
            let bytes = name.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 || bytes.contains(&0) {
                return Err("regular entry name exceeds fixed bound");
            }
            let mut terminated = [0u8; 256];
            terminated[..bytes.len()].copy_from_slice(bytes);
            let mut observed: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    self.directory.as_raw_fd(),
                    terminated.as_ptr().cast(),
                    &mut observed,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err("required regular entry observation refused");
            }
            if observed.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err("required entry is not a regular file");
            }
            let mut held: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(expected.as_raw_fd(), &mut held) } != 0 {
                return Err("retained regular descriptor observation refused");
            }
            if (held.st_dev, held.st_ino) != (observed.st_dev, observed.st_ino) {
                return Err("required regular entry changed");
            }
            Ok(())
        }
    }

    /// Remove a previously-opened empty child directory and sync its parent.
    /// A non-empty child is left in place and reported as `None`.
    /// Only actual removal plus parent sync yields the opaque receipt.
    ///
    /// Caller MUST exclude writers of this parent's child coordinate from the
    /// initial identity observation through removal, sync and acknowledgement,
    /// and retain that exclusion for any `EmptyChildRemovalFailure::retry_sync`.
    /// This requires the namespace's shared writer lock or exclusive ownership
    /// honored by all cooperating writers. The method does not acquire a lock.
    /// Identity validation followed by `unlinkat` is not atomic compare/rmdir;
    /// absent this precondition, replacement can cause removal of a different
    /// empty directory. The receipt's exact-child interpretation is conditional
    /// on this exclusion, not a guarantee against arbitrary same-UID processes.
    pub fn remove_empty_child_if_same(
        &self,
        name: &OsStr,
        expected: &Self,
    ) -> Result<Option<RemovedEmptyChild>> {
        #[cfg(not(unix))]
        {
            let _ = (name, expected);
            anyhow::bail!("secure directory removal is unavailable on this platform");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;

            validate_child_name(name)?;
            let name_c = std::ffi::CString::new(name.as_bytes())?;
            let path = self.path.join(name);
            #[cfg(target_os = "linux")]
            let current = self.open_mount_entry(name)?.ok_or_else(|| {
                anyhow::anyhow!("secure child directory disappeared: {}", path.display())
            })?;
            #[cfg(not(target_os = "linux"))]
            let current =
                open_child_directory(&self.directory, &name_c, &path)?.ok_or_else(|| {
                    anyhow::anyhow!("secure child directory disappeared: {}", path.display())
                })?;
            let current_metadata = current.metadata()?;
            let expected_metadata = expected.directory.metadata()?;
            if !current_metadata.is_dir()
                || current_metadata.dev() != expected_metadata.dev()
                || current_metadata.ino() != expected_metadata.ino()
            {
                anyhow::bail!(
                    "secure child directory changed before mutation: {}",
                    path.display()
                );
            }
            #[cfg(target_os = "linux")]
            ensure!(
                mount_id_of_open_descriptor(&self.directory)?
                    == mount_id_of_open_descriptor(&current)?
                    && mount_id_of_open_descriptor(&current)?
                        == mount_id_of_open_descriptor(&expected.directory)?,
                "secure child directory mount changed before mutation"
            );
            // Retain both ORIGINAL descriptor identities before the effect.
            // No fallible descriptor acquisition follows a successful rmdir.
            let parent = self.try_clone()?;
            let child = expected.try_clone()?;
            let name_owned = name.to_os_string();
            let mut stage = EmptyChildRemovalStage::BeforeRemoval;
            let removed = (|| -> Result<bool> {
                if unsafe {
                    libc::unlinkat(
                        self.directory.as_raw_fd(),
                        name_c.as_ptr(),
                        libc::AT_REMOVEDIR,
                    )
                } != 0
                {
                    let error = std::io::Error::last_os_error();
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::ENOTEMPTY) | Some(libc::EEXIST)
                    ) {
                        return Ok(false);
                    }
                    return Err(error)
                        .with_context(|| format!("remove secure directory {}", path.display()));
                }
                stage = EmptyChildRemovalStage::RemovedPendingSync;
                #[cfg(all(test, target_os = "linux"))]
                if FAIL_CHILD_REMOVE_SYNC.with(|slot| slot.replace(false)) {
                    anyhow::bail!("injected empty-child parent sync failure after removal");
                }
                self.directory.sync_all()?;
                Ok(true)
            })();
            match removed {
                Ok(false) => Ok(None),
                Ok(true) => Ok(Some(RemovedEmptyChild {
                    process: std::process::id(),
                    parent,
                    child,
                    name: name_owned,
                })),
                Err(error) => Err(anyhow::Error::new(EmptyChildRemovalFailure {
                    process: std::process::id(),
                    error,
                    retry_receipt: std::sync::Mutex::new(None),
                    stage,
                    parent,
                    child,
                    name: name_owned,
                })),
            }
        }
    }

    pub fn sync(&self) -> Result<()> {
        self.directory.sync_all()?;
        Ok(())
    }

    /// Durably sync every regular file and directory beneath this exact pinned
    /// root. Traversal remains descriptor-relative throughout; symlinks,
    /// special files, and disappearing entries fail closed.
    pub fn sync_tree(&self) -> Result<()> {
        #[cfg(not(unix))]
        {
            anyhow::bail!("descriptor-relative tree sync is unavailable on this platform")
        }
        #[cfg(unix)]
        sync_open_directory_tree(&self.path, &self.directory)
    }

    /// Durably sync a tree while bounding every raw observed namespace entry.
    pub fn sync_tree_bounded(&self, budget: DirectoryTraversalBudget) -> Result<()> {
        #[cfg(not(unix))]
        {
            let _ = budget;
            anyhow::bail!("descriptor-relative tree sync is unavailable on this platform")
        }
        #[cfg(unix)]
        {
            let mut remaining = budget.max_entries;
            sync_open_directory_tree_bounded(
                &self.path,
                &self.directory,
                &mut remaining,
                budget.max_depth,
                0,
            )
        }
    }

    /// Sync a bounded tree that may contain inert symlink entries. Unlike
    /// `sync_tree_bounded`, this never follows a link: it re-observes each
    /// target as bytes and syncs its containing directory. Product policy
    /// must separately validate the complete symlink graph before execution.
    pub fn sync_tree_with_symlinks_bounded(
        &self,
        budget: DirectoryTraversalBudget,
        max_symlink_bytes: usize,
    ) -> Result<()> {
        #[cfg(not(unix))]
        {
            let _ = (budget, max_symlink_bytes);
            anyhow::bail!("descriptor-relative symlink tree sync is unavailable on this platform")
        }
        #[cfg(unix)]
        {
            anyhow::ensure!(max_symlink_bytes > 0, "symlink target bound is empty");
            struct Frame {
                directory: PinnedDirectory,
                entries: std::vec::IntoIter<PinnedDirectoryEntryMetadata>,
                depth: usize,
            }
            let mut remaining = budget.max_entries;
            let entries = self.entries_no_follow_bounded(remaining)?;
            remaining -= entries.len();
            let mut frames = vec![Frame {
                directory: self.try_clone()?,
                entries: entries.into_iter(),
                depth: 0,
            }];
            while let Some(frame) = frames.last_mut() {
                let Some(entry) = frame.entries.next() else {
                    frame.directory.sync()?;
                    frames.pop();
                    continue;
                };
                match entry.entry_type {
                    PinnedEntryType::Directory => {
                        anyhow::ensure!(
                            frame.depth < budget.max_depth,
                            "secure symlink tree sync exceeds its directory depth bound"
                        );
                        let child = frame
                            .directory
                            .open_child_directory(&entry.name)?
                            .ok_or_else(|| anyhow::anyhow!("sync directory disappeared"))?;
                        let entries = child.entries_no_follow_bounded(remaining)?;
                        remaining = remaining
                            .checked_sub(entries.len())
                            .ok_or_else(|| anyhow::anyhow!("sync tree entry budget underflow"))?;
                        let next_depth = frame.depth + 1;
                        frames.push(Frame {
                            directory: child,
                            entries: entries.into_iter(),
                            depth: next_depth,
                        });
                    }
                    PinnedEntryType::Regular => {
                        frame
                            .directory
                            .open_regular(&entry.name, false)?
                            .ok_or_else(|| anyhow::anyhow!("sync regular file disappeared"))?
                            .sync_all()?;
                    }
                    PinnedEntryType::Symlink => {
                        frame
                            .directory
                            .read_symlink_target(&entry.name, max_symlink_bytes)?
                            .ok_or_else(|| anyhow::anyhow!("sync symlink disappeared"))?;
                    }
                    _ => anyhow::bail!("secure symlink tree sync found unsupported entry"),
                }
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilesystemCapacity {
    pub total_bytes: u64,
    pub available_bytes: u64,
    /// Smallest allocation unit reported for this exact filesystem.
    pub allocation_unit_bytes: u64,
    /// File identities available to an unprivileged writer on this filesystem.
    pub available_files: u64,
}

#[cfg(target_os = "linux")]
fn publish_temp_without_replacement(
    parent: &File,
    temp_name: &std::ffi::CStr,
    target_name: &std::ffi::CStr,
    display_path: &Path,
) -> Result<()> {
    if unsafe {
        libc::renameat2(
            parent.as_raw_fd(),
            temp_name.as_ptr(),
            parent.as_raw_fd(),
            target_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "publish secure file without replacing {}",
                display_path.display()
            )
        });
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn publish_temp_without_replacement(
    parent: &File,
    temp_name: &std::ffi::CStr,
    target_name: &std::ffi::CStr,
    display_path: &Path,
) -> Result<()> {
    if unsafe {
        libc::linkat(
            parent.as_raw_fd(),
            temp_name.as_ptr(),
            parent.as_raw_fd(),
            target_name.as_ptr(),
            0,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "publish secure file without replacing {}",
                display_path.display()
            )
        });
    }
    if unsafe { libc::unlinkat(parent.as_raw_fd(), temp_name.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "remove secure publication temp in {}",
                display_path.display()
            )
        });
    }
    Ok(())
}

#[cfg(unix)]
fn validate_child_name(name: &OsStr) -> Result<()> {
    use std::path::Component;
    let mut components = Path::new(name).components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        anyhow::bail!("secure child name is not one normal path component");
    }
    Ok(())
}

#[cfg(unix)]
fn open_regular_at_flags(
    parent: &File,
    name: &std::ffi::CStr,
    display_path: &Path,
    access_flags: libc::c_int,
    create_flags: libc::c_int,
    mode: u32,
) -> Result<Option<File>> {
    let create = create_flags & libc::O_CREAT != 0;
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            access_flags | create_flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            mode as libc::mode_t,
        )
    };
    if descriptor < 0 {
        let error = std::io::Error::last_os_error();
        if !create && error.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error)
            .with_context(|| format!("open secure regular file {}", display_path.display()));
    }
    let file = unsafe { File::from_raw_fd(descriptor) };
    if !file.metadata()?.file_type().is_file() {
        anyhow::bail!(
            "secure input is not a regular file: {}",
            display_path.display()
        );
    }
    Ok(Some(file))
}

#[cfg(unix)]
fn ensure_entry_matches(
    parent: &File,
    name: &std::ffi::CStr,
    expected: Option<&File>,
    display_path: &Path,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    // Conditional mutation compares identity only. Opening a data descriptor
    // here could disturb a live SQLite inode's process-wide POSIX locks.
    let mut observed: libc::stat = unsafe { std::mem::zeroed() };
    let result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            &mut observed,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    let current = if result == 0 {
        anyhow::ensure!(
            observed.st_mode & libc::S_IFMT == libc::S_IFREG,
            "secure target is not a regular file: {}",
            display_path.display()
        );
        Some((observed.st_dev as u64, observed.st_ino as u64))
    } else {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(error).with_context(|| {
                format!("inspect secure regular identity {}", display_path.display())
            });
        }
        None
    };
    match (expected, current) {
        (None, None) => Ok(()),
        (None, Some(_)) => anyhow::bail!(
            "secure target appeared before publication: {}",
            display_path.display()
        ),
        (Some(_), None) => anyhow::bail!(
            "secure target disappeared before mutation: {}",
            display_path.display()
        ),
        (Some(expected), Some(current)) => {
            let expected = expected.metadata()?;
            if (expected.dev(), expected.ino()) != current {
                anyhow::bail!(
                    "secure target changed before mutation: {}",
                    display_path.display()
                );
            }
            Ok(())
        }
    }
}

#[cfg(unix)]
fn ensure_directory_child_identity(
    parent: &File,
    name: &std::ffi::CStr,
    expected: (u64, u64),
    display_path: &Path,
) -> Result<()> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            std::os::fd::AsRawFd::as_raw_fd(parent),
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("inspect directory child {}", display_path.display()));
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR || (stat.st_dev, stat.st_ino) != expected {
        anyhow::bail!(
            "directory child changed before conditional exchange: {}",
            display_path.display()
        );
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn directory_names(_directory: &File) -> Result<Vec<std::ffi::OsString>> {
    anyhow::bail!("secure descriptor-relative directory walking is unavailable on this platform")
}

#[cfg(all(unix, not(target_os = "linux")))]
fn directory_names_with_limit(
    _directory: &File,
    _max_entries: usize,
) -> Result<Vec<std::ffi::OsString>> {
    anyhow::bail!("secure descriptor-relative directory walking is unavailable on this platform")
}

/// Open and read an optional regular file without following any path
/// component.
///
/// `Ok(None)` is returned only when the file or one of its parent directories
/// does not exist. Symlinks, special files, and unsafe path components are
/// errors rather than absence. The returned bytes come from the descriptor
/// opened by the same no-follow observation, so callers do not need a
/// pathname metadata check followed by a separate read.
pub fn read_optional_regular_file_no_follow(path: &Path) -> Result<Option<Vec<u8>>> {
    read_optional_regular_file_bounded_no_follow(path, u64::MAX)
}

/// Open an optional regular file without following links and refuse to read
/// more than `max_bytes`. Missing files or parents return `Ok(None)`;
/// oversized or non-regular inputs are errors.
pub fn read_optional_regular_file_bounded_no_follow(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>> {
    #[cfg(not(unix))]
    {
        let _ = (path, max_bytes);
        anyhow::bail!(
            "secure optional bounded no-follow file reading is unavailable on this platform"
        );
    }
    #[cfg(unix)]
    {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let Some(directory) = open_directory_no_follow(parent)? else {
            return Ok(None);
        };
        let name = path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("secure file path has no filename"))?;
        let name = std::ffi::CString::new(name.as_bytes())?;
        let Some(mut file) = open_regular_at(&directory, &name, path)? else {
            return Ok(None);
        };
        let metadata = file.metadata()?;
        if metadata.len() > max_bytes {
            anyhow::bail!("secure file exceeds {max_bytes} bytes: {}", path.display());
        }
        let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
        std::io::Read::by_ref(&mut file)
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max_bytes {
            anyhow::bail!("secure file exceeds {max_bytes} bytes: {}", path.display());
        }
        Ok(Some(bytes))
    }
}

/// Classify one optional filesystem entry without following any path
/// component or the final entry.
///
/// Missing parents/final entries return `Ok(None)`. Callers can distinguish a
/// real regular file from directories, links, and special files without a
/// pathname metadata/read race.
pub fn inspect_optional_entry_no_follow(path: &Path) -> Result<Option<PinnedEntryType>> {
    #[cfg(not(unix))]
    {
        let _ = path;
        anyhow::bail!("secure optional entry inspection is unavailable on this platform");
    }
    #[cfg(unix)]
    {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let Some(directory) = open_directory_no_follow(parent)? else {
            return Ok(None);
        };
        let name = path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("secure entry path has no filename"))?;
        let name = std::ffi::CString::new(name.as_bytes())?;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                directory.as_raw_fd(),
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(error).with_context(|| format!("inspect secure entry {}", path.display()));
        }
        let entry_type = entry_type_from_mode(stat.st_mode);
        Ok(Some(entry_type))
    }
}

/// Whether the regular file at `path` grants no permission to its group or to
/// others (mode at most `0600`). A link is not followed and a non-regular entry
/// is an error. Permission bits are an OS fact, so callers ask here.
pub fn regular_file_is_owner_only(path: &Path) -> Result<bool> {
    #[cfg(not(unix))]
    {
        let _ = path;
        anyhow::bail!("regular-file permission inspection is unavailable on this platform");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let metadata = std::fs::symlink_metadata(path)
            .with_context(|| format!("inspect {}", path.display()))?;
        if !metadata.file_type().is_file() {
            anyhow::bail!("{} is not a regular file", path.display());
        }
        Ok(metadata.permissions().mode() & 0o077 == 0)
    }
}

/// Whether a failed no-follow read says the path is not a regular file: a
/// link, a directory, a non-directory prefix, or a file the open refuses as
/// invalid. Any other operating-system error is a fault of the read itself.
pub fn is_not_a_regular_file_error(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            error.raw_os_error(),
            Some(libc::ELOOP | libc::ENOTDIR | libc::EISDIR | libc::EINVAL)
        )
    }
    #[cfg(not(unix))]
    {
        let _ = error;
        false
    }
}

/// Open and read an existing regular file without following any path
/// component. Missing files are errors.
pub fn read_regular_file_no_follow(path: &Path) -> Result<Vec<u8>> {
    read_optional_regular_file_no_follow(path)?
        .ok_or_else(|| anyhow::anyhow!("secure file does not exist: {}", path.display()))
}

/// Open one regular file without following any path component and retain its
/// typed descriptor authority for a later bounded read, CAS capture, mount,
/// or inherited-descriptor conversion.
pub fn open_pinned_regular_file_no_follow(path: &Path) -> Result<PinnedRegularFile> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("regular file has no parent: {}", path.display()))?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("regular file has no name: {}", path.display()))?;
    let directory = PinnedDirectory::open(parent)?
        .ok_or_else(|| anyhow::anyhow!("regular-file parent is missing: {}", parent.display()))?;
    directory
        .open_pinned_regular(name, false)?
        .ok_or_else(|| anyhow::anyhow!("secure file does not exist: {}", path.display()))
}

/// Resolve one existing ambient pathname for higher-level namespace policy.
/// The result is diagnostic/semantic path data only; callers that execute or
/// mount content must separately retain a descriptor authority.
pub fn canonicalize_existing_path(path: &Path) -> Result<PathBuf> {
    std::fs::canonicalize(path)
        .with_context(|| format!("canonicalize existing path {}", path.display()))
}

/// Resolve `path` once, pin the exact regular file and seal its bounded
/// bytes, or report that the file does not exist. Only a missing path
/// (including a missing parent) is `Ok(None)`: any other failure to resolve,
/// open, read or bound the file is an error, and an existing file that is
/// empty is `Some` with no bytes, never `None`.
pub fn capture_optional_sealed_regular_file(
    path: &Path,
    max_bytes: u64,
) -> Result<Option<CapturedRegularFile>> {
    let resolved = match std::fs::canonicalize(path) {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(anyhow::Error::new(error)
                .context(format!("canonicalize existing path {}", path.display())));
        }
    };
    let parent = resolved
        .parent()
        .ok_or_else(|| anyhow::anyhow!("regular file has no parent: {}", resolved.display()))?;
    let name = resolved
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("regular file has no name: {}", resolved.display()))?;
    let Some(directory) = PinnedDirectory::open(parent)? else {
        return Ok(None);
    };
    let Some(file) = directory.open_pinned_regular(name, false)? else {
        return Ok(None);
    };
    file.capture_sealed_bounded(&file.observation()?, max_bytes)
        .map(Some)
}

/// Existing host roots that a same-UID sandbox must never receive as a broad
/// writable mount. This is a Linux/host-layout safety floor, not authored
/// workload policy; callers may add narrower protected roots but cannot make
/// these disappear.
pub fn protected_system_write_roots() -> Vec<PathBuf> {
    let mut roots = [
        "/boot", "/dev", "/etc", "/proc", "/run", "/sys", "/usr", "/bin", "/sbin", "/lib", "/lib64",
    ]
    .into_iter()
    .filter_map(|path| canonicalize_existing_path(Path::new(path)).ok())
    .collect::<Vec<_>>();
    roots.sort();
    roots.dedup();
    roots
}

/// Canonical current-user home from the process environment, when usable.
/// This is host diagnostic data only; it never becomes workload authority.
pub fn current_user_home() -> Option<PathBuf> {
    std::env::var_os("HOME").and_then(|home| canonicalize_existing_path(Path::new(&home)).ok())
}

/// Owning (uid, gid) of one existing path, without following a final
/// symlink. Observation only, for fixtures that bind a directory to the
/// account that owns it; it never authorizes access.
pub fn path_owner_ids(path: &Path) -> Result<(u32, u32)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::symlink_metadata(path)
            .with_context(|| format!("observe owner of {}", path.display()))?;
        Ok((metadata.uid(), metadata.gid()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        anyhow::bail!("numeric path ownership is unavailable on this OS")
    }
}

/// Pin one already-canonical absolute mount source with `O_PATH`, without
/// following its final component, and prove the resulting descriptor still
/// resolves to that exact canonical spelling. Raw open/fcntl/procfs mechanics
/// stay entirely inside Lillux.
pub fn pin_canonical_mount_source(
    path: &Path,
) -> Result<crate::exec::InheritedDescriptorAuthority> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        anyhow::bail!("descriptor-pinned mount sources require Linux")
    }
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        use std::os::unix::ffi::OsStrExt as _;

        if !path.is_absolute() {
            anyhow::bail!("mount source is not absolute: {}", path.display());
        }
        let encoded = CString::new(path.as_os_str().as_bytes())
            .context("mount source contains an interior NUL")?;
        let lease = crate::exec::try_retain_fork_sensitive_descriptors()?;
        let mut descriptor = unsafe {
            libc::open(
                encoded.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("pin mount source {}", path.display()));
        }
        if descriptor <= libc::STDERR_FILENO {
            let duplicate = unsafe { libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, 3) };
            let duplicate_error = std::io::Error::last_os_error();
            unsafe {
                libc::close(descriptor);
            }
            if duplicate < 0 {
                return Err(duplicate_error)
                    .with_context(|| format!("move mount descriptor for {}", path.display()));
            }
            descriptor = duplicate;
        }
        // SAFETY: `open`/`fcntl` returned one newly owned descriptor.
        let file = unsafe { File::from_raw_fd(descriptor) };
        open_mount_entry_kind(&file)?;
        let descriptor_path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        let observed = std::fs::read_link(&descriptor_path).with_context(|| {
            format!(
                "resolve pinned mount source {} through {}",
                path.display(),
                descriptor_path.display()
            )
        })?;
        if observed != path {
            anyhow::bail!(
                "mount source {} changed while it was pinned (opened {})",
                path.display(),
                observed.display()
            );
        }
        crate::exec::InheritedDescriptorAuthority::from_owned_file(file, &lease)
            .map_err(anyhow::Error::msg)
    }
}

/// Open an existing regular file without following links and refuse to read
/// more than `max_bytes`. The limit is enforced against both metadata and the
/// bytes actually read from the pinned descriptor.
pub fn read_regular_file_bounded_no_follow(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    read_optional_regular_file_bounded_no_follow(path, max_bytes)?
        .ok_or_else(|| anyhow::anyhow!("secure file does not exist: {}", path.display()))
}

/// Read one already-open regular-file descriptor under an exact byte bound.
///
/// Directory walkers use this to keep descriptor-relative observation and
/// allocation limits inside the Lillux OS boundary.
pub fn read_open_regular_file_bounded(mut file: File, max_bytes: u64) -> Result<Vec<u8>> {
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        anyhow::bail!("open descriptor is not a regular file");
    }
    if metadata.len() > max_bytes {
        anyhow::bail!("open regular file exceeds {max_bytes} bytes");
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    std::io::Read::by_ref(&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        anyhow::bail!("open regular file exceeds {max_bytes} bytes");
    }
    Ok(bytes)
}

/// Read an already-open regular file whose descriptor length was observed by
/// the caller before reserving memory.
///
/// The allocation is exactly `expected_bytes`, plus one stack sentinel byte.
/// Positional bounded reads close the concurrent-growth and shared-cursor races
/// without growing beyond the caller's reservation. The descriptor identity
/// and metadata must remain stable, and the sentinel must remain unused.
pub fn read_open_regular_file_exact_bounded(
    file: File,
    expected_bytes: u64,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    if expected_bytes > max_bytes {
        anyhow::bail!("expected regular-file length {expected_bytes} exceeds {max_bytes} bytes");
    }
    let before = file.metadata()?;
    if !before.file_type().is_file() {
        anyhow::bail!("open descriptor is not a regular file");
    }
    if before.len() != expected_bytes {
        anyhow::bail!(
            "open regular-file length is {}, expected {expected_bytes}",
            before.len()
        );
    }
    read_open_regular_file_stable_bounded(
        &file,
        &OpenRegularFileObservation { metadata: before },
        max_bytes,
    )
}

/// UTF-8 variant of [`read_regular_file_no_follow`].
pub fn read_regular_file_to_string_no_follow(path: &Path) -> Result<String> {
    String::from_utf8(read_regular_file_no_follow(path)?)
        .with_context(|| format!("secure file is not UTF-8: {}", path.display()))
}

/// Deterministically collect every regular file beneath `root` without
/// following symlinks. `recursive=false` rejects child directories. Any
/// symlink or special entry is an error. A missing root yields `None`.
pub fn collect_regular_files_no_follow(
    root: &Path,
    recursive: bool,
) -> Result<Option<Vec<PathBuf>>> {
    #[cfg(not(unix))]
    {
        let _ = (root, recursive);
        anyhow::bail!("secure no-follow directory walking is unavailable on this platform");
    }
    #[cfg(unix)]
    {
        let Some(directory) = open_directory_no_follow(root)? else {
            return Ok(None);
        };
        let mut files = Vec::new();
        collect_from_open_directory(root, &directory, recursive, &mut files)?;
        Ok(Some(files))
    }
}

/// Deterministically collect exact regular-file authorities beneath `root`.
///
/// Unlike [`collect_regular_files_no_follow`], the returned values retain the
/// descriptors opened by the no-follow traversal, so callers cannot
/// accidentally re-open a replaced pathname. The traversal is bounded before
/// descriptors are retained. `recursive=false` rejects child directories;
/// symlinks and special entries always fail closed. A missing root yields
/// `None`.
pub fn collect_pinned_regular_files_no_follow_bounded(
    root: &Path,
    recursive: bool,
    budget: DirectoryTraversalBudget,
) -> Result<Option<Vec<PinnedRegularFile>>> {
    #[cfg(not(unix))]
    {
        let _ = (root, recursive, budget);
        anyhow::bail!(
            "secure descriptor-retaining directory walking is unavailable on this platform"
        );
    }
    #[cfg(unix)]
    {
        let Some(directory) = open_directory_no_follow(root)? else {
            return Ok(None);
        };
        let mut files = Vec::new();
        let mut state = DirectoryTraversalState {
            remaining_entries: budget.max_entries,
            max_depth: budget.max_depth,
        };
        visit_from_open_directory(
            root,
            Path::new(""),
            &directory,
            Some(&mut state),
            0,
            &mut |relative, is_directory| {
                if is_directory && !recursive {
                    anyhow::bail!(
                        "secure flat directory contains unsupported child directory: {}",
                        root.join(relative).display()
                    );
                }
                Ok(false)
            },
            &mut |relative, file| {
                let path = root.join(relative);
                let name = relative
                    .file_name()
                    .ok_or_else(|| anyhow::anyhow!("regular file has no relative filename"))?
                    .to_os_string();
                files.push(PinnedRegularFile { path, name, file });
                Ok(())
            },
        )?;
        Ok(Some(files))
    }
}

/// Complete deterministic directory tree collected through pinned directory
/// descriptors. Paths are relative descendants represented as full paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoFollowDirectoryTree {
    pub directories: Vec<PathBuf>,
    pub regular_files: Vec<PathBuf>,
}

/// Collect every descendant directory and regular file beneath `root` without
/// following links. Symlinks and special entries are errors; missing is None.
pub fn collect_directory_tree_no_follow(root: &Path) -> Result<Option<NoFollowDirectoryTree>> {
    #[cfg(not(unix))]
    {
        let _ = root;
        anyhow::bail!("secure no-follow directory walking is unavailable on this platform");
    }
    #[cfg(unix)]
    {
        let Some(directory) = open_directory_no_follow(root)? else {
            return Ok(None);
        };
        let mut tree = NoFollowDirectoryTree {
            directories: Vec::new(),
            regular_files: Vec::new(),
        };
        collect_tree_from_open_directory(root, &directory, &mut tree)?;
        Ok(Some(tree))
    }
}

/// Visit every included regular file below an exact pinned root. `prune`
/// receives a canonical relative path and whether the entry is a directory;
/// returning true skips that entry (and a directory's complete subtree).
/// Symlinks and special files fail closed.
pub fn visit_regular_files_no_follow<P, V>(root: &Path, mut prune: P, mut visit: V) -> Result<bool>
where
    P: FnMut(&Path, bool) -> Result<bool>,
    V: FnMut(&Path, File) -> Result<()>,
{
    #[cfg(not(unix))]
    {
        let _ = (root, &mut prune, &mut visit);
        anyhow::bail!("secure no-follow directory walking is unavailable on this platform")
    }
    #[cfg(unix)]
    {
        let Some(directory) = open_directory_no_follow(root)? else {
            return Ok(false);
        };
        visit_from_open_directory(
            root,
            Path::new(""),
            &directory,
            None,
            0,
            &mut prune,
            &mut visit,
        )?;
        Ok(true)
    }
}

/// Bounded form of [`visit_regular_files_no_follow`]. Missing roots return
/// `false`; present roots fail before exceeding the supplied entry/depth
/// budget.
pub fn visit_regular_files_no_follow_bounded<P, V>(
    root: &Path,
    budget: DirectoryTraversalBudget,
    mut prune: P,
    mut visit: V,
) -> Result<bool>
where
    P: FnMut(&Path, bool) -> Result<bool>,
    V: FnMut(&Path, File) -> Result<()>,
{
    #[cfg(not(unix))]
    {
        let _ = (root, budget, &mut prune, &mut visit);
        anyhow::bail!("secure no-follow directory walking is unavailable on this platform")
    }
    #[cfg(unix)]
    {
        let Some(directory) = open_directory_no_follow(root)? else {
            return Ok(false);
        };
        let mut state = DirectoryTraversalState {
            remaining_entries: budget.max_entries,
            max_depth: budget.max_depth,
        };
        visit_from_open_directory(
            root,
            Path::new(""),
            &directory,
            Some(&mut state),
            0,
            &mut prune,
            &mut visit,
        )?;
        Ok(true)
    }
}

#[cfg(unix)]
fn visit_from_open_directory<P, V>(
    root: &Path,
    relative_directory: &Path,
    directory: &File,
    mut budget: Option<&mut DirectoryTraversalState>,
    depth: usize,
    prune: &mut P,
    visit: &mut V,
) -> Result<()>
where
    P: FnMut(&Path, bool) -> Result<bool>,
    V: FnMut(&Path, File) -> Result<()>,
{
    // Keep traversal depth in an explicit descriptor-retaining stack. A
    // policy-bounded tree is not necessarily call-stack bounded, and this
    // primitive is used while recovering large admitted project snapshots on
    // runtime threads with deliberately finite stacks. Higher layers must not
    // need OS- or executor-specific stack sizing to walk filesystem authority.
    struct DirectoryFrame {
        relative: PathBuf,
        directory: File,
        names: std::vec::IntoIter<std::ffi::OsString>,
        depth: usize,
    }

    let names = if let Some(state) = budget.as_deref_mut() {
        let names = directory_names_with_limit(directory, state.remaining_entries)?;
        state.remaining_entries = state.remaining_entries.saturating_sub(names.len());
        names
    } else {
        directory_names(directory)?
    };
    let mut frames = vec![DirectoryFrame {
        relative: relative_directory.to_path_buf(),
        directory: directory.try_clone()?,
        names: names.into_iter(),
        depth,
    }];

    while let Some(frame) = frames.last_mut() {
        let Some(name) = frame.names.next() else {
            frames.pop();
            continue;
        };
        let relative = frame.relative.join(&name);
        let display = root.join(&relative);
        let name_c = std::ffi::CString::new(name.as_bytes())?;
        if let Some(child_directory) = open_child_directory(&frame.directory, &name_c, &display)? {
            if !prune(&relative, true)? {
                if let Some(state) = budget.as_ref()
                    && frame.depth >= state.max_depth
                {
                    return Err(crate::traversal_limit::DirectoryLimitExceeded::depth(
                        state.max_depth,
                        Some(display.display().to_string()),
                    )
                    .into());
                }
                let child_names = if let Some(state) = budget.as_deref_mut() {
                    let names =
                        directory_names_with_limit(&child_directory, state.remaining_entries)?;
                    state.remaining_entries = state.remaining_entries.saturating_sub(names.len());
                    names
                } else {
                    directory_names(&child_directory)?
                };
                let child_depth = frame.depth.saturating_add(1);
                frames.push(DirectoryFrame {
                    relative,
                    directory: child_directory,
                    names: child_names.into_iter(),
                    depth: child_depth,
                });
            }
            continue;
        }
        // Pruning reads only the path, so an ignored entry is never opened:
        // an ignored symlink or special file is skipped, not refused.
        if prune(&relative, false)? {
            continue;
        }
        let file = open_regular_at(&frame.directory, &name_c, &display)?.ok_or_else(|| {
            anyhow::anyhow!(
                "secure project walk encountered a symlink, special file, or disappearing entry: {}",
                display.display()
            )
        })?;
        visit(&relative, file)?;
    }
    Ok(())
}

#[cfg(unix)]
fn copy_open_directory_filtered<P>(
    source: &PinnedDirectory,
    destination: &PinnedDirectory,
    relative_directory: &Path,
    depth: usize,
    state: &mut DirectoryTraversalState,
    exclude: &mut P,
) -> Result<()>
where
    P: FnMut(&Path) -> Result<bool>,
{
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    if !destination.entries_no_follow_bounded(0)?.is_empty() {
        anyhow::bail!(
            "secure tree-copy destination is not empty: {}",
            destination.path.display()
        );
    }
    let source_before = source.directory.metadata()?;
    let initial = source.entries_no_follow_bounded(state.remaining_entries)?;
    state.remaining_entries = state.remaining_entries.saturating_sub(initial.len());
    for entry in &initial {
        let relative = relative_directory.join(&entry.name);
        if exclude(&relative)? {
            continue;
        }
        match entry.entry_type {
            PinnedEntryType::Directory => {
                if depth >= state.max_depth {
                    anyhow::bail!(
                        "secure tree copy exceeds maximum depth {} at {}",
                        state.max_depth,
                        source.path.join(&entry.name).display()
                    );
                }
                let source_child = source
                    .open_child_directory(&entry.name)?
                    .ok_or_else(|| anyhow::anyhow!("source directory disappeared during copy"))?;
                let (source_device, source_inode) = source_child.raw_device_inode()?;
                if source_device != entry.containing_device || source_inode != entry.inode {
                    anyhow::bail!("source directory changed identity during copy");
                }
                let metadata = source_child.directory.metadata()?;
                let mode = metadata.mode() & 0o7777;
                let destination_child = destination.create_child(&entry.name, mode)?;
                destination_child
                    .directory
                    .set_permissions(std::fs::Permissions::from_mode(mode))?;
                copy_open_directory_filtered(
                    &source_child,
                    &destination_child,
                    &relative,
                    depth + 1,
                    state,
                    exclude,
                )?;
                let times = std::fs::FileTimes::new()
                    .set_accessed(metadata.accessed()?)
                    .set_modified(metadata.modified()?);
                destination_child.directory.set_times(times)?;
                destination_child.directory.sync_all()?;
                source.ensure_entry_observation(entry)?;
            }
            PinnedEntryType::Regular => {
                let source_file = source
                    .open_regular(&entry.name, false)?
                    .ok_or_else(|| anyhow::anyhow!("source file disappeared during copy"))?;
                let observation = observe_open_regular_file(&source_file)?;
                if !observation.matches_directory_entry(entry) {
                    anyhow::bail!("source file changed identity during copy");
                }
                copy_open_regular_into_new(destination, &entry.name, source_file, &observation)?;
                source.ensure_entry_observation(entry)?;
            }
            PinnedEntryType::Symlink => anyhow::bail!(
                "secure tree copy refuses symlink {}",
                source.path.join(&entry.name).display()
            ),
            other => anyhow::bail!(
                "secure tree copy refuses {other:?} entry {}",
                source.path.join(&entry.name).display()
            ),
        }
    }
    if source.entries_no_follow_bounded(initial.len())? != initial {
        anyhow::bail!("source directory changed during secure tree copy");
    }
    let source_after = source.directory.metadata()?;
    if !same_regular_file_observation(&source_before, &source_after) {
        anyhow::bail!("source directory metadata changed during secure tree copy");
    }
    let mode = source_before.mode() & 0o7777;
    destination
        .directory
        .set_permissions(std::fs::Permissions::from_mode(mode))?;
    let times = std::fs::FileTimes::new()
        .set_accessed(source_before.accessed()?)
        .set_modified(source_before.modified()?);
    destination.directory.set_times(times)?;
    destination.directory.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn copy_open_regular_into_new(
    destination: &PinnedDirectory,
    name: &OsStr,
    mut source: File,
    observation: &OpenRegularFileObservation,
) -> Result<()> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    validate_child_name(name)?;
    let name_c = std::ffi::CString::new(name.as_bytes())?;
    let descriptor = unsafe {
        libc::openat(
            destination.directory.as_raw_fd(),
            name_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
    };
    if descriptor < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "create secure copied file {}",
                destination.path.join(name).display()
            )
        });
    }
    let mut target = unsafe { File::from_raw_fd(descriptor) };
    let result = (|| -> Result<()> {
        crate::progress::beat();
        source.seek(std::io::SeekFrom::Start(0))?;
        let mut bounded = (&mut source).take(observation.size().saturating_add(1));
        let copied = std::io::copy(&mut bounded, &mut target)?;
        if copied != observation.size() {
            anyhow::bail!("source file changed size during secure tree copy");
        }
        ensure_open_regular_file_unchanged(&source, observation)?;
        let mode = observation.permission_mode()?;
        target.set_permissions(std::fs::Permissions::from_mode(mode))?;
        let metadata = &observation.metadata;
        let times = std::fs::FileTimes::new()
            .set_accessed(metadata.accessed()?)
            .set_modified(metadata.modified()?);
        target.set_times(times)?;
        target.sync_all()?;
        destination.directory.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        unsafe {
            libc::unlinkat(destination.directory.as_raw_fd(), name_c.as_ptr(), 0);
        }
    }
    result
}

#[cfg(unix)]
fn sync_open_directory_tree(path: &Path, directory: &File) -> Result<()> {
    for name in directory_names(directory)? {
        let child_path = path.join(&name);
        let name = std::ffi::CString::new(name.as_bytes())?;
        if let Some(child_directory) = open_child_directory(directory, &name, &child_path)? {
            sync_open_directory_tree(&child_path, &child_directory)?;
            continue;
        }
        let file = open_regular_at(directory, &name, &child_path)
            .with_context(|| {
                format!(
                    "secure tree sync rejected a symlink or non-regular entry: {}",
                    child_path.display()
                )
            })?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "secure tree sync encountered a disappearing entry: {}",
                    child_path.display()
                )
            })?;
        file.sync_all()
            .with_context(|| format!("sync secure regular file {}", child_path.display()))?;
    }
    directory
        .sync_all()
        .with_context(|| format!("sync secure directory {}", path.display()))
}

#[cfg(unix)]
fn sync_open_directory_tree_bounded(
    path: &Path,
    directory: &File,
    remaining: &mut usize,
    max_depth: usize,
    depth: usize,
) -> Result<()> {
    if depth > max_depth {
        anyhow::bail!("secure tree sync exceeds its directory depth bound");
    }
    let names = directory_names_with_limit(directory, *remaining)?;
    *remaining = remaining
        .checked_sub(names.len())
        .ok_or_else(|| anyhow::anyhow!("secure tree sync entry budget underflow"))?;
    for name in names {
        let child_path = path.join(&name);
        let name = std::ffi::CString::new(name.as_bytes())?;
        if let Some(child_directory) = open_child_directory(directory, &name, &child_path)? {
            sync_open_directory_tree_bounded(
                &child_path,
                &child_directory,
                remaining,
                max_depth,
                depth + 1,
            )?;
            continue;
        }
        let file = open_regular_at(directory, &name, &child_path)
            .with_context(|| {
                format!(
                    "secure tree sync rejected a symlink or non-regular entry: {}",
                    child_path.display()
                )
            })?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "secure tree sync encountered a disappearing entry: {}",
                    child_path.display()
                )
            })?;
        file.sync_all()
            .with_context(|| format!("sync secure regular file {}", child_path.display()))?;
    }
    directory
        .sync_all()
        .with_context(|| format!("sync secure directory {}", path.display()))
}

#[cfg(unix)]
fn collect_from_open_directory(
    path: &Path,
    directory: &File,
    recursive: bool,
    files: &mut Vec<PathBuf>,
) -> Result<()> {
    for name in directory_names(directory)? {
        let child_path = path.join(&name);
        let name = std::ffi::CString::new(name.as_bytes())?;
        if let Some(child_directory) = open_child_directory(directory, &name, &child_path)? {
            if !recursive {
                anyhow::bail!(
                    "secure flat directory contains unsupported child directory: {}",
                    child_path.display()
                );
            }
            collect_from_open_directory(&child_path, &child_directory, true, files)?;
            continue;
        }
        open_regular_at(directory, &name, &child_path)?
            .ok_or_else(|| anyhow::anyhow!("secure directory entry disappeared"))?;
        files.push(child_path);
    }
    Ok(())
}

#[cfg(unix)]
fn collect_tree_from_open_directory(
    path: &Path,
    directory: &File,
    tree: &mut NoFollowDirectoryTree,
) -> Result<()> {
    for name in directory_names(directory)? {
        let child_path = path.join(&name);
        let name = std::ffi::CString::new(name.as_bytes())?;
        if let Some(child_directory) = open_child_directory(directory, &name, &child_path)? {
            tree.directories.push(child_path.clone());
            collect_tree_from_open_directory(&child_path, &child_directory, tree)?;
            continue;
        }
        open_regular_at(directory, &name, &child_path)?
            .ok_or_else(|| anyhow::anyhow!("secure directory entry disappeared"))?;
        tree.regular_files.push(child_path);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn rename_noreplace_between(
    source_directory: &File,
    source_name: &std::ffi::CStr,
    target_directory: &File,
    target_name: &std::ffi::CStr,
) -> std::io::Result<()> {
    if unsafe {
        libc::renameat2(
            source_directory.as_raw_fd(),
            source_name.as_ptr(),
            target_directory.as_raw_fd(),
            target_name.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// How a quarantine move names the file it sets aside. The caller chooses,
/// never the name's length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineNaming {
    /// `.ryeos-quarantine.<pid>.<seq>.<base64url original>`: the name carries
    /// where the file came from, so node start can restore it. An original
    /// longer than [`QUARANTINE_ORIGINAL_NAME_MAX`] is refused before the
    /// move. For node-controlled name grammars.
    Recorded,
    /// `.ryeos-quarantine.<pid>.<seq>`: accepts any legal name, records
    /// nothing, and is never settled by the node. For a person's own content,
    /// whose recovery gate owns its leftovers.
    Plain,
}

/// A file left under Lillux's quarantine name by a process that stopped
/// between the quarantine move and the unlink.
///
/// The name is `.ryeos-quarantine.<pid>.<seq>.<base64url, unpadded, of the
/// original name>` and records where the file came from, so restoring it is
/// always possible. An original name longer than
/// [`QUARANTINE_ORIGINAL_NAME_MAX`] bytes is refused before anything moves.
/// The short form `.ryeos-quarantine.<pid>.<seq>` is what older builds left;
/// it records no original and is recognised only so it can be reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineLeftover {
    name: OsString,
    pub pid: u32,
    pub sequence: u64,
    original: Option<OsString>,
}

/// The longest original file name a quarantine name can carry: the prefix, a
/// 10-digit pid, a 20-digit sequence and two dots leave 205 of the 255 name
/// bytes, which hold 153 bytes of unpadded base64url.
pub const QUARANTINE_ORIGINAL_NAME_MAX: usize = 153;

/// The original name is too long to record in a quarantine name. Raised
/// before the file is moved, so the removal or replacement fails loudly and
/// nothing is left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineNameTooLong {
    pub original_len: usize,
}

impl std::fmt::Display for QuarantineNameTooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "file name of {} bytes is longer than the {QUARANTINE_ORIGINAL_NAME_MAX} bytes a quarantine name can record; nothing was moved",
            self.original_len
        )
    }
}

impl std::error::Error for QuarantineNameTooLong {}

/// A plain quarantine leftover (an older build's, or a person's content a
/// pull set aside) whose name records nothing. Node-start settlement never
/// guesses at it, so in a node-controlled directory it refuses start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainQuarantineLeftover {
    pub path: PathBuf,
}

impl std::fmt::Display for PlainQuarantineLeftover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} is a plain quarantine leftover that does not record the name it came from; \
             inspect it, then rename it back to its original name or delete it, and start again",
            self.path.display()
        )
    }
}

impl std::error::Error for PlainQuarantineLeftover {}

/// True when `name` is exactly a quarantine leftover (either form). Scanners
/// that run while the node is up skip such an entry, because a live removal
/// may own it.
pub fn is_quarantine_leftover_name(name: &OsStr) -> bool {
    QuarantineLeftover::parse(name).is_some()
}

/// The exact quarantine name for `original`, as the quarantine move writes it.
pub fn quarantine_name(
    original: &OsStr,
    pid: u32,
    sequence: u64,
) -> std::result::Result<OsString, QuarantineNameTooLong> {
    QuarantineLeftover::new_name(
        QuarantineNaming::Recorded,
        original.as_bytes(),
        pid,
        sequence,
    )
}

impl QuarantineLeftover {
    const PREFIX: &'static str = ".ryeos-quarantine.";

    fn new_name(
        naming: QuarantineNaming,
        original: &[u8],
        pid: u32,
        sequence: u64,
    ) -> std::result::Result<OsString, QuarantineNameTooLong> {
        use base64::Engine as _;
        if naming == QuarantineNaming::Plain {
            return Ok(OsString::from(format!("{}{pid}.{sequence}", Self::PREFIX)));
        }
        if original.len() > QUARANTINE_ORIGINAL_NAME_MAX {
            return Err(QuarantineNameTooLong {
                original_len: original.len(),
            });
        }
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(original);
        Ok(OsString::from(format!(
            "{}{pid}.{sequence}.{encoded}",
            Self::PREFIX
        )))
    }

    /// Exactly one of the two forms, canonical decimal numbers and canonical
    /// base64url that decodes to one normal path component; anything else is
    /// not a leftover and is left for the caller's strict scan.
    pub fn parse(name: &OsStr) -> Option<Self> {
        use base64::Engine as _;
        let rest = name.to_str()?.strip_prefix(Self::PREFIX)?;
        let mut parts = rest.splitn(3, '.');
        let pid = parts.next()?;
        let sequence = parts.next()?;
        let encoded = parts.next();
        let pid_n: u32 = pid.parse().ok()?;
        let sequence_n: u64 = sequence.parse().ok()?;
        if format!("{pid_n}.{sequence_n}") != format!("{pid}.{sequence}") {
            return None;
        }
        let original = match encoded {
            None => None,
            Some(encoded) => {
                let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(encoded)
                    .ok()?;
                if bytes.is_empty()
                    || bytes.len() > QUARANTINE_ORIGINAL_NAME_MAX
                    || base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes) != encoded
                {
                    return None;
                }
                use std::os::unix::ffi::OsStringExt as _;
                let original = OsString::from_vec(bytes);
                validate_child_name(&original).ok()?;
                Some(original)
            }
        };
        Some(Self {
            name: name.to_os_string(),
            pid: pid_n,
            sequence: sequence_n,
            original,
        })
    }

    pub fn name(&self) -> &OsStr {
        &self.name
    }

    /// The name the file had before the move; absent for an old-form leftover.
    pub fn original(&self) -> Option<&OsStr> {
        self.original.as_deref()
    }
}

/// What `PinnedDirectory::settle_quarantine_leftovers` did.
#[derive(Debug, Default)]
pub struct QuarantineSettlement {
    /// Leftovers renamed back to their recorded original name.
    pub restored: Vec<PathBuf>,
    /// Leftovers removed because a byte-identical file holds the original name.
    pub removed: Vec<PathBuf>,
}

#[cfg(target_os = "linux")]
fn restore_quarantined_regular(
    directory: &File,
    quarantine_name: &std::ffi::CStr,
    target_name: &std::ffi::CStr,
) -> Result<()> {
    rename_noreplace_between(directory, quarantine_name, directory, target_name)
        .context("restore quarantined regular file")?;
    directory.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {

    #[cfg(unix)]
    mod tree_inventory {
        use super::super::*;

        const BUDGET: DirectoryTraversalBudget = DirectoryTraversalBudget {
            max_entries: 64,
            max_depth: 8,
        };

        fn inventory(root: &Path) -> Result<TreeInventory> {
            PinnedDirectory::open(root)?
                .ok_or_else(|| anyhow::anyhow!("root missing"))?
                .inventory_tree_bounded(BUDGET, 1 << 20)
        }

        fn tree() -> tempfile::TempDir {
            let temporary = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(temporary.path().join(".ryeos/tools/core")).unwrap();
            std::fs::write(temporary.path().join("README.md"), b"candidate").unwrap();
            std::fs::write(
                temporary.path().join(".ryeos/tools/core/run.py"),
                b"print(1)",
            )
            .unwrap();
            std::os::unix::fs::symlink("README.md", temporary.path().join("link")).unwrap();
            temporary
        }

        #[test]
        fn an_unchanged_tree_matches_and_each_change_names_its_path() {
            let temporary = tree();
            let root = temporary.path();
            let before = inventory(root).unwrap();
            assert_eq!(
                first_inventory_difference(&before, &inventory(root).unwrap()),
                None
            );

            // A write outside the inventoried root changes nothing.
            let outside = tempfile::tempdir().unwrap();
            std::fs::write(outside.path().join("tmp.txt"), b"scratch").unwrap();
            assert_eq!(
                first_inventory_difference(&before, &inventory(root).unwrap()),
                None
            );

            let changed = |mutate: &dyn Fn(&Path), expected: &str| {
                let temporary = tree();
                let root = temporary.path();
                let before = inventory(root).unwrap();
                mutate(root);
                assert_eq!(
                    first_inventory_difference(&before, &inventory(root).unwrap()).as_deref(),
                    Some(expected)
                );
            };
            changed(
                &|root| std::fs::write(root.join("README.md"), b"Candidate").unwrap(),
                "README.md",
            );
            changed(
                &|root| std::fs::write(root.join("new.txt"), b"x").unwrap(),
                "new.txt",
            );
            changed(
                &|root| std::fs::remove_file(root.join(".ryeos/tools/core/run.py")).unwrap(),
                ".ryeos/tools/core/run.py",
            );
            changed(
                &|root| {
                    use std::os::unix::fs::PermissionsExt as _;
                    std::fs::set_permissions(
                        root.join("README.md"),
                        std::fs::Permissions::from_mode(0o600),
                    )
                    .unwrap()
                },
                "README.md",
            );
            changed(
                &|root| {
                    std::fs::remove_file(root.join("link")).unwrap();
                    std::os::unix::fs::symlink(".ryeos", root.join("link")).unwrap();
                },
                "link",
            );
            // A write that creates its directory names the file written, not
            // the new directory that sorts before it.
            changed(
                &|root| {
                    std::fs::create_dir(root.join("src")).unwrap();
                    std::fs::write(root.join("src/wrote.txt"), b"x").unwrap();
                },
                "src/wrote.txt",
            );
            changed(
                &|root| std::fs::write(root.join(".ryeos/tools/core/new.py"), b"x").unwrap(),
                ".ryeos/tools/core/new.py",
            );
            // With no file or symlink changed, the directory is named.
            changed(
                &|root| std::fs::create_dir(root.join("empty")).unwrap(),
                "empty",
            );
            changed(
                &|root| {
                    use std::os::unix::fs::PermissionsExt as _;
                    std::fs::set_permissions(
                        root.join(".ryeos/tools"),
                        std::fs::Permissions::from_mode(0o700),
                    )
                    .unwrap()
                },
                ".ryeos/tools",
            );
        }

        #[test]
        fn the_inventory_fails_closed() {
            let temporary = tree();
            let root = temporary.path();
            let fifo =
                std::ffi::CString::new(root.join("pipe").as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            assert!(inventory(root).is_err(), "an unclassifiable entry refuses");
            std::fs::remove_file(root.join("pipe")).unwrap();

            let directory = PinnedDirectory::open(root).unwrap().unwrap();
            assert!(
                directory
                    .inventory_tree_bounded(
                        DirectoryTraversalBudget {
                            max_entries: 2,
                            max_depth: 8
                        },
                        1 << 20
                    )
                    .is_err()
            );
            assert!(
                directory
                    .inventory_tree_bounded(
                        DirectoryTraversalBudget {
                            max_entries: 64,
                            max_depth: 1
                        },
                        1 << 20
                    )
                    .is_err()
            );
            assert!(directory.inventory_tree_bounded(BUDGET, 4).is_err());
        }
    }
    #[test]
    fn declared_modes_normalize_like_observed_ones() {
        assert_eq!(super::normalized_portable_mode(0o500), 0o755);
        assert_eq!(super::normalized_portable_mode(0o400), 0o644);
        assert_eq!(super::normalized_portable_mode(0o644), 0o644);
        assert_eq!(super::normalized_portable_mode(0o755), 0o755);
        assert_eq!(super::normalized_portable_mode(0o010), 0o755);
    }

    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn recorded_naming_refuses_a_long_name_and_plain_naming_removes_it() {
        let temp = tempfile::tempdir().unwrap();
        let directory = PinnedDirectory::open(temp.path()).unwrap().unwrap();
        let long = "n".repeat(QUARANTINE_ORIGINAL_NAME_MAX + 40);
        std::fs::write(temp.path().join(&long), b"x").unwrap();
        let file = directory
            .open_regular(OsStr::new(&long), false)
            .unwrap()
            .unwrap();
        let error = directory
            .remove_if_same_atomic(OsStr::new(&long), &file)
            .unwrap_err();
        assert!(format!("{error:#}").contains("quarantine name can record"));
        assert!(temp.path().join(&long).exists(), "nothing moved");
        directory
            .remove_if_same_plain_atomic(OsStr::new(&long), &file)
            .unwrap();
        assert!(!temp.path().join(&long).exists());
    }

    #[test]
    fn quarantine_names_parse_exactly_and_plain_leftovers_are_never_settled() {
        let recorded = quarantine_name(OsStr::new("a.json"), 4242, 1).unwrap();
        assert_eq!(recorded, OsStr::new(".ryeos-quarantine.4242.1.YS5qc29u"));
        let parsed = QuarantineLeftover::parse(&recorded).unwrap();
        assert_eq!(parsed.original(), Some(OsStr::new("a.json")));
        for near_miss in [
            ".ryeos-quarantine.4242.01.YS5qc29u",
            ".ryeos-quarantine.4242.1.YS5qc29u=",
            ".ryeos-quarantine.4242.1.YS5qc29u+",
            ".ryeos-quarantine.4242.1.YS5qc29u.x",
            ".ryeos-quarantine.4242.1.",
            ".ryeos-quarantine.x.1",
            "ryeos-quarantine.4242.1",
        ] {
            assert!(
                QuarantineLeftover::parse(OsStr::new(near_miss)).is_none(),
                "{near_miss}"
            );
        }
        let plain = QuarantineLeftover::parse(OsStr::new(".ryeos-quarantine.4242.1")).unwrap();
        assert!(plain.original().is_none());
        let temp = tempfile::tempdir().unwrap();
        let directory = PinnedDirectory::open(temp.path()).unwrap().unwrap();
        std::fs::write(temp.path().join(".ryeos-quarantine.4242.1"), b"x").unwrap();
        let error = directory.settle_quarantine_leftovers(1024).unwrap_err();
        assert!(
            error.downcast_ref::<PlainQuarantineLeftover>().is_some(),
            "{error:#}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_root_owned_system_binary_is_unwritable_by_an_ordinary_effective_user() {
        if unsafe { libc::geteuid() } == 0 {
            let file = File::open("/bin/sh").unwrap();
            assert!(require_unwritable_by_effective_user(&file).is_err());
            return;
        }
        let canonical = std::fs::canonicalize("/bin/sh").unwrap();
        let file = File::open(&canonical).unwrap();
        let identity = require_unwritable_by_effective_user(&file)
            .expect("a root-owned system shell cannot be written by an ordinary user");
        assert_eq!(identity.owner, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_owned_by_the_effective_user_is_never_proved_unwritable() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("owned");
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
        let file = File::open(&path).unwrap();
        let error = require_unwritable_by_effective_user(&file).unwrap_err();
        assert!(
            format!("{error:#}").contains("root-owned")
                || format!("{error:#}").contains("root effective user"),
            "{error:#}"
        );
    }

    #[test]
    fn stable_prefix_is_bounded_cursor_independent_and_rejects_changed_file() {
        use std::io::{Seek, SeekFrom};
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("preview");
        std::fs::write(&path, b"0123456789").unwrap();
        let directory = PinnedDirectory::open(temporary.path()).unwrap().unwrap();
        let mut file = directory
            .open_pinned_regular(OsStr::new("preview"), false)
            .unwrap()
            .unwrap();
        let observation = file.observation().unwrap();
        file.seek(SeekFrom::Start(7)).unwrap();
        assert_eq!(file.read_stable_prefix(&observation, 4).unwrap(), b"0123");
        assert_eq!(file.stream_position().unwrap(), 7);
        assert_eq!(
            file.read_stable_prefix(&observation, 10).unwrap(),
            b"0123456789"
        );
        assert_eq!(
            file.read_stable_prefix(&observation, 40).unwrap(),
            b"0123456789"
        );
        assert!(file.read_stable_prefix(&observation, 0).unwrap().is_empty());
        std::fs::write(&path, b"short").unwrap();
        assert!(file.read_stable_prefix(&observation, 4).is_err());
    }

    #[test]
    fn stable_prefix_rejects_a_same_size_rewrite_of_the_same_inode() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("preview");
        std::fs::write(&path, b"0123456789").unwrap();
        let directory = PinnedDirectory::open(temporary.path()).unwrap().unwrap();
        let file = directory
            .open_pinned_regular(OsStr::new("preview"), false)
            .unwrap()
            .unwrap();
        let observation = file.observation().unwrap();
        // The kernel stamps times at a coarse tick, so let one pass before the
        // rewrite for the change to be visible in the observation.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let inode_before = std::fs::metadata(&path).unwrap();
        std::fs::write(&path, b"abcdefghij").unwrap();
        let inode_after = std::fs::metadata(&path).unwrap();
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(inode_before.ino(), inode_after.ino());
        }
        assert_eq!(inode_before.len(), inode_after.len());
        assert!(file.read_stable_prefix(&observation, 4).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn opened_path_names_the_open_file_where_it_is_linked_now() {
        let tmp = tempfile::tempdir().unwrap();
        let tmp_path = tmp.path().canonicalize().unwrap();
        let original = tmp_path.join("auth.json");
        std::fs::write(&original, b"credential").unwrap();
        let file = File::open(&original).unwrap();
        assert_eq!(
            observe_open_file_path(&file).unwrap(),
            OpenedPath {
                path: original.clone(),
                unlinked: false
            }
        );
        assert_eq!(observe_open_file_identity(&file).unwrap().link_count(), 1);

        let renamed = tmp_path.join("elsewhere.json");
        std::fs::rename(&original, &renamed).unwrap();
        assert_eq!(
            observe_open_file_path(&file).unwrap(),
            OpenedPath {
                path: renamed.clone(),
                unlinked: false
            }
        );

        std::fs::remove_file(&renamed).unwrap();
        assert_eq!(
            observe_open_file_path(&file).unwrap(),
            OpenedPath {
                path: renamed,
                unlinked: true
            }
        );
        assert_eq!(observe_open_file_identity(&file).unwrap().link_count(), 0);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn opened_path_of_a_pipe_is_not_absolute() {
        let (reader, _writer) = std::io::pipe().unwrap();
        let file = File::from(std::os::fd::OwnedFd::from(reader));
        let opened = observe_open_file_path(&file).unwrap();
        assert!(!opened.path.is_absolute(), "{}", opened.path.display());
        assert!(!opened.unlinked);
    }

    #[test]
    #[cfg(unix)]
    fn pinned_regular_close_transfer_moves_the_same_descriptor() {
        use std::os::fd::AsRawFd as _;

        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("input"), b"pinned source").unwrap();
        let parent = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
        let pinned = parent
            .open_pinned_regular(OsStr::new("input"), false)
            .unwrap()
            .unwrap();
        let original_fd = pinned.file.as_raw_fd();

        let mut transferred = pinned.into_owned_close_descriptor();
        assert_eq!(transferred.as_raw_fd(), original_fd);
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut transferred, &mut bytes).unwrap();
        assert_eq!(bytes, b"pinned source");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn planned_mismatch_restoration_sync_failure_reports_actual_public_location() {
        let tmp = tempfile::tempdir().unwrap();
        let root = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
        let public = tmp.path().join("public");
        std::fs::write(&public, b"original").unwrap();
        let original = File::open(&public).unwrap();
        std::fs::rename(&public, tmp.path().join("retained-original")).unwrap();
        std::fs::write(&public, b"unexpected").unwrap();
        FAIL_PLANNED_RESTORE_SYNC.with(|flag| flag.set(true));
        let failure = root
            .quarantine_if_same_planned_atomic(
                OsStr::new("public"),
                &original,
                OsStr::new("planned-quarantine"),
            )
            .unwrap_err();
        assert_eq!(
            failure.disposition,
            PlannedQuarantineDisposition::DurabilityUncertain
        );
        assert_eq!(failure.stage, PlannedQuarantineStage::RestoredUnexpected);
        assert_eq!(std::fs::read(&public).unwrap(), b"unexpected");
        assert!(!tmp.path().join("planned-quarantine").exists());
        assert_eq!(
            std::fs::read(tmp.path().join("retained-original")).unwrap(),
            b"original"
        );
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn planned_quarantine_occupied_coordinate_preserves_both_objects() {
        let tmp = tempfile::tempdir().unwrap();
        let root = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
        std::fs::write(tmp.path().join("public"), b"original").unwrap();
        std::fs::write(tmp.path().join("planned-quarantine"), b"foreign").unwrap();
        let original = File::open(tmp.path().join("public")).unwrap();
        let failure = root
            .quarantine_if_same_planned_atomic(
                OsStr::new("public"),
                &original,
                OsStr::new("planned-quarantine"),
            )
            .unwrap_err();
        assert_eq!(
            failure.disposition,
            PlannedQuarantineDisposition::BeforeCommit
        );
        assert_eq!(failure.stage, PlannedQuarantineStage::Unchanged);
        assert_eq!(
            std::fs::read(tmp.path().join("public")).unwrap(),
            b"original"
        );
        assert_eq!(
            std::fs::read(tmp.path().join("planned-quarantine")).unwrap(),
            b"foreign"
        );
    }
    #[cfg(unix)]
    #[test]
    fn absent_inherited_directory_is_refused_without_constructing_an_owner() {
        let error = unsafe {
            PinnedDirectory::take_inherited_directory(
                PathBuf::from("<missing-inherited-directory>"),
                1_000_000,
            )
        }
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("adopt inherited directory descriptor")
        );
    }

    #[cfg(unix)]
    #[test]
    fn inherited_directory_privacy_and_descendants_are_descriptor_rooted() {
        use std::os::fd::IntoRawFd as _;
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let pinned = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let raw = pinned.try_clone_descriptor().unwrap().into_raw_fd();
        let inherited = unsafe {
            PinnedDirectory::take_inherited_directory(
                PathBuf::from("<inherited-private-root>"),
                u32::try_from(raw).unwrap(),
            )
        }
        .unwrap();
        inherited.require_owner_private_directory().unwrap();

        let child = inherited.create_child(OsStr::new("child"), 0o700).unwrap();
        child.require_owner_private_directory().unwrap();
        drop(child);
        drop(inherited);
    }

    #[cfg(unix)]
    #[test]
    fn owned_host_files_reject_writable_modes_wrong_owners_and_links() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::tempdir().unwrap();
        let root = PinnedDirectory::open(temporary.path()).unwrap().unwrap();
        let owner = unsafe { libc::geteuid() };
        root.require_owner(owner).unwrap();
        assert!(root.require_owner(owner.wrapping_add(1)).is_err());
        std::fs::set_permissions(temporary.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(root.require_owner(owner).is_err());
        std::fs::set_permissions(temporary.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = temporary.path().join("host.json");
        std::fs::write(&path, b"exact").unwrap();
        let file = root
            .open_pinned_regular(OsStr::new("host.json"), false)
            .unwrap()
            .unwrap();
        file.require_owner(owner).unwrap();
        assert!(file.require_owner(owner.wrapping_add(1)).is_err());
        file.set_mode(0o666).unwrap();
        assert!(file.require_owner(owner).is_err());
        file.set_mode(0o600).unwrap();
        std::fs::hard_link(&path, temporary.path().join("alias")).unwrap();
        assert!(file.require_owner(owner).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn host_directory_discovery_distinguishes_absence_from_occupied_names() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        assert!(
            directory
                .open_child_directory(OsStr::new("absent"))
                .unwrap()
                .is_none()
        );
        std::fs::write(root.path().join("file"), b"occupied").unwrap();
        std::fs::create_dir(root.path().join("real-directory")).unwrap();
        symlink("real-directory", root.path().join("directory-link")).unwrap();
        symlink("missing", root.path().join("dangling-link")).unwrap();
        for name in ["file", "directory-link", "dangling-link"] {
            assert!(
                directory.open_child_directory(OsStr::new(name)).is_err(),
                "{name} must not become direct-node fallback"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn pinned_controller_cwd_survives_path_replacement() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("node");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("marker"), b"retained").unwrap();
        let root = PinnedDirectory::open(&path).unwrap().unwrap();
        let mut command = std::process::Command::new("/bin/sh");
        command.env_clear().args(["-c", "test -f marker"]);
        root.configure_command_cwd(&mut command).unwrap();
        std::fs::rename(&path, temporary.path().join("old-node")).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(root.ensure_path_binding().is_err());
        assert!(command.status().unwrap().success());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_only_namespace_path_rejects_noncanonical_spelling_before_mount_checks() {
        let held = tempfile::tempfile().unwrap();
        for path in [
            "relative",
            "/tmp/../member",
            "/tmp/./member",
            "/tmp//member",
            "/tmp/",
        ] {
            let error = verified_read_only_namespace_path(Path::new(path), &held).unwrap_err();
            assert!(
                error.to_string().contains("absolute and normalized"),
                "{path}: {error}"
            );
        }
        let oversized = format!("/{}", "x".repeat(libc::PATH_MAX as usize));
        assert!(verified_read_only_namespace_path(Path::new(&oversized), &held).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_only_namespace_object_check_requires_exact_held_inode_and_type() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("member");
        std::fs::write(&path, b"same bytes").unwrap();
        let held = File::open(&path).unwrap();
        require_same_namespace_object(&held, &File::open(&path).unwrap()).unwrap();
        std::fs::rename(&path, root.path().join("prior")).unwrap();
        std::fs::write(&path, b"same bytes").unwrap();
        assert!(require_same_namespace_object(&held, &File::open(&path).unwrap()).is_err());
        assert!(require_same_namespace_object(&held, &File::open(root.path()).unwrap()).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn writable_mount_namespace_path_requires_directory_leaf_and_immutable_parent() {
        let root = tempfile::tempdir().unwrap();
        let pinned = PinnedDirectory::open(root.path()).unwrap().unwrap();
        assert!(
            pinned
                .verified_writable_mount_namespace_path(root.path())
                .is_err()
        );
        assert!(
            pinned
                .verified_writable_mount_namespace_path(Path::new("relative"))
                .is_err()
        );
        let error = pinned
            .verified_writable_mount_namespace_path(Path::new("/"))
            .unwrap_err();
        assert!(error.to_string().contains("non-root pinned directory"));
        let file = tempfile::tempfile().unwrap();
        let error = verified_namespace_path(
            Path::new("/leaf"),
            &file,
            NamespaceLeafAccess::WritableDirectory,
        )
        .unwrap_err();
        assert!(error.to_string().contains("non-root pinned directory"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_only_namespace_path_rejects_writable_mount_and_symlink_rebinding() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("member");
        std::fs::write(&path, b"exact").unwrap();
        let held = open_pinned_regular_file_no_follow(&path).unwrap();
        assert!(held.verified_read_only_namespace_path().is_err());
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        assert!(directory.verified_read_only_namespace_path().is_err());
        std::fs::rename(&path, root.path().join("prior")).unwrap();
        std::os::unix::fs::symlink("prior", &path).unwrap();
        assert!(held.verified_read_only_namespace_path().is_err());
        assert!(open_pinned_regular_file_no_follow(&path).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn process_scoped_flat_generations_retain_live_peers_and_remove_exact_drop() {
        let root = tempfile::tempdir().unwrap();
        let pinned = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let first = ProcessScopedFlatDirectoryGeneration::create_relative(
            &pinned,
            &["state", "cache", "generations"],
        )
        .unwrap();
        let first_path = first.directory().path().to_path_buf();
        let second = ProcessScopedFlatDirectoryGeneration::create_relative(
            &pinned,
            &["state", "cache", "generations"],
        )
        .unwrap();
        let second_path = second.directory().path().to_path_buf();
        assert!(first_path.is_dir());
        assert!(second_path.is_dir());

        drop(first);
        assert!(!first_path.exists());
        assert!(second_path.is_dir());
        drop(second);
        assert!(!second_path.exists());
    }

    #[test]
    fn stable_exact_digest_rejects_size_drift_before_body_work() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("value");
        std::fs::write(&path, b"exact").unwrap();
        let file = File::open(&path).unwrap();
        let (digest, metadata) =
            digest_open_regular_file_stable_exact(&file, b"exact".len() as u64).unwrap();
        assert_eq!(digest, crate::sha256_hex(b"exact"));
        assert_eq!(metadata.len(), b"exact".len() as u64);

        let file = File::open(&path).unwrap();
        assert!(digest_open_regular_file_stable_exact(&file, 1).is_err());
    }

    #[test]
    fn stable_pinned_stream_requires_full_exact_bytes_and_digest() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("upload"), b"exact stream").unwrap();
        let parent = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let upload = parent
            .open_pinned_regular(OsStr::new("upload"), false)
            .unwrap()
            .unwrap();
        let expected = crate::sha256_hex(b"exact stream");
        let inherited = parent
            .open_inherited_regular(OsStr::new("upload"), false)
            .unwrap()
            .unwrap();
        let mut inherited_reader = inherited
            .stable_regular_reader_exact(12, &expected, 100)
            .unwrap();
        let mut inherited_bytes = Vec::new();
        inherited_reader.read_to_end(&mut inherited_bytes).unwrap();
        inherited_reader.finish().unwrap();
        assert_eq!(inherited_bytes, b"exact stream");
        assert!(
            inherited
                .stable_regular_reader_exact(1, &expected, 100)
                .is_err()
        );
        assert!(upload.stable_reader_exact(1, &expected, 100).is_err());
        assert!(upload.stable_reader_exact(12, &expected, 11).is_err());
        assert!(
            upload
                .stable_reader_exact(12, &expected.to_uppercase(), 100)
                .is_err()
        );

        let mut reader = upload.stable_reader_exact(12, &expected, 100).unwrap();
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        reader.finish().unwrap();
        assert_eq!(bytes, b"exact stream");

        let mut reader = upload
            .stable_reader_exact(12, &"0".repeat(64), 100)
            .unwrap();
        reader.read_to_end(&mut Vec::new()).unwrap();
        assert!(reader.finish().is_err());

        let mut reader = upload.stable_reader_exact(12, &expected, 100).unwrap();
        let mut first = [0_u8; 5];
        reader.read_exact(&mut first).unwrap();
        std::fs::write(root.path().join("upload"), b"changed data").unwrap();
        assert!(reader.read_to_end(&mut Vec::new()).is_err());
    }

    #[test]
    fn stable_exact_digest_does_not_consume_runtime_worker_stack() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("value");
        let bytes = vec![0x5a; 21 * 1024];
        std::fs::write(&path, &bytes).unwrap();
        let expected = crate::sha256_hex(&bytes);

        let observed = std::thread::Builder::new()
            .name("bounded-file-digest".to_owned())
            .stack_size(256 * 1024)
            .spawn(move || {
                let file = File::open(path).unwrap();
                digest_open_regular_file_stable_exact(&file, bytes.len() as u64)
                    .unwrap()
                    .0
            })
            .unwrap()
            .join()
            .unwrap();

        assert_eq!(observed, expected);
    }

    #[cfg(unix)]
    #[test]
    fn optional_no_follow_file_contract_covers_absence_links_and_special_entries() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let regular = root.path().join("regular");
        std::fs::write(&regular, b"value").unwrap();
        assert_eq!(
            read_optional_regular_file_no_follow(&regular).unwrap(),
            Some(b"value".to_vec())
        );
        assert_eq!(
            read_optional_regular_file_no_follow(&root.path().join("missing")).unwrap(),
            None
        );
        assert_eq!(
            read_optional_regular_file_no_follow(&root.path().join("missing-parent/value"))
                .unwrap(),
            None
        );

        let final_link = root.path().join("final-link");
        symlink(&regular, &final_link).unwrap();
        assert!(read_optional_regular_file_no_follow(&final_link).is_err());
        assert_eq!(
            inspect_optional_entry_no_follow(&final_link).unwrap(),
            Some(PinnedEntryType::Symlink)
        );

        let real_parent = root.path().join("real-parent");
        std::fs::create_dir(&real_parent).unwrap();
        std::fs::write(real_parent.join("value"), b"nested").unwrap();
        let parent_link = root.path().join("parent-link");
        symlink(&real_parent, &parent_link).unwrap();
        assert!(read_optional_regular_file_no_follow(&parent_link.join("value")).is_err());
        assert!(inspect_optional_entry_no_follow(&parent_link.join("value")).is_err());

        let directory = root.path().join("directory");
        std::fs::create_dir(&directory).unwrap();
        assert_eq!(
            inspect_optional_entry_no_follow(&directory).unwrap(),
            Some(PinnedEntryType::Directory)
        );
        assert!(read_optional_regular_file_no_follow(&directory).is_err());

        let fifo = root.path().join("fifo");
        let fifo_c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        assert_eq!(
            inspect_optional_entry_no_follow(&fifo).unwrap(),
            Some(PinnedEntryType::Fifo)
        );
        assert!(read_optional_regular_file_no_follow(&fifo).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn conditional_regular_replace_preserves_a_racing_target() {
        let root = tempfile::tempdir().unwrap();
        let destination_path = root.path().join("destination");
        let source_path = root.path().join("source");
        std::fs::create_dir(&destination_path).unwrap();
        std::fs::create_dir(&source_path).unwrap();
        std::fs::write(destination_path.join("value"), b"base").unwrap();
        std::fs::write(source_path.join("staged"), b"remote").unwrap();
        let destination = PinnedDirectory::open(&destination_path).unwrap().unwrap();
        let source = PinnedDirectory::open(&source_path).unwrap().unwrap();
        let expected = destination
            .open_regular(OsStr::new("value"), false)
            .unwrap()
            .unwrap();
        let staged = source
            .open_regular(OsStr::new("staged"), false)
            .unwrap()
            .unwrap();
        std::fs::remove_file(destination_path.join("value")).unwrap();
        std::fs::write(destination_path.join("value"), b"local edit").unwrap();

        assert!(
            destination
                .replace_regular_from_if_matches_atomic(
                    OsStr::new("value"),
                    Some(&expected),
                    |_| Ok(()),
                    &source,
                    OsStr::new("staged"),
                    &staged,
                )
                .is_err()
        );
        assert_eq!(
            std::fs::read(destination_path.join("value")).unwrap(),
            b"local edit"
        );
        assert_eq!(
            std::fs::read(source_path.join("staged")).unwrap(),
            b"remote"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn conditional_byte_replace_validates_at_the_namespace_boundary_and_preserves_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("value");
        std::fs::write(&target, b"base").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o664)).unwrap();
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let expected = directory
            .open_regular(OsStr::new("value"), false)
            .unwrap()
            .unwrap();
        let observed = observe_open_regular_file(&expected).unwrap();

        directory
            .replace_bytes_if_matches_atomic(
                OsStr::new("value"),
                Some(&expected),
                |current| {
                    let current = observe_open_regular_file(current)?;
                    anyhow::ensure!(current.matches_quarantined_incumbent(&observed));
                    Ok(())
                },
                b"authored",
                observed.permission_mode().unwrap(),
            )
            .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"authored");
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o664
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn conditional_byte_replace_does_not_overwrite_a_rename_editor() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("value");
        std::fs::write(&target, b"base").unwrap();
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let expected = directory
            .open_regular(OsStr::new("value"), false)
            .unwrap()
            .unwrap();
        std::fs::rename(&target, root.path().join("old")).unwrap();
        std::fs::write(&target, b"concurrent").unwrap();

        assert!(
            directory
                .replace_bytes_if_matches_atomic(
                    OsStr::new("value"),
                    Some(&expected),
                    |_| Ok(()),
                    b"authored",
                    0o644,
                )
                .is_err()
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"concurrent");
    }

    #[cfg(target_os = "linux")]
    fn install_authoring_recovery_fixture(
        directory: &PinnedDirectory,
        target_name: &str,
        stage_name: &str,
        quarantine_name: &str,
        expected: RegularFileIdentity,
        staged: RegularFileIdentity,
    ) {
        let marker_name = PinnedDirectory::conditional_byte_recovery_name(OsStr::new(target_name));
        let bytes = serde_json::to_vec(&ConditionalByteReplacementRecovery {
            schema: 1,
            target_name: target_name.as_bytes().to_vec(),
            stage_name: stage_name.as_bytes().to_vec(),
            quarantine_name: quarantine_name.as_bytes().to_vec(),
            expected_target: expected,
            staged_target: staged,
        })
        .unwrap();
        directory
            .atomic_write_if_same(
                &marker_name,
                None,
                &bytes,
                0o600,
                crate::secure_fs::TEST_TEMP_PURPOSE,
            )
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn conditional_byte_recovery_restores_an_interrupted_precommit() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("value"), b"old").unwrap();
        std::fs::write(root.path().join("stage"), b"new").unwrap();
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let old = directory
            .open_regular(OsStr::new("value"), false)
            .unwrap()
            .unwrap();
        let stage = directory
            .open_regular(OsStr::new("stage"), false)
            .unwrap()
            .unwrap();
        install_authoring_recovery_fixture(
            &directory,
            "value",
            "stage",
            "quarantine",
            regular_file_identity(&old).unwrap(),
            regular_file_identity(&stage).unwrap(),
        );
        std::fs::rename(root.path().join("value"), root.path().join("quarantine")).unwrap();

        directory
            .recover_conditional_byte_replacement_atomic(OsStr::new("value"))
            .unwrap();
        assert_eq!(std::fs::read(root.path().join("value")).unwrap(), b"old");
        assert!(!root.path().join("stage").exists());
        assert!(!root.path().join("quarantine").exists());
        assert!(
            !root
                .path()
                .join(PinnedDirectory::conditional_byte_recovery_name(OsStr::new(
                    "value"
                )))
                .exists()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn conditional_byte_recovery_finishes_a_committed_replacement() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("value"), b"old").unwrap();
        std::fs::write(root.path().join("stage"), b"new").unwrap();
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let old = directory
            .open_regular(OsStr::new("value"), false)
            .unwrap()
            .unwrap();
        let stage = directory
            .open_regular(OsStr::new("stage"), false)
            .unwrap()
            .unwrap();
        install_authoring_recovery_fixture(
            &directory,
            "value",
            "stage",
            "quarantine",
            regular_file_identity(&old).unwrap(),
            regular_file_identity(&stage).unwrap(),
        );
        std::fs::rename(root.path().join("value"), root.path().join("quarantine")).unwrap();
        std::fs::rename(root.path().join("stage"), root.path().join("value")).unwrap();

        directory
            .recover_conditional_byte_replacement_atomic(OsStr::new("value"))
            .unwrap();
        assert_eq!(std::fs::read(root.path().join("value")).unwrap(), b"new");
        assert!(!root.path().join("quarantine").exists());
        assert!(
            !root
                .path()
                .join(PinnedDirectory::conditional_byte_recovery_name(OsStr::new(
                    "value"
                )))
                .exists()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prior_ambiguous_recovery_is_never_reported_as_the_current_commit() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("value"), b"old").unwrap();
        std::fs::write(root.path().join("stage"), b"previous-new").unwrap();
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let old = directory
            .open_regular(OsStr::new("value"), false)
            .unwrap()
            .unwrap();
        let stage = directory
            .open_regular(OsStr::new("stage"), false)
            .unwrap()
            .unwrap();
        install_authoring_recovery_fixture(
            &directory,
            "value",
            "stage",
            "quarantine",
            regular_file_identity(&old).unwrap(),
            regular_file_identity(&stage).unwrap(),
        );
        std::fs::rename(root.path().join("value"), root.path().join("unrelated-old")).unwrap();
        std::fs::write(root.path().join("value"), b"racing-value").unwrap();
        let current = directory
            .open_regular(OsStr::new("value"), false)
            .unwrap()
            .unwrap();

        let error = directory
            .replace_bytes_if_matches_atomic(
                OsStr::new("value"),
                Some(&current),
                |_| Ok(()),
                b"current-request",
                0o600,
            )
            .unwrap_err();
        assert!(!error.namespace_committed());
        assert!(error.to_string().contains("prior conditional authoring"));
        assert_eq!(
            std::fs::read(root.path().join("value")).unwrap(),
            b"racing-value"
        );
    }

    #[test]
    fn stable_bounded_read_rejects_a_changed_observation() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("value");
        std::fs::write(&path, b"first").unwrap();
        let file = File::open(&path).unwrap();
        let observed = observe_open_regular_file(&file).unwrap();
        std::fs::write(&path, b"second-value").unwrap();
        assert!(read_open_regular_file_stable_bounded(&file, &observed, 1024).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_sealed_capture_separates_missing_from_empty() {
        let root = tempfile::tempdir().unwrap();
        let empty = root.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        let captured = capture_optional_sealed_regular_file(&empty, 16)
            .unwrap()
            .expect("an empty file is present");
        assert!(captured.bytes().is_empty());
        assert!(
            capture_optional_sealed_regular_file(&root.path().join("missing"), 16)
                .unwrap()
                .is_none()
        );
        assert!(
            capture_optional_sealed_regular_file(&root.path().join("no/such/parent"), 16)
                .unwrap()
                .is_none()
        );
        let full = root.path().join("full");
        std::fs::write(&full, b"0123456789").unwrap();
        assert!(capture_optional_sealed_regular_file(&full, 4).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sealed_regular_capture_retains_exact_bytes_after_source_replacement() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("source");
        std::fs::write(&path, b"captured").unwrap();
        let file = open_pinned_regular_file_no_follow(&path).unwrap();
        let captured = file
            .capture_sealed_bounded(&file.observation().unwrap(), 8)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        drop(file);
        assert_eq!(captured.bytes(), b"captured");
        assert_eq!(captured.digest(), crate::sha256_hex(b"captured"));
        let fd = captured.authority().inherited_descriptor().unwrap();
        assert_eq!(
            crate::read_sealed_inherited_descriptor(fd, 8).unwrap(),
            b"captured"
        );
        assert!(crate::read_sealed_inherited_descriptor(fd, 7).is_err());
        // Sealed capture descriptors are not accidentally inherited by exec.
        let flags = unsafe { libc::fcntl(fd as libc::c_int, libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sealed_regular_capture_refuses_unbounded_oversized_and_changed_sources() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("source");
        assert!(open_pinned_regular_file_no_follow(&path).is_err());
        assert!(open_pinned_regular_file_no_follow(root.path()).is_err());
        std::fs::write(&path, b"original").unwrap();
        let file = open_pinned_regular_file_no_follow(&path).unwrap();
        let observed = file.observation().unwrap();
        assert!(file.capture_sealed_bounded(&observed, 0).is_err());
        assert!(file.capture_sealed_bounded(&observed, 7).is_err());
        std::fs::write(&path, b"changed-length").unwrap();
        assert!(file.capture_sealed_bounded(&observed, 1024).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn exact_descriptor_reads_leave_a_shared_cursor_unchanged() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"exact retained bytes").unwrap();
        file.seek(std::io::SeekFrom::Start(4)).unwrap();
        let observed = observe_open_regular_file(&file).unwrap();
        let clone = file.try_clone().unwrap();
        assert_eq!(
            read_open_regular_file_stable_bounded(&clone, &observed, 128).unwrap(),
            b"exact retained bytes"
        );
        assert_eq!(file.stream_position().unwrap(), 4);
        let (digest, _) = digest_open_regular_file_stable_exact(&clone, observed.size()).unwrap();
        assert_eq!(digest, crate::cas::sha256_hex(b"exact retained bytes"));
        assert_eq!(file.stream_position().unwrap(), 4);
        assert_eq!(
            read_open_regular_file_exact_bounded(clone, observed.size(), 128).unwrap(),
            b"exact retained bytes"
        );
        assert_eq!(file.stream_position().unwrap(), 4);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn conditional_regular_remove_preserves_a_racing_target() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("value"), b"base").unwrap();
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let expected = directory
            .open_regular(OsStr::new("value"), false)
            .unwrap()
            .unwrap();
        std::fs::remove_file(root.path().join("value")).unwrap();
        std::fs::write(root.path().join("value"), b"local edit").unwrap();

        assert!(
            directory
                .remove_if_same_atomic(OsStr::new("value"), &expected)
                .is_err()
        );
        assert_eq!(
            std::fs::read(root.path().join("value")).unwrap(),
            b"local edit"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn typed_pinned_regular_remove_refuses_a_rebound_name() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("value");
        std::fs::write(&path, b"observed").unwrap();
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let expected = directory
            .open_pinned_regular(OsStr::new("value"), false)
            .unwrap()
            .unwrap();

        std::fs::rename(&path, root.path().join("displaced")).unwrap();
        std::fs::write(&path, b"replacement").unwrap();

        assert!(directory.remove_pinned_regular_if_same(&expected).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"replacement");
    }

    #[cfg(unix)]
    #[test]
    fn reader_and_walker_reject_symlinked_ancestors() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("value.yaml"), b"value").unwrap();
        let linked = dir.path().join("linked");
        symlink(&outside, &linked).unwrap();

        assert!(read_regular_file_no_follow(&linked.join("value.yaml")).is_err());
        assert!(collect_regular_files_no_follow(&linked, true).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_targets_are_readable_without_following_and_bounded() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("value"), b"value").unwrap();
        symlink("value", dir.path().join("relative")).unwrap();
        symlink("/usr/bin/python3", dir.path().join("escaping")).unwrap();
        let pinned = PinnedDirectory::open(dir.path()).unwrap().unwrap();

        // Targets are returned verbatim, including one that leaves the space:
        // recording a link is not following it.
        assert_eq!(
            pinned
                .read_symlink_target(OsStr::new("relative"), 1024)
                .unwrap()
                .unwrap(),
            b"value".to_vec()
        );
        assert_eq!(
            pinned
                .read_symlink_target(OsStr::new("escaping"), 1024)
                .unwrap()
                .unwrap(),
            b"/usr/bin/python3".to_vec()
        );

        // A regular file is not a link, and an absent name is not an error.
        assert!(
            pinned
                .read_symlink_target(OsStr::new("value"), 1024)
                .unwrap()
                .is_none()
        );
        assert!(
            pinned
                .read_symlink_target(OsStr::new("missing"), 1024)
                .unwrap()
                .is_none()
        );

        // An oversized target fails rather than being silently truncated into
        // a different link.
        assert!(
            pinned
                .read_symlink_target(OsStr::new("escaping"), 4)
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn bounded_symlink_tree_sync_never_resolves_link_targets() {
        let dir = tempfile::tempdir().unwrap();
        let pinned = PinnedDirectory::open(dir.path()).unwrap().unwrap();
        pinned
            .create_symlink(OsStr::new("inert"), b"/not-an-admitted-target")
            .unwrap();
        assert!(
            pinned
                .sync_tree_with_symlinks_bounded(DirectoryTraversalBudget::new(1, 1), 32)
                .is_ok()
        );
        assert!(
            pinned
                .sync_tree_bounded(DirectoryTraversalBudget::new(1, 1))
                .is_err()
        );
        assert!(
            pinned
                .sync_tree_with_symlinks_bounded(DirectoryTraversalBudget::new(1, 1), 4)
                .is_err()
        );
    }

    #[test]
    fn pinned_entry_metadata_reports_containing_device_and_inode() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("value"), b"value").unwrap();
        let pinned = PinnedDirectory::open(dir.path()).unwrap().unwrap();
        let (root_device, _) = pinned.raw_device_inode().unwrap();

        let entries = pinned.entries_no_follow().unwrap();
        let entry = entries
            .iter()
            .find(|entry| entry.name == OsStr::new("value"))
            .unwrap();

        // st_dev remains part of the observed inode identity, but mount
        // admission uses the held child's mount ID on Linux. Overlayfs need
        // not report the same st_dev for a file and its containing directory.
        assert_eq!(entry.containing_device, root_device);
        assert_ne!(entry.inode, 0);
        assert_eq!(entry.device_id, 0);
        pinned.ensure_entry_same_mount(entry).unwrap();
        let opened = pinned
            .open_regular(OsStr::new("value"), false)
            .unwrap()
            .unwrap();
        pinned.ensure_open_regular_same_mount(&opened).unwrap();

        let mut changed = entry.clone();
        changed.inode += 1;
        assert!(pinned.ensure_entry_same_mount(&changed).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pinned_entry_mount_check_rejects_proc_mount() {
        let root = PinnedDirectory::open(Path::new("/")).unwrap().unwrap();
        let Some(proc) = root.entry_no_follow(OsStr::new("proc")).unwrap() else {
            return;
        };
        if proc.entry_type != PinnedEntryType::Directory {
            return;
        }
        let Some(open_proc) = root.open_child_directory(OsStr::new("proc")).unwrap() else {
            return;
        };
        if root.ensure_open_child_same_mount(&open_proc).is_err() {
            assert!(root.ensure_entry_same_mount(&proc).is_err());
            assert!(root.ensure_open_child_same_mount(&open_proc).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn original_traversal_expiry_refuses_before_actual_directory_mutation() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("root");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("original"), b"original").unwrap();
        let root = PinnedDirectory::open(&path).unwrap().unwrap();
        assert!(
            root.remove_contents_recursive_bounded_until(
                DirectoryTraversalBudget::new(8, 4),
                crate::time::MonotonicDeadline::after(crate::time::Duration::ZERO)
            )
            .is_err()
        );
        assert_eq!(std::fs::read(path.join("original")).unwrap(), b"original");
        assert!(path.is_dir());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn original_traversal_global_entry_bound_survives_deadline_scope() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("root");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("one"), b"one").unwrap();
        std::fs::write(path.join("two"), b"two").unwrap();
        let root = PinnedDirectory::open(&path).unwrap().unwrap();
        assert!(
            root.remove_contents_recursive_bounded_until(
                DirectoryTraversalBudget::new(1, 4),
                crate::time::MonotonicDeadline::after(crate::time::Duration::from_secs(2))
            )
            .is_err()
        );
        assert_eq!(std::fs::read(path.join("one")).unwrap(), b"one");
        assert_eq!(std::fs::read(path.join("two")).unwrap(), b"two");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn original_traversal_global_remaining_is_not_reset_between_sibling_directories() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("root");
        for child in ["a-first", "b-second"] {
            std::fs::create_dir_all(path.join(child)).unwrap();
            std::fs::write(path.join(child).join("one"), b"one").unwrap();
            std::fs::write(path.join(child).join("two"), b"two").unwrap();
        }
        let root = PinnedDirectory::open(&path).unwrap().unwrap();
        // Two root names + two first-sibling files leave ONE global entry.
        // Enumerating the second sibling's TWO names must refuse before unlink.
        assert!(
            root.remove_contents_recursive_bounded_until(
                DirectoryTraversalBudget::new(5, 4),
                crate::time::MonotonicDeadline::after(crate::time::Duration::from_secs(2))
            )
            .is_err()
        );
        assert!(!path.join("a-first").exists());
        assert_eq!(std::fs::read(path.join("b-second/one")).unwrap(), b"one");
        assert_eq!(std::fs::read(path.join("b-second/two")).unwrap(), b"two");
        assert!(path.is_dir()); // partial disposal, never a full-removal receipt
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn original_traversal_mid_disposal_expiry_keeps_remaining_physical_owner() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("root");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("a-removed"), b"first").unwrap();
        std::fs::write(path.join("b-retained"), b"second").unwrap();
        let root = PinnedDirectory::open(&path).unwrap().unwrap();
        let original_identity = root.identity().unwrap();
        let original = crate::time::MonotonicDeadline::after(crate::time::Duration::from_secs(1));
        let (stepped, observed) = std::sync::mpsc::channel();
        let (resume, held_step) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut first = true;
            let result = original_removal_step_control::with_hook(
                move || {
                    if first {
                        first = false;
                        stepped.send(()).unwrap();
                        held_step
                            .recv_timeout(std::time::Duration::from_secs(2))
                            .unwrap();
                    }
                },
                || {
                    root.remove_contents_recursive_bounded_until(
                        DirectoryTraversalBudget::new(8, 4),
                        original,
                    )
                },
            );
            (result, root) // return the SAME pinned owner on partial disposal
        });
        let observed_step = observed.recv_timeout(std::time::Duration::from_secs(2));
        let before_expiry = !original.has_elapsed();
        let actual_partial = !path.join("a-removed").exists() && path.join("b-retained").exists();
        if observed_step.is_ok() && before_expiry {
            crate::time::sleep(original.remaining() + crate::time::Duration::from_millis(5));
        }
        let _ = resume.send(()); // settle real traversal before asserting, including error cases
        let (result, retained_root) = worker
            .join()
            .expect("actual pinned traversal owner must join");
        assert!(
            observed_step.is_ok() && before_expiry && actual_partial,
            "control must stop AFTER actual first unlink and BEFORE original expiry"
        );
        assert!(result.is_err());
        retained_root.ensure_path_binding().unwrap();
        assert_eq!(retained_root.identity().unwrap(), original_identity);
        assert!(original.has_elapsed());
        assert!(!path.join("a-removed").exists());
        assert_eq!(std::fs::read(path.join("b-retained")).unwrap(), b"second");
        assert!(path.is_dir()); // actual remaining namespace is retained, no cleanup receipt
    }

    #[test]
    fn recursive_removal_of_exact_nested_entries_preserves_root() {
        for bounded in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let root_path = temp.path().join("root");
            std::fs::create_dir_all(root_path.join("nested")).unwrap();
            std::fs::write(root_path.join("nested/value"), b"value").unwrap();
            let root = PinnedDirectory::open(&root_path).unwrap().unwrap();
            if bounded {
                root.remove_contents_recursive_bounded(DirectoryTraversalBudget::new(8, 4))
                    .unwrap();
            } else {
                root.remove_contents_recursive().unwrap();
            }
            assert!(root_path.is_dir());
            assert!(root.entries_no_follow().unwrap().is_empty());
        }
    }

    #[test]
    fn pinned_mixed_entry_open_distinguishes_files_and_directories_and_rejects_links() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("child")).unwrap();
        std::fs::write(dir.path().join("value"), b"value").unwrap();
        symlink(dir.path().join("value"), dir.path().join("linked")).unwrap();
        let pinned = PinnedDirectory::open(dir.path()).unwrap().unwrap();

        assert!(matches!(
            pinned.open_entry(OsStr::new("child"), false).unwrap(),
            Some(PinnedDirectoryEntry::Directory(_))
        ));
        assert!(matches!(
            pinned.open_entry(OsStr::new("value"), false).unwrap(),
            Some(PinnedDirectoryEntry::Regular(_))
        ));
        assert!(pinned.open_entry(OsStr::new("linked"), false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn conditional_mutations_reject_a_swapped_target_inode() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("schedule.yaml");
        std::fs::write(&target, b"verified").unwrap();
        let directory = PinnedDirectory::open(dir.path()).unwrap().unwrap();
        let expected = directory
            .open_regular(OsStr::new("schedule.yaml"), false)
            .unwrap()
            .unwrap();

        std::fs::rename(&target, dir.path().join("old.yaml")).unwrap();
        std::fs::write(&target, b"replacement").unwrap();

        assert!(
            directory
                .atomic_write_if_same(
                    OsStr::new("schedule.yaml"),
                    Some(&expected),
                    b"desired",
                    0o600,
                    crate::secure_fs::TEST_TEMP_PURPOSE,
                )
                .is_err()
        );
        assert!(
            directory
                .remove_if_same(OsStr::new("schedule.yaml"), &expected)
                .is_err()
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"replacement");
    }

    #[cfg(unix)]
    #[test]
    fn directory_lock_same_pin_acquisitions_are_independent_after_path_replacement() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("node");
        std::fs::create_dir(&path).unwrap();
        let directory = PinnedDirectory::open(&path).unwrap().unwrap();
        let guard = directory.lock_exclusive().unwrap();
        let retained = guard.clone();
        assert!(
            directory
                .lock_exclusive_with_timeout(crate::time::Duration::ZERO)
                .is_err()
        );
        drop(guard);
        assert!(
            directory
                .lock_exclusive_with_timeout(crate::time::Duration::ZERO)
                .is_err()
        );
        std::fs::rename(&path, root.path().join("original")).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(
            directory
                .lock_exclusive_with_timeout(crate::time::Duration::ZERO)
                .is_err()
        );
        drop(retained);
        let acquired = directory
            .lock_exclusive_with_timeout(crate::time::Duration::ZERO)
            .unwrap();
        acquired.ensure_protects(&directory).unwrap();
        assert!(
            acquired
                .ensure_protects(&PinnedDirectory::open(&path).unwrap().unwrap())
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn inherited_directory_lock_requires_owned_description_and_preserves_exclusion() {
        let temp = tempfile::tempdir().unwrap();
        let directory = PinnedDirectory::open(temp.path()).unwrap().unwrap();
        let unowned = directory.try_clone_descriptor().unwrap();
        assert!(
            directory
                .require_inherited_exclusive_lock(unowned.as_raw_fd() as u32)
                .is_err()
        );
        let guard = directory.lock_exclusive().unwrap();
        let coordinate = guard.inner.file.as_raw_fd() as u32;
        directory
            .require_inherited_exclusive_lock(coordinate)
            .unwrap();
        assert!(
            directory
                .require_inherited_exclusive_lock(unowned.as_raw_fd() as u32)
                .is_err()
        );
        let other_temp = tempfile::tempdir().unwrap();
        let other = PinnedDirectory::open(other_temp.path()).unwrap().unwrap();
        assert!(other.require_inherited_exclusive_lock(coordinate).is_err());
        assert!(
            directory
                .lock_exclusive_with_timeout(std::time::Duration::ZERO)
                .is_err()
        );
        drop(guard);
        directory
            .lock_exclusive_with_timeout(std::time::Duration::ZERO)
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn inherited_directory_lock_survives_exec_and_releases_on_exit() {
        const PHASE: &str = "LILLUX_LOCK_EXEC_TEST_PHASE";
        const ROOT: &str = "LILLUX_LOCK_EXEC_TEST_ROOT";
        const FD: &str = "LILLUX_LOCK_EXEC_TEST_FD";
        const TEST: &str =
            "secure_fs::tests::inherited_directory_lock_survives_exec_and_releases_on_exit";
        match std::env::var(PHASE).ok().as_deref() {
            Some("before") => {
                let directory = PinnedDirectory::open(Path::new(&std::env::var(ROOT).unwrap()))
                    .unwrap()
                    .unwrap();
                let guard = directory.lock_exclusive().unwrap();
                let mut command = std::process::Command::new(std::env::current_exe().unwrap());
                command
                    .args(["--exact", TEST, "--nocapture"])
                    .env(PHASE, "after");
                match guard.exec_command_with_lock(&mut command, FD) {
                    Ok(never) => match never {},
                    Err(error) => panic!("exec child while retaining lock: {error:#}"),
                }
            }
            Some("after") => {
                let directory = PinnedDirectory::open(Path::new(&std::env::var(ROOT).unwrap()))
                    .unwrap()
                    .unwrap();
                directory
                    .require_inherited_exclusive_lock(std::env::var(FD).unwrap().parse().unwrap())
                    .unwrap();
                assert!(
                    directory
                        .lock_exclusive_with_timeout(std::time::Duration::ZERO)
                        .is_err()
                );
            }
            None => {
                let temp = tempfile::tempdir().unwrap();
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST, "--nocapture"])
                    .env(PHASE, "before")
                    .env(ROOT, temp.path())
                    .status()
                    .unwrap();
                assert!(status.success());
                let directory = PinnedDirectory::open(temp.path()).unwrap().unwrap();
                directory
                    .lock_exclusive_with_timeout(std::time::Duration::ZERO)
                    .unwrap();
            }
            Some(other) => panic!("unexpected fixture phase {other}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn cloned_directory_lock_releases_only_after_last_guard() {
        let dir = tempfile::tempdir().unwrap();
        let directory = PinnedDirectory::open(dir.path()).unwrap().unwrap();
        let contender = PinnedDirectory::open(dir.path()).unwrap().unwrap();
        let guard = directory.lock_exclusive().unwrap();
        let retained = guard.clone();
        retained.ensure_protects(&directory).unwrap();
        let observed = retained.observe_retained_identity().unwrap();
        let original = directory.raw_device_inode().unwrap();
        assert_eq!((observed.device, observed.inode), original);
        let same = guard.observe_retained_identity().unwrap();
        assert_eq!((same.device, same.inode), (observed.device, observed.inode));
        drop(guard);

        assert_eq!(
            unsafe {
                libc::flock(
                    contender.directory.as_raw_fd(),
                    libc::LOCK_EX | libc::LOCK_NB,
                )
            },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().kind(),
            std::io::ErrorKind::WouldBlock
        );

        drop(retained);
        assert_eq!(
            unsafe {
                libc::flock(
                    contender.directory.as_raw_fd(),
                    libc::LOCK_EX | libc::LOCK_NB,
                )
            },
            0
        );
        unsafe {
            libc::flock(contender.directory.as_raw_fd(), libc::LOCK_UN);
        }
    }

    #[cfg(unix)]
    #[test]
    fn directory_lock_rejects_a_different_inode() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let first = PinnedDirectory::open(first.path()).unwrap().unwrap();
        let second = PinnedDirectory::open(second.path()).unwrap().unwrap();
        let guard = first.lock_exclusive().unwrap();

        assert!(guard.ensure_protects(&second).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn timed_directory_lock_is_bounded_and_leaves_no_namespace_entry() {
        let dir = tempfile::tempdir().unwrap();
        let holder = PinnedDirectory::open(dir.path()).unwrap().unwrap();
        let contender = PinnedDirectory::open(dir.path()).unwrap().unwrap();
        let before = contender.entry_names().unwrap();
        let guard = holder.lock_exclusive().unwrap();

        let error = contender
            .lock_exclusive_with_timeout(crate::time::Duration::from_millis(20))
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert_eq!(contender.entry_names().unwrap(), before);

        drop(guard);
        let acquired = contender
            .lock_exclusive_with_timeout(crate::time::Duration::from_millis(100))
            .unwrap();
        acquired.ensure_protects(&contender).unwrap();
        drop(acquired);
        assert_eq!(contender.entry_names().unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn absent_conditional_publication_never_replaces_an_existing_name() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("cas-entry");
        std::fs::write(&target, b"existing").unwrap();
        let directory = PinnedDirectory::open(dir.path()).unwrap().unwrap();

        assert!(
            directory
                .atomic_write_if_same(
                    OsStr::new("cas-entry"),
                    None,
                    b"replacement",
                    0o600,
                    crate::secure_fs::TEST_TEMP_PURPOSE,
                )
                .is_err()
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"existing");
    }

    #[cfg(unix)]
    #[test]
    fn streamed_atomic_create_can_retain_typed_file_authority() {
        let dir = tempfile::tempdir().unwrap();
        let directory = PinnedDirectory::open(dir.path()).unwrap().unwrap();
        let mut payload = b"pinned payload".as_slice();

        let (pinned, copied) = directory
            .atomic_create_pinned_regular_from_reader(
                OsStr::new("payload"),
                &mut payload,
                64,
                0o600,
                crate::secure_fs::TEST_TEMP_PURPOSE,
            )
            .unwrap()
            .unwrap();

        assert_eq!(copied, 14);
        assert_eq!(pinned.name(), OsStr::new("payload"));
        assert_eq!(pinned.path(), dir.path().join("payload"));
        assert_eq!(pinned.read_bounded(64).unwrap(), b"pinned payload");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pinned_link_is_create_only_and_accepts_only_the_same_inode() {
        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        std::fs::write(source.path().join("payload"), b"immutable").unwrap();
        let source = PinnedDirectory::open(source.path()).unwrap().unwrap();
        let destination = PinnedDirectory::open(destination.path()).unwrap().unwrap();
        let payload = source
            .open_regular(OsStr::new("payload"), false)
            .unwrap()
            .unwrap();

        destination
            .link_regular_from(
                OsStr::new("linked"),
                &source,
                OsStr::new("payload"),
                &payload,
            )
            .unwrap();
        destination
            .link_regular_from(
                OsStr::new("linked"),
                &source,
                OsStr::new("payload"),
                &payload,
            )
            .unwrap();
        std::fs::write(destination.path().join("conflict"), b"different").unwrap();
        assert!(
            destination
                .link_regular_from(
                    OsStr::new("conflict"),
                    &source,
                    OsStr::new("payload"),
                    &payload,
                )
                .is_err()
        );
        assert_eq!(
            std::fs::read(destination.path().join("linked")).unwrap(),
            b"immutable"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn regular_noreplace_rename_moves_exact_inode_without_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("quarantine"), b"preserve").unwrap();
        let directory = PinnedDirectory::open(dir.path()).unwrap().unwrap();
        let quarantine = directory
            .open_regular(OsStr::new("quarantine"), false)
            .unwrap()
            .unwrap();

        directory
            .rename_regular_child_noreplace_atomic(
                OsStr::new("quarantine"),
                OsStr::new("recovered"),
                &quarantine,
            )
            .unwrap();
        assert!(!dir.path().join("quarantine").exists());
        assert_eq!(
            std::fs::read(dir.path().join("recovered")).unwrap(),
            b"preserve"
        );

        std::fs::write(dir.path().join("next"), b"next").unwrap();
        let next = directory
            .open_regular(OsStr::new("next"), false)
            .unwrap()
            .unwrap();
        assert!(
            directory
                .rename_regular_child_noreplace_atomic(
                    OsStr::new("next"),
                    OsStr::new("recovered"),
                    &next,
                )
                .is_err()
        );
        assert_eq!(std::fs::read(dir.path().join("next")).unwrap(), b"next");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bounded_entry_enumeration_never_materializes_more_than_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        for index in 0..10 {
            std::fs::write(dir.path().join(format!("entry-{index}")), b"value").unwrap();
        }
        let directory = PinnedDirectory::open(dir.path()).unwrap().unwrap();

        let names = directory.entry_names_bounded(3).unwrap();

        assert_eq!(names.len(), 3);
        assert!(names.windows(2).all(|pair| pair[0] <= pair[1]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bounded_regular_file_walk_accepts_the_exact_total_and_depth_boundary() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("nested")).unwrap();
        std::fs::write(dir.path().join("root"), b"root").unwrap();
        std::fs::write(dir.path().join("nested/leaf"), b"leaf").unwrap();
        let pinned = PinnedDirectory::open(dir.path()).unwrap().unwrap();
        let mut visited = Vec::new();

        pinned
            .visit_regular_files_bounded(
                DirectoryTraversalBudget::new(3, 1),
                |_relative, _directory| Ok(false),
                |relative, _file| {
                    visited.push(relative.to_path_buf());
                    Ok(())
                },
            )
            .unwrap();

        visited.sort();
        assert_eq!(
            visited,
            vec![PathBuf::from("nested/leaf"), PathBuf::from("root")]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bounded_regular_file_walk_retains_deep_authority_without_call_stack_growth() {
        let dir = tempfile::tempdir().unwrap();
        let mut current = dir.path().to_path_buf();
        for index in 0..64 {
            current.push(format!("d{index}"));
            std::fs::create_dir(&current).unwrap();
        }
        std::fs::write(current.join("leaf"), b"leaf").unwrap();
        let pinned = PinnedDirectory::open(dir.path()).unwrap().unwrap();

        let visited = std::thread::Builder::new()
            .name("bounded-descriptor-walk".to_owned())
            .stack_size(32 * 1024)
            .spawn(move || {
                let mut visited = Vec::new();
                pinned
                    .visit_regular_files_bounded(
                        DirectoryTraversalBudget::new(65, 64),
                        |_relative, _directory| Ok(false),
                        |relative, _file| {
                            visited.push(relative.to_path_buf());
                            Ok(())
                        },
                    )
                    .unwrap();
                visited
            })
            .unwrap()
            .join()
            .unwrap();

        assert_eq!(visited.len(), 1);
        assert_eq!(
            visited[0],
            current.strip_prefix(dir.path()).unwrap().join("leaf")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secure_tree_copy_is_descriptor_relative_bounded_and_filtered() {
        use std::os::unix::fs::PermissionsExt as _;

        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        std::fs::create_dir(source.path().join("nested")).unwrap();
        std::fs::create_dir(source.path().join(".venv")).unwrap();
        std::fs::write(source.path().join("nested/tool"), b"exact").unwrap();
        std::fs::set_permissions(
            source.path().join("nested/tool"),
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        std::fs::write(source.path().join(".venv/ambient"), b"excluded").unwrap();
        let source = PinnedDirectory::open(source.path()).unwrap().unwrap();
        let destination = PinnedDirectory::open(destination.path()).unwrap().unwrap();

        source
            .copy_contents_to_filtered(
                &destination,
                DirectoryTraversalBudget::new(8, 4),
                |relative| Ok(relative == Path::new(".venv")),
            )
            .unwrap();

        assert_eq!(
            std::fs::read(destination.path().join("nested/tool")).unwrap(),
            b"exact"
        );
        assert_eq!(
            std::fs::metadata(destination.path().join("nested/tool"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o750
        );
        assert!(!destination.path().join(".venv").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bounded_regular_file_walk_counts_nested_and_pruned_entries_before_callbacks() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        let pinned = PinnedDirectory::open(dir.path()).unwrap().unwrap();
        let mut callbacks = 0_usize;

        let error = pinned
            .visit_regular_files_bounded(
                DirectoryTraversalBudget::new(2, 8),
                |_relative, _directory| {
                    callbacks += 1;
                    Ok(true)
                },
                |_relative, _file| Ok(()),
            )
            .unwrap_err();

        assert_eq!(
            crate::traversal_limit::DirectoryLimitExceeded::in_chain(&error),
            Some(&crate::traversal_limit::DirectoryLimitExceeded::entry_count(2)),
            "{error:#}"
        );
        assert_eq!(callbacks, 0, "overflow must be rejected before callbacks");

        std::fs::remove_dir_all(dir.path().join("c")).unwrap();
        std::fs::write(dir.path().join("a/leaf"), b"leaf").unwrap();
        let error = pinned
            .visit_regular_files_bounded(
                DirectoryTraversalBudget::new(2, 8),
                |_relative, _directory| Ok(false),
                |_relative, _file| Ok(()),
            )
            .unwrap_err();
        assert_eq!(
            crate::traversal_limit::DirectoryLimitExceeded::in_chain(&error),
            Some(&crate::traversal_limit::DirectoryLimitExceeded::entry_count(0)),
            "{error:#}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bounded_regular_file_walk_rejects_depth_symlinks_and_special_entries() {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::symlink;

        let deep = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(deep.path().join("one/two")).unwrap();
        std::fs::write(deep.path().join("one/two/value"), b"value").unwrap();
        let pinned = PinnedDirectory::open(deep.path()).unwrap().unwrap();
        let error = pinned
            .visit_regular_files_bounded(
                DirectoryTraversalBudget::new(8, 1),
                |_relative, _directory| Ok(false),
                |_relative, _file| Ok(()),
            )
            .unwrap_err();
        let limit = crate::traversal_limit::DirectoryLimitExceeded::in_chain(&error)
            .expect("a walk over its depth is refused with the typed limit");
        assert_eq!(limit.limit, crate::traversal_limit::DirectoryLimit::Depth);
        assert_eq!(limit.value, 1);
        let error = error.to_string();
        assert!(error.contains("maximum depth 1"), "{error}");

        let unsupported = tempfile::tempdir().unwrap();
        std::fs::write(unsupported.path().join("target"), b"value").unwrap();
        symlink("target", unsupported.path().join("link")).unwrap();
        let pinned = PinnedDirectory::open(unsupported.path()).unwrap().unwrap();
        assert!(
            pinned
                .visit_regular_files_bounded(
                    DirectoryTraversalBudget::new(8, 1),
                    |_relative, _directory| Ok(false),
                    |_relative, _file| Ok(()),
                )
                .is_err()
        );

        std::fs::remove_file(unsupported.path().join("link")).unwrap();
        let fifo =
            std::ffi::CString::new(unsupported.path().join("pipe").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let pinned = PinnedDirectory::open(unsupported.path()).unwrap().unwrap();
        assert!(
            pinned
                .visit_regular_files_bounded(
                    DirectoryTraversalBudget::new(8, 1),
                    |_relative, _directory| Ok(false),
                    |_relative, _file| Ok(()),
                )
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bounded_regular_file_walk_reports_a_missing_root_without_callbacks() {
        let root = std::env::temp_dir().join(format!(
            "lillux-missing-walk-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let callbacks = std::cell::Cell::new(0_usize);
        let present = visit_regular_files_no_follow_bounded(
            &root,
            DirectoryTraversalBudget::new(1, 1),
            |_relative, _directory| {
                callbacks.set(callbacks.get() + 1);
                Ok(false)
            },
            |_relative, _file| {
                callbacks.set(callbacks.get() + 1);
                Ok(())
            },
        )
        .unwrap();
        assert!(!present);
        assert_eq!(callbacks.get(), 0);
    }

    #[test]
    fn exact_bounded_open_read_enforces_length_and_limit_before_body_growth() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("value");
        std::fs::write(&path, b"exact").unwrap();

        let exact = std::fs::File::open(&path).unwrap();
        assert_eq!(
            read_open_regular_file_exact_bounded(exact, 5, 5).unwrap(),
            b"exact"
        );

        let wrong_observation = std::fs::File::open(&path).unwrap();
        assert!(read_open_regular_file_exact_bounded(wrong_observation, 4, 5).is_err());

        let over_limit = std::fs::File::open(&path).unwrap();
        assert!(read_open_regular_file_exact_bounded(over_limit, 5, 4).is_err());

        let before_growth = std::fs::metadata(&path).unwrap().len();
        std::fs::write(&path, b"exact-and-grown").unwrap();
        let grown = std::fs::File::open(&path).unwrap();
        assert!(read_open_regular_file_exact_bounded(grown, before_growth, 64).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn child_creation_sync_failure_retains_original_inodes_without_retry_or_removal() {
        let root = tempfile::tempdir().unwrap();
        let parent = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let parent_identity = parent.identity().unwrap();
        FAIL_CHILD_CREATE_SYNC.with(|slot| slot.set(true));
        let error = parent
            .create_child(OsStr::new("created"), 0o700)
            .unwrap_err();
        let failure = error
            .downcast_ref::<ChildDirectoryCreationFailure>()
            .unwrap();
        assert_eq!(
            failure.original_parent().identity().unwrap(),
            parent_identity
        );
        assert_eq!(failure.child_name(), OsStr::new("created"));
        let child = failure.opened_child().unwrap();
        let child_identity = child.identity().unwrap();
        assert!(child.entry_names().unwrap().is_empty());
        // A later name replacement cannot become the original created owner.
        std::fs::rename(root.path().join("created"), root.path().join("retained")).unwrap();
        std::fs::create_dir(root.path().join("created")).unwrap();
        assert_eq!(child.identity().unwrap(), child_identity);
        assert!(child.ensure_path_binding().is_err());
        assert!(parent.create_child(OsStr::new("created"), 0o700).is_err());
        drop(error);
        assert!(root.path().join("retained").is_dir());
        assert!(root.path().join("created").is_dir());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn child_creation_without_namespace_exclusion_cannot_attribute_opened_inode() {
        let root = tempfile::tempdir().unwrap();
        let parent = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let path = root.path().to_path_buf();
        BEFORE_CHILD_CREATE_OPEN.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                std::fs::rename(path.join("created"), path.join("mkdir-original")).unwrap();
                std::fs::create_dir(path.join("created")).unwrap();
                std::fs::write(path.join("created/foreign"), b"replacement").unwrap();
            }));
        });
        FAIL_CHILD_CREATE_SYNC.with(|slot| slot.set(true));
        let error = parent
            .create_child(OsStr::new("created"), 0o700)
            .unwrap_err();
        let failure = error
            .downcast_ref::<ChildDirectoryCreationFailure>()
            .unwrap();
        let opened = failure.opened_child().unwrap();
        let created = parent
            .open_child_directory(OsStr::new("mkdir-original"))
            .unwrap()
            .unwrap();
        assert!(!opened.is_same_directory(&created).unwrap());
        assert!(
            opened
                .entry_no_follow(OsStr::new("foreign"))
                .unwrap()
                .is_some()
        );
        drop(error);
        assert!(root.path().join("mkdir-original").is_dir());
        assert!(root.path().join("created/foreign").is_file());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn atomic_create_sync_failure_retains_published_original_file() {
        use std::os::unix::fs::FileExt as _;
        let root = tempfile::tempdir().unwrap();
        let parent = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let parent_identity = parent.identity().unwrap();
        FAIL_ATOMIC_CREATE_PARENT_SYNC.with(|slot| slot.set(true));
        let error = parent
            .atomic_create_regular(
                OsStr::new("record"),
                b"original",
                0o600,
                crate::secure_fs::TEST_TEMP_PURPOSE,
            )
            .unwrap_err();
        let failure = error
            .downcast_ref::<AtomicRegularCreationFailure>()
            .unwrap();
        assert_eq!(
            failure.phase(),
            AtomicRegularCreationPhase::NamespacePublished
        );
        assert_eq!(
            failure.original_parent().identity().unwrap(),
            parent_identity
        );
        assert_eq!(failure.target_name(), OsStr::new("record"));
        let identity = observe_open_file_identity(failure.original_file()).unwrap();
        let entry = parent
            .entry_no_follow(OsStr::new("record"))
            .unwrap()
            .unwrap();
        assert_eq!(entry.containing_device, identity.device());
        assert_eq!(entry.inode, identity.inode());
        std::fs::rename(
            root.path().join("record"),
            root.path().join("retained-original"),
        )
        .unwrap();
        std::fs::write(root.path().join("record"), b"replacement").unwrap();
        let mut bytes = [0u8; 8];
        assert_eq!(failure.original_file().read_at(&mut bytes, 0).unwrap(), 8);
        assert_eq!(&bytes, b"original");
        let after = observe_open_file_identity(failure.original_file()).unwrap();
        // Rename can change ctime; custody is the same actual device/inode.
        assert_eq!(after.device(), identity.device());
        assert_eq!(after.inode(), identity.inode());
        assert_eq!(after.size(), identity.size());
        drop(error);
        assert_eq!(
            std::fs::read(root.path().join("retained-original")).unwrap(),
            b"original"
        );
        assert_eq!(
            std::fs::read(root.path().join("record")).unwrap(),
            b"replacement"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn atomic_create_occupied_alias_preserves_existing_posix_lock() {
        use std::os::fd::AsRawFd;
        let root = tempfile::tempdir().unwrap();
        let owner_path = root.path().join("owner");
        let owner = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&owner_path)
            .unwrap();
        std::fs::hard_link(&owner_path, root.path().join("record")).unwrap();
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let mut lock: libc::flock = unsafe { std::mem::zeroed() };
        lock.l_type = libc::F_WRLCK as _;
        lock.l_whence = libc::SEEK_SET as _;
        assert_eq!(
            unsafe { libc::fcntl(owner.as_raw_fd(), libc::F_SETLK, &lock) },
            0
        );
        // OFD and process-owned locks conflict even in the same process. This
        // query observes the POSIX lock without opening another inode FD.
        let check = || {
            let mut query: libc::flock = unsafe { std::mem::zeroed() };
            query.l_type = libc::F_WRLCK as _;
            query.l_whence = libc::SEEK_SET as _;
            assert_eq!(
                unsafe { libc::fcntl(owner.as_raw_fd(), libc::F_OFD_GETLK, &mut query) },
                0
            );
            assert_eq!(query.l_type, libc::F_WRLCK as libc::c_short);
            assert_eq!(query.l_pid, std::process::id() as libc::pid_t);
        };
        check();
        assert!(
            directory
                .atomic_create_regular(
                    OsStr::new("record"),
                    b"replacement",
                    0o600,
                    crate::secure_fs::TEST_TEMP_PURPOSE,
                )
                .unwrap()
                .is_none()
        );
        check();
        assert_eq!(owner.metadata().unwrap().len(), 0);
        assert_eq!(directory.entry_names().unwrap().len(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn atomic_create_refuses_nonregular_incumbents_without_following_them() {
        use std::os::unix::{ffi::OsStrExt, fs::symlink};
        let root = tempfile::tempdir().unwrap();
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        std::fs::create_dir(root.path().join("directory")).unwrap();
        symlink("missing", root.path().join("symlink")).unwrap();
        let fifo = std::ffi::CString::new(root.path().join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        for name in ["directory", "symlink", "fifo"] {
            assert!(
                directory
                    .atomic_create_regular(
                        OsStr::new(name),
                        b"replacement",
                        0o600,
                        crate::secure_fs::TEST_TEMP_PURPOSE,
                    )
                    .is_err()
            );
        }
        assert_eq!(directory.entry_names().unwrap().len(), 3);
        assert!(!root.path().join("missing").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_batch_entry_is_hidden_until_its_complete_bytes_are_flushed() {
        let dir = tempfile::tempdir().unwrap();
        let directory = PinnedDirectory::open(dir.path()).unwrap().unwrap();
        let prepared = directory
            .prepare_atomic_create(
                OsStr::new("cas-entry"),
                b"complete bytes",
                0o600,
                crate::secure_fs::TEST_TEMP_PURPOSE,
            )
            .unwrap()
            .unwrap();

        assert!(!dir.path().join("cas-entry").exists());
        directory.sync_filesystem().unwrap();
        assert!(prepared.publish().unwrap());
        directory.sync_filesystem().unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("cas-entry")).unwrap(),
            b"complete bytes"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tree_sync_remains_bound_to_the_pinned_directory_after_namespace_replacement() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let original = root.path().join("generation");
        let displaced = root.path().join("displaced");
        std::fs::create_dir_all(original.join("nested")).unwrap();
        std::fs::write(original.join("nested/value"), b"immutable").unwrap();
        let pinned = PinnedDirectory::open(&original).unwrap().unwrap();

        std::fs::rename(&original, &displaced).unwrap();
        std::fs::create_dir(&original).unwrap();
        symlink("missing", original.join("replacement-link")).unwrap();

        pinned.sync_tree().unwrap();
        assert_eq!(
            std::fs::read(displaced.join("nested/value")).unwrap(),
            b"immutable"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tree_sync_rejects_symlink_entries() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("value"), b"value").unwrap();
        symlink("value", root.path().join("linked")).unwrap();
        let pinned = PinnedDirectory::open(root.path()).unwrap().unwrap();

        let error = pinned.sync_tree().unwrap_err().to_string();
        assert!(
            error.contains("rejected a symlink or non-regular entry"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn private_file_materialization_is_exact_and_independent() {
        let root = tempfile::tempdir().unwrap();
        let source_path = root.path().join("source");
        let target_path = root.path().join("target");
        std::fs::write(&source_path, b"admitted bytes").unwrap();
        std::fs::create_dir(&target_path).unwrap();
        let source = std::fs::File::open(&source_path).unwrap();
        let target = PinnedDirectory::open(&target_path).unwrap().unwrap();
        let mut copy_budget = 64;

        let outcome = target
            .materialize_private_regular_child(
                OsStr::new("value"),
                &source,
                14,
                0o644,
                &mut copy_budget,
            )
            .unwrap();
        assert_eq!(
            std::fs::read(target_path.join("value")).unwrap(),
            b"admitted bytes"
        );
        match outcome {
            PrivateFileMaterialization::Reflink => assert_eq!(copy_budget, 64),
            PrivateFileMaterialization::Copied => assert_eq!(copy_budget, 50),
        }

        std::fs::write(target_path.join("value"), b"child mutation").unwrap();
        assert_eq!(std::fs::read(source_path).unwrap(), b"admitted bytes");
    }

    #[cfg(unix)]
    #[test]
    fn owner_private_tree_tightening_never_follows_opaque_links() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let parent = tempfile::tempdir().unwrap();
        let home_path = parent.path().join("home");
        let nested = home_path.join("nested");
        let state = nested.join("state");
        let outside = parent.path().join("outside");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(&state, b"state").unwrap();
        std::fs::write(&outside, b"outside").unwrap();
        std::fs::set_permissions(&home_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o644)).unwrap();
        symlink("../outside", home_path.join("link")).unwrap();

        let home = PinnedDirectory::open(&home_path).unwrap().unwrap();
        assert_eq!(
            home.tighten_owner_private_tree_bounded(DirectoryTraversalBudget::new(3, 1), 5,)
                .unwrap(),
            5
        );
        assert_eq!(
            std::fs::metadata(&home_path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(
            std::fs::symlink_metadata(home_path.join("link"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            home.require_owner_private_tree_bounded(DirectoryTraversalBudget::new(3, 1), 5,)
                .unwrap(),
            5
        );
    }

    #[cfg(unix)]
    #[test]
    fn live_owner_private_directory_protection_does_not_snapshot_mutable_children() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let child = root.path().join("workload-state");
        std::fs::write(&child, b"mutable").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o644)).unwrap();

        let pinned = PinnedDirectory::open(root.path()).unwrap().unwrap();
        pinned.tighten_owner_private_directory().unwrap();

        assert_eq!(
            std::fs::metadata(root.path()).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&child).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[cfg(unix)]
    #[test]
    fn owner_private_tree_validation_rejects_non_private_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = root.path().join("state");
        std::fs::write(&state, b"state").unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o604)).unwrap();
        let pinned = PinnedDirectory::open(root.path()).unwrap().unwrap();
        assert!(
            pinned
                .require_owner_private_tree_bounded(DirectoryTraversalBudget::new(1, 1), 5,)
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn owner_enclosed_tree_accepts_opaque_descendant_modes_but_not_a_public_root() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let nested = root.path().join("nested");
        let state = nested.join("installation_id");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(&state, b"state").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o644)).unwrap();

        let pinned = PinnedDirectory::open(root.path()).unwrap().unwrap();
        assert_eq!(
            pinned
                .require_owner_enclosed_tree_bounded(DirectoryTraversalBudget::new(2, 1), 5,)
                .unwrap(),
            5
        );
        assert_eq!(
            std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            0o644
        );

        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(
            pinned
                .require_owner_enclosed_tree_bounded(DirectoryTraversalBudget::new(2, 1), 5,)
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn owner_private_tree_rejects_regular_hard_links() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = tempfile::tempdir().unwrap();
        let home_path = parent.path().join("home");
        let outside = parent.path().join("outside");
        std::fs::create_dir(&home_path).unwrap();
        std::fs::set_permissions(&home_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&outside, b"outside").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(&outside, home_path.join("linked")).unwrap();
        let home = PinnedDirectory::open(&home_path).unwrap().unwrap();

        assert!(
            home.tighten_owner_private_tree_bounded(DirectoryTraversalBudget::new(1, 1), 7,)
                .is_err()
        );
        assert_eq!(
            std::fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_ancestry_distinguishes_nested_and_disjoint_trees() {
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("first");
        let nested = first.join("nested");
        let second = root.path().join("second");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir(&second).unwrap();

        let first = PinnedDirectory::open(&first).unwrap().unwrap();
        let nested = PinnedDirectory::open(&nested).unwrap().unwrap();
        let second = PinnedDirectory::open(&second).unwrap().unwrap();

        assert!(first.require_disjoint_directory_tree(&nested).is_err());
        assert!(nested.require_disjoint_directory_tree(&first).is_err());
        assert!(first.require_disjoint_directory_tree(&first).is_err());
        first.require_disjoint_directory_tree(&second).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn empty_mount_target_reservation_is_empty_exclusive_and_explicitly_settled() {
        let root = tempfile::tempdir().unwrap();
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        directory.set_mode(0o700).unwrap();
        let name = OsStr::new("configuration");
        let mut reservation = directory.reserve_empty_mount_target(name).unwrap();
        assert_eq!(std::fs::read(root.path().join(name)).unwrap(), b"");
        assert!(directory.reserve_empty_mount_target(name).is_err());
        reservation.close().unwrap();
        reservation.close().unwrap();
        assert!(!root.path().join(name).exists());

        // Partial preparation rolls back only the successfully acquired target.
        let mut first = directory.reserve_empty_mount_target(name).unwrap();
        assert!(directory.reserve_empty_mount_target(name).is_err());
        first.close().unwrap();
        drop(first);
        assert!(!root.path().join(name).exists());

        let unsettled = directory.reserve_empty_mount_target(name).unwrap();
        drop(unsettled);
        assert!(root.path().join(name).exists());
        assert!(directory.reserve_empty_mount_target(name).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn empty_mount_target_reservation_preserves_replacements_and_stale_entries() {
        let root = tempfile::tempdir().unwrap();
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        directory.set_mode(0o700).unwrap();
        let name = OsStr::new("configuration");
        let path = root.path().join(name);
        let mut reservation = directory.reserve_empty_mount_target(name).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        assert!(reservation.close().is_err());
        assert!(reservation.close().is_err());
        drop(reservation);
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");

        std::fs::write(&path, b"").unwrap();
        assert!(directory.reserve_empty_mount_target(name).is_err());
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("missing", &path).unwrap();
        assert!(directory.reserve_empty_mount_target(name).is_err());
        assert_eq!(std::fs::read_link(&path).unwrap(), PathBuf::from("missing"));
        std::fs::remove_file(&path).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert!(directory.reserve_empty_mount_target(name).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ephemeral_descriptor_link_never_replaces_live_or_stale_namespace_state() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let directory = PinnedDirectory::open(root.path()).unwrap().unwrap();
        let first = crate::sealed_memfd(c"ephemeral-first", b"first").unwrap();
        let second = crate::sealed_memfd(c"ephemeral-second", b"second").unwrap();
        let link = directory
            .install_ephemeral_descriptor_file_link(OsStr::new("configuration"), &first)
            .unwrap();
        let first_target = std::fs::read_link(root.path().join("configuration")).unwrap();
        assert_eq!(
            directory
                .read_ephemeral_descriptor_file_link(OsStr::new("configuration"), 5)
                .unwrap(),
            b"first"
        );
        assert!(
            directory
                .read_ephemeral_descriptor_file_link(OsStr::new("configuration"), 4)
                .is_err()
        );

        assert!(
            directory
                .install_ephemeral_descriptor_file_link(OsStr::new("configuration"), &second,)
                .is_err()
        );
        assert_eq!(
            std::fs::read_link(root.path().join("configuration")).unwrap(),
            first_target
        );
        drop(link);
        assert!(std::fs::symlink_metadata(root.path().join("configuration")).is_err());

        symlink("/proc/self/fd/55", root.path().join("configuration")).unwrap();
        assert!(
            directory
                .install_ephemeral_descriptor_file_link(OsStr::new("configuration"), &second,)
                .is_err()
        );
        assert_eq!(
            std::fs::read_link(root.path().join("configuration")).unwrap(),
            std::path::PathBuf::from("/proc/self/fd/55")
        );
    }

    #[test]
    fn chunked_exact_digest_uses_one_stable_open_file() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("chunks");
        std::fs::write(&path, b"abcdefghij").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let (whole, chunks, _) =
            digest_open_regular_file_stable_chunked_exact(&file, 10, 4).unwrap();
        assert_eq!(whole, crate::sha256_hex(b"abcdefghij"));
        assert_eq!(
            chunks,
            [b"abcd".as_slice(), b"efgh", b"ij"]
                .into_iter()
                .map(crate::sha256_hex)
                .collect::<Vec<_>>()
        );
        assert!(digest_open_regular_file_stable_chunked_exact(&file, 9, 4).is_err());
        assert!(digest_open_regular_file_stable_chunked_exact(&file, 10, 0).is_err());
    }
}

// Test-only acknowledgement gate on actual existing physical disposal steps.
// It creates no production callback, registry, worker or cleanup authority.
#[cfg(all(test, target_os = "linux"))]
mod original_removal_step_control {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    std::thread_local! {
        static AFTER_ACTUAL_STEP: std::cell::RefCell<Option<Box<dyn FnMut()>>> = std::cell::RefCell::new(None);
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            AFTER_ACTUAL_STEP.with(|slot| {
                slot.borrow_mut().take();
            });
        }
    }
    pub(super) fn with_hook<T>(hook: impl FnMut() + 'static, operation: impl FnOnce() -> T) -> T {
        AFTER_ACTUAL_STEP.with(|slot| {
            assert!(
                slot.borrow().is_none(),
                "actual disposal test gate cannot nest"
            );
            *slot.borrow_mut() = Some(Box::new(hook));
        });
        let _reset = Reset;
        operation()
    }
    pub(super) fn checkpoint() {
        AFTER_ACTUAL_STEP.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook();
            }
        });
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn removal_receipt_transfer_preserves_aliases_and_exact_descriptors() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
        let child = parent.create_child(OsStr::new("child"), 0o700).unwrap();
        let receipt = Arc::new(
            parent
                .remove_empty_child_if_same(OsStr::new("child"), &child)
                .unwrap()
                .unwrap(),
        );
        let parent_fd = receipt.parent.directory.as_raw_fd();
        let child_fd = receipt.child.directory.as_raw_fd();
        let alias = Arc::clone(&receipt);
        let original = receipt.try_into_original_parts().unwrap_err();
        assert!(Arc::ptr_eq(&original, &alias));
        assert_eq!(original.parent.directory.as_raw_fd(), parent_fd);
        assert_eq!(original.child.directory.as_raw_fd(), child_fd);
        drop(alias);
        let (actual_parent, actual_child, name) = original.try_into_original_parts().unwrap();
        assert_eq!(actual_parent.directory.as_raw_fd(), parent_fd);
        assert_eq!(actual_child.directory.as_raw_fd(), child_fd);
        assert_eq!(name, OsStr::new("child"));
        assert!(actual_parent.directory.metadata().unwrap().is_dir());
        assert_eq!(actual_child.directory.metadata().unwrap().nlink(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn removal_receipt_transfer_refuses_foreign_process_before_consumption() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
        let child = parent.create_child(OsStr::new("child"), 0o700).unwrap();
        let mut receipt = parent
            .remove_empty_child_if_same(OsStr::new("child"), &child)
            .unwrap()
            .unwrap();
        let parent_fd = receipt.parent.directory.as_raw_fd();
        let child_fd = receipt.child.directory.as_raw_fd();
        receipt.process = std::process::id().wrapping_add(1);
        let original = Arc::new(receipt).try_into_original_parts().unwrap_err();
        assert_eq!(original.parent.directory.as_raw_fd(), parent_fd);
        assert_eq!(original.child.directory.as_raw_fd(), child_fd);
        assert!(original.parent.directory.metadata().unwrap().is_dir());
        assert_eq!(original.child.directory.metadata().unwrap().nlink(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn empty_child_receipt_requires_actual_removal_and_preserves_nonempty() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
        let child = parent.create_child(OsStr::new("child"), 0o700).unwrap();
        let original = child.identity().unwrap();
        std::fs::write(child.path().join("foreign"), b"preserve").unwrap();
        assert!(
            parent
                .remove_empty_child_if_same(OsStr::new("child"), &child)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            std::fs::read(child.path().join("foreign")).unwrap(),
            b"preserve"
        );
        std::fs::remove_file(child.path().join("foreign")).unwrap();
        let receipt = parent
            .remove_empty_child_if_same(OsStr::new("child"), &child)
            .unwrap()
            .unwrap();
        assert_eq!(receipt.child().identity().unwrap(), original);
        assert!(receipt.parent().is_same_directory(&parent).unwrap());
        assert_eq!(receipt.name(), OsStr::new("child"));
        assert!(!child.path().exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn empty_child_sync_failure_retains_removed_original_and_preserves_replacement() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
        let original = parent.create_child(OsStr::new("child"), 0o700).unwrap();
        let original_identity = original.identity().unwrap();
        FAIL_CHILD_REMOVE_SYNC.with(|slot| slot.set(true));
        let error = parent
            .remove_empty_child_if_same(OsStr::new("child"), &original)
            .map(|receipt| receipt.is_some())
            .unwrap_err();
        let failure = std::sync::Arc::new(error.downcast::<EmptyChildRemovalFailure>().unwrap());
        assert_eq!(failure.stage(), EmptyChildRemovalStage::RemovedPendingSync);
        assert_eq!(failure.child().identity().unwrap(), original_identity);
        assert!(
            failure
                .parent()
                .entry_no_follow(failure.name())
                .unwrap()
                .is_none()
        );
        let receipt = failure.retry_sync().unwrap();
        assert_eq!(receipt.child().identity().unwrap(), original_identity);
        assert_eq!(receipt.name(), OsStr::new("child"));
        let same = failure.retry_sync().unwrap();
        assert!(std::sync::Arc::ptr_eq(&receipt, &same));
        let replacement = parent.create_child(OsStr::new("child"), 0o700).unwrap();
        assert_ne!(replacement.identity().unwrap(), original_identity);
        assert!(failure.retry_sync().is_err());
        assert!(
            failure
                .parent()
                .remove_empty_child_if_same(failure.name(), failure.child())
                .map(|receipt| receipt.is_some())
                .is_err()
        );
        drop(failure);
        drop(receipt);
        drop(same);
        assert!(
            tmp.path().join("child").is_dir(),
            "failure/receipt Drop cannot remove a replacement"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod fixed_directory_binding_controls {
    #[test]
    fn original_binding_accepts_and_rebound_inode_refuses() {
        let temp = tempfile::tempdir().unwrap();
        let selected = temp.path().join("selected");
        std::fs::create_dir(&selected).unwrap();
        let original = super::PinnedDirectory::open(&selected).unwrap().unwrap();
        original.ensure_path_binding().unwrap();
        original.ensure_path_binding_fixed().unwrap();
        std::fs::rename(&selected, temp.path().join("retained")).unwrap();
        std::fs::create_dir(&selected).unwrap();
        assert!(original.ensure_path_binding().is_err());
        assert!(original.ensure_path_binding_fixed().is_err());
    }
    #[test]
    fn namespace_rebind_keeps_the_same_inode_and_refuses_another() {
        let temp = tempfile::tempdir().unwrap();
        let selected = temp.path().join("selected");
        std::fs::create_dir(&selected).unwrap();
        let mut original = super::PinnedDirectory::open(&selected).unwrap().unwrap();
        let identity = original.identity().unwrap();
        original.rebind_in_current_mount_namespace().unwrap();
        assert_eq!(original.identity().unwrap(), identity);
        original.ensure_path_binding().unwrap();
        std::fs::rename(&selected, temp.path().join("retained")).unwrap();
        std::fs::create_dir(&selected).unwrap();
        assert!(original.rebind_in_current_mount_namespace().is_err());
        assert_eq!(original.identity().unwrap(), identity);
        assert!(original.ensure_path_binding().is_err());
    }
    #[test]
    fn released_binding_keeps_descriptor_authority_without_path_proofs() {
        let temp = tempfile::tempdir().unwrap();
        let selected = temp.path().join("selected");
        std::fs::create_dir(&selected).unwrap();
        let mut original = super::PinnedDirectory::open(&selected).unwrap().unwrap();
        let identity = original.identity().unwrap();
        original.release_path_binding();
        std::fs::rename(&selected, temp.path().join("retained")).unwrap();
        std::fs::create_dir(&selected).unwrap();
        original.ensure_path_binding().unwrap();
        original.rebind_in_current_mount_namespace().unwrap();
        assert_eq!(original.identity().unwrap(), identity);
    }

    #[test]
    fn original_binding_rejects_symlink_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let selected = temp.path().join("selected");
        let retained = temp.path().join("retained");
        std::fs::create_dir(&selected).unwrap();
        let original = super::PinnedDirectory::open(&selected).unwrap().unwrap();
        std::fs::rename(&selected, &retained).unwrap();
        std::os::unix::fs::symlink(&retained, &selected).unwrap();
        assert!(original.ensure_path_binding().is_err());
        assert!(original.ensure_path_binding_fixed().is_err());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod fixed_private_directory_controls {
    #[test]
    fn exact_owner_mode_is_required_by_both_checks() {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("private");
        std::fs::create_dir(&path).unwrap();
        let directory = super::PinnedDirectory::open(&path).unwrap().unwrap();
        for (mode, accepted) in [
            (0o700, true),
            (0o750, false),
            (0o1700, false),
            (0o2700, false),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                directory.require_owner_private_directory().is_ok(),
                accepted
            );
            assert_eq!(
                directory.require_owner_private_directory_fixed().is_ok(),
                accepted
            );
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod fixed_regular_entry_controls {
    #[test]
    fn retained_inode_accepts_and_replacement_or_symlink_refuses() {
        let temp = tempfile::tempdir().unwrap();
        let directory = super::PinnedDirectory::open(temp.path()).unwrap().unwrap();
        let path = temp.path().join("account");
        std::fs::write(&path, b"original").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let name = std::ffi::OsStr::new("account");
        directory
            .require_regular_entry_descriptor_fixed(name, &file)
            .unwrap();
        std::fs::rename(&path, temp.path().join("retained")).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        assert!(
            directory
                .require_regular_entry_descriptor_fixed(name, &file)
                .is_err()
        );
        std::fs::remove_file(&path).unwrap();
        assert!(
            directory
                .require_regular_entry_descriptor_fixed(name, &file)
                .is_err()
        );
        std::os::unix::fs::symlink(temp.path().join("retained"), &path).unwrap();
        assert!(
            directory
                .require_regular_entry_descriptor_fixed(name, &file)
                .is_err()
        );
        assert_eq!(file.metadata().unwrap().len(), 8);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod unlink_regular_if_same_tests {
    use super::*;

    #[test]
    fn unlinks_only_the_expected_inode_and_reports_absence() {
        let tmp = tempfile::tempdir().unwrap();
        let directory = PinnedDirectory::open(tmp.path()).unwrap().unwrap();
        std::fs::write(tmp.path().join("debris"), b"one").unwrap();
        let pin = directory
            .open_mount_entry(OsStr::new("debris"))
            .unwrap()
            .unwrap();
        // A replacement at the same name is refused and kept.
        std::fs::rename(tmp.path().join("debris"), tmp.path().join("moved")).unwrap();
        std::fs::write(tmp.path().join("debris"), b"two").unwrap();
        assert!(
            directory
                .unlink_regular_if_same(OsStr::new("debris"), &pin)
                .is_err()
        );
        assert_eq!(std::fs::read(tmp.path().join("debris")).unwrap(), b"two");
        // The expected inode is unlinked; a second call finds it absent.
        assert!(
            directory
                .unlink_regular_if_same(OsStr::new("moved"), &pin)
                .unwrap()
        );
        assert!(!tmp.path().join("moved").exists());
        assert!(
            !directory
                .unlink_regular_if_same(OsStr::new("moved"), &pin)
                .unwrap()
        );
    }

    fn identity(boot: Option<&str>, dev: u64, ino: u64) -> DirectoryIdentity {
        DirectoryIdentity {
            boot_id: boot.map(str::to_owned),
            dev,
            ino,
        }
    }

    #[test]
    fn directory_identities_compare_numbers_only_within_one_known_boot() {
        use DirectoryIdentityComparison::{Replaced, Same, Unchecked};
        use DirectoryIdentityUnchecked::{BootIdUnavailable, DifferentBoot};
        let stored = identity(Some("boot-a"), 7, 100);
        assert_eq!(stored.compare(&identity(Some("boot-a"), 7, 100)), Same);
        assert_eq!(stored.compare(&identity(Some("boot-a"), 7, 101)), Replaced);
        assert_eq!(stored.compare(&identity(Some("boot-a"), 8, 100)), Replaced);
        assert_eq!(
            stored.compare(&identity(Some("boot-b"), 8, 101)),
            Unchecked(DifferentBoot)
        );
        assert_eq!(
            stored.compare(&identity(None, 7, 100)),
            Unchecked(BootIdUnavailable)
        );
        assert_eq!(
            identity(None, 7, 100).compare(&identity(Some("boot-a"), 7, 100)),
            Unchecked(BootIdUnavailable)
        );
        assert_eq!(DifferentBoot.as_str(), "different_boot");
        assert_eq!(BootIdUnavailable.as_str(), "boot_id_unavailable");
    }

    #[cfg(unix)]
    #[test]
    fn a_pinned_directory_identity_names_the_open_directory_not_its_path() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("project");
        std::fs::create_dir(&path).unwrap();
        let first = PinnedDirectory::open(&path).unwrap().unwrap();
        let first_identity = DirectoryIdentity::of(&first).unwrap();
        // The same directory again is the same identity.
        let again = PinnedDirectory::open(&path).unwrap().unwrap();
        assert_eq!(
            first_identity.compare(&DirectoryIdentity::of(&again).unwrap()),
            DirectoryIdentityComparison::Same
        );
        // Replacing the directory at the path leaves the held descriptor
        // naming the old inode; the path now names another directory.
        std::fs::rename(&path, temp.path().join("old")).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(
            DirectoryIdentity::of(&first).unwrap(),
            first_identity,
            "the held descriptor still names the admitted directory"
        );
        let replaced = PinnedDirectory::open(&path).unwrap().unwrap();
        let comparison = first_identity.compare(&DirectoryIdentity::of(&replaced).unwrap());
        if first_identity.boot_id.is_some() {
            assert_eq!(comparison, DirectoryIdentityComparison::Replaced);
        } else {
            assert_eq!(
                comparison,
                DirectoryIdentityComparison::Unchecked(
                    DirectoryIdentityUnchecked::BootIdUnavailable
                )
            );
        }
    }

    #[test]
    fn a_stored_directory_identity_requires_its_boot_id_field() {
        let with_null: DirectoryIdentity =
            serde_json::from_str(r#"{"boot_id":null,"dev":1,"ino":2}"#).unwrap();
        assert_eq!(with_null.boot_id, None);
        assert!(serde_json::from_str::<DirectoryIdentity>(r#"{"dev":1,"ino":2}"#).is_err());
    }
}

#[cfg(all(test, unix))]
mod directory_lock_drop_tests {
    use super::*;

    const RAW_SPAWN_CHILD: &str = "LILLUX_DIRECTORY_LOCK_DROP_RAW_CHILD";

    /// Dropping a directory lock releases it even while a raw `Command` child,
    /// held before exec, has a copy of its description: the same-process
    /// re-take succeeds at once. It runs in a fresh copy of this test binary,
    /// because the held raw child would also copy other tests' descriptors.
    #[test]
    fn a_dropped_directory_lock_releases_even_while_a_raw_child_holds_a_copy() {
        if std::env::var_os(RAW_SPAWN_CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "secure_fs::directory_lock_drop_tests::a_dropped_directory_lock_releases_even_while_a_raw_child_holds_a_copy",
                    "--test-threads",
                    "1",
                    "--nocapture",
                ])
                .env(RAW_SPAWN_CHILD, "1")
                .output()
                .expect("run the raw-spawn child");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "the raw-spawn child failed: {stdout}{stderr}"
            );
            assert!(
                stdout.contains("1 passed"),
                "the raw-spawn child ran no test: {stdout}"
            );
            return;
        }
        use std::os::unix::process::CommandExt as _;
        let temp = tempfile::tempdir().expect("tempdir");
        let directory = PinnedDirectory::open(temp.path())
            .unwrap()
            .expect("pinned directory");
        let lock = directory.try_lock_exclusive().unwrap().expect("lock");
        let mut reached = [0; 2];
        let mut release = [0; 2];
        // SAFETY: pipe2 fills two descriptors on success.
        unsafe {
            assert_eq!(libc::pipe2(reached.as_mut_ptr(), libc::O_CLOEXEC), 0);
            assert_eq!(libc::pipe2(release.as_mut_ptr(), libc::O_CLOEXEC), 0);
        }
        // SAFETY: each descriptor was just created and is owned once here.
        let mut reached_reader = unsafe { File::from_raw_fd(reached[0]) };
        let mut release_writer = unsafe { File::from_raw_fd(release[1]) };
        let (child_reached, child_release) = (reached[1], release[0]);
        let spawner = std::thread::spawn(move || {
            let mut command = std::process::Command::new("true");
            command
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            // SAFETY: the hook makes only async-signal-safe calls (write, read)
            // on descriptors open in the child.
            unsafe {
                command.pre_exec(move || {
                    let byte = 1u8;
                    let mut buffer = 0u8;
                    libc::write(child_reached, (&byte as *const u8).cast(), 1);
                    libc::read(child_release, (&mut buffer as *mut u8).cast(), 1);
                    Ok(())
                });
            }
            command.spawn()
        });
        let mut byte = [0u8; 1];
        reached_reader
            .read_exact(&mut byte)
            .expect("the child reached the hold");
        drop(lock);
        let retaken = directory.try_lock_exclusive().unwrap();
        release_writer
            .write_all(&[1])
            .expect("release the held child");
        spawner.join().unwrap().expect("raw spawn").wait().unwrap();
        assert!(
            retaken.is_some(),
            "a dropped directory lock stayed held by a raw child's copy"
        );
    }
}
