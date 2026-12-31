//! Platform-neutral ownership of one execution's process scope.
//!
//! Applications retain recovery evidence and enforce their existing admission,
//! attachment and workspace fences. Only Lillux interprets platform configuration
//! or kernel coordinates. Adding an OS must not add cgroup/job-object branches
//! to an application, generic subprocess request, or durable workspace service.

use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};

const SCOPE_CONFIGURATION_VERSION: u32 = 3;
const SCOPE_RECOVERY_VERSION: u32 = 5;
const SCOPE_ALLOCATION_VERSION: u32 = 3;
const HOST_LIFETIME_VERSION: u32 = 2;
/// Root owns native supervisor control directories. The selected controller's
/// primary group gets traversal only, so it can reach its exact `0600` FIFO
/// without listing or changing the supervisor namespace.
const DELEGATED_CONTROL_DIRECTORY_MODE: libc::mode_t = 0o710;
/// Root-owned host testimony may be read by its selected controller, but only
/// the administrator may alter the namespace or its records.
const DELEGATED_READONLY_DIRECTORY_MODE: libc::mode_t = 0o750;

/// Administrator-selected host account for a controller, not a ryeos signing
/// identity. Native account coordinates and credential-drop interpretation
/// stay in Lillux; applications retain this value without matching on its OS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ControllerAccount(AccountBackend);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "implementation", rename_all = "snake_case", deny_unknown_fields)]
enum AccountBackend {
    Unix { uid: u32, gid: u32 },
}

impl ControllerAccount {
    /// Capture the current unprivileged account for an administrator-requested
    /// host association. This observes native identity only; it does not grant
    /// a worker any account-selection capability.
    pub fn current() -> Result<Self, String> {
        #[cfg(unix)]
        {
            let account = Self::unix(unsafe { libc::geteuid() }, unsafe { libc::getegid() });
            account.validate()?;
            Ok(account)
        }
        #[cfg(not(unix))]
        Err("current controller account is unavailable on this OS".to_owned())
    }

    /// Apply the selected identity only in the child, before user code. Reuse
    /// this for maintenance observations as well as scope-controller launch;
    /// the privileged parent must never temporarily change its own credentials.
    pub(crate) fn configure_command(
        &self,
        command: &mut std::process::Command,
    ) -> Result<(), String> {
        self.validate()?;
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt as _;
            let AccountBackend::Unix { uid, gid } = self.0;
            unsafe {
                command.pre_exec(move || {
                    if libc::setgroups(0, std::ptr::null()) != 0
                        || libc::setresgid(gid, gid, gid) != 0
                        || libc::setresuid(uid, uid, uid) != 0
                        || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = command;
            Err("controller credential transition is unavailable on this OS".to_owned())
        }
    }

    /// Administrator provisioning of one exact private intent directory.
    /// The caller must hold its protected installation namespace. This does
    /// not grant ownership of a service definition or follow an ambient path.
    pub fn grant_private_directory(
        &self,
        directory: &crate::PinnedDirectory,
    ) -> anyhow::Result<()> {
        self.validate().map_err(anyhow::Error::msg)?;
        #[cfg(unix)]
        {
            let file = directory.try_clone_descriptor()?;
            self.grant_private_descriptor(&file, true)?;
            self.require_directory_owner(directory)
        }
        #[cfg(not(unix))]
        anyhow::bail!("host directory grants are unavailable on this OS")
    }

    /// Administrator provisioning of one already-open, single-link intent file.
    pub fn grant_private_file(&self, file: &crate::PinnedRegularFile) -> anyhow::Result<()> {
        self.validate().map_err(anyhow::Error::msg)?;
        #[cfg(unix)]
        {
            let descriptor = file.try_clone_descriptor()?;
            self.grant_private_descriptor(&descriptor, false)?;
            let AccountBackend::Unix { uid, .. } = self.0;
            file.require_owner(uid)
        }
        #[cfg(not(unix))]
        anyhow::bail!("host file grants are unavailable on this OS")
    }

    /// Transfer one exact, single-link read-only delivery file to the admitted
    /// account without changing its content-bearing mode. Unlike mutable intent
    /// grants this accepts only private read/read-execute modes, not writable
    /// files or trees. The caller owns admission and parent-directory custody.
    pub fn grant_private_readonly_file(
        &self,
        file: &crate::PinnedRegularFile,
        expected_mode: u32,
    ) -> anyhow::Result<()> {
        self.validate().map_err(anyhow::Error::msg)?;
        if !matches!(expected_mode, 0o400 | 0o500) {
            anyhow::bail!("private read-only grant requires exact delivery mode");
        }
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::fs::MetadataExt as _;
            let descriptor = file.try_clone_descriptor()?;
            let before = descriptor.metadata()?;
            let AccountBackend::Unix { uid, gid } = self.0;
            if unsafe { libc::geteuid() } != 0
                || (before.uid() != 0 && before.uid() != uid)
                || !before.is_file()
                || before.nlink() != 1
                || before.mode() & 0o7777 != expected_mode
            {
                anyhow::bail!(
                    "read-only delivery grant requires administrator authority and exact safe file"
                );
            }
            if unsafe { libc::fchown(descriptor.as_raw_fd(), uid, gid) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let after = descriptor.metadata()?;
            if after.uid() != uid
                || after.gid() != gid
                || after.mode() & 0o7777 != expected_mode
                || after.dev() != before.dev()
                || after.ino() != before.ino()
                || after.nlink() != 1
                || after.len() != before.len()
            {
                anyhow::bail!("read-only delivery grant changed retained file identity or mode");
            }
            descriptor.sync_all()?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            anyhow::bail!("read-only delivery grants are unavailable on this OS")
        }
    }

    /// Give the selected account read/traversal access to an exact
    /// administrator-owned host-state directory without granting mutation.
    ///
    /// This is for public association and recovery testimony that the account
    /// must corroborate during an ordinary lifecycle operation. It is not a
    /// place for credentials or private operator data: root retains ownership
    /// and writes, while the selected primary group gets `r-x` only.
    pub fn grant_readonly_host_directory(
        &self,
        directory: &crate::PinnedDirectory,
    ) -> anyhow::Result<()> {
        self.validate().map_err(anyhow::Error::msg)?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::fs::MetadataExt as _;

            directory.require_owner(0)?;
            let descriptor = directory.try_clone_descriptor()?;
            let metadata = descriptor.metadata()?;
            let AccountBackend::Unix { gid, .. } = self.0;
            if unsafe { libc::geteuid() } != 0
                || metadata.mode() & libc::S_IFMT != libc::S_IFDIR
                || metadata.mode() & 0o022 != 0
                || (metadata.gid() != 0 && metadata.gid() != gid)
            {
                anyhow::bail!(
                    "read-only host directory grant requires administrator authority and a safe root directory"
                );
            }
            if unsafe { libc::fchown(descriptor.as_raw_fd(), 0, gid) } != 0
                || unsafe {
                    libc::fchmod(descriptor.as_raw_fd(), DELEGATED_READONLY_DIRECTORY_MODE)
                } != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = directory;
            anyhow::bail!("read-only host directory grants are unavailable on this OS")
        }
    }

    #[cfg(unix)]
    fn grant_private_descriptor(
        &self,
        file: &std::fs::File,
        directory: bool,
    ) -> anyhow::Result<()> {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::MetadataExt as _;
        let AccountBackend::Unix { uid, gid } = self.0;
        let before = file.metadata()?;
        if unsafe { libc::geteuid() } != 0
            || (before.uid() != 0 && before.uid() != uid)
            || before.mode() & 0o022 != 0
            || (directory && !before.is_dir())
            || (!directory && (!before.is_file() || before.nlink() != 1))
        {
            anyhow::bail!(
                "private host grant requires administrator authority and an exact safe target"
            );
        }
        let mode = if directory { 0o700 } else { 0o600 };
        if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0
            || unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        file.sync_all()?;
        Ok(())
    }

    /// Give the selected account access to one existing native control FIFO.
    ///
    /// The containing directory remains administrator-owned, but gets only
    /// group traversal (`0710 root:<controller-gid>`). Native supervisors
    /// commonly create their control FIFO beneath a root-only directory; a
    /// `0600` FIFO alone is unreachable through that directory. Traversal
    /// exposes neither directory listing nor namespace mutation, while the
    /// FIFO itself remains owned and readable/writable only by the exact
    /// selected account. Never open a FIFO blocking, follow a symlink, or
    /// grant write access to the namespace.
    pub fn grant_private_control_fifo(
        &self,
        directory: &crate::PinnedDirectory,
        name: &std::ffi::OsStr,
    ) -> anyhow::Result<()> {
        self.validate().map_err(anyhow::Error::msg)?;
        #[cfg(unix)]
        {
            use std::os::fd::{AsRawFd as _, FromRawFd as _};
            use std::os::unix::{ffi::OsStrExt as _, fs::MetadataExt as _};
            directory.require_owner(0)?;
            let bytes = name.as_bytes();
            if bytes.is_empty() || bytes.contains(&b'/') || bytes == b"." || bytes == b".." {
                anyhow::bail!("control FIFO must be one exact child name");
            }
            let name = std::ffi::CString::new(bytes)?;
            let parent = directory.try_clone_descriptor()?;
            let parent_metadata = parent.metadata()?;
            let AccountBackend::Unix { uid, gid } = self.0;
            if parent_metadata.uid() != 0
                || parent_metadata.mode() & libc::S_IFMT != libc::S_IFDIR
                || parent_metadata.mode() & 0o022 != 0
                || (parent_metadata.gid() != 0 && parent_metadata.gid() != gid)
            {
                anyhow::bail!(
                    "host control grant requires a safe administrator-owned control directory"
                );
            }
            // A named FIFO must be traversable by its one selected controller,
            // but the controller must never list or mutate the supervisor's
            // namespace. This native access-control translation belongs in
            // Lillux; callers only supply an already admitted account.
            if unsafe { libc::fchown(parent.as_raw_fd(), 0, gid) } != 0
                || unsafe { libc::fchmod(parent.as_raw_fd(), DELEGATED_CONTROL_DIRECTORY_MODE) }
                    != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            let fd = unsafe {
                libc::openat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let file = unsafe { std::fs::File::from_raw_fd(fd) };
            let before = file.metadata()?;
            if unsafe { libc::geteuid() } != 0
                || before.mode() & libc::S_IFMT != libc::S_IFIFO
                || before.nlink() != 1
                || (before.uid() != 0 && before.uid() != uid)
            {
                anyhow::bail!(
                    "host control grant requires an exact FIFO and administrator authority"
                );
            }
            if unsafe { libc::fchmod(fd, 0o600) } != 0 || unsafe { libc::fchown(fd, uid, gid) } != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            // FIFOs are IPC objects, not durable regular files: no fsync.
            Ok(())
        }
        #[cfg(not(unix))]
        anyhow::bail!("native control FIFO grants are unavailable on this OS")
    }

    /// Used by native host provisioning. Deserialization alone grants no
    /// credential-drop authority; exec_controller validates again before use.
    pub fn unix(uid: u32, gid: u32) -> Self {
        Self(AccountBackend::Unix { uid, gid })
    }

    /// Exact numeric account coordinates for a native adapter that must name
    /// the account inside administrator-owned host configuration it renders.
    pub(crate) fn unix_ids(&self) -> Result<(u32, u32), String> {
        self.validate()?;
        let AccountBackend::Unix { uid, gid } = self.0;
        Ok((uid, gid))
    }

    /// The account's login name, for native host configuration that can name
    /// an account only by name (a polkit rule).
    pub(crate) fn unix_name(&self) -> Result<String, String> {
        let (uid, _) = self.unix_ids()?;
        #[cfg(unix)]
        {
            let mut buffer = vec![0_u8; 16 * 1024];
            let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
            let mut found: *mut libc::passwd = std::ptr::null_mut();
            // SAFETY: the buffer outlives the call and the result only borrows
            // it until the name is copied below.
            let code = unsafe {
                libc::getpwuid_r(
                    uid,
                    &mut entry,
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    &mut found,
                )
            };
            if code != 0 || found.is_null() {
                return Err(format!("controller account {uid} has no account name"));
            }
            // SAFETY: getpwuid_r returned a NUL-terminated name inside `buffer`.
            unsafe { std::ffi::CStr::from_ptr(entry.pw_name) }
                .to_str()
                .map(str::to_owned)
                .map_err(|_| format!("controller account {uid} has a non-UTF-8 name"))
        }
        #[cfg(not(unix))]
        {
            let _ = uid;
            Err("account names are unavailable on this OS".to_owned())
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self.0 {
            AccountBackend::Unix { uid, gid }
                if uid != 0 && uid != u32::MAX && gid != 0 && gid != u32::MAX =>
            {
                Ok(())
            }
            _ => Err("controller requires an explicit non-root account".to_owned()),
        }
    }

    /// The current process runs as exactly this non-root account (real,
    /// effective and saved uid and gid). This is what an operator-session
    /// standalone run on a stopped supervised node must hold: it may never
    /// write the node's app root as root or as another account. It says
    /// nothing about how the process got there, so it is not evidence of a
    /// supervisor's credential drop; see `require_current_process`.
    pub fn require_current_identity(&self) -> anyhow::Result<()> {
        self.validate().map_err(anyhow::Error::msg)?;
        #[cfg(unix)]
        {
            let AccountBackend::Unix { uid, gid } = self.0;
            let (mut real_uid, mut effective_uid, mut saved_uid) = (u32::MAX, u32::MAX, u32::MAX);
            let (mut real_gid, mut effective_gid, mut saved_gid) = (u32::MAX, u32::MAX, u32::MAX);
            if unsafe { libc::getresuid(&mut real_uid, &mut effective_uid, &mut saved_uid) } != 0
                || unsafe { libc::getresgid(&mut real_gid, &mut effective_gid, &mut saved_gid) }
                    != 0
                || [real_uid, effective_uid, saved_uid]
                    .into_iter()
                    .any(|observed| observed != uid)
                || [real_gid, effective_gid, saved_gid]
                    .into_iter()
                    .any(|observed| observed != gid)
            {
                anyhow::bail!("controller process does not run as its selected non-root account");
            }
            Ok(())
        }
        #[cfg(not(unix))]
        anyhow::bail!("controller account observation is unavailable on this OS")
    }

    /// Entry for any process on a supervised app root: exact non-root account,
    /// then the no-new-privileges transition taken here (idempotent, needs no
    /// privilege) and corroborated. An operator-session standalone run keeps
    /// its supplementary groups, but neither it nor any child it spawns can
    /// gain privilege through a setuid/setgid or file-capability exec.
    pub fn enter_current_process(&self) -> anyhow::Result<()> {
        self.require_current_identity()?;
        #[cfg(target_os = "linux")]
        {
            if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1 {
                anyhow::bail!("process did not take the no-new-privileges transition");
            }
        }
        Ok(())
    }

    /// Corroborate the account after controller exec. Account selection alone
    /// is not evidence that credential drop actually happened.
    pub fn require_current_process(&self) -> anyhow::Result<()> {
        self.require_current_identity()?;
        #[cfg(unix)]
        {
            let supplementary = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
            if supplementary != 0 {
                if supplementary < 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                anyhow::bail!("controller process retained supplementary groups");
            }
            #[cfg(target_os = "linux")]
            if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1 {
                anyhow::bail!("controller process did not retain the no-new-privileges transition");
            }
            Ok(())
        }
        #[cfg(not(unix))]
        anyhow::bail!("controller account observation is unavailable on this OS")
    }

    pub fn require_directory_owner(
        &self,
        directory: &crate::PinnedDirectory,
    ) -> anyhow::Result<()> {
        self.validate().map_err(anyhow::Error::msg)?;
        #[cfg(unix)]
        {
            let AccountBackend::Unix { uid, .. } = self.0;
            directory.require_owner(uid)
        }
        #[cfg(not(unix))]
        {
            let _ = directory;
            anyhow::bail!("controller account ownership is unavailable on this OS")
        }
    }
}

/// Require the administrator identity for a host-maintenance entrypoint.
///
/// This is deliberately an OS boundary rather than a ryeos policy decision:
/// callers use it only before creating or replacing administrator-owned host
/// configuration. It is not an execution capability and must never be
/// threaded into worker requests, node policy, or durable execution state.
pub fn require_administrator() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() } != 0 {
            anyhow::bail!("host maintenance requires administrator authority")
        }
        Ok(())
    }
    #[cfg(not(unix))]
    anyhow::bail!("host maintenance authority is unavailable on this OS")
}

/// Coarse host-lifetime witness, never process-control or launch authority.
/// A durable owner can retain this independently of its execution-row schema
/// to prove that even an unobserved pre-attachment process cannot still exist.
///
/// A lifetime is one kernel boot, and, when the node is the whole of a
/// container, that container's enclosure cgroup. The enclosure is recorded
/// only when the node runs alone in a private cgroup namespace rooted at its
/// own cgroup and a private pid namespace, and its exit is proven to end
/// that namespace: its parent is a pid 1 that node policy trusts to exit
/// with its only child. Otherwise only the boot is
/// recorded and the enclosure generation stays undecided. Callers decide
/// lifetimes only while holding the node's state lock, which proves the
/// recording node has exited; with both, a different enclosure on the same
/// boot is a container that has ended. Absence of a process within the same
/// boot and enclosure is deliberately NOT claimed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessHostLifetime {
    version: u32,
    backend: HostLifetimeBackend,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "implementation", rename_all = "snake_case", deny_unknown_fields)]
enum HostLifetimeBackend {
    LinuxBoot {
        boot_id: String,
        cgroup_enclosure: Option<u64>,
    },
}

/// Current boot and, when the node is the whole of a container whose
/// enclosure ends with it, the inode of that enclosure cgroup. `None` means
/// the boot is the only generation the recording node can vouch for.
#[cfg(target_os = "linux")]
fn capture_host_generation() -> Result<(String, Option<u64>), String> {
    let boot_id = current_boot_id()?;
    Ok((boot_id, super::host_capability::read_witnessed_enclosure()?))
}

#[cfg(target_os = "linux")]
fn current_boot_id() -> Result<String, String> {
    let boot_id = super::linux::read_boot_id()?;
    if !valid_boot_id(&boot_id) {
        return Err("current host lifetime is unavailable".to_owned());
    }
    Ok(boot_id)
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostGenerationChange {
    Same,
    BootEnded,
    EnclosureChanged,
}

/// Compare a recorded boot and enclosure with the current ones. The
/// recorder vouched that its exit ends the recorded enclosure, so the current
/// side needs only the enclosure it can see. A recording without an
/// enclosure is decided by boot alone: on the same boot it is never taken as
/// ended. If a recorded enclosure is no longer visible within one boot, the
/// generation cannot be decided and the caller must not settle anything
/// from it.
#[cfg(target_os = "linux")]
fn host_generation_change(
    boot_id: &str,
    cgroup_enclosure: Option<u64>,
) -> Result<HostGenerationChange, String> {
    let current_boot = current_boot_id()?;
    if current_boot != boot_id {
        return Ok(HostGenerationChange::BootEnded);
    }
    let Some(recorded) = cgroup_enclosure else {
        return Ok(HostGenerationChange::Same);
    };
    compare_enclosure(recorded, super::host_capability::read_cgroup_enclosure()?)
}

#[cfg(target_os = "linux")]
fn compare_enclosure(recorded: u64, current: Option<u64>) -> Result<HostGenerationChange, String> {
    match current {
        Some(current) if current != recorded => Ok(HostGenerationChange::EnclosureChanged),
        Some(_) => Ok(HostGenerationChange::Same),
        None => Err(
            "the recorded cgroup enclosure is no longer visible within one boot; the host \
             generation cannot be decided"
                .to_owned(),
        ),
    }
}

/// Lifetime-witness decision: a different boot, or a different container
/// enclosure under the conditions documented on `ProcessHostLifetime`.
#[cfg(target_os = "linux")]
fn host_generation_ended(boot_id: &str, cgroup_enclosure: Option<u64>) -> Result<bool, String> {
    Ok(host_generation_change(boot_id, cgroup_enclosure)? != HostGenerationChange::Same)
}

/// Scope decision. A different enclosure alone never ends a scope: if the
/// provider still reopens the exact recorded parent, the scope is observed
/// directly; only a parent replaced under the same path proves the old
/// enclosure, and every scope beneath it, is gone. An unreopenable parent
/// leaves the generation undecided.
#[cfg(target_os = "linux")]
fn scope_generation_ended(
    boot_id: &str,
    cgroup_enclosure: Option<u64>,
    configuration: &ProcessScopeConfiguration,
    recorded_parent: &crate::PinnedDirectoryIdentity,
) -> Result<bool, String> {
    match host_generation_change(boot_id, cgroup_enclosure)? {
        HostGenerationChange::Same => Ok(false),
        HostGenerationChange::BootEnded => Ok(true),
        HostGenerationChange::EnclosureChanged => {
            let provider = ProcessScopeProvider::open(configuration).map_err(|error| {
                format!(
                    "same boot with a different enclosure, and the recorded scope parent cannot \
                     be reopened ({error}); the scope generation cannot be decided"
                )
            })?;
            let ProviderBackend::LinuxCgroupV2(parent) = &provider.backend;
            Ok(parent.identity()? != *recorded_parent)
        }
    }
}

impl ProcessHostLifetime {
    pub fn capture_current() -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            let (boot_id, cgroup_enclosure) = capture_host_generation()?;
            let value = Self {
                version: HOST_LIFETIME_VERSION,
                backend: HostLifetimeBackend::LinuxBoot {
                    boot_id,
                    cgroup_enclosure,
                },
            };
            value.validate()?;
            Ok(value)
        }
        #[cfg(not(target_os = "linux"))]
        Err("host lifetime capture is unavailable on this OS".to_owned())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != HOST_LIFETIME_VERSION {
            return Err("process host-lifetime witness contract is not current".to_owned());
        }
        match &self.backend {
            HostLifetimeBackend::LinuxBoot {
                boot_id,
                cgroup_enclosure: _,
            } if valid_boot_id(boot_id) => Ok(()),
            _ => Err("process host-lifetime witness is invalid".to_owned()),
        }
    }

    pub fn has_ended(&self) -> Result<bool, String> {
        self.validate()?;
        match &self.backend {
            #[cfg(target_os = "linux")]
            HostLifetimeBackend::LinuxBoot {
                boot_id,
                cgroup_enclosure,
            } => host_generation_ended(boot_id, *cgroup_enclosure),
            #[cfg(not(target_os = "linux"))]
            _ => Err("host lifetime observation is unavailable on this OS".to_owned()),
        }
    }

    /// Join an exact process occurrence to this retained host lifetime.
    /// This checks birth identity only; it proves neither liveness nor cleanup.
    pub fn contains_process(&self, process: &super::ExactProcessIdentity) -> Result<bool, String> {
        self.validate()?;
        process.validate()?;
        match &self.backend {
            // Birth identity carries the boot only; a process of an ended
            // enclosure on this boot is excluded by has_ended, not here.
            HostLifetimeBackend::LinuxBoot {
                boot_id,
                cgroup_enclosure: _,
            } => Ok(process.boot_id == *boot_id),
        }
    }
}

/// Guarantees of the selected scope mechanism. Launch admission must also
/// establish that workloads cannot escape the scope (for example by reaching
/// a writable host control interface). Group stopping is not an implementation
/// of scope quiescence, and no unavailable guarantee has a weaker fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessScopeCapability {
    Quiescence,
    Termination,
    Recovery,
}

impl ProcessScopeCapability {
    pub const ALL: [Self; 3] = [Self::Quiescence, Self::Termination, Self::Recovery];

    /// The guarantees one successful lifecycle probe qualifies, given how its
    /// kernel barrier fared. Placement, kill and an observed empty scope
    /// qualify termination and recovery; quiescence needs the barrier to
    /// have been requested and held.
    pub fn qualified_by_probe(barrier: &ProbeBarrier) -> BTreeSet<Self> {
        let mut qualified: BTreeSet<Self> = [Self::Termination, Self::Recovery].into();
        if matches!(barrier, ProbeBarrier::Held) {
            qualified.insert(Self::Quiescence);
        }
        qualified
    }

    /// Open capability name this per-scope guarantee is published under.
    pub const fn capability_name(self) -> &'static str {
        match self {
            Self::Quiescence => "quiescence:scope",
            Self::Termination => "termination:scope",
            Self::Recovery => "recovery:scope",
        }
    }

    pub fn from_capability_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|capability| capability.capability_name() == name)
    }
}

/// Limits the qualification probe installs on its own empty scope. They only
/// prove the provider can install and read back scope-wide ceilings; the
/// probe child performs a few syscalls and never approaches them.
const PROBE_SCOPE_LIMITS: ProcessScopeResourceLimits = ProcessScopeResourceLimits {
    maximum_memory_bytes: 64 * 1024 * 1024,
    maximum_processes: 16,
};

/// Whether the qualification probe installed and read back its own
/// `memory.max`, `memory.swap.max` of 0 and `pids.max`. This is separate from
/// the lifecycle guarantees: a provider can place and kill a scope it cannot
/// limit, and then it must not be reported as able to limit one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum ScopeLimitsQualification {
    Qualified,
    Refused { reason: String },
}

impl ScopeLimitsQualification {
    pub fn is_qualified(&self) -> bool {
        matches!(self, Self::Qualified)
    }
}

/// What one qualification probe proved about an opened provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessScopeQualification {
    pub capabilities: BTreeSet<ProcessScopeCapability>,
    pub resource_limits: ScopeLimitsQualification,
}

/// How the kernel barrier fared in one lifecycle probe. A probe that does
/// not request the barrier never writes the freezer, so a host whose
/// freezer is refused still qualifies termination and recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeBarrier {
    /// The probe was asked not to exercise the barrier.
    NotRequested,
    /// The barrier froze the probe child before it was killed.
    Held,
    /// The barrier was requested and refused, for the reason given; the
    /// probe child was still killed and the scope observed empty.
    Refused(String),
}

/// Kernel-enforced ceilings for every task in one exact execution scope.
/// These are scope-wide limits, unlike per-process rlimits or account-wide
/// process limits. A backend without equivalent enforcement must refuse them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessScopeResourceLimits {
    pub maximum_memory_bytes: u64,
    pub maximum_processes: u32,
}

impl ProcessScopeResourceLimits {
    pub fn validate(self) -> Result<(), String> {
        if self.maximum_memory_bytes == 0 || self.maximum_processes == 0 {
            return Err("process scope resource limits must be positive".to_owned());
        }
        Ok(())
    }
}

/// Why a planned scope could not be allocated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessScopeAllocateError {
    /// The delegation holds as many scopes as its descendant budget allows;
    /// one ending frees a slot, so a caller may wait.
    NoCapacity(String),
    /// Any other refusal; waiting would not change it.
    Refused(String),
}

impl From<String> for ProcessScopeAllocateError {
    fn from(message: String) -> Self {
        Self::Refused(message)
    }
}

impl std::fmt::Display for ProcessScopeAllocateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoCapacity(message) | Self::Refused(message) => formatter.write_str(message),
        }
    }
}

/// How a job's scope treats memory beyond its ceiling, chosen by the caller:
/// Lillux holds no default for either field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessScopeMemoryPolicy {
    /// On reaching `memory.max` the kernel kills the whole scope (`true`,
    /// `memory.oom.group` 1) or only the task that allocated (`false`).
    pub oom_group_kill: bool,
    /// The swap the scope may use, in bytes (`memory.swap.max`); 0 allows none.
    pub swap_bytes: u64,
}

/// What the qualification probe's scope is written with.
const PROBE_MEMORY_POLICY: ProcessScopeMemoryPolicy = ProcessScopeMemoryPolicy {
    oom_group_kill: true,
    swap_bytes: 0,
};

/// The memory events of one execution scope, read from the kernel at the
/// scope's end: how often it reached its own `memory.max`, and how many of its
/// tasks the kernel killed for it. A killed job is reported from these, never
/// inferred from an exit status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScopeMemoryEvents {
    /// Times usage reached `memory.max`.
    pub max: u64,
    /// Times the scope ran out of memory.
    pub oom: u64,
    /// Tasks the kernel OOM-killed in the scope.
    pub oom_kill: u64,
    /// Group kills of the whole scope (`memory.oom.group`); 0 where the kernel
    /// does not report the counter.
    pub oom_group_kill: u64,
}

/// What one immediate child directory of the delegation looks like, read
/// without following links or entering the child's own children. A sweep
/// decides from these facts plus its own record of who owns which name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrandedLeafFacts {
    /// The child's directory name.
    pub name: String,
    /// `cgroup.events` reports a live member somewhere in the leaf.
    pub populated: bool,
    /// The leaf has a subdirectory of its own (a child cgroup).
    pub has_child_cgroups: bool,
}

/// What the kernel recorded about one ended scope's memory: its events and
/// the `memory.max` it ran under (None where it was unbounded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeMemoryOutcome {
    pub events: ScopeMemoryEvents,
    pub limit_bytes: Option<u64>,
}

/// How the kernel's memory record of one ended scope reads against the limit
/// the scope itself ran under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeMemoryVerdict {
    /// The kernel killed nothing in the scope for memory.
    NotKilled,
    /// The scope reached its own `memory.max` and the kernel killed for it.
    KilledAtOwnLimit { limit_bytes: u64 },
    /// The kernel killed in the scope but the scope never reached its own
    /// limit: an enclosing cgroup's limit or a global out-of-memory raised it.
    KilledByEnclosingOom,
    /// The scope reached its own limit but recorded none (`memory.max` read
    /// as unbounded), so the kill cannot be attributed to a ceiling.
    KilledWithoutOwnLimit,
}

impl ScopeMemoryOutcome {
    /// Classify the record: a kill counts as the scope's own only when the
    /// scope itself ran out of memory (`events.oom`) under a recorded limit.
    pub fn verdict(&self) -> ScopeMemoryVerdict {
        if !self.events.killed_for_memory() {
            return ScopeMemoryVerdict::NotKilled;
        }
        if self.events.oom == 0 {
            return ScopeMemoryVerdict::KilledByEnclosingOom;
        }
        match self.limit_bytes {
            Some(limit_bytes) => ScopeMemoryVerdict::KilledAtOwnLimit { limit_bytes },
            None => ScopeMemoryVerdict::KilledWithoutOwnLimit,
        }
    }
}

impl ScopeMemoryEvents {
    /// Whether the kernel killed anything in the scope for its memory limit.
    pub fn killed_for_memory(&self) -> bool {
        self.oom_kill > 0 || self.oom_group_kill > 0
    }
}

/// Node-authorized stable backend selection. Ephemeral resource identities are
/// captured by the opened provider and journaled allocation, not authored into
/// a policy which must survive reboot. Its platform-specific shape belongs
/// to Lillux, not to an application's policy compiler. The owner must authorize
/// this complete value before opening it; deserialization grants no authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessScopeConfiguration {
    version: u32,
    backend: BackendConfiguration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "implementation", rename_all = "snake_case", deny_unknown_fields)]
enum BackendConfiguration {
    LinuxCgroupV2 {
        parent: std::path::PathBuf,
    },
    /// Marker retained inside a recovery record for descendant containment by
    /// the execution's own PID-namespace init. There is no provider to open
    /// and nothing to allocate: the containment exists only once a held
    /// launch has bound its init, so a policy can never author this value.
    PidNamespaceInit {},
}

/// Prepared namespace allocation, retained by the caller's existing launch
/// journal BEFORE resource creation. It grants no process control or replayed
/// launch. A bound allocation must be controlled by its exact recovery record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessScopeAllocation {
    version: u32,
    configuration: ProcessScopeConfiguration,
    control_timeout: Duration,
    backend: BackendAllocation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "implementation", rename_all = "snake_case", deny_unknown_fields)]
enum BackendAllocation {
    LinuxCgroupV2 {
        boot_id: String,
        cgroup_enclosure: Option<u64>,
        parent: crate::PinnedDirectoryIdentity,
        name: String,
    },
}

/// Immutable recovery evidence, not a transferable signal authority. Callers
/// bind it to their existing node/placement/attachment records. The backend
/// refuses a different configuration, boot, or exact resource incarnation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessScopeRecovery {
    version: u32,
    // Retain the original admitted node-local generation. Cleanup after a
    // policy change must not look up a replacement provider or require ryeos
    // to decode platform paths. This grants control only, never new launch.
    configuration: ProcessScopeConfiguration,
    // Selected by the admitting owner, never an OS default. Retaining the
    // ceiling with this exact scope prevents restart or a generic subprocess
    // cleanup path from substituting a longer, unrelated shutdown budget.
    control_timeout: Duration,
    backend: BackendRecovery,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "implementation", rename_all = "snake_case", deny_unknown_fields)]
enum BackendRecovery {
    // Platform identity remains inside Lillux. The representation is available
    // on every OS so a foreign record can be retained without granting control.
    LinuxCgroupV2 {
        boot_id: String,
        cgroup_enclosure: Option<u64>,
        parent: crate::PinnedDirectoryIdentity,
        directory: crate::PinnedDirectoryIdentity,
        name: String,
    },
    /// The exact init of the execution's private PID namespace. The kernel
    /// ends the namespace with its init, so termination, recovery and
    /// settlement of every descendant (including `setsid` and nested-namespace
    /// escapees) are decided by that one incarnation. No quiescence.
    PidNamespaceInit {
        boot_id: String,
        init_pid: u32,
        init_start_time_ticks: u64,
        namespace: super::PidNamespaceIdentity,
    },
}

/// Opened, node-local provider of exact process scopes. Opening never installs
/// host software, grants privilege, creates delegation, or selects a fallback.
#[derive(Debug)]
pub struct ProcessScopeProvider {
    configuration: ProcessScopeConfiguration,
    configuration_digest: String,
    backend: ProviderBackend,
}

/// A recovered scope, or the typed fact that its leaf was retired.
enum RecoveredScope {
    Present(ProcessScope),
    RetiredAbsent,
}

#[derive(Debug)]
enum ProviderBackend {
    #[cfg(target_os = "linux")]
    LinuxCgroupV2(super::cgroup::DelegatedCgroup),
}

#[derive(Debug)]
pub struct ProcessScope {
    recovery: ProcessScopeRecovery,
    backend: ScopeBackend,
    // Recovery can reacquire control, never permission to start another writer
    // in a resource whose prior execution may already have been settled.
    launch_available: bool,
}

/// A one-shot launch handle whose exact scope-wide memory and task ceilings
/// were installed and read back before any workload could enter the scope.
#[derive(Debug)]
pub struct ResourceLimitedProcessScope(ProcessScope);

/// Even a failure before target attachment retains the exact allocated scope
/// evidence. Callers must not lose its cleanup obligation with a spawn error.
#[derive(Debug)]
pub struct ProcessScopeLaunchError {
    pub recovery: ProcessScopeRecovery,
    pub result: crate::SubprocessResult,
}

#[derive(Debug)]
enum ScopeBackend {
    #[cfg(target_os = "linux")]
    LinuxCgroupV2(std::sync::Arc<super::cgroup::ProcessCgroup>),
    /// Bound exactly once, when the held launch has reported its init.
    #[cfg(target_os = "linux")]
    PidNamespaceInit(std::sync::Arc<std::sync::OnceLock<PidNamespaceBinding>>),
}

/// The retained init of a bound PID-namespace containment. `init` is `None`
/// only for a recovered record whose init is proved gone.
#[derive(Debug)]
struct PidNamespaceBinding {
    init: Option<super::PinnedPidNamespace>,
    recovery: ProcessScopeRecovery,
}

/// A completed kernel barrier. Exclusive workspace owners must consume it by
/// termination on cancellation; ordinary capture guards may resume on drop.
#[derive(Debug)]
pub struct QuiescedProcessScope {
    control_timeout: Duration,
    backend: QuiescedBackend,
}

#[derive(Debug)]
enum QuiescedBackend {
    #[cfg(target_os = "linux")]
    LinuxCgroupV2(super::cgroup::FrozenCgroup),
}

impl ProcessScopeConfiguration {
    /// Enter the exact OCI init mount namespace after preparation. Intended
    /// only for the short-lived hook process, which exits after publishing the
    /// protected binding and therefore never needs to recover its host view.
    pub fn enter_oci_mount_namespace(
        state: &super::OciHookState,
        intent: &super::OciLifecycleIntent,
        process_root: &super::ExactProcessRoot,
    ) -> Result<(), String> {
        state.validate_prestart()?;
        intent.require_live()?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            if process_root.identity() != intent.init_process() {
                return Err("OCI process-root authority differs from lifecycle intent".to_owned());
            }
            let membership = process_root.membership()?;
            let namespace = process_root.mount_namespace()?;
            intent.require_live()?;
            super::cgroup::require_oci_membership(
                intent.init_process().target_pid,
                intent.lifecycle_path(),
            )?;
            if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNS) } != 0 {
                return Err(format!(
                    "enter OCI init mount namespace: {}",
                    std::io::Error::last_os_error()
                ));
            }
            super::cgroup::require_oci_membership_file(&membership, intent.lifecycle_path())?;
            process_root.require_retained_lifetime()?;
            // The namespace and proc-membership descriptors pin the exact
            // objects selected between exact-process checks. The post-setns
            // check uses the retained proc descriptor rather than assuming
            // the container procfs exposes the host PID.
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        Err("OCI mount namespace entry is unavailable on this OS".to_owned())
    }

    /// OCI prestart hook operation. Lillux derives C from the exact init PID,
    /// creates R directly beneath it, and installs the R-rooted mount in the
    /// container namespace before returning an opaque provider configuration.
    pub fn prepare_oci_hook(
        state: &super::OciHookState,
        account: &ControllerAccount,
        intent: &super::OciLifecycleIntent,
        process_root: &super::ExactProcessRoot,
        node_resources: ProcessScopeResourceLimits,
        mut observer: impl FnMut(&super::OciPreparationProgress) -> Result<(), String>,
    ) -> Result<(Self, super::OciLifecycleGeneration), String> {
        state.validate_prestart()?;
        super::require_administrator().map_err(|error| error.to_string())?;
        #[cfg(target_os = "linux")]
        {
            account.validate()?;
            intent.validate()?;
            if intent.container_id() != state.id {
                return Err("OCI state differs from the durable lifecycle intent".to_owned());
            }
            if process_root.identity() != intent.init_process() {
                return Err("OCI process-root authority differs from lifecycle intent".to_owned());
            }
            let AccountBackend::Unix { uid, gid } = account.0;
            let prepared = super::cgroup::prepare_oci_controller_root(
                intent,
                uid,
                gid,
                node_resources,
                &mut observer,
            )?;
            let lifecycle = (|| {
                let host_lifetime = intent.host_lifetime().clone();
                let generation_payload = serde_json::json!({
                    "container_id": &state.id,
                    "host_lifetime": &host_lifetime,
                    "init_process": &prepared.init_process,
                    "lifecycle_scope": &prepared.lifecycle_scope,
                    "controller_scope": &prepared.controller_scope,
                    "init_scope": &prepared.init_scope,
                    "node_resources": &prepared.node_resources,
                    "nonce": intent.nonce(),
                });
                let generation = format!(
                    "sha256:{}",
                    crate::sha256_hex(
                        crate::canonical_json(&generation_payload)
                            .map_err(|error| error.to_string())?
                            .as_bytes()
                    )
                );
                super::OciLifecycleGeneration::new(
                    state.id.clone(),
                    host_lifetime,
                    prepared.init_process.clone(),
                    prepared.lifecycle_scope,
                    prepared.controller_scope,
                    prepared.init_scope,
                    prepared.node_resources,
                    prepared.lifecycle_path.clone(),
                    prepared.controller_path.clone(),
                    generation,
                )
            })();
            let lifecycle = match lifecycle {
                Ok(lifecycle) => lifecycle,
                Err(error) => {
                    return Err(format!(
                        "{error}; original OCI preparation retained for ended-lifetime recovery"
                    ));
                }
            };
            let configuration = Self {
                version: SCOPE_CONFIGURATION_VERSION,
                backend: BackendConfiguration::LinuxCgroupV2 {
                    parent: "/sys/fs/cgroup".into(),
                },
            };
            if let Err(error) = configuration.validate() {
                return Err(format!(
                    "{error}; original OCI preparation retained for ended-lifetime recovery"
                ));
            }
            if let Err(error) = super::cgroup::install_oci_controller_mount(&prepared, process_root)
            {
                return Err(format!(
                    "{error}; original OCI preparation retained for ended-lifetime recovery"
                ));
            }
            Ok((configuration, lifecycle))
        }
        #[cfg(not(target_os = "linux"))]
        Err("OCI lifecycle preparation is unavailable on this OS".to_owned())
    }

    pub fn require_oci_generation_as_controller(
        &self,
        account: &ControllerAccount,
        lifecycle: &super::OciLifecycleGeneration,
    ) -> Result<(), String> {
        account
            .require_current_process()
            .map_err(|error| error.to_string())?;
        lifecycle.validate()?;
        let provider = ProcessScopeProvider::open(self)?;
        match &provider.backend {
            #[cfg(target_os = "linux")]
            ProviderBackend::LinuxCgroupV2(parent)
                if parent.identity()? == lifecycle.controller_scope() =>
            {
                Ok(())
            }
            #[cfg(target_os = "linux")]
            ProviderBackend::LinuxCgroupV2(_) => {
                Err("OCI controller-root generation has been replaced".to_owned())
            }
            #[cfg(not(target_os = "linux"))]
            _ => Err("OCI lifecycle validation is unavailable on this OS".to_owned()),
        }
    }

    /// Root-side validation observes the selected non-root account without
    /// entering the normal controller opener as that account.
    pub fn require_oci_generation_as_administrator(
        &self,
        account: &ControllerAccount,
        lifecycle: &super::OciLifecycleGeneration,
    ) -> Result<(), String> {
        self.validate()?;
        account.validate()?;
        lifecycle.validate()?;
        super::require_administrator().map_err(|error| error.to_string())?;
        #[cfg(target_os = "linux")]
        {
            let BackendConfiguration::LinuxCgroupV2 { parent } = &self.backend else {
                return Err("controller operations require a cgroup delegation".to_owned());
            };
            if parent != std::path::Path::new("/sys/fs/cgroup") {
                return Err(
                    "OCI controller delegation has a noncanonical container path".to_owned(),
                );
            }
            let AccountBackend::Unix { uid, gid } = account.0;
            super::cgroup::validate_administrator_oci_delegation(
                parent,
                uid,
                gid,
                lifecycle.controller_scope(),
            )?;
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        Err("OCI lifecycle validation is unavailable on this OS".to_owned())
    }

    /// Provision one administrator-owned host-service delegation in Lillux's
    /// own cgroup namespace and compile the current platform's opaque scope
    /// contract. Applications supply only their already-determined native
    /// service label; they never choose a cgroup path, backend, or
    /// OS-specific delegation mechanism. A caller with no service manager
    /// (a test harness, a direct placement) uses this on any host.
    pub fn provision_host_delegation(service_label: &str) -> Result<Self, String> {
        Self::provision_delegation(service_label, false)
    }

    /// The same for a service realized by `manager`, which the caller read
    /// from the association's own record, never from a fresh probe: under
    /// systemd the delegation is the unit's own cgroup.
    pub fn provision_host_service_delegation(
        manager: crate::HostServiceManager,
        service_label: &str,
    ) -> Result<Self, String> {
        Self::provision_delegation(service_label, manager == crate::HostServiceManager::Systemd)
    }

    fn provision_delegation(service_label: &str, unit_backed: bool) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            let parent = super::cgroup::provision_host_delegation(service_label, unit_backed)?;
            let configuration = Self {
                version: SCOPE_CONFIGURATION_VERSION,
                backend: BackendConfiguration::LinuxCgroupV2 { parent },
            };
            configuration.validate()?;
            Ok(configuration)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (service_label, unit_backed);
            Err("the current host has no supported process-scope backend".to_owned())
        }
    }

    /// Host-maintenance observation, never a worker recovery or cleanup grant.
    /// The caller must retain its launch exclusion and must not infer this
    /// result from a controller PID or erase individual recovery obligations.
    pub fn require_controller_tree_empty(&self, account: &ControllerAccount) -> Result<(), String> {
        self.validate()?;
        account.validate()?;
        #[cfg(target_os = "linux")]
        {
            let BackendConfiguration::LinuxCgroupV2 { parent } = &self.backend else {
                return Err("controller operations require a cgroup delegation".to_owned());
            };
            let AccountBackend::Unix { uid, .. } = account.0;
            super::cgroup::require_controller_tree_empty(parent, uid)
        }
        #[cfg(not(target_os = "linux"))]
        Err("controller process-tree observation is unavailable on this OS".to_owned())
    }

    /// Controller-side proof that the current process was placed by the host
    /// supervisor into this delegation's administrator-owned controller leaf.
    /// Association alone is not placement: a process started directly on an
    /// associated app root is refused, naming its cgroup and the expected leaf.
    pub fn require_current_process_in_controller(
        &self,
        account: &ControllerAccount,
    ) -> Result<(), String> {
        self.validate()?;
        account.validate()?;
        #[cfg(target_os = "linux")]
        {
            let BackendConfiguration::LinuxCgroupV2 { parent } = &self.backend else {
                return Err("controller operations require a cgroup delegation".to_owned());
            };
            let AccountBackend::Unix { uid, .. } = account.0;
            super::cgroup::require_current_process_in_controller(parent, uid)
        }
        #[cfg(not(target_os = "linux"))]
        Err("controller placement observation is unavailable on this OS".to_owned())
    }

    /// Explicit host-supervisor entry, not worker execution. Replaces this
    /// administrator process with an unprivileged controller after exact
    /// placement. It installs no service and changes no application policy.
    pub fn exec_controller(
        &self,
        account: &ControllerAccount,
        node_resources: ProcessScopeResourceLimits,
        executable: &crate::PinnedRegularFile,
        arguments: &[String],
        cwd: &crate::PinnedDirectory,
        environment: &[(String, String)],
    ) -> Result<std::convert::Infallible, String> {
        self.exec_controller_inner(
            account,
            node_resources,
            executable,
            arguments,
            cwd,
            environment,
            None,
            None,
            None,
        )
    }

    /// Host-service entry: as [`Self::exec_controller`], and also protects the
    /// daemon's own leaf with `memory.min` = `controller_reserve_bytes` on the
    /// delegation and its controller leaf, each read back.
    pub fn exec_controller_with_reserve(
        &self,
        account: &ControllerAccount,
        node_resources: ProcessScopeResourceLimits,
        controller_reserve_bytes: u64,
        executable: &crate::PinnedRegularFile,
        arguments: &[String],
        cwd: &crate::PinnedDirectory,
        environment: &[(String, String)],
    ) -> Result<std::convert::Infallible, String> {
        self.exec_controller_inner(
            account,
            node_resources,
            executable,
            arguments,
            cwd,
            environment,
            None,
            None,
            Some(controller_reserve_bytes),
        )
    }

    /// External-supervisor entry using one exact administrator-owned launch
    /// document. This has the same placement and credential-drop semantics as
    /// a native host service; only the protected transport differs.
    pub fn exec_controller_with_inherited_document(
        &self,
        account: &ControllerAccount,
        node_resources: ProcessScopeResourceLimits,
        executable: &crate::PinnedRegularFile,
        arguments: &[String],
        cwd: &crate::PinnedDirectory,
        environment: &[(String, String)],
        document: crate::InheritedReadonlyDocument,
        descriptor_env_name: &str,
    ) -> Result<std::convert::Infallible, String> {
        self.exec_controller_inner(
            account,
            node_resources,
            executable,
            arguments,
            cwd,
            environment,
            Some((document, descriptor_env_name)),
            None,
            None,
        )
    }

    /// External-supervisor entry for an exact OCI delegation prepared before
    /// container start. This is deliberately distinct from native delegation
    /// creation and is authorized by the retained lifecycle generation.
    pub fn exec_prepared_oci_controller_with_inherited_document(
        &self,
        account: &ControllerAccount,
        node_resources: ProcessScopeResourceLimits,
        lifecycle: &super::OciLifecycleGeneration,
        executable: &crate::PinnedRegularFile,
        arguments: &[String],
        cwd: &crate::PinnedDirectory,
        environment: &[(String, String)],
        document: crate::InheritedReadonlyDocument,
        descriptor_env_name: &str,
    ) -> Result<std::convert::Infallible, String> {
        self.exec_controller_inner(
            account,
            node_resources,
            executable,
            arguments,
            cwd,
            environment,
            Some((document, descriptor_env_name)),
            Some(lifecycle),
            None,
        )
    }

    fn prepare_controller_command(
        &self,
        account: &ControllerAccount,
        node_resources: ProcessScopeResourceLimits,
        executable: &crate::PinnedRegularFile,
        arguments: &[String],
        cwd: &crate::PinnedDirectory,
        environment: &[(String, String)],
        inherited_document: Option<(crate::InheritedReadonlyDocument, &str)>,
        oci_lifecycle: Option<&super::OciLifecycleGeneration>,
        controller_reserve_bytes: Option<u64>,
    ) -> Result<std::process::Command, String> {
        self.validate()?;
        account.validate()?;
        node_resources.validate()?;
        if !executable.path().is_absolute() || !cwd.path().is_absolute() {
            return Err("controller executable and cwd must be explicit absolute paths".to_owned());
        }
        executable
            .require_executable()
            .map_err(|error| error.to_string())?;
        let mut names = BTreeSet::new();
        for (name, value) in environment {
            if name.is_empty()
                || name.contains(['=', '\0'])
                || value.contains('\0')
                || !names.insert(name)
            {
                return Err("controller environment must have unique nonempty exact names and NUL-free values".to_owned());
            }
        }
        if let Some((_, descriptor_env_name)) = inherited_document.as_ref()
            && names
                .iter()
                .any(|name| name.as_str() == *descriptor_env_name)
        {
            return Err(
                "controller environment duplicates inherited document transport".to_owned(),
            );
        }
        #[cfg(target_os = "linux")]
        {
            // Retain the exact selected directory across provisioning and
            // credential drop. Reopening cwd.path() here would discard the
            // caller's host association check if its parent were renamed.
            let BackendConfiguration::LinuxCgroupV2 { parent } = &self.backend else {
                return Err("controller operations require a cgroup delegation".to_owned());
            };
            let AccountBackend::Unix { uid, gid } = account.0;
            // Derive transport from the verified file, never reopen its original
            // pathname after provisioning or credential drop. Use the existing
            // inherited-authority owner rather than another raw-FD protocol.
            let image = executable
                .inherited_descriptor_authority()
                .map_err(|error| error.to_string())?;
            let mut command = std::process::Command::new(image.path());
            crate::configure_inherited_descriptor_authorities(
                &mut command,
                std::slice::from_ref(&image),
            )?;
            let bootstrap = match oci_lifecycle {
                Some(lifecycle) => {
                    self.require_oci_generation_as_administrator(account, lifecycle)?;
                    super::cgroup::adopt_prepared_oci_controller(
                        parent,
                        uid,
                        gid,
                        lifecycle.controller_scope(),
                    )?
                }
                None => super::cgroup::provision_controller(parent, uid, gid)?,
            };
            // Enclosing node ceilings dominate controller and worker scopes,
            // including authorized intra-node placement changes. Install them
            // before controller placement, privilege drop and daemon exec.
            bootstrap.install_resource_limits(node_resources)?;
            // The daemon's own memory, protected where this delegation allows:
            // the kernel honours it only as far as every ancestor does too,
            // which capability discovery reports.
            if let Some(reserve) = controller_reserve_bytes {
                bootstrap.install_controller_reserve(reserve)?;
            }
            // Per-process ceilings survive credential drop and exec. Raise them
            // while still administrator: the daemon locks its resident region
            // at startup, and host supervisors commonly inherit a small
            // RLIMIT_MEMLOCK. A prepared OCI controller keeps its runtime's
            // configured ceilings.
            if oci_lifecycle.is_none() {
                super::cgroup::install_controller_rlimits(node_resources)?;
            }
            command
                .args(arguments)
                .env_clear()
                .envs(environment.iter().map(|(key, value)| (key, value)));
            if let Some((document, descriptor_env_name)) = inherited_document {
                document.bind_to_command(&mut command, descriptor_env_name)?;
            }
            bootstrap.configure_command(&mut command)?;
            cwd.configure_command_cwd(&mut command)
                .map_err(|error| error.to_string())?;
            Ok(command)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (account, arguments, inherited_document, oci_lifecycle);
            Err("scope controller provisioning is unavailable on this OS".to_owned())
        }
    }

    fn exec_controller_inner(
        &self,
        account: &ControllerAccount,
        node_resources: ProcessScopeResourceLimits,
        executable: &crate::PinnedRegularFile,
        arguments: &[String],
        cwd: &crate::PinnedDirectory,
        environment: &[(String, String)],
        inherited_document: Option<(crate::InheritedReadonlyDocument, &str)>,
        oci_lifecycle: Option<&super::OciLifecycleGeneration>,
        controller_reserve_bytes: Option<u64>,
    ) -> Result<std::convert::Infallible, String> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt as _;
            let mut command = self.prepare_controller_command(
                account,
                node_resources,
                executable,
                arguments,
                cwd,
                environment,
                inherited_document,
                oci_lifecycle,
                controller_reserve_bytes,
            )?;
            // A host supervisor commonly runs this entry inside its own
            // administrator-owned session and process group. The controller
            // must lead its own: its exact identity names its group leader,
            // and group termination must never reach the supervisor. Exec
            // replaces this process, so the session placement carries over.
            super::establish_own_process_session()?;
            Err(format!(
                "exec unprivileged scope controller: {}",
                command.exec()
            ))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                account,
                node_resources,
                executable,
                arguments,
                cwd,
                environment,
                inherited_document,
                oci_lifecycle,
            );
            Err("scope controller provisioning is unavailable on this OS".to_owned())
        }
    }

    /// Test-only: the exact controller launch of
    /// [`exec_controller_with_inherited_document`] (same placement in the
    /// administrator-owned controller leaf, credential drop, resource limits
    /// and inherited launch document), returned as a prepared command the
    /// caller spawns as its own child instead of replacing itself. A test
    /// harness uses it to keep the node's process as its child and to add the
    /// arguments, environment and descriptors the protected entry never
    /// carries. It exists only under the `test-support` feature, which no
    /// shipped build enables.
    #[cfg(feature = "test-support")]
    pub fn spawn_controller_with_inherited_document(
        &self,
        account: &ControllerAccount,
        node_resources: ProcessScopeResourceLimits,
        executable: &crate::PinnedRegularFile,
        arguments: &[String],
        cwd: &crate::PinnedDirectory,
        document: crate::InheritedReadonlyDocument,
        descriptor_env_name: &str,
    ) -> Result<std::process::Command, String> {
        self.prepare_controller_command(
            account,
            node_resources,
            executable,
            arguments,
            cwd,
            &[],
            Some((document, descriptor_env_name)),
            None,
            None,
        )
    }

    /// Pure validation only. It does not inspect or mutate the current host.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != SCOPE_CONFIGURATION_VERSION {
            return Err("process scope configuration contract is not current".to_owned());
        }
        match &self.backend {
            BackendConfiguration::LinuxCgroupV2 { parent, .. } => {
                if !parent.is_absolute()
                    || parent.components().any(|part| {
                        matches!(
                            part,
                            std::path::Component::ParentDir | std::path::Component::CurDir
                        )
                    })
                    || parent.parent().is_none()
                {
                    return Err(
                        "process scope backend requires an exact absolute delegation path"
                            .to_owned(),
                    );
                }
            }
            BackendConfiguration::PidNamespaceInit {} => {}
        }
        Ok(())
    }

    fn digest(&self) -> Result<String, String> {
        self.validate()?;
        let value = serde_json::to_value(self).map_err(|error| error.to_string())?;
        Ok(crate::sha256_hex(
            crate::canonical_json(&value)
                .map_err(|error| error.to_string())?
                .as_bytes(),
        ))
    }
}

impl ProcessScopeProvider {
    pub fn open(configuration: &ProcessScopeConfiguration) -> Result<Self, String> {
        let configuration_digest = configuration.digest()?;
        match &configuration.backend {
            BackendConfiguration::PidNamespaceInit {} => Err(
                "PID-namespace containment has no provider; it is bound by a held launch"
                    .to_owned(),
            ),
            BackendConfiguration::LinuxCgroupV2 { parent } => {
                #[cfg(target_os = "linux")]
                {
                    Ok(Self {
                        configuration: configuration.clone(),
                        configuration_digest,
                        backend: ProviderBackend::LinuxCgroupV2(
                            super::cgroup::DelegatedCgroup::open(parent)?,
                        ),
                    })
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (configuration_digest, parent);
                    Err("process scope backend is unavailable on this OS".to_owned())
                }
            }
        }
    }

    /// How many job scopes and tasks the delegation can hold
    /// (`cgroup.max.descendants`, `pids.max`), each None when unbounded.
    pub fn delegation_scope_budgets(&self) -> Result<(Option<u64>, Option<u64>), String> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ProviderBackend::LinuxCgroupV2(delegation) => delegation.scope_budgets(),
            #[cfg(not(target_os = "linux"))]
            _ => unreachable!("no process scope provider is implemented on this OS"),
        }
    }

    /// The memory ceiling in force on the delegation every scope is created
    /// under: None when it reads `max`. The node compares it with the envelope
    /// its binding names before giving any job a ceiling of its own.
    pub fn delegation_memory_max(&self) -> Result<Option<u64>, String> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ProviderBackend::LinuxCgroupV2(delegation) => delegation.memory_max(),
            #[cfg(not(target_os = "linux"))]
            _ => unreachable!("no process scope provider is implemented on this OS"),
        }
    }

    /// The immediate child directories of the delegation, with the facts a
    /// sweep needs to judge each. Links and non-directories are skipped.
    pub fn child_leaves(&self) -> Result<Vec<StrandedLeafFacts>, String> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ProviderBackend::LinuxCgroupV2(delegation) => delegation.child_leaves(),
            #[cfg(not(target_os = "linux"))]
            _ => unreachable!("no process scope provider is implemented on this OS"),
        }
    }

    /// Remove one empty leaf nothing owns any more. The caller must already
    /// have proved that no live owner names this leaf and have read any
    /// evidence it needs from it. This is a kernel leaf removal: a populated
    /// leaf or one with child cgroups is refused, and nothing is recursed into.
    pub fn retire_stranded_leaf(&self, name: &str) -> Result<(), String> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ProviderBackend::LinuxCgroupV2(delegation) => delegation.retire_stranded_leaf(name),
            #[cfg(not(target_os = "linux"))]
            _ => unreachable!("no process scope provider is implemented on this OS"),
        }
    }

    /// Implemented semantics, NOT an attestation that this caller can launch
    /// into the configured delegation. Opening kernel files cannot prove the
    /// source/common-ancestor migration permissions. Admission must qualify an
    /// exact reserved scope, and real launch still performs its own placement.
    pub fn implemented_capabilities(&self) -> BTreeSet<ProcessScopeCapability> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ProviderBackend::LinuxCgroupV2(_) => [
                ProcessScopeCapability::Quiescence,
                ProcessScopeCapability::Termination,
                ProcessScopeCapability::Recovery,
            ]
            .into(),
            #[cfg(not(target_os = "linux"))]
            _ => unreachable!("no process scope provider is implemented on this OS"),
        }
    }

    /// Qualify this opened generation using one disposable kernel-only probe.
    /// The caller controls the deadline; reservation, probe and retirement
    /// share it. Scope-wide limits are installed on the empty probe scope
    /// first, and a refusal there withholds only the limits fact, naming the
    /// control that failed. Placement, kill and an observed empty scope are
    /// always probed; the kernel barrier only when `wanted` names quiescence,
    /// and its refusal withholds quiescence alone. A failed placement, kill or
    /// retirement qualifies nothing.
    pub fn qualify(
        &self,
        timeout: Duration,
        wanted: &BTreeSet<ProcessScopeCapability>,
    ) -> Result<ProcessScopeQualification, String> {
        let started = std::time::Instant::now();
        let allocation = format!(
            "inspection-{}",
            crate::sha256_hex(&crate::crypto::generate_random_bytes::<32>())
        );
        let mut probe = self.reserve(&allocation, timeout)?;
        let recovery = probe.recovery().clone();
        let resource_limits = probe.install_probe_limits();
        let barrier_wanted = wanted.contains(&ProcessScopeCapability::Quiescence);
        let qualification =
            probe.probe_lifecycle(timeout.saturating_sub(started.elapsed()), barrier_wanted);
        let retirement = self.retire(&recovery, timeout.saturating_sub(started.elapsed()));
        match (qualification, retirement) {
            (Ok(barrier), Ok(())) => Ok(ProcessScopeQualification {
                capabilities: self
                    .implemented_capabilities()
                    .intersection(&ProcessScopeCapability::qualified_by_probe(&barrier))
                    .copied()
                    .collect(),
                resource_limits,
            }),
            (qualification, retirement) => Err(format!(
                "process scope qualification failed: {qualification:?}; retirement: {retirement:?}; retained recovery: {recovery:?}"
            )),
        }
    }

    /// Internal disposable qualification shortcut. Durable execution owners
    /// must use plan_allocation -> journal -> allocate -> bind -> held spawn;
    /// do not expose a create-before-journal shortcut to application code.
    fn reserve(&self, allocation: &str, timeout: Duration) -> Result<ProcessScope, String> {
        let planned = self.plan_allocation(allocation, timeout)?;
        self.allocate(&planned)
    }

    /// Preparation after provider admission without creating a resource.
    /// The caller's worker identity must uniquely own this allocation name.
    pub fn plan_allocation(
        &self,
        allocation: &str,
        timeout: Duration,
    ) -> Result<ProcessScopeAllocation, String> {
        validate_control_timeout(timeout)?;
        validate_allocation_name(allocation)?;
        match &self.backend {
            #[cfg(target_os = "linux")]
            ProviderBackend::LinuxCgroupV2(parent) => {
                let (boot_id, cgroup_enclosure) = capture_host_generation()?;
                Ok(ProcessScopeAllocation {
                    version: SCOPE_ALLOCATION_VERSION,
                    configuration: self.configuration.clone(),
                    control_timeout: timeout,
                    backend: BackendAllocation::LinuxCgroupV2 {
                        boot_id,
                        cgroup_enclosure,
                        parent: parent.identity()?,
                        name: allocation.to_owned(),
                    },
                })
            }
            #[cfg(not(target_os = "linux"))]
            _ => Err("process scopes are unavailable on this OS".to_owned()),
        }
    }

    /// Call only after committing the allocation to the existing one-shot
    /// launch journal. Never replay creation from a recovered planned record;
    /// recovery may discard an unused slot but cannot create another writer.
    pub fn allocate(&self, allocation: &ProcessScopeAllocation) -> Result<ProcessScope, String> {
        self.allocate_classified(allocation)
            .map_err(|error| error.to_string())
    }

    /// `allocate`, with the one refusal a caller may wait out told apart: the
    /// delegation holds as many scopes as its descendant budget allows.
    pub fn allocate_classified(
        &self,
        allocation: &ProcessScopeAllocation,
    ) -> Result<ProcessScope, ProcessScopeAllocateError> {
        allocation.validate()?;
        if allocation.configuration != self.configuration || allocation.host_lifetime_ended()? {
            return Err("process scope allocation provider or host lifetime changed"
                .to_owned()
                .into());
        }
        match &self.backend {
            #[cfg(target_os = "linux")]
            ProviderBackend::LinuxCgroupV2(parent) => {
                let BackendAllocation::LinuxCgroupV2 {
                    boot_id,
                    cgroup_enclosure,
                    parent: expected_parent,
                    name,
                } = &allocation.backend;
                if parent.identity()? != *expected_parent {
                    return Err("process scope allocation provider incarnation changed"
                        .to_owned()
                        .into());
                }
                let scope = parent
                    .create_classified(name, allocation.control_timeout)
                    .map_err(|error| match error {
                        super::cgroup::CreateError::NoCapacity(message) => {
                            ProcessScopeAllocateError::NoCapacity(message)
                        }
                        super::cgroup::CreateError::Other(message) => {
                            ProcessScopeAllocateError::Refused(message)
                        }
                    })?;
                let identity = scope.identity();
                Ok(ProcessScope {
                    recovery: ProcessScopeRecovery {
                        version: SCOPE_RECOVERY_VERSION,
                        configuration: self.configuration.clone(),
                        control_timeout: allocation.control_timeout,
                        backend: BackendRecovery::LinuxCgroupV2 {
                            boot_id: boot_id.clone(),
                            cgroup_enclosure: *cgroup_enclosure,
                            parent: identity.parent,
                            directory: identity.directory,
                            name: identity.name.clone(),
                        },
                    },
                    backend: ScopeBackend::LinuxCgroupV2(scope),
                    launch_available: true,
                })
            }
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = allocation;
                Err("process scopes are unavailable on this OS".to_owned())
            }
        }
    }

    /// The caller must already hold its existing placement/recovery fence.
    /// Evidence is local to the selected provider and boot; remote handoff
    /// reserves a fresh scope rather than transferring this authority.
    pub fn recover(
        &self,
        recovery: &ProcessScopeRecovery,
        timeout: Duration,
    ) -> Result<ProcessScope, String> {
        match self.recover_or_retired(recovery, timeout)? {
            RecoveredScope::Present(scope) => Ok(scope),
            RecoveredScope::RetiredAbsent => {
                Err("retained execution cgroup is absent; cleanup is unproved".to_owned())
            }
        }
    }

    /// `recover`, with the one typed absence reported instead of refused: the
    /// recorded parent is intact and the leaf is gone (see
    /// `DelegatedCgroup::reopen_or_retired`).
    fn recover_or_retired(
        &self,
        recovery: &ProcessScopeRecovery,
        timeout: Duration,
    ) -> Result<RecoveredScope, String> {
        self.validate_recovery(recovery)?;
        let timeout = timeout.min(recovery.control_timeout);
        match (&self.backend, &recovery.backend) {
            #[cfg(target_os = "linux")]
            (
                ProviderBackend::LinuxCgroupV2(parent),
                BackendRecovery::LinuxCgroupV2 {
                    boot_id,
                    cgroup_enclosure,
                    parent: owner,
                    directory,
                    name,
                },
            ) => {
                // validate_recovery above already proved this provider holds
                // the exact recorded parent, so only a different boot ends it.
                if host_generation_change(boot_id, *cgroup_enclosure)?
                    == HostGenerationChange::BootEnded
                {
                    return Err("process scope recovery belongs to another boot".to_owned());
                }
                let scope = match parent.reopen_or_retired(
                    &super::cgroup::CgroupIdentity {
                        parent: *owner,
                        directory: *directory,
                        name: name.clone(),
                    },
                    timeout,
                )? {
                    super::cgroup::ReopenOutcome::Present(scope) => scope,
                    super::cgroup::ReopenOutcome::RetiredAbsent => {
                        return Ok(RecoveredScope::RetiredAbsent);
                    }
                };
                Ok(RecoveredScope::Present(ProcessScope {
                    recovery: recovery.clone(),
                    backend: ScopeBackend::LinuxCgroupV2(scope),
                    launch_available: false,
                }))
            }
            #[cfg(target_os = "linux")]
            _ => Err("retained scope names another provider backend".to_owned()),
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = timeout;
                Err("process scope recovery is unavailable on this OS".to_owned())
            }
        }
    }

    /// Call only after durable attachment/workspace settlement excludes any
    /// later launch into this resource. Resource removal is not settlement.
    pub fn retire(&self, recovery: &ProcessScopeRecovery, timeout: Duration) -> Result<(), String> {
        let timeout = timeout.min(recovery.control_timeout);
        let started = std::time::Instant::now();
        let scope = self.recover(recovery, timeout)?;
        match (&self.backend, &scope.backend) {
            #[cfg(target_os = "linux")]
            (ProviderBackend::LinuxCgroupV2(parent), ScopeBackend::LinuxCgroupV2(scope)) => {
                parent.retire_empty(scope.identity(), timeout.saturating_sub(started.elapsed()))
            }
            #[cfg(target_os = "linux")]
            _ => Err("retained scope names another provider backend".to_owned()),
            #[cfg(not(target_os = "linux"))]
            _ => Err("process scope retirement is unavailable on this OS".to_owned()),
        }
    }

    fn validate_recovery(&self, recovery: &ProcessScopeRecovery) -> Result<(), String> {
        recovery.validate()?;
        if recovery.configuration.digest()? != self.configuration_digest {
            return Err(
                "process scope recovery contract or configured provider changed".to_owned(),
            );
        }
        #[cfg(target_os = "linux")]
        {
            let ProviderBackend::LinuxCgroupV2(parent) = &self.backend;
            let BackendRecovery::LinuxCgroupV2 {
                parent: expected, ..
            } = &recovery.backend
            else {
                return Err("retained scope names another provider backend".to_owned());
            };
            if parent.identity()? != *expected {
                return Err("retained scope names another provider incarnation".to_owned());
            }
        }
        Ok(())
    }

    /// Bind compilation to the captured provider, not merely the stable
    /// configuration path. A replacement at that path is a different authority.
    pub fn validate_scope(&self, scope: &ProcessScope) -> Result<(), String> {
        self.validate_recovery(scope.recovery())?;
        if scope.recovery().host_lifetime_ended()? {
            return Err("retained scope belongs to an ended host lifetime".to_owned());
        }
        Ok(())
    }
}

impl ProcessScopeAllocation {
    /// The leaf name reserved for this allocation.
    pub fn leaf_name(&self) -> Option<&str> {
        match &self.backend {
            BackendAllocation::LinuxCgroupV2 { name, .. } => Some(name),
        }
    }

    pub fn host_lifetime(&self) -> Result<ProcessHostLifetime, String> {
        self.validate()?;
        match &self.backend {
            BackendAllocation::LinuxCgroupV2 {
                boot_id,
                cgroup_enclosure,
                parent: _,
                name: _,
            } => Ok(ProcessHostLifetime {
                version: HOST_LIFETIME_VERSION,
                backend: HostLifetimeBackend::LinuxBoot {
                    boot_id: boot_id.clone(),
                    cgroup_enclosure: *cgroup_enclosure,
                },
            }),
        }
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.version != SCOPE_ALLOCATION_VERSION {
            return Err("process scope allocation contract is not current".to_owned());
        }
        self.configuration.validate()?;
        validate_control_timeout(self.control_timeout)?;
        match &self.backend {
            BackendAllocation::LinuxCgroupV2 { boot_id, name, .. } => {
                if !valid_boot_id(boot_id) {
                    return Err("process scope allocation has no exact host lifetime".to_owned());
                }
                validate_allocation_name(name)
            }
        }
    }

    /// The existing journal must prove the allocation NEVER became bound for
    /// launch and fence its prior creator. This is namespace-slot cleanup, not
    /// live process recovery: absence is fine; a populated slot is refused,
    /// never killed. Once bound, use exact ProcessScopeRecovery instead.
    pub fn discard_unlaunched(&self) -> Result<(), String> {
        if self.host_lifetime_ended()? {
            return Ok(());
        }
        let provider = ProcessScopeProvider::open(&self.configuration)?;
        match (&provider.backend, &self.backend) {
            #[cfg(target_os = "linux")]
            (
                ProviderBackend::LinuxCgroupV2(parent),
                BackendAllocation::LinuxCgroupV2 {
                    name,
                    parent: expected_parent,
                    ..
                },
            ) => {
                if parent.identity()? != *expected_parent {
                    return Err("unbound allocation parent incarnation changed".to_owned());
                }
                parent.discard_unlaunched_slot(name)
            }
            #[cfg(not(target_os = "linux"))]
            _ => Err("process scope allocation cleanup is unavailable on this OS".to_owned()),
        }
    }

    fn host_lifetime_ended(&self) -> Result<bool, String> {
        self.validate()?;
        match &self.backend {
            #[cfg(target_os = "linux")]
            BackendAllocation::LinuxCgroupV2 {
                boot_id,
                cgroup_enclosure,
                parent,
                name: _,
            } => scope_generation_ended(boot_id, *cgroup_enclosure, &self.configuration, parent),
            #[cfg(not(target_os = "linux"))]
            _ => Err("process scope lifetime observation is unavailable on this OS".to_owned()),
        }
    }
}

impl ProcessScopeRecovery {
    /// The leaf name this recovery evidence names, when the backend is a
    /// cgroup leaf; None for a PID-namespace init.
    pub fn leaf_name(&self) -> Option<&str> {
        match &self.backend {
            BackendRecovery::LinuxCgroupV2 { name, .. } => Some(name),
            BackendRecovery::PidNamespaceInit { .. } => None,
        }
    }

    /// Exact binding of a completed allocation. The concrete resource identity
    /// is new evidence, but provider, lifetime, slot and budget cannot change.
    pub fn matches_allocation(&self, allocation: &ProcessScopeAllocation) -> bool {
        if self.validate().is_err()
            || allocation.validate().is_err()
            || self.configuration != allocation.configuration
            || self.control_timeout != allocation.control_timeout
        {
            return false;
        }
        match (&self.backend, &allocation.backend) {
            (
                BackendRecovery::LinuxCgroupV2 {
                    boot_id,
                    cgroup_enclosure,
                    parent,
                    name,
                    directory: _,
                },
                BackendAllocation::LinuxCgroupV2 {
                    boot_id: expected_boot,
                    cgroup_enclosure: expected_enclosure,
                    parent: expected_parent,
                    name: expected_name,
                },
            ) => {
                boot_id == expected_boot
                    && cgroup_enclosure == expected_enclosure
                    && parent == expected_parent
                    && name == expected_name
            }
            // A PID-namespace containment is never allocated ahead of launch.
            _ => false,
        }
    }
    /// Original admitted per-operation ceiling; not the worker lifetime or a
    /// cooperative cancellation grace. Callers may impose shorter deadlines.
    pub fn control_timeout(&self) -> Duration {
        self.control_timeout
    }

    /// Complete an existing durable retirement intent after every launch and
    /// workspace owner has settled. Never use this to prove process death.
    /// Replaying a committed removal may observe absence; replacement and a
    /// populated resource remain errors. No active control operation gains
    /// this interpretation of a missing scope.
    pub fn retire_after_settlement(&self) -> Result<(), String> {
        if self.host_lifetime_ended()? {
            return Ok(());
        }
        if matches!(self.backend, BackendRecovery::PidNamespaceInit { .. }) {
            // No resource was created, so nothing remains to retire.
            return Ok(());
        }
        let provider = ProcessScopeProvider::open(&self.configuration)?;
        provider.validate_recovery(self)?;
        match (&provider.backend, &self.backend) {
            #[cfg(target_os = "linux")]
            (
                ProviderBackend::LinuxCgroupV2(parent),
                BackendRecovery::LinuxCgroupV2 {
                    parent: owner,
                    directory,
                    name,
                    ..
                },
            ) => parent.retire_settled(&super::cgroup::CgroupIdentity {
                parent: *owner,
                directory: *directory,
                name: name.clone(),
            }),
            #[cfg(target_os = "linux")]
            _ => Err("retained scope names another provider backend".to_owned()),
            #[cfg(not(target_os = "linux"))]
            _ => Err("process scope retirement is unavailable on this OS".to_owned()),
        }
    }

    /// Check consistency with the process attachment before granting control.
    /// This is not live membership evidence; held launch owns that proof.
    pub fn validate_for_process(
        &self,
        process: &super::ExactProcessIdentity,
    ) -> Result<(), String> {
        self.validate()?;
        process.validate()?;
        match &self.backend {
            BackendRecovery::LinuxCgroupV2 { boot_id, .. } if *boot_id == process.boot_id => Ok(()),
            BackendRecovery::PidNamespaceInit {
                boot_id,
                init_pid,
                init_start_time_ticks,
                ..
            } if *boot_id == process.boot_id
                && *init_pid == process.target_pid
                && *init_start_time_ticks == process.target_start_time_ticks =>
            {
                Ok(())
            }
            _ => Err("process attachment and scope name different host lifetimes".to_owned()),
        }
    }

    /// Whether the process named by the caller's retained `pidfd` is a member
    /// of this containment: inside the recorded PID namespace, or inside the
    /// recorded cgroup scope, wherever its process group or session now is.
    ///
    /// Membership is read by numeric PID, and holding a pidfd does not by
    /// itself stop a PID being recycled. The descriptor is therefore used as
    /// testimony on both sides of the read: it must still signal (the task is
    /// alive) and its fdinfo `Pid` must equal the identity's PID before and
    /// after. A recycled PID can no longer be attributed to this pidfd. A
    /// different boot, an exited containment or any control failure is "not a
    /// member".
    #[cfg(target_os = "linux")]
    pub fn contains_pinned_process(
        &self,
        process: &super::ExactProcessIdentity,
        pidfd: std::os::fd::BorrowedFd<'_>,
        timeout: Duration,
    ) -> Result<bool, String> {
        use std::os::fd::AsRawFd as _;
        let raw = pidfd.as_raw_fd();
        let still_that_process = || -> Result<bool, String> {
            match super::linux::pidfd_signal(raw, 0, 0) {
                Ok(()) => {}
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => return Ok(false),
                Err(error) => return Err(format!("probe peer pidfd: {error}")),
            }
            Ok(super::linux::pidfd_pid(raw)? == i64::from(process.target_pid))
        };
        if !still_that_process()? {
            return Ok(false);
        }
        let member = self.contains_process(process, timeout)?;
        // Re-probe after the numeric read: only now is the observation
        // attributable to the descriptor's incarnation.
        Ok(member && still_that_process()?)
    }

    fn contains_process(
        &self,
        process: &super::ExactProcessIdentity,
        timeout: Duration,
    ) -> Result<bool, String> {
        self.validate()?;
        process.validate()?;
        let recorded_boot = match &self.backend {
            BackendRecovery::LinuxCgroupV2 { boot_id, .. }
            | BackendRecovery::PidNamespaceInit { boot_id, .. } => boot_id,
        };
        if *recorded_boot != process.boot_id {
            return Ok(false);
        }
        let timeout = timeout.min(self.control_timeout);
        self.recover(timeout)?
            .contains_member(process.target_pid, timeout)
    }

    /// Whether this record names containment by a retained PID-namespace
    /// init rather than a cgroup scope.
    pub fn is_pid_namespace_init(&self) -> bool {
        matches!(self.backend, BackendRecovery::PidNamespaceInit { .. })
    }

    /// Whether this containment can hold a stable tree for a workspace
    /// observation. A PID-namespace init contains and settles descendants
    /// but cannot freeze them.
    pub fn supports_quiescence(&self) -> bool {
        !matches!(self.backend, BackendRecovery::PidNamespaceInit { .. })
    }

    /// Why this containment cannot quiesce, or `None` when it can.
    pub fn quiescence_refusal(&self) -> Option<&'static str> {
        (!self.supports_quiescence()).then_some(PID_NAMESPACE_NO_QUIESCENCE)
    }

    pub fn quiesce(&self, timeout: Duration) -> Result<QuiescedProcessScope, String> {
        let timeout = timeout.min(self.control_timeout);
        let started = std::time::Instant::now();
        self.recover(timeout)?
            .quiesce(timeout.saturating_sub(started.elapsed()))
    }

    /// Caller must own the existing durable barrier's recovery fence.
    pub fn recover_quiesced(&self, timeout: Duration) -> Result<QuiescedProcessScope, String> {
        let timeout = timeout.min(self.control_timeout);
        let started = std::time::Instant::now();
        self.recover(timeout)?
            .recover_quiesced(timeout.saturating_sub(started.elapsed()))
    }
    /// Observe the whole retained scope, not only the original target or its
    /// group. Errors remain indeterminate; callers must not turn them into
    /// absence or an empty-scope proof.
    pub fn is_empty(&self, timeout: Duration) -> Result<bool, String> {
        if self.host_lifetime_ended()? {
            return Ok(true);
        }
        self.recover(timeout)?.is_empty()
    }
    /// Validate retained evidence without opening host resources or granting
    /// authority. The application must bind the complete record to its exact
    /// existing execution/attachment owner before invoking control operations.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != SCOPE_RECOVERY_VERSION {
            return Err("process scope recovery contract is not current".to_owned());
        }
        self.configuration.validate()?;
        validate_control_timeout(self.control_timeout)?;
        match (&self.configuration.backend, &self.backend) {
            (
                BackendConfiguration::LinuxCgroupV2 { .. },
                BackendRecovery::LinuxCgroupV2 { boot_id, name, .. },
            ) => {
                if !valid_boot_id(boot_id) {
                    return Err(
                        "process scope recovery contradicts its retained provider".to_owned()
                    );
                }
                validate_allocation_name(name)
            }
            (
                BackendConfiguration::PidNamespaceInit {},
                BackendRecovery::PidNamespaceInit {
                    boot_id,
                    init_pid,
                    init_start_time_ticks,
                    ..
                },
            ) => {
                if !valid_boot_id(boot_id) || *init_pid <= 1 || *init_start_time_ticks == 0 {
                    return Err(
                        "PID-namespace containment record has no bound init incarnation".to_owned(),
                    );
                }
                Ok(())
            }
            _ => Err("process scope recovery contradicts its retained provider".to_owned()),
        }
    }

    /// Reacquire ONLY the control authority named by an already-authorized
    /// durable attachment. Callers hold their existing launch/placement fence.
    /// This opens the original pinned generation, not current policy or a
    /// same-named replacement, and cannot be used to launch another process.
    pub fn recover(&self, timeout: Duration) -> Result<ProcessScope, String> {
        match self.recover_or_retired(timeout)? {
            RecoveredScope::Present(scope) => Ok(scope),
            RecoveredScope::RetiredAbsent => {
                Err("retained execution cgroup is absent; cleanup is unproved".to_owned())
            }
        }
    }

    /// `recover`, reporting a retired leaf as a typed outcome. Only the two
    /// settle-by-replay methods below accept it; `recover` itself refuses.
    fn recover_or_retired(&self, timeout: Duration) -> Result<RecoveredScope, String> {
        self.validate()?;
        #[cfg(target_os = "linux")]
        if let BackendRecovery::PidNamespaceInit {
            boot_id,
            init_pid,
            init_start_time_ticks,
            namespace,
        } = &self.backend
        {
            let _ = timeout;
            let init = match super::pid_namespace::recover_init(
                boot_id,
                *init_pid,
                *init_start_time_ticks,
                *namespace,
            )? {
                super::pid_namespace::RecoveredInit::Live(pinned) => Some(pinned),
                super::pid_namespace::RecoveredInit::Gone => None,
            };
            let slot = std::sync::OnceLock::new();
            let _ = slot.set(PidNamespaceBinding {
                init,
                recovery: self.clone(),
            });
            return Ok(RecoveredScope::Present(ProcessScope {
                recovery: self.clone(),
                backend: ScopeBackend::PidNamespaceInit(std::sync::Arc::new(slot)),
                launch_available: false,
            }));
        }
        ProcessScopeProvider::open(&self.configuration)?.recover_or_retired(self, timeout)
    }

    /// Prove that the retained execution scope is empty. An ended host boot is
    /// a kernel lifetime proof, not a missing-path fallback. On the same boot,
    /// a replaced resource and unavailable control remain hard errors. A leaf
    /// that is absent under its identical recorded parent was removed empty
    /// (the kernel refuses to remove a populated cgroup), so it is empty.
    pub fn wait_empty(&self, timeout: Duration) -> Result<(), String> {
        let timeout = timeout.min(self.control_timeout);
        if self.host_lifetime_ended()? {
            return Ok(());
        }
        let started = std::time::Instant::now();
        match self.recover_or_retired(timeout)? {
            RecoveredScope::Present(scope) => {
                scope.wait_empty(timeout.saturating_sub(started.elapsed()))
            }
            RecoveredScope::RetiredAbsent => Ok(()),
        }
    }

    /// Settle this retained scope without consulting newly selected node
    /// policy. Policy replacement cannot transfer cleanup to another resource.
    pub fn terminate_and_wait(&self, timeout: Duration) -> Result<(), String> {
        let timeout = timeout.min(self.control_timeout);
        if self.host_lifetime_ended()? {
            return Ok(());
        }
        let started = std::time::Instant::now();
        match self.recover_or_retired(timeout)? {
            RecoveredScope::Present(scope) => {
                scope.terminate_and_wait(timeout.saturating_sub(started.elapsed()))
            }
            // Already removed empty: nothing is left to signal.
            RecoveredScope::RetiredAbsent => Ok(()),
        }
    }

    fn host_lifetime_ended(&self) -> Result<bool, String> {
        self.validate()?;
        match &self.backend {
            #[cfg(target_os = "linux")]
            BackendRecovery::LinuxCgroupV2 {
                boot_id,
                cgroup_enclosure,
                parent,
                directory: _,
                name: _,
            } => scope_generation_ended(boot_id, *cgroup_enclosure, &self.configuration, parent),
            #[cfg(target_os = "linux")]
            BackendRecovery::PidNamespaceInit { boot_id, .. } => {
                Ok(super::linux::read_boot_id()? != *boot_id)
            }
            #[cfg(not(target_os = "linux"))]
            _ => Err("process scope lifetime observation is unavailable on this OS".to_owned()),
        }
    }
}

fn validate_control_timeout(timeout: Duration) -> Result<(), String> {
    if timeout.is_zero() || std::time::Instant::now().checked_add(timeout).is_none() {
        return Err("process scope requires a positive representable control budget".to_owned());
    }
    Ok(())
}

pub(super) fn validate_allocation_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 160
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        || matches!(name, "." | "..")
    {
        return Err("process scope allocation is not a bounded direct child".to_owned());
    }
    Ok(())
}

fn valid_boot_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

const PID_NAMESPACE_NO_QUIESCENCE: &str = "PID-namespace containment cannot quiesce: namespace membership is not an atomic writer freeze, so a caller needing a stable tree must refuse this containment";

#[cfg(target_os = "linux")]
impl PidNamespaceBinding {
    fn is_empty(&self) -> Result<bool, String> {
        match &self.init {
            None => Ok(true),
            Some(init) => init.init_exited(),
        }
    }

    fn wait_empty(&self, timeout: Duration) -> Result<(), String> {
        match &self.init {
            None => Ok(()),
            // Callers distinguish "still settling" from failure by this
            // phrase, shared with every other scope backend.
            Some(init) => init.wait_for_exit(timeout).map_err(|error| {
                if error.contains("did not exit before deadline") {
                    "PID namespace did not settle before deadline".to_owned()
                } else {
                    error
                }
            }),
        }
    }

    fn terminate_and_wait(&self, timeout: Duration) -> Result<(), String> {
        match &self.init {
            None => Ok(()),
            Some(init) => init.terminate_and_wait(timeout),
        }
    }
}

/// Pin the held target as the exact init of its private PID namespace and
/// derive the durable recovery record. Refuses a target that is not PID 1 of
/// a namespace excluding this process.
#[cfg(target_os = "linux")]
fn bind_pid_namespace_init(
    pid: u32,
    control_timeout: Duration,
) -> Result<PidNamespaceBinding, String> {
    use std::os::fd::AsFd as _;
    let pidfd = super::linux::open_pidfd(pid)?;
    let identity = super::capture_exact_process_identity_from_pidfd(pid, None, pidfd.as_fd())?;
    let init = super::PinnedPidNamespace::pin(&identity).map_err(|error| {
        format!(
            "the node qualified PID-namespace containment, but the isolation backend's held target is not the init of a private PID namespace: {error}"
        )
    })?;
    let recovery = ProcessScopeRecovery {
        version: SCOPE_RECOVERY_VERSION,
        configuration: ProcessScopeConfiguration {
            version: SCOPE_CONFIGURATION_VERSION,
            backend: BackendConfiguration::PidNamespaceInit {},
        },
        control_timeout,
        backend: BackendRecovery::PidNamespaceInit {
            boot_id: identity.boot_id,
            init_pid: pid,
            init_start_time_ticks: identity.target_start_time_ticks,
            namespace: init.identity(),
        },
    };
    recovery.validate()?;
    Ok(PidNamespaceBinding {
        init: Some(init),
        recovery,
    })
}

impl ProcessScope {
    /// Containment by the launched target's own PID-namespace init. The
    /// held launch binds the init and exposes the durable record through
    /// its attachment; there is no resource to allocate or journal before
    /// launch. Control only terminates, observes and recovers; it cannot
    /// quiesce.
    #[cfg(target_os = "linux")]
    pub fn pid_namespace_init() -> Self {
        Self {
            // Unbound placeholder: fails validation, so it can never be
            // persisted or recovered. The bound record is `bound_recovery`.
            recovery: ProcessScopeRecovery {
                version: SCOPE_RECOVERY_VERSION,
                configuration: ProcessScopeConfiguration {
                    version: SCOPE_CONFIGURATION_VERSION,
                    backend: BackendConfiguration::PidNamespaceInit {},
                },
                control_timeout: super::pid_namespace::PID_NAMESPACE_CONTROL_TIMEOUT,
                backend: BackendRecovery::PidNamespaceInit {
                    boot_id: String::new(),
                    init_pid: 0,
                    init_start_time_ticks: 0,
                    namespace: super::PidNamespaceIdentity {
                        device: 0,
                        inode: 0,
                    },
                },
            },
            backend: ScopeBackend::PidNamespaceInit(
                std::sync::Arc::new(std::sync::OnceLock::new()),
            ),
            launch_available: true,
        }
    }

    /// Whether terminating this scope also ends the launcher (wrapper) that
    /// spawned the contained tree. A cgroup scope holds the launcher; a
    /// PID-namespace init holds only the target's descendants, so the
    /// launcher's own process group is still cleaned by its owner.
    pub(crate) fn contains_launcher(&self) -> bool {
        !self.is_pid_namespace_init()
    }

    /// Whether this containment is the PID-namespace init mechanism rather
    /// than a cgroup scope.
    pub fn is_pid_namespace_init(&self) -> bool {
        matches!(
            self.recovery.backend,
            BackendRecovery::PidNamespaceInit { .. }
        )
    }

    /// The durable record, once the held launch has bound it. Cgroup scopes
    /// are always bound at allocation.
    pub fn bound_recovery(&self) -> Option<&ProcessScopeRecovery> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(slot) => slot.get().map(|binding| &binding.recovery),
            _ => Some(&self.recovery),
        }
    }

    /// Numeric membership of one pid in this scope; see
    /// [`ProcessScopeRecovery::contains_process`] for the pinning contract.
    fn contains_member(&self, pid: u32, timeout: Duration) -> Result<bool, String> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => Ok(scope.require_member(pid, timeout).is_ok()),
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(slot) => {
                match slot.get().and_then(|b| b.init.as_ref()) {
                    Some(init) => init.contains_pid(pid),
                    None => Ok(false),
                }
            }
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = (pid, timeout);
                Err("process scope membership is unavailable on this OS".to_owned())
            }
        }
    }

    /// The qualification probe's own limits, installed on its still-unused
    /// reservation before the lifecycle probe. The reservation stays usable
    /// for that probe either way.
    fn install_probe_limits(&self) -> ScopeLimitsQualification {
        if !self.launch_available {
            return ScopeLimitsQualification::Refused {
                reason: "the probe scope was already used".to_owned(),
            };
        }
        let result = match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => {
                scope.install_resource_limits(PROBE_SCOPE_LIMITS, PROBE_MEMORY_POLICY)
            }
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(_) => {
                Err("PID-namespace containment carries no scope-wide resource limits".to_owned())
            }
            #[cfg(not(target_os = "linux"))]
            _ => Err("process scope resource limits are unavailable on this OS".to_owned()),
        };
        match result {
            Ok(()) => ScopeLimitsQualification::Qualified,
            Err(error) => ScopeLimitsQualification::Refused {
                reason: format!(
                    "the probe scope could not install its own memory.max, memory.swap.max of 0 \
                     and pids.max: {error}"
                ),
            },
        }
    }

    /// Install and read back scope-wide limits while this exact reservation is
    /// still empty. A failure grants no weaker launch path; the owner must
    /// retire the unlaunched reservation through its durable journal.
    pub fn into_resource_limited(
        mut self,
        limits: ProcessScopeResourceLimits,
        memory_policy: ProcessScopeMemoryPolicy,
    ) -> Result<ResourceLimitedProcessScope, (ProcessScopeRecovery, String)> {
        if let Err(error) = limits.validate() {
            self.launch_available = false;
            return Err((self.recovery.clone(), error));
        }
        if !self.launch_available {
            return Err((
                self.recovery.clone(),
                "resource limits require an unused process scope".to_owned(),
            ));
        }
        let result = match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => {
                scope.install_resource_limits(limits, memory_policy)
            }
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(_) => {
                Err("PID-namespace containment carries no scope-wide resource limits".to_owned())
            }
            #[cfg(not(target_os = "linux"))]
            _ => Err("process scope resource limits are unavailable on this OS".to_owned()),
        };
        match result {
            Ok(()) => Ok(ResourceLimitedProcessScope(self)),
            Err(error) => {
                // A partial kernel write or failed readback cannot return an
                // unrestricted launch handle. Journal-owned recovery still
                // permits exact cleanup of this unused scope.
                self.launch_available = false;
                Err((self.recovery.clone(), error))
            }
        }
    }

    /// The scope's memory events with the limit it ran under, read together
    /// while its cgroup still exists.
    pub fn memory_outcome(&self) -> Result<ScopeMemoryOutcome, String> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => Ok(ScopeMemoryOutcome {
                events: scope.memory_events()?,
                limit_bytes: scope.memory_max()?,
            }),
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(_) => {
                Err("PID-namespace containment carries no memory events".to_owned())
            }
            #[cfg(not(target_os = "linux"))]
            _ => Err("process scope memory events are unavailable on this OS".to_owned()),
        }
    }

    /// The kernel's memory events for this scope. Only a cgroup scope has
    /// them; any other backend refuses rather than reporting zeros.
    pub fn memory_events(&self) -> Result<ScopeMemoryEvents, String> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => scope.memory_events(),
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(_) => {
                Err("PID-namespace containment carries no memory events".to_owned())
            }
            #[cfg(not(target_os = "linux"))]
            _ => Err("process scope memory events are unavailable on this OS".to_owned()),
        }
    }

    pub(crate) fn occupancy_watchdog_kill_descriptor(&self) -> Result<std::fs::File, String> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => scope.clone_kill_descriptor(),
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(_) => {
                Err("hard occupancy enforcement requires a cgroup scope kill authority".to_owned())
            }
            #[cfg(not(target_os = "linux"))]
            _ => Err("process-scope lifetime enforcement is unavailable".to_owned()),
        }
    }

    pub(crate) fn require_held_member(&self, pid: u32, timeout: Duration) -> Result<(), String> {
        let timeout = timeout.min(self.recovery.control_timeout);
        match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => scope.require_member(pid, timeout),
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(slot) => {
                let binding = match slot.get() {
                    Some(binding) => binding,
                    None => {
                        let bound = bind_pid_namespace_init(pid, self.recovery.control_timeout)?;
                        // A concurrent binder would have raced on the same
                        // held target; the first binding wins and is checked
                        // below.
                        let _ = slot.set(bound);
                        slot.get().ok_or("PID-namespace containment did not bind")?
                    }
                };
                match &binding.init {
                    Some(init) if init.init_pid() == pid && !init.init_exited()? => Ok(()),
                    _ => Err(
                        "held target is not the live PID-namespace init this containment retains"
                            .to_owned(),
                    ),
                }
            }
            #[cfg(not(target_os = "linux"))]
            _ => Err("process scope membership is unavailable on this OS".to_owned()),
        }
    }

    /// Retire a reservation which has never authorized process contact. This
    /// consumes its launch right; recovered/control-only scopes cannot invoke
    /// this shortcut. Contacted scopes require the owner's durable settlement.
    pub fn retire_unlaunched(mut self, timeout: Duration) -> Result<(), String> {
        if !self.launch_available {
            return Err("process scope has already authorized contact".to_owned());
        }
        self.launch_available = false;
        if matches!(self.backend, ScopeBackend::PidNamespaceInit(_)) {
            // No resource was ever created: there is nothing to retire.
            return Ok(());
        }
        ProcessScopeProvider::open(&self.recovery.configuration)?.retire(&self.recovery, timeout)
    }

    pub fn is_empty(&self) -> Result<bool, String> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => scope.is_empty(),
            #[cfg(target_os = "linux")]
            // Unbound means the launch never reached its pre-release hold
            // boundary: target code has not run, so nothing was contained.
            ScopeBackend::PidNamespaceInit(slot) => {
                slot.get().map_or(Ok(true), PidNamespaceBinding::is_empty)
            }
            #[cfg(not(target_os = "linux"))]
            _ => Err("process scope observation is unavailable on this OS".to_owned()),
        }
    }
    /// Exercise placement and kill in a disposable reservation, and the
    /// kernel barrier too when `barrier` asks for it, without executing a
    /// workload or depending on a host executable. This consumes the
    /// reservation's launch right even on failure. The caller retains its
    /// recovery coordinate and must settle/retire the reservation. A probe
    /// does not authorize a later workload or prove its confinement.
    pub fn probe_lifecycle(
        &mut self,
        timeout: Duration,
        barrier: bool,
    ) -> Result<ProbeBarrier, String> {
        let timeout = timeout.min(self.recovery.control_timeout);
        if !self.launch_available {
            return Err("process scope probe requires an unused reservation".to_owned());
        }
        self.launch_available = false;
        match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => scope.probe_lifecycle(timeout, barrier),
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(_) => {
                let _ = (timeout, barrier);
                Err(
                    "PID-namespace containment is qualified by its host probe, not a scope probe"
                        .to_owned(),
                )
            }
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = (timeout, barrier);
                Err("process scope probing is unavailable on this OS".to_owned())
            }
        }
    }

    /// Share control with the held-launch owner, never the one-shot right to
    /// launch. This stays private to Lillux so failure cleanup retains the same
    /// exact resource even when the spawn worker consumes its launch handle.
    pub(crate) fn control_authority(&self) -> Self {
        Self {
            recovery: self.recovery.clone(),
            launch_available: false,
            backend: match &self.backend {
                #[cfg(target_os = "linux")]
                ScopeBackend::LinuxCgroupV2(scope) => {
                    ScopeBackend::LinuxCgroupV2(std::sync::Arc::clone(scope))
                }
                #[cfg(target_os = "linux")]
                ScopeBackend::PidNamespaceInit(slot) => {
                    ScopeBackend::PidNamespaceInit(std::sync::Arc::clone(slot))
                }
                #[cfg(not(target_os = "linux"))]
                _ => unreachable!("no process scope is implemented on this OS"),
            },
        }
    }

    /// Enter this exact scope through the existing held-launch lifecycle. No
    /// target code may run before the caller records scope recovery evidence
    /// together with its ordinary process attachment and releases that owner.
    pub fn spawn_awaiting_attachment(
        self,
        request: crate::SubprocessRequest,
    ) -> Result<crate::ProcessAwaitingAttachment, ProcessScopeLaunchError> {
        let recovery = self.recovery.clone();
        if !self.launch_available {
            return Err(ProcessScopeLaunchError {
                recovery,
                result: crate::exec::spawn_failure(
                    std::time::Instant::now(),
                    "recovered process scope grants control, not a new launch",
                ),
            });
        }
        #[cfg(target_os = "linux")]
        {
            crate::exec::lib_spawn_awaiting_attachment_in_scope(request, Some(self))
                .map_err(|result| ProcessScopeLaunchError { recovery, result })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (self, request);
            Err(ProcessScopeLaunchError {
                recovery,
                result: crate::exec::spawn_failure(
                    std::time::Instant::now(),
                    "held process scope launch is unavailable on this OS",
                ),
            })
        }
    }
    /// The allocation-time record of a cgroup scope. A PID-namespace
    /// containment returns an unbound placeholder before its launch; use
    /// [`Self::bound_recovery`] for durable evidence.
    pub fn recovery(&self) -> &ProcessScopeRecovery {
        self.bound_recovery().unwrap_or(&self.recovery)
    }

    // Wiring stays inside Lillux's existing subprocess lifecycle. Do not make
    // Ryeos configure raw Command hooks or inspect the backend variant.
    pub(crate) fn configure_command(
        &self,
        command: &mut std::process::Command,
    ) -> Result<(), String> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => scope.configure_command(command),
            // The namespace is created by the sandbox boundary itself; there
            // is nothing to attach the launcher to.
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(_) => Ok(()),
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = command;
                Err("process scopes are unavailable on this OS".to_owned())
            }
        }
    }

    pub fn quiesce(&self, timeout: Duration) -> Result<QuiescedProcessScope, String> {
        let timeout = timeout.min(self.recovery.control_timeout);
        match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => Ok(QuiescedProcessScope {
                control_timeout: self.recovery.control_timeout,
                backend: QuiescedBackend::LinuxCgroupV2(scope.freeze(timeout)?),
            }),
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(_) => {
                let _ = timeout;
                Err(PID_NAMESPACE_NO_QUIESCENCE.to_owned())
            }
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = timeout;
                Err("process scope quiescence is unavailable on this OS".to_owned())
            }
        }
    }

    pub fn terminate_and_wait(&self, timeout: Duration) -> Result<(), String> {
        let timeout = timeout.min(self.recovery.control_timeout);
        match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => scope.terminate_and_wait(timeout),
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(slot) => slot
                .get()
                .map_or(Ok(()), |binding| binding.terminate_and_wait(timeout)),
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = timeout;
                Err("process scope termination is unavailable on this OS".to_owned())
            }
        }
    }

    /// Recover the barrier named by an existing durable operation, only after
    /// the caller has excluded its previous controller with that operation's
    /// recovery fence. Scope identity alone does not grant this permission.
    /// Missing/incomplete kernel evidence refuses without resuming the scope
    /// or silently creating a new barrier.
    pub fn recover_quiesced(&self, timeout: Duration) -> Result<QuiescedProcessScope, String> {
        let timeout = timeout.min(self.recovery.control_timeout);
        match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => Ok(QuiescedProcessScope {
                control_timeout: self.recovery.control_timeout,
                backend: QuiescedBackend::LinuxCgroupV2(scope.recover_freeze(timeout)?),
            }),
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(_) => {
                let _ = timeout;
                Err(PID_NAMESPACE_NO_QUIESCENCE.to_owned())
            }
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = timeout;
                Err("process scope barrier recovery is unavailable on this OS".to_owned())
            }
        }
    }

    pub fn wait_empty(&self, timeout: Duration) -> Result<(), String> {
        let timeout = timeout.min(self.recovery.control_timeout);
        match &self.backend {
            #[cfg(target_os = "linux")]
            ScopeBackend::LinuxCgroupV2(scope) => scope.wait_empty(timeout),
            #[cfg(target_os = "linux")]
            ScopeBackend::PidNamespaceInit(slot) => slot
                .get()
                .map_or(Ok(()), |binding| binding.wait_empty(timeout)),
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = timeout;
                Err("process scope observation is unavailable on this OS".to_owned())
            }
        }
    }
}

impl ResourceLimitedProcessScope {
    pub fn recovery(&self) -> &ProcessScopeRecovery {
        self.0.recovery()
    }

    /// Hand the already-limited exact scope to an isolation adapter. This
    /// does not create a fresh launch right or remove kernel limits; callers
    /// must still use the held attachment/release protocol.
    pub fn into_process_scope(self) -> ProcessScope {
        self.0
    }

    pub fn spawn_awaiting_attachment(
        self,
        request: crate::SubprocessRequest,
    ) -> Result<crate::ProcessAwaitingAttachment, ProcessScopeLaunchError> {
        self.0.spawn_awaiting_attachment(request)
    }

    pub fn retire_unlaunched(self, timeout: Duration) -> Result<(), String> {
        self.0.retire_unlaunched(timeout)
    }
}

impl QuiescedProcessScope {
    /// Release a journaled workspace barrier, terminating the same scope if
    /// resume cannot be proved. An error always leaves durable settlement to
    /// the caller; it is never permission to discard the recovery coordinate.
    pub fn resume_or_terminate(self, timeout: Duration) -> Result<(), String> {
        let timeout = timeout.min(self.control_timeout);
        match self.backend {
            #[cfg(target_os = "linux")]
            QuiescedBackend::LinuxCgroupV2(guard) => guard.resume_or_terminate(timeout),
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = timeout;
                Err("process scope resume is unavailable on this OS".to_owned())
            }
        }
    }

    pub fn resume(self, timeout: Duration) -> Result<(), String> {
        let timeout = timeout.min(self.control_timeout);
        match self.backend {
            #[cfg(target_os = "linux")]
            QuiescedBackend::LinuxCgroupV2(guard) => guard.resume(timeout),
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = timeout;
                Err("process scope resume is unavailable on this OS".to_owned())
            }
        }
    }

    pub fn terminate(self, timeout: Duration) -> Result<(), String> {
        let timeout = timeout.min(self.control_timeout);
        match self.backend {
            #[cfg(target_os = "linux")]
            QuiescedBackend::LinuxCgroupV2(guard) => guard.terminate(timeout),
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = timeout;
                Err("process scope termination is unavailable on this OS".to_owned())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_probe_qualifies_quiescence_only_when_its_barrier_held() {
        let always: BTreeSet<ProcessScopeCapability> = [
            ProcessScopeCapability::Termination,
            ProcessScopeCapability::Recovery,
        ]
        .into();
        assert_eq!(
            ProcessScopeCapability::qualified_by_probe(&ProbeBarrier::NotRequested),
            always
        );
        assert_eq!(
            ProcessScopeCapability::qualified_by_probe(&ProbeBarrier::Refused(
                "freezer refused".to_owned()
            )),
            always
        );
        assert_eq!(
            ProcessScopeCapability::qualified_by_probe(&ProbeBarrier::Held),
            ProcessScopeCapability::ALL.into()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recorded_enclosure_is_compared_only_with_a_visible_one() {
        assert_eq!(
            compare_enclosure(4, Some(4)).unwrap(),
            HostGenerationChange::Same
        );
        assert_eq!(
            compare_enclosure(4, Some(5)).unwrap(),
            HostGenerationChange::EnclosureChanged
        );
        assert!(
            compare_enclosure(4, None)
                .unwrap_err()
                .contains("cannot be decided")
        );
        // A boot-only recording on this boot is never taken as ended.
        let boot = current_boot_id().unwrap();
        assert_eq!(
            host_generation_change(&boot, None).unwrap(),
            HostGenerationChange::Same
        );
    }

    #[test]
    fn scope_resource_limits_reject_unbounded_dimensions() {
        let valid = ProcessScopeResourceLimits {
            maximum_memory_bytes: 1,
            maximum_processes: 1,
        };
        assert!(valid.validate().is_ok());
        assert!(
            ProcessScopeResourceLimits {
                maximum_memory_bytes: 0,
                ..valid
            }
            .validate()
            .is_err()
        );
        assert!(
            ProcessScopeResourceLimits {
                maximum_processes: 0,
                ..valid
            }
            .validate()
            .is_err()
        );
    }

    fn configuration() -> serde_json::Value {
        serde_json::json!({"version": SCOPE_CONFIGURATION_VERSION, "backend": {
            "implementation": "linux_cgroup_v2", "parent": "/explicit/delegation"
        }})
    }

    #[test]
    fn scope_configuration_is_closed_and_validated_without_host_contact() {
        let original = configuration();
        let parsed: ProcessScopeConfiguration = serde_json::from_value(original.clone()).unwrap();
        parsed.validate().unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), original);
        for path in ["relative", "/", "/explicit/../other"] {
            let mut value = configuration();
            value["backend"]["parent"] = path.into();
            assert!(
                serde_json::from_value::<ProcessScopeConfiguration>(value)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        let mut old = configuration();
        old["version"] = 0.into();
        assert!(
            serde_json::from_value::<ProcessScopeConfiguration>(old)
                .unwrap()
                .validate()
                .is_err()
        );
        let mut unknown = configuration();
        unknown["backend"]["implicit_delegation"] = true.into();
        assert!(serde_json::from_value::<ProcessScopeConfiguration>(unknown).is_err());
        let mut ambiguous = configuration();
        ambiguous["backend"]["identity"] =
            serde_json::json!({"filesystem": {"device": 1},"inode": 2});
        assert!(
            serde_json::from_value::<ProcessScopeConfiguration>(ambiguous).is_err(),
            "policy must not pretend that a reboot-ephemeral inode is a stable host selection"
        );
    }

    #[test]
    fn controller_bootstrap_rejects_ambient_or_privileged_requests_before_host_mutation() {
        let configuration: ProcessScopeConfiguration =
            serde_json::from_value(configuration()).unwrap();
        let cwd = crate::PinnedDirectory::open(std::path::Path::new("/"))
            .unwrap()
            .unwrap();
        let image_path = std::env::current_exe().unwrap();
        let image_parent = crate::PinnedDirectory::open(image_path.parent().unwrap())
            .unwrap()
            .unwrap();
        let image = image_parent
            .open_pinned_regular(image_path.file_name().unwrap(), false)
            .unwrap()
            .unwrap();
        assert!(
            configuration
                .exec_controller(
                    &ControllerAccount::unix(1000, 1000),
                    ProcessScopeResourceLimits {
                        maximum_memory_bytes: 268435456,
                        maximum_processes: 64
                    },
                    &image,
                    &[],
                    &cwd,
                    &[
                        ("X".to_owned(), "a".to_owned()),
                        ("X".to_owned(), "b".to_owned())
                    ]
                )
                .unwrap_err()
                .contains("unique")
        );
        #[cfg(target_os = "linux")]
        assert!(
            configuration
                .exec_controller(
                    &ControllerAccount::unix(0, 0),
                    ProcessScopeResourceLimits {
                        maximum_memory_bytes: 268435456,
                        maximum_processes: 64
                    },
                    &image,
                    &[],
                    &cwd,
                    &[]
                )
                .unwrap_err()
                .contains("non-root account")
        );
    }

    #[cfg(unix)]
    #[test]
    fn controller_account_observation_does_not_accept_privilege_or_another_account() {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let selected = ControllerAccount::unix(uid, gid);
        if uid == 0 || gid == 0 {
            assert!(selected.require_current_process().is_err());
        }
        assert!(
            ControllerAccount::unix(0, 0)
                .require_current_process()
                .is_err()
        );
        let other_uid = if uid == 1 { 2 } else { 1 };
        assert!(
            ControllerAccount::unix(other_uid, gid.max(1))
                .require_current_process()
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires administrator credential transition in a disposable child process"]
    fn controller_transition_clears_all_credentials_and_sets_no_new_privileges() {
        const CHILD: &str = "LILLUX_TEST_CONTROLLER_CREDENTIAL_TRANSITION";
        let selected = ControllerAccount::unix(65_534, 65_534);
        if std::env::var_os(CHILD).is_some() {
            selected.require_current_process().unwrap();
            return;
        }
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--ignored",
                "--exact",
                "process_control::scope::tests::controller_transition_clears_all_credentials_and_sets_no_new_privileges",
                "--nocapture",
            ])
            .env_clear()
            .env(CHILD, "1");
        selected.configure_command(&mut command).unwrap();
        assert!(command.status().unwrap().success());
    }

    #[test]
    fn delegated_native_control_directory_is_traversable_but_not_mutable_or_listable() {
        assert_eq!(DELEGATED_CONTROL_DIRECTORY_MODE & 0o700, 0o700);
        assert_eq!(DELEGATED_CONTROL_DIRECTORY_MODE & 0o070, 0o010);
        assert_eq!(DELEGATED_CONTROL_DIRECTORY_MODE & 0o007, 0);
    }

    #[test]
    fn delegated_host_state_directory_is_readable_but_not_mutable() {
        assert_eq!(DELEGATED_READONLY_DIRECTORY_MODE & 0o700, 0o700);
        assert_eq!(DELEGATED_READONLY_DIRECTORY_MODE & 0o070, 0o050);
        assert_eq!(DELEGATED_READONLY_DIRECTORY_MODE & 0o007, 0);
    }

    #[test]
    fn scope_recovery_round_trips_without_exposing_control_or_reinterpreting_fields() {
        let value = serde_json::json!({"version": SCOPE_RECOVERY_VERSION, "configuration": configuration(),
            "control_timeout": {"secs": 1, "nanos": 0}, "backend": {
            "implementation": "linux_cgroup_v2", "boot_id": "00000000-0000-4000-8000-000000000000",
            "cgroup_enclosure": 7, "parent": {"filesystem": {"device": 1}, "inode": 2},
            "directory": {"filesystem": {"device": 1}, "inode": 3}, "name": "existing-allocation"
        }});
        let recovery: ProcessScopeRecovery = serde_json::from_value(value.clone()).unwrap();
        recovery.validate().unwrap();
        assert_eq!(serde_json::to_value(&recovery).unwrap(), value);
        let mut planned = value.clone();
        planned["version"] = SCOPE_ALLOCATION_VERSION.into();
        planned["backend"]
            .as_object_mut()
            .unwrap()
            .remove("directory");
        let allocation: ProcessScopeAllocation = serde_json::from_value(planned.clone()).unwrap();
        allocation.validate().unwrap();
        assert!(recovery.matches_allocation(&allocation));
        for (field, replacement) in [
            ("name", serde_json::json!("different-slot")),
            (
                "boot_id",
                serde_json::json!("00000000-0000-4000-8000-000000000001"),
            ),
            ("cgroup_enclosure", serde_json::json!(8)),
        ] {
            let mut changed = planned.clone();
            changed["backend"][field] = replacement;
            assert!(!recovery.matches_allocation(&serde_json::from_value(changed).unwrap()));
        }
        let mut changed = planned.clone();
        changed["control_timeout"]["secs"] = 2.into();
        assert!(!recovery.matches_allocation(&serde_json::from_value(changed).unwrap()));
        planned.as_object_mut().unwrap().remove("control_timeout");
        assert!(serde_json::from_value::<ProcessScopeAllocation>(planned).is_err());
        for (field, replacement) in [
            ("name", "../other"),
            ("boot_id", "not-a-boot"),
            ("boot_id", "00000000-0000-4000-8000-00000000000G"),
        ] {
            let mut invalid = value.clone();
            invalid["backend"][field] = replacement.into();
            assert!(
                serde_json::from_value::<ProcessScopeRecovery>(invalid)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        let mut changed_parent = value.clone();
        changed_parent["backend"]["parent"]["inode"] = 100.into();
        let changed_parent: ProcessScopeRecovery = serde_json::from_value(changed_parent).unwrap();
        let mut original_plan = value.clone();
        original_plan["version"] = SCOPE_ALLOCATION_VERSION.into();
        original_plan["backend"]
            .as_object_mut()
            .unwrap()
            .remove("directory");
        assert!(
            !changed_parent.matches_allocation(&serde_json::from_value(original_plan).unwrap())
        );
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove("control_timeout");
        assert!(serde_json::from_value::<ProcessScopeRecovery>(missing).is_err());
        let mut zero = value.clone();
        zero["control_timeout"]["secs"] = 0.into();
        assert!(
            serde_json::from_value::<ProcessScopeRecovery>(zero)
                .unwrap()
                .validate()
                .is_err()
        );
        let mut predecessor = value;
        predecessor["version"] = (SCOPE_RECOVERY_VERSION - 1).into();
        assert!(
            serde_json::from_value::<ProcessScopeRecovery>(predecessor)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires explicitly delegated disposable host scope; no node or installed-state mutation"]
    fn scope_native_probe_without_a_pids_controller_refuses_limits_naming_pids_max() {
        if super::super::cgroup::tests::run_in_disposable_delegation(
            "process_control::scope::tests::scope_native_probe_without_a_pids_controller_refuses_limits_naming_pids_max",
        ) {
            return;
        }
        let root = std::env::var_os("LILLUX_TEST_CGROUP_PARENT")
            .expect("set explicit disposable delegation");
        // A parent below the delegation that hands its children memory but
        // not pids: a probe leaf under it has memory.max and memory.swap.max
        // and no pids.max file.
        let parent =
            std::path::Path::new(&root).join(format!("no-pids-{:032x}", rand::random::<u128>()));
        std::fs::create_dir(&parent).unwrap();
        std::fs::write(parent.join("cgroup.subtree_control"), "+memory").unwrap();
        let enabled = std::fs::read_to_string(parent.join("cgroup.subtree_control")).unwrap();
        assert!(
            enabled.contains("memory") && !enabled.contains("pids"),
            "{enabled}"
        );
        let configuration: ProcessScopeConfiguration = serde_json::from_value(serde_json::json!({
            "version": SCOPE_CONFIGURATION_VERSION,
            "backend": {"implementation": "linux_cgroup_v2", "parent": parent}
        }))
        .unwrap();
        let provider = ProcessScopeProvider::open(&configuration).unwrap();
        let termination_only: BTreeSet<ProcessScopeCapability> =
            [ProcessScopeCapability::Termination].into();
        let qualified = provider
            .qualify(Duration::from_secs(5), &termination_only)
            .unwrap();
        // The scope still places and kills; only its limits are refused, and
        // the refusal names the control file the probe leaf lacked.
        assert!(
            qualified
                .capabilities
                .contains(&ProcessScopeCapability::Termination)
        );
        match &qualified.resource_limits {
            ScopeLimitsQualification::Refused { reason } => {
                assert!(reason.contains("pids.max"), "{reason}");
            }
            ScopeLimitsQualification::Qualified => {
                panic!("a probe leaf without pids.max qualified its limits")
            }
        }
        drop(provider);
        std::fs::remove_dir(&parent).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires explicitly delegated disposable host scope; no node or installed-state mutation"]
    fn scope_native_retired_leaf_absent_under_its_parent_proves_the_scope_empty() {
        if super::super::cgroup::tests::run_in_disposable_delegation(
            "process_control::scope::tests::scope_native_retired_leaf_absent_under_its_parent_proves_the_scope_empty",
        ) {
            return;
        }
        let root = std::env::var_os("LILLUX_TEST_CGROUP_PARENT")
            .expect("set explicit disposable delegation");
        let root = std::path::Path::new(&root);
        let configuration: ProcessScopeConfiguration = serde_json::from_value(serde_json::json!({
            "version": SCOPE_CONFIGURATION_VERSION,
            "backend": {"implementation": "linux_cgroup_v2", "parent": root}
        }))
        .unwrap();
        let provider = ProcessScopeProvider::open(&configuration).unwrap();
        let name = format!("retired-{:032x}", rand::random::<u128>());
        let sibling_name = format!("{name}-sibling");
        let scope = provider.reserve(&name, Duration::from_secs(5)).unwrap();
        let sibling = provider
            .reserve(&sibling_name, Duration::from_secs(5))
            .unwrap();
        let recovery = scope.recovery().clone();
        let sibling_recovery = sibling.recovery().clone();
        drop(scope);
        provider.retire(&recovery, Duration::from_secs(5)).unwrap();
        assert!(!root.join(&name).exists());

        // Absence under the identical parent is the proof of emptiness for
        // exactly the two settle-by-replay calls.
        recovery.wait_empty(Duration::from_secs(5)).unwrap();
        recovery.terminate_and_wait(Duration::from_secs(5)).unwrap();
        // Every other reader keeps refusing it.
        let absent = "retained execution cgroup is absent; cleanup is unproved";
        assert_eq!(
            recovery.recover(Duration::from_secs(5)).unwrap_err(),
            absent
        );
        assert_eq!(
            provider
                .recover(&recovery, Duration::from_secs(5))
                .unwrap_err(),
            absent
        );
        assert_eq!(
            provider
                .retire(&recovery, Duration::from_secs(5))
                .unwrap_err(),
            absent
        );

        // A recovery naming another parent identity still refuses.
        let mut other_parent = recovery.clone();
        let BackendRecovery::LinuxCgroupV2 {
            parent, directory, ..
        } = &mut other_parent.backend
        else {
            panic!("a cgroup scope records a cgroup backend");
        };
        *parent = *directory;
        assert!(other_parent.wait_empty(Duration::from_secs(5)).is_err());
        assert!(
            other_parent
                .terminate_and_wait(Duration::from_secs(5))
                .is_err()
        );

        // A same-name leaf created after the retire is another incarnation.
        std::fs::create_dir(root.join(&name)).unwrap();
        let replaced = recovery.wait_empty(Duration::from_secs(5)).unwrap_err();
        assert!(replaced.contains("was replaced"), "{replaced}");
        let replaced = recovery
            .terminate_and_wait(Duration::from_secs(5))
            .unwrap_err();
        assert!(replaced.contains("was replaced"), "{replaced}");
        std::fs::remove_dir(root.join(&name)).unwrap();

        drop(sibling);
        provider
            .retire(&sibling_recovery, Duration::from_secs(5))
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires explicitly delegated disposable host scope; no node or installed-state mutation"]
    fn scope_native_held_launch_cleanup_and_failed_launch_retain_exact_evidence() {
        if super::super::cgroup::tests::run_in_disposable_delegation(
            "process_control::scope::tests::scope_native_held_launch_cleanup_and_failed_launch_retain_exact_evidence",
        ) {
            return;
        }
        let root = std::env::var_os("LILLUX_TEST_CGROUP_PARENT")
            .expect("set explicit disposable delegation");
        let root = std::path::Path::new(&root);
        let configuration: ProcessScopeConfiguration = serde_json::from_value(serde_json::json!({
            "version": SCOPE_CONFIGURATION_VERSION,
            "backend": {"implementation": "linux_cgroup_v2", "parent": root}
        }))
        .unwrap();
        let provider = ProcessScopeProvider::open(&configuration).unwrap();
        // Crash either before mkdir or after mkdir/before journal binding.
        // Neither phase may be retried into process launch during recovery.
        let allocation = provider
            .plan_allocation(
                &format!("unbound-{:032x}", rand::random::<u128>()),
                Duration::from_secs(5),
            )
            .unwrap();
        allocation.discard_unlaunched().unwrap();
        let unbound = provider.allocate(&allocation).unwrap();
        let unbound_recovery = unbound.recovery().clone();
        assert!(unbound_recovery.matches_allocation(&allocation));
        drop(unbound); // simulated creator loss: no process has contacted it
        allocation.discard_unlaunched().unwrap();
        allocation.discard_unlaunched().unwrap();
        assert!(
            provider
                .recover(&unbound_recovery, Duration::from_secs(5))
                .is_err()
        );
        let mut probe = provider
            .reserve(
                &format!("probe-{:032x}", rand::random::<u128>()),
                Duration::from_secs(5),
            )
            .unwrap();
        let probe_recovery = probe.recovery().clone();
        assert_eq!(
            probe.probe_lifecycle(Duration::from_secs(5), true).unwrap(),
            ProbeBarrier::Held
        );
        assert!(
            probe.probe_lifecycle(Duration::from_secs(5), true).is_err(),
            "probe launch authority must be one-shot"
        );
        provider
            .recover(&probe_recovery, Duration::from_secs(5))
            .unwrap()
            .wait_empty(Duration::ZERO)
            .unwrap();
        provider
            .retire(&probe_recovery, Duration::from_secs(5))
            .unwrap();
        // Qualification exercises the barrier only for a floor that wants
        // quiescence; without it, termination and recovery still qualify.
        let termination_only: BTreeSet<ProcessScopeCapability> =
            [ProcessScopeCapability::Termination].into();
        let termination_qualified = provider
            .qualify(Duration::from_secs(5), &termination_only)
            .unwrap();
        assert_eq!(
            termination_qualified.capabilities,
            [
                ProcessScopeCapability::Termination,
                ProcessScopeCapability::Recovery
            ]
            .into()
        );
        // A delegated provider installs and reads back the probe's limits.
        assert_eq!(
            termination_qualified.resource_limits,
            ScopeLimitsQualification::Qualified
        );
        let all_qualified = provider
            .qualify(Duration::from_secs(5), &ProcessScopeCapability::ALL.into())
            .unwrap();
        assert_eq!(
            all_qualified.capabilities,
            ProcessScopeCapability::ALL.into()
        );
        assert!(all_qualified.resource_limits.is_qualified());
        let fixture = tempfile::tempdir().unwrap();
        let marker = fixture.path().join("ran");
        // Ordinary host programs construct the test workload only. They are
        // not production runtime dependencies or implied executable search.
        let request = || crate::SubprocessRequest {
            cmd: "/bin/sh".to_owned(),
            argv0: None,
            args: vec![
                "-c".to_owned(),
                "setsid /bin/sleep 60 & printf ran > \"$1\"".to_owned(),
                "fixture".to_owned(),
                marker.to_string_lossy().into_owned(),
            ],
            cwd: None,
            envs: vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
            stdin_data: None,
            timeout: 5.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        let scope_allocation = provider
            .plan_allocation(
                &format!("scope-{:032x}", rand::random::<u128>()),
                Duration::from_secs(5),
            )
            .unwrap();
        let scope = provider.allocate(&scope_allocation).unwrap();
        let recovery = scope.recovery().clone();
        let pending = scope.spawn_awaiting_attachment(request()).unwrap();
        assert_eq!(pending.scope_recovery(), Some(&recovery));
        assert!(!marker.exists(), "workload ran before attachment");
        assert!(
            scope_allocation.discard_unlaunched().is_err(),
            "unbound cleanup cannot remove or signal a populated scope"
        );
        let unrelated = provider
            .reserve(
                &format!("unlaunched-{:032x}", rand::random::<u128>()),
                Duration::from_secs(5),
            )
            .unwrap();
        let unrelated_recovery = unrelated.recovery().clone();
        assert!(
            unrelated
                .require_held_member(pending.pid(), Duration::from_secs(5))
                .is_err()
        );
        unrelated.retire_unlaunched(Duration::from_secs(5)).unwrap();
        assert!(
            provider
                .recover(&unrelated_recovery, Duration::from_secs(5))
                .is_err()
        );
        let recovered = provider.recover(&recovery, Duration::from_secs(5)).unwrap();
        let refused = recovered
            .spawn_awaiting_attachment(request())
            .err()
            .unwrap();
        assert_eq!(refused.recovery, recovery);
        assert!(refused.result.stderr.contains("not a new launch"));
        let running = pending.release_after_attachment().unwrap();
        assert_eq!(running.scope_recovery(), Some(&recovery));
        // The workload creates the marker before it finishes writing it, so
        // wait for its contents, not merely for the file to appear.
        let mut seen = Vec::new();
        for _ in 0..100 {
            seen = std::fs::read(&marker).unwrap_or_default();
            if seen == b"ran" {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(seen, b"ran");
        let running = match running.wait_for_natural_exit(Duration::from_millis(100)) {
            Ok(_) => panic!("live scoped descendant was misreported as natural exit"),
            Err(running) => running,
        };
        assert!(
            !recovery.is_empty(Duration::from_secs(1)).unwrap(),
            "natural wait must retain the live descendant for explicit cleanup"
        );
        let completed = running.wait();
        assert!(completed.success, "{}", completed.stderr);
        assert_eq!(std::fs::read(&marker).unwrap(), b"ran");
        provider
            .recover(&recovery, Duration::from_secs(5))
            .unwrap()
            .wait_empty(Duration::ZERO)
            .unwrap();
        provider.retire(&recovery, Duration::from_secs(5)).unwrap();
        assert!(provider.recover(&recovery, Duration::from_secs(5)).is_err());

        // A distinct scope with no surviving descendants may complete
        // naturally. The wrapper remains unreaped until kernel emptiness is
        // observed, then the existing owner performs ordinary settlement.
        let scope = provider
            .reserve(
                &format!("natural-{:032x}", rand::random::<u128>()),
                Duration::from_secs(5),
            )
            .unwrap();
        let natural_recovery = scope.recovery().clone();
        let mut exits = request();
        exits.args = vec!["-c".to_owned(), "exit 0".to_owned()];
        let running = scope
            .spawn_awaiting_attachment(exits)
            .unwrap()
            .release_after_attachment()
            .unwrap();
        let natural = match running.wait_for_natural_exit(Duration::from_secs(5)) {
            Ok(result) => result,
            Err(running) => {
                running.abort();
                panic!("empty scope did not complete naturally");
            }
        };
        assert!(natural.success, "{}", natural.stderr);
        natural_recovery.wait_empty(Duration::from_secs(5)).unwrap();
        provider
            .retire(&natural_recovery, Duration::from_secs(5))
            .unwrap();

        // Only replay of an already-authorized disposal treats missing as
        // removed. It must not change passive liveness/recovery semantics.
        recovery.retire_after_settlement().unwrap();
        recovery.retire_after_settlement().unwrap();
        assert!(recovery.is_empty(Duration::from_secs(5)).is_err());
        let BackendRecovery::LinuxCgroupV2 { name, .. } = &recovery.backend else {
            panic!("cgroup fixture");
        };
        let replacement = provider.reserve(name, Duration::from_secs(5)).unwrap();
        assert!(
            recovery.retire_after_settlement().is_err(),
            "retirement replay must not remove a new resource incarnation"
        );
        replacement
            .retire_unlaunched(Duration::from_secs(5))
            .unwrap();

        // Inject premature kernel-resource removal AFTER the exact target
        // exits but BEFORE its lifecycle owner settles. This is forbidden in
        // production; the fixture proves that natural target exit cannot
        // mask missing scope proof at the readiness cleanup boundary.
        let scope = provider
            .reserve(
                &format!("lost-control-{:032x}", rand::random::<u128>()),
                Duration::from_secs(5),
            )
            .unwrap();
        let lost_recovery = scope.recovery().clone();
        let mut exits = request();
        exits.args = vec!["-c".to_owned(), "exit 0".to_owned()];
        let pending = scope.spawn_awaiting_attachment(exits).unwrap();
        let pid = pending.pid();
        let pidfd = pending.pidfd().try_clone_to_owned().unwrap();
        let running = pending.release_after_attachment().unwrap();
        use std::os::fd::AsRawFd;
        super::super::linux::wait_pidfd_exit(
            pidfd.as_raw_fd(),
            std::time::Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        provider
            .retire(&lost_recovery, Duration::from_secs(5))
            .unwrap();
        let running = match running.wait_for_natural_exit(Duration::from_secs(1)) {
            Ok(_) => panic!("natural exit hid unavailable scope cleanup authority"),
            Err(running) => running,
        };
        assert!(running.abort_and_reap_checked().is_err());
        // The injected loss deliberately prevents ordinary cleanup testimony.
        // Only this fixture, after its pinned exit observation and consumed
        // process handle, reaps the exact child it created. No live workload
        // or node process is found or signaled by a numeric-PID scan.
        assert_eq!(
            unsafe { libc::waitpid(pid as libc::pid_t, std::ptr::null_mut(), 0) },
            pid as libc::pid_t
        );

        let scope = provider
            .reserve(
                &format!("scope-{:032x}", rand::random::<u128>()),
                Duration::from_secs(5),
            )
            .unwrap();
        let recovery = scope.recovery().clone();
        let mut missing = request();
        missing.cmd = "/no-such-test-program".to_owned();
        // A direct held launch can reach attachment before exec reports ENOENT.
        // Its release failure must still settle the scope and preserve the
        // evidence retained by the ordinary attachment owner.
        match scope.spawn_awaiting_attachment(missing) {
            Ok(pending) => {
                assert_eq!(pending.scope_recovery(), Some(&recovery));
                assert!(pending.release_after_attachment().is_err());
            }
            Err(error) => assert_eq!(error.recovery, recovery),
        }
        provider
            .recover(&recovery, Duration::from_secs(5))
            .unwrap()
            .wait_empty(Duration::ZERO)
            .unwrap();
        let mut wrong = recovery.clone();
        let BackendConfiguration::LinuxCgroupV2 { parent, .. } = &mut wrong.configuration.backend
        else {
            panic!("cgroup fixture");
        };
        *parent = "/another/delegation".into();
        assert!(provider.recover(&wrong, Duration::from_secs(5)).is_err());
        let BackendRecovery::LinuxCgroupV2 { boot_id, .. } = &mut wrong.backend else {
            panic!("cgroup fixture");
        };
        *boot_id = "00000000-0000-4000-8000-000000000000".to_owned();
        wrong.configuration = recovery.configuration.clone();
        assert!(provider.recover(&wrong, Duration::from_secs(5)).is_err());
        // Control refuses an old boot, but that ended kernel lifetime proves
        // no old writer survived. Neither operation touches a replacement.
        wrong.wait_empty(Duration::from_secs(5)).unwrap();
        recovery.wait_empty(Duration::from_secs(5)).unwrap();
        let reconstructed: ProcessScopeRecovery =
            serde_json::from_value(serde_json::to_value(&recovery).unwrap()).unwrap();
        reconstructed
            .recover(Duration::from_secs(5))
            .unwrap()
            .wait_empty(Duration::ZERO)
            .unwrap();
        provider.retire(&recovery, Duration::from_secs(5)).unwrap();
    }

    /// A held-launch request for `/bin/sh -c SCRIPT` with the extra
    /// positional arguments, for the native fixtures below.
    #[cfg(target_os = "linux")]
    fn native_shell_request(script: &str, positional: &[String]) -> crate::SubprocessRequest {
        let mut args = vec!["-c".to_owned(), script.to_owned(), "fixture".to_owned()];
        args.extend(positional.iter().cloned());
        crate::SubprocessRequest {
            cmd: "/bin/sh".to_owned(),
            argv0: None,
            args,
            cwd: None,
            envs: vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
            stdin_data: None,
            timeout: 30.0,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        }
    }

    fn memory_record(oom: u64, oom_kill: u64, limit_bytes: Option<u64>) -> ScopeMemoryOutcome {
        ScopeMemoryOutcome {
            events: ScopeMemoryEvents {
                max: oom,
                oom,
                oom_kill,
                oom_group_kill: 0,
            },
            limit_bytes,
        }
    }

    #[test]
    fn memory_verdict_separates_own_limit_enclosing_and_unbounded_kills() {
        assert_eq!(
            memory_record(0, 0, Some(64)).verdict(),
            ScopeMemoryVerdict::NotKilled
        );
        assert_eq!(
            memory_record(1, 1, Some(64)).verdict(),
            ScopeMemoryVerdict::KilledAtOwnLimit { limit_bytes: 64 }
        );
        assert_eq!(
            memory_record(1, 1, None).verdict(),
            ScopeMemoryVerdict::KilledWithoutOwnLimit
        );
        assert_eq!(
            memory_record(0, 1, Some(64)).verdict(),
            ScopeMemoryVerdict::KilledByEnclosingOom
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires explicitly delegated disposable host scope; no node or installed-state mutation"]
    fn scope_native_parent_limit_kill_is_not_the_jobs_own_limit() {
        // A low limit sits on an enclosing cgroup this test creates inside the
        // delegation it was given (its owner may create one and write its
        // limits); the job's own limit is high, so the kernel kills for the
        // enclosing limit. Whoever runs the test, a disposable delegation or
        // an outer one, the enclosing limit is the test's own.
        if super::super::cgroup::tests::run_in_disposable_delegation(
            "process_control::scope::tests::scope_native_parent_limit_kill_is_not_the_jobs_own_limit",
        ) {
            return;
        }
        let root = std::path::PathBuf::from(
            std::env::var_os("LILLUX_TEST_CGROUP_PARENT")
                .expect("set explicit disposable delegation"),
        );
        let enclosing = root.join(format!("enclosing-{:032x}", rand::random::<u128>()));
        std::fs::create_dir(&enclosing).expect("create the enclosing cgroup");
        std::fs::write(enclosing.join("cgroup.subtree_control"), "+memory +pids")
            .expect("enable memory and pids below the enclosing cgroup");
        std::fs::write(
            enclosing.join("memory.max"),
            (64_u64 * 1024 * 1024).to_string(),
        )
        .expect("set the enclosing cgroup's memory.max");
        std::fs::write(enclosing.join("memory.swap.max"), "0")
            .expect("set the enclosing cgroup's memory.swap.max");
        let configuration: ProcessScopeConfiguration = serde_json::from_value(serde_json::json!({
            "version": SCOPE_CONFIGURATION_VERSION,
            "backend": {"implementation": "linux_cgroup_v2", "parent": &enclosing}
        }))
        .unwrap();
        let provider = ProcessScopeProvider::open(&configuration).unwrap();
        let limit: u64 = 1024 * 1024 * 1024;
        let scope = provider
            .reserve(
                &format!("oom-{:032x}", rand::random::<u128>()),
                Duration::from_secs(5),
            )
            .unwrap();
        let recovery = scope.recovery().clone();
        let limited = scope
            .into_resource_limited(
                ProcessScopeResourceLimits {
                    maximum_memory_bytes: limit,
                    maximum_processes: 16,
                },
                ProcessScopeMemoryPolicy {
                    oom_group_kill: true,
                    swap_bytes: 0,
                },
            )
            .map_err(|(_, reason)| reason)
            .unwrap();
        let request = native_shell_request(
            "exec /usr/bin/python3 -c \"b = bytearray(b'a' * (256 * 1024 * 1024)); print(len(b))\"",
            &[],
        );
        let completed = limited
            .spawn_awaiting_attachment(request)
            .unwrap()
            .release_after_attachment()
            .unwrap()
            .wait();
        // What the enclosing cgroup holds, so a failure says whether its
        // limit was in force at all.
        let parent_path = enclosing.clone();
        let parent_control = |name: &str| {
            std::fs::read_to_string(parent_path.join(name))
                .unwrap_or_else(|error| format!("<{name}: {error}>"))
        };
        assert!(
            !completed.success,
            "the allocating job must not finish normally under the parent's limit: \
             parent {} memory.max={} memory.events={:?} subtree_control={:?}; job stdout={} stderr={}",
            parent_path.display(),
            parent_control("memory.max").trim(),
            parent_control("memory.events"),
            parent_control("cgroup.subtree_control").trim(),
            completed.stdout.trim(),
            completed.stderr
        );

        let ended = provider.recover(&recovery, Duration::from_secs(5)).unwrap();
        ended.wait_empty(Duration::from_secs(5)).unwrap();
        let outcome = ended.memory_outcome().unwrap();
        assert!(outcome.events.oom_kill >= 1, "{outcome:?}");
        assert_eq!(outcome.events.oom, 0, "{outcome:?}");
        assert_eq!(outcome.limit_bytes, Some(limit));
        assert_eq!(outcome.verdict(), ScopeMemoryVerdict::KilledByEnclosingOom);
        provider.retire(&recovery, Duration::from_secs(5)).unwrap();
        std::fs::remove_dir(&enclosing).expect("remove the emptied enclosing cgroup");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires explicitly delegated disposable host scope; no node or installed-state mutation"]
    fn scope_native_memory_limit_kills_the_allocating_job_and_spares_a_sibling() {
        if super::super::cgroup::tests::run_in_disposable_delegation(
            "process_control::scope::tests::scope_native_memory_limit_kills_the_allocating_job_and_spares_a_sibling",
        ) {
            return;
        }
        let root = std::env::var_os("LILLUX_TEST_CGROUP_PARENT")
            .expect("set explicit disposable delegation");
        let configuration: ProcessScopeConfiguration = serde_json::from_value(serde_json::json!({
            "version": SCOPE_CONFIGURATION_VERSION,
            "backend": {"implementation": "linux_cgroup_v2", "parent": std::path::Path::new(&root)}
        }))
        .unwrap();
        let provider = ProcessScopeProvider::open(&configuration).unwrap();
        // A process outside the limited scope, in the controller's own leaf.
        let mut sibling = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();

        let limit: u64 = 64 * 1024 * 1024;
        let scope = provider
            .reserve(
                &format!("oom-{:032x}", rand::random::<u128>()),
                Duration::from_secs(5),
            )
            .unwrap();
        let recovery = scope.recovery().clone();
        let limited = scope
            .into_resource_limited(
                ProcessScopeResourceLimits {
                    maximum_memory_bytes: limit,
                    maximum_processes: 16,
                },
                ProcessScopeMemoryPolicy {
                    oom_group_kill: true,
                    swap_bytes: 0,
                },
            )
            .map_err(|(_, reason)| reason)
            .unwrap();
        // Touch every page of a buffer four times the limit. Swap is zero, so
        // the kernel can only kill.
        let request = native_shell_request(
            "exec /usr/bin/python3 -c \"b = bytearray(b'a' * (256 * 1024 * 1024)); print(len(b))\"",
            &[],
        );
        let running = limited
            .spawn_awaiting_attachment(request)
            .unwrap()
            .release_after_attachment()
            .unwrap();
        let completed = running.wait();
        assert!(
            !completed.success,
            "the allocating job must not finish normally: {}",
            completed.stderr
        );

        let ended = provider.recover(&recovery, Duration::from_secs(5)).unwrap();
        ended.wait_empty(Duration::from_secs(5)).unwrap();
        let outcome = ended.memory_outcome().unwrap();
        assert!(outcome.events.oom_kill >= 1, "{outcome:?}");
        assert_eq!(outcome.limit_bytes, Some(limit));
        assert_eq!(
            outcome.verdict(),
            ScopeMemoryVerdict::KilledAtOwnLimit { limit_bytes: limit }
        );

        assert!(
            sibling.try_wait().unwrap().is_none(),
            "a process outside the limited scope must survive its kill"
        );
        provider.retire(&recovery, Duration::from_secs(5)).unwrap();
        assert!(provider.recover(&recovery, Duration::from_secs(5)).is_err());
        sibling.kill().unwrap();
        sibling.wait().unwrap();
    }

    /// With `oom_group_kill` off, the kernel kills the task that allocated and
    /// leaves the rest of the scope: the shell that started it survives, says
    /// so, and the scope's events record the kill. The swap allowance is read
    /// back from the file the policy wrote.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires explicitly delegated disposable host scope; no node or installed-state mutation"]
    fn scope_native_memory_limit_without_group_kill_kills_the_allocator_and_spares_the_worker() {
        if super::super::cgroup::tests::run_in_disposable_delegation(
            "process_control::scope::tests::scope_native_memory_limit_without_group_kill_kills_the_allocator_and_spares_the_worker",
        ) {
            return;
        }
        let root = std::env::var_os("LILLUX_TEST_CGROUP_PARENT")
            .expect("set explicit disposable delegation");
        let configuration: ProcessScopeConfiguration = serde_json::from_value(serde_json::json!({
            "version": SCOPE_CONFIGURATION_VERSION,
            "backend": {"implementation": "linux_cgroup_v2", "parent": std::path::Path::new(&root)}
        }))
        .unwrap();
        let provider = ProcessScopeProvider::open(&configuration).unwrap();
        let limit: u64 = 64 * 1024 * 1024;
        let name = format!("oomtask-{:032x}", rand::random::<u128>());
        let scope = provider.reserve(&name, Duration::from_secs(5)).unwrap();
        let recovery = scope.recovery().clone();
        let limited = scope
            .into_resource_limited(
                ProcessScopeResourceLimits {
                    maximum_memory_bytes: limit,
                    maximum_processes: 16,
                },
                ProcessScopeMemoryPolicy {
                    oom_group_kill: false,
                    swap_bytes: 0,
                },
            )
            .map_err(|(_, reason)| reason)
            .unwrap();
        let group = std::fs::read_to_string(
            std::path::Path::new(&root)
                .join(&name)
                .join("memory.oom.group"),
        )
        .unwrap();
        assert_eq!(group.trim(), "0");
        // The shell is the worker; the python it starts is the allocator.
        let request = native_shell_request(
            "/usr/bin/python3 -c \"b = bytearray(b'a' * (256 * 1024 * 1024)); print(len(b))\"; echo worker-survived",
            &[],
        );
        let running = limited
            .spawn_awaiting_attachment(request)
            .unwrap()
            .release_after_attachment()
            .unwrap();
        let completed = running.wait();
        assert!(
            completed.stdout.contains("worker-survived"),
            "the worker was killed with the allocator: {} {}",
            completed.stdout,
            completed.stderr
        );
        let ended = provider.recover(&recovery, Duration::from_secs(5)).unwrap();
        ended.wait_empty(Duration::from_secs(5)).unwrap();
        let outcome = ended.memory_outcome().unwrap();
        assert!(outcome.events.oom_kill >= 1, "{outcome:?}");
        assert_eq!(outcome.events.oom_group_kill, 0, "{outcome:?}");
        provider.retire(&recovery, Duration::from_secs(5)).unwrap();
    }

    /// A delegation planted full: its descendant budget is its live count plus
    /// one, and a first scope holds the last slot. A second launch is told
    /// "no capacity", waits in the node's queue, and starts when the first
    /// ends (the leaf's removal wakes it), without any caller polling.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires explicitly delegated disposable host scope; no node or installed-state mutation"]
    fn scope_native_full_delegation_makes_a_second_launch_wait_until_the_first_ends() {
        use super::super::capacity_gate::{CapacityAttempt, CapacityGate, CapacityGateError};
        use super::super::capacity_queue::CapacityWait;
        if super::super::cgroup::tests::run_in_disposable_delegation(
            "process_control::scope::tests::scope_native_full_delegation_makes_a_second_launch_wait_until_the_first_ends",
        ) {
            return;
        }
        let root = std::path::PathBuf::from(
            std::env::var_os("LILLUX_TEST_CGROUP_PARENT")
                .expect("set explicit disposable delegation"),
        );
        let configuration: ProcessScopeConfiguration = serde_json::from_value(serde_json::json!({
            "version": SCOPE_CONFIGURATION_VERSION,
            "backend": {"implementation": "linux_cgroup_v2", "parent": &root}
        }))
        .unwrap();
        let provider = ProcessScopeProvider::open(&configuration).unwrap();
        let live: u64 = std::fs::read_to_string(root.join("cgroup.stat"))
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("nr_descendants "))
            .expect("cgroup.stat names nr_descendants")
            .trim()
            .parse()
            .unwrap();
        // Put the budget back whatever happens below.
        struct Budget(std::path::PathBuf);
        impl Drop for Budget {
            fn drop(&mut self) {
                let _ = std::fs::write(self.0.join("cgroup.max.descendants"), "max");
            }
        }
        let _restore = Budget(root.clone());
        std::fs::write(root.join("cgroup.max.descendants"), (live + 1).to_string())
            .expect("the delegated parent's descendant budget is writable");

        let timeout = Duration::from_secs(5);
        let first_plan = provider
            .plan_allocation(&format!("full1-{:032x}", rand::random::<u128>()), timeout)
            .unwrap();
        let second_plan = provider
            .plan_allocation(&format!("full2-{:032x}", rand::random::<u128>()), timeout)
            .unwrap();
        let first = provider.allocate_classified(&first_plan).unwrap();
        let first_recovery = first.recovery().clone();
        assert!(
            matches!(
                provider.allocate_classified(&second_plan),
                Err(ProcessScopeAllocateError::NoCapacity(_))
            ),
            "a delegation at its descendant budget must report no capacity"
        );

        let gate = CapacityGate::new();
        let second = std::thread::scope(|threads| {
            let waiter = threads.spawn(|| {
                gate.acquire(
                    CapacityWait::Millis(60_000),
                    4,
                    || match provider.allocate_classified(&second_plan) {
                        Ok(scope) => CapacityAttempt::Got(scope),
                        Err(ProcessScopeAllocateError::NoCapacity(_)) => CapacityAttempt::Full,
                        Err(ProcessScopeAllocateError::Refused(message)) => {
                            CapacityAttempt::Failed(message)
                        }
                    },
                    |scope| {
                        let _ = scope.retire_unlaunched(timeout);
                    },
                )
            });
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while gate.waiting().is_none() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the second launch never began waiting"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            // Still waiting while the first holds the last slot.
            std::thread::sleep(Duration::from_millis(300));
            assert!(gate.waiting().is_some());
            // The first launch ends: its leaf's removal wakes the queue.
            provider.retire(&first_recovery, timeout).unwrap();
            match waiter.join().unwrap() {
                Ok(scope) => scope,
                Err(CapacityGateError::Refused(refusal)) => panic!("refused: {refusal:?}"),
                Err(CapacityGateError::Failed(message)) => panic!("failed: {message}"),
            }
        });
        assert!(gate.waiting().is_none());
        second.retire_unlaunched(timeout).unwrap();
    }

    /// Where the job sees the host cgroup tree as its own uid, it can write
    /// its leaf's own limit file: the kernel gives it no protection from
    /// itself. This is why a node that cannot isolate the job's view of the
    /// tree reports its job controls as not isolated.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires explicitly delegated disposable host scope; no node or installed-state mutation"]
    fn scope_native_job_with_the_host_view_can_lift_its_own_memory_limit() {
        if super::super::cgroup::tests::run_in_disposable_delegation(
            "process_control::scope::tests::scope_native_job_with_the_host_view_can_lift_its_own_memory_limit",
        ) {
            return;
        }
        let root = std::env::var_os("LILLUX_TEST_CGROUP_PARENT")
            .expect("set explicit disposable delegation");
        let configuration: ProcessScopeConfiguration = serde_json::from_value(serde_json::json!({
            "version": SCOPE_CONFIGURATION_VERSION,
            "backend": {"implementation": "linux_cgroup_v2", "parent": std::path::Path::new(&root)}
        }))
        .unwrap();
        let provider = ProcessScopeProvider::open(&configuration).unwrap();
        let scope = provider
            .reserve(
                &format!("lift-{:032x}", rand::random::<u128>()),
                Duration::from_secs(5),
            )
            .unwrap();
        let recovery = scope.recovery().clone();
        let BackendRecovery::LinuxCgroupV2 { name, .. } = &recovery.backend else {
            panic!("cgroup fixture");
        };
        let limit_file = std::path::Path::new(&root).join(name).join("memory.max");
        let limited = scope
            .into_resource_limited(
                ProcessScopeResourceLimits {
                    maximum_memory_bytes: 64 * 1024 * 1024,
                    maximum_processes: 16,
                },
                ProcessScopeMemoryPolicy {
                    oom_group_kill: true,
                    swap_bytes: 0,
                },
            )
            .map_err(|(_, reason)| reason)
            .unwrap();
        let request = native_shell_request(
            "printf max > \"$1\"",
            &[limit_file.to_string_lossy().into_owned()],
        );
        let completed = limited
            .spawn_awaiting_attachment(request)
            .unwrap()
            .release_after_attachment()
            .unwrap()
            .wait();
        assert!(
            completed.success,
            "the job could not write its own memory.max: {}",
            completed.stderr
        );
        let ended = provider.recover(&recovery, Duration::from_secs(5)).unwrap();
        ended.wait_empty(Duration::from_secs(5)).unwrap();
        assert_eq!(ended.memory_outcome().unwrap().limit_bytes, None);
        provider.retire(&recovery, Duration::from_secs(5)).unwrap();
    }
}
#[cfg(target_os = "linux")]
#[test]
fn host_lifetime_witness_is_strict_and_does_not_claim_same_boot_cleanup() {
    let current = ProcessHostLifetime::capture_current().unwrap();
    let process = super::ExactProcessIdentity {
        boot_id: super::linux::read_boot_id().unwrap(),
        target_pid: 101,
        target_start_time_ticks: 1,
        group_leader_pid: 101,
        group_leader_start_time_ticks: 1,
        group_basis: crate::GroupBasis::ProcessGroup,
        pid_namespace: crate::current_pid_namespace().unwrap(),
    };
    assert!(current.contains_process(&process).unwrap());
    let mut stale = process.clone();
    stale.boot_id = "00000000-0000-4000-8000-000000000000".to_owned();
    assert!(!current.contains_process(&stale).unwrap());
    stale.target_start_time_ticks = 0;
    assert!(current.contains_process(&stale).is_err());
    assert!(!current.has_ended().unwrap());
    let value = serde_json::to_value(&current).unwrap();
    let roundtrip: ProcessHostLifetime = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(roundtrip, current);
    let mut wrong = value.clone();
    wrong["version"] = 0.into();
    assert!(
        serde_json::from_value::<ProcessHostLifetime>(wrong)
            .unwrap()
            .has_ended()
            .is_err()
    );
    let mut wrong = value;
    wrong["proof"] = "daemon_exited".into();
    assert!(serde_json::from_value::<ProcessHostLifetime>(wrong).is_err());
    let ended = ProcessHostLifetime {
        version: HOST_LIFETIME_VERSION,
        backend: HostLifetimeBackend::LinuxBoot {
            boot_id: "00000000-0000-4000-8000-000000000000".to_owned(),
            cgroup_enclosure: None,
        },
    };
    assert_ne!(ended, current);
    assert!(ended.has_ended().unwrap());
    // Same boot, different enclosure: a restarted container is a new
    // generation even though the kernel boot did not change.
    let HostLifetimeBackend::LinuxBoot {
        boot_id,
        cgroup_enclosure,
    } = &current.backend;
    if let Some(inode) = cgroup_enclosure {
        let restarted = ProcessHostLifetime {
            version: HOST_LIFETIME_VERSION,
            backend: HostLifetimeBackend::LinuxBoot {
                boot_id: boot_id.clone(),
                cgroup_enclosure: Some(inode.wrapping_add(1)),
            },
        };
        assert!(restarted.has_ended().unwrap());
        let unobserved = ProcessHostLifetime {
            version: HOST_LIFETIME_VERSION,
            backend: HostLifetimeBackend::LinuxBoot {
                boot_id: boot_id.clone(),
                cgroup_enclosure: None,
            },
        };
        assert!(unobserved.has_ended().is_err());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn readonly_delivery_grant_refuses_writable_modes_without_mutation() {
    let temporary = tempfile::tempdir().unwrap();
    let directory = crate::PinnedDirectory::open(temporary.path())
        .unwrap()
        .unwrap();
    let file = directory
        .atomic_create_pinned_regular(
            std::ffi::OsStr::new("input"),
            b"exact",
            0o400,
            crate::secure_fs::TEST_TEMP_PURPOSE,
        )
        .unwrap()
        .unwrap();
    let account = ControllerAccount::unix(65534, 65534);
    for mode in [0o600, 0o700, 0o444, 0o755, 0o4500] {
        assert!(account.grant_private_readonly_file(&file, mode).is_err());
        assert_eq!(file.permission_mode().unwrap(), 0o400);
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "installed administrator qualification: requires root; never grants live project files"]
fn readonly_delivery_grant_preserves_read_and_executable_modes() {
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let temporary = tempfile::tempdir().unwrap();
    let directory = crate::PinnedDirectory::open(temporary.path())
        .unwrap()
        .unwrap();
    let account = ControllerAccount::unix(65534, 65534);
    for (name, mode) in [("record", 0o400), ("verifier", 0o500)] {
        let file = directory
            .atomic_create_pinned_regular(
                std::ffi::OsStr::new(name),
                b"exact",
                mode,
                crate::secure_fs::TEST_TEMP_PURPOSE,
            )
            .unwrap()
            .unwrap();
        account.grant_private_readonly_file(&file, mode).unwrap();
        file.require_owner(65534).unwrap();
        assert_eq!(file.permission_mode().unwrap(), mode);
        assert_eq!(
            file.read_stable_bounded(&file.observation().unwrap(), 5)
                .unwrap(),
            b"exact"
        );
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod pid_namespace_containment {
    use super::*;
    use crate::process_control::pid_namespace::test_fixture;

    #[test]
    fn unbound_containment_is_not_durable_and_vacuously_settled() {
        let scope = ProcessScope::pid_namespace_init();
        assert!(scope.is_pid_namespace_init());
        assert!(scope.bound_recovery().is_none());
        // The placeholder fails validation, so it can never be persisted
        // or used to recover.
        assert!(scope.recovery().validate().is_err());
        // Unbound means the held launch never reached its pre-release
        // boundary: target code has not run, so there is nothing to
        // contain and settlement is vacuously complete.
        assert!(scope.is_empty().unwrap());
        scope.terminate_and_wait(Duration::from_secs(1)).unwrap();
        scope.wait_empty(Duration::from_secs(1)).unwrap();
    }

    #[test]
    fn a_held_target_that_is_not_a_namespace_init_never_binds() {
        // This process shares the caller's PID namespace, so it cannot be a
        // private namespace's init; the held launch must refuse and stay
        // unbound rather than retain a containment it does not have.
        let scope = ProcessScope::pid_namespace_init();
        let error = scope
            .require_held_member(std::process::id(), Duration::from_secs(1))
            .unwrap_err();
        assert!(!error.is_empty());
        assert!(scope.bound_recovery().is_none());
    }

    #[test]
    fn containment_has_no_provider_and_no_quiescence() {
        let configuration = ProcessScopeConfiguration {
            version: SCOPE_CONFIGURATION_VERSION,
            backend: BackendConfiguration::PidNamespaceInit {},
        };
        assert!(ProcessScopeProvider::open(&configuration).is_err());
        let scope = ProcessScope::pid_namespace_init();
        assert!(
            scope
                .quiesce(Duration::from_secs(1))
                .unwrap_err()
                .contains("cannot quiesce")
        );
        assert!(
            scope
                .recover_quiesced(Duration::from_secs(1))
                .unwrap_err()
                .contains("cannot quiesce")
        );
    }

    fn recovery_for(pid: u32, boot_id: String, start: u64) -> ProcessScopeRecovery {
        ProcessScopeRecovery {
            version: SCOPE_RECOVERY_VERSION,
            configuration: ProcessScopeConfiguration {
                version: SCOPE_CONFIGURATION_VERSION,
                backend: BackendConfiguration::PidNamespaceInit {},
            },
            control_timeout: Duration::from_secs(5),
            backend: BackendRecovery::PidNamespaceInit {
                boot_id,
                init_pid: pid,
                init_start_time_ticks: start,
                namespace: crate::process_control::PidNamespaceIdentity {
                    device: 1,
                    inode: 2,
                },
            },
        }
    }

    #[test]
    fn recovery_record_round_trips_and_binds_the_exact_process() {
        let boot = crate::process_control::linux::read_boot_id().unwrap();
        let recovery = recovery_for(4242, boot.clone(), 77);
        recovery.validate().unwrap();
        let json = serde_json::to_value(&recovery).unwrap();
        assert_eq!(
            json["configuration"]["backend"]["implementation"],
            "pid_namespace_init"
        );
        assert_eq!(json["backend"]["implementation"], "pid_namespace_init");
        let back: ProcessScopeRecovery = serde_json::from_value(json).unwrap();
        assert_eq!(back, recovery);
        let identity = |pid, start| crate::ExactProcessIdentity {
            boot_id: boot.clone(),
            target_pid: pid,
            target_start_time_ticks: start,
            group_leader_pid: 2,
            group_leader_start_time_ticks: 3,
            group_basis: crate::GroupBasis::ProcessGroup,
            pid_namespace: crate::current_pid_namespace().unwrap(),
        };
        recovery.validate_for_process(&identity(4242, 77)).unwrap();
        // A reused PID, another birth, or another boot is another process.
        assert!(recovery.validate_for_process(&identity(4243, 77)).is_err());
        assert!(recovery.validate_for_process(&identity(4242, 78)).is_err());
        let mut other_boot = identity(4242, 77);
        other_boot.boot_id = "00000000-0000-0000-0000-000000000000".to_owned();
        assert!(recovery.validate_for_process(&other_boot).is_err());
        // An unbound record (no init incarnation) is refused outright.
        assert!(recovery_for(0, boot.clone(), 77).validate().is_err());
        assert!(recovery_for(4242, boot, 0).validate().is_err());
        assert!(recovery_for(4242, String::new(), 77).validate().is_err());
        // The record is never an allocation and has nothing to retire.
        recovery.retire_after_settlement().unwrap();
    }

    #[test]
    fn recovery_of_an_exited_init_settles_as_empty_and_other_boot_ends() {
        let boot = crate::process_control::linux::read_boot_id().unwrap();
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = crate::process_control::linux::read_process_stat(pid)
            .map(|stat| stat.start_time_ticks)
            .unwrap_or(1);
        child.wait().unwrap();
        let recovery = recovery_for(pid.max(2), boot, start.max(1));
        assert!(recovery.is_empty(Duration::from_secs(1)).unwrap());
        recovery.wait_empty(Duration::from_secs(1)).unwrap();
        recovery.terminate_and_wait(Duration::from_secs(1)).unwrap();
        assert!(
            recovery
                .quiesce(Duration::from_secs(1))
                .unwrap_err()
                .contains("cannot quiesce")
        );
        let other = recovery_for(
            pid.max(2),
            "00000000-0000-0000-0000-000000000000".to_owned(),
            start.max(1),
        );
        assert!(other.is_empty(Duration::from_secs(1)).unwrap());
        other.terminate_and_wait(Duration::from_secs(1)).unwrap();
    }

    #[test]
    #[ignore = "native Linux namespace qualification; uses host util-linux only as a test fixture"]
    fn restart_recovers_the_exact_init_and_terminates_every_descendant() {
        let fixture = test_fixture::spawn();
        let detached_fd = crate::process_control::linux::open_pidfd(fixture.detached).unwrap();
        let nested_fd = crate::process_control::linux::open_pidfd(fixture.nested).unwrap();
        // Bind exactly as a held launch does, then persist and forget.
        let binding = bind_pid_namespace_init(fixture.init_pid, Duration::from_secs(5)).unwrap();
        let persisted = serde_json::to_string(&binding.recovery).unwrap();
        assert!(!binding.is_empty().unwrap());
        drop(binding);
        // "Restart": only the persisted record remains.
        let recovery: ProcessScopeRecovery = serde_json::from_str(&persisted).unwrap();
        assert!(!recovery.is_empty(Duration::from_secs(1)).unwrap());
        let recovered = recovery.recover(Duration::from_secs(1)).unwrap();
        assert!(recovered.bound_recovery().is_some());
        recovered
            .terminate_and_wait(Duration::from_secs(5))
            .unwrap();
        recovered.wait_empty(Duration::ZERO).unwrap();
        assert!(recovered.is_empty().unwrap());
        // Every escaped descendant is gone, not merely the init.
        crate::process_control::linux::wait_pidfd_exit(
            std::os::fd::AsRawFd::as_raw_fd(&detached_fd),
            std::time::Instant::now(),
        )
        .unwrap();
        crate::process_control::linux::wait_pidfd_exit(
            std::os::fd::AsRawFd::as_raw_fd(&nested_fd),
            std::time::Instant::now(),
        )
        .unwrap();
        assert!(recovery.is_empty(Duration::from_secs(1)).unwrap());
    }

    #[test]
    #[ignore = "native Linux namespace qualification; uses host util-linux only as a test fixture"]
    fn membership_is_the_namespace_not_the_process_group() {
        let fixture = test_fixture::spawn();
        let binding = bind_pid_namespace_init(fixture.init_pid, Duration::from_secs(5)).unwrap();
        let recovery = binding.recovery.clone();
        let identity_of = |pid: u32| {
            let stat = crate::process_control::linux::read_process_stat(pid).unwrap();
            let leader =
                crate::process_control::linux::read_process_stat(stat.process_group as u32)
                    .unwrap();
            crate::ExactProcessIdentity {
                boot_id: crate::process_control::linux::read_boot_id().unwrap(),
                target_pid: pid,
                target_start_time_ticks: stat.start_time_ticks,
                group_leader_pid: stat.process_group as u32,
                group_leader_start_time_ticks: leader.start_time_ticks,
                group_basis: crate::GroupBasis::ProcessGroup,
                pid_namespace: crate::process_control::linux::read_self_pid_namespace().unwrap(),
            }
        };
        let init_group = crate::process_control::linux::read_process_stat(fixture.init_pid)
            .unwrap()
            .process_group;
        let detached_group = crate::process_control::linux::read_process_stat(fixture.detached)
            .unwrap()
            .process_group;
        assert_ne!(init_group, detached_group, "the descendant left the group");
        let timeout = Duration::from_secs(2);
        // Members, including the setsid'd descendant and the nested-namespace one.
        for pid in [fixture.init_pid, fixture.detached, fixture.nested] {
            assert!(
                recovery
                    .contains_process(&identity_of(pid), timeout)
                    .unwrap(),
                "{pid}"
            );
        }
        // This process and the launcher are not in the namespace.
        for pid in [std::process::id(), fixture.wrapper.id()] {
            assert!(
                !recovery
                    .contains_process(&identity_of(pid), timeout)
                    .unwrap(),
                "{pid}"
            );
        }
        // The same answers through the pinned entry point peers use.
        {
            use std::os::fd::AsFd as _;
            let pinned = |pid: u32, identity: &crate::ExactProcessIdentity| {
                let fd = crate::process_control::linux::open_pidfd(pid).unwrap();
                recovery.contains_pinned_process(identity, fd.as_fd(), timeout)
            };
            assert!(pinned(fixture.detached, &identity_of(fixture.detached)).unwrap());
            assert!(!pinned(std::process::id(), &identity_of(std::process::id())).unwrap());
            // A descriptor that does not name the identity's PID is refused
            // even though the numeric PID is a member: a recycled PID cannot
            // borrow a member's identity.
            assert!(!pinned(std::process::id(), &identity_of(fixture.detached)).unwrap());
        }
        // Another boot is never membership.
        let mut other_boot = identity_of(fixture.detached);
        other_boot.boot_id = "00000000-0000-0000-0000-000000000000".to_owned();
        assert!(!recovery.contains_process(&other_boot, timeout).unwrap());
        recovery.terminate_and_wait(timeout).unwrap();
        assert!(
            !recovery
                .contains_process(&identity_of(std::process::id()), timeout)
                .unwrap()
        );
    }

    #[test]
    #[ignore = "native Linux namespace qualification; uses host util-linux only as a test fixture"]
    fn a_live_init_in_another_namespace_is_refused_not_recovered() {
        let fixture = test_fixture::spawn();
        let boot = crate::process_control::linux::read_boot_id().unwrap();
        let start = crate::process_control::linux::read_process_stat(fixture.init_pid)
            .unwrap()
            .start_time_ticks;
        // Right incarnation, wrong recorded namespace identity.
        let recovery = recovery_for(fixture.init_pid, boot, start);
        let error = recovery.recover(Duration::from_secs(1)).unwrap_err();
        assert!(error.contains("recorded namespace init"), "{error}");
    }
}
