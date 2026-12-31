//! The host floor: what a host must offer for a node to be installed on it.
//!
//! The kernel must have the pidfd features node process control uses, and
//! glibc must be at least [`GLIBC_FLOOR`] (the version the shipped binaries
//! need). Both the daemon's start-up check and `ryeos init`'s check before it
//! writes anything judge facts observed here, in one place.

use std::fmt;

/// The Linux release a node requires.
pub const KERNEL_FLOOR: &str = "6.9";

/// The glibc version a node requires: the highest symbol version any shipped
/// binary needs, which is what the release build measures (2.34, over the node
/// binaries and every bundle executable of the bookworm build). The release
/// build's glibc check requires this constant to equal that measurement, so it
/// can sit neither below nor above what the binaries need. The kernel floor
/// above is a separate requirement and is usually the one that binds.
pub const GLIBC_FLOOR: GlibcVersion = GlibcVersion {
    major: 2,
    minor: 34,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GlibcVersion {
    pub major: u32,
    pub minor: u32,
}

impl GlibcVersion {
    /// `<major>.<minor>`, ignoring any further component.
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.trim().split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        Some(Self { major, minor })
    }
}

impl fmt::Display for GlibcVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// A kernel feature a node cannot run without. The set is closed: each entry
/// is a distinct kernel mechanism with its own introduction release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelFeature {
    /// `SO_PEERPIDFD` on Unix sockets, used to authenticate a runtime peer.
    SoPeerPidfd,
    /// `PIDFD_SIGNAL_PROCESS_GROUP` in `pidfd_send_signal`, used for exact
    /// process-group delivery.
    PidfdSignalProcessGroup,
}

impl KernelFeature {
    pub const fn name(self) -> &'static str {
        match self {
            Self::SoPeerPidfd => "so_peerpidfd",
            Self::PidfdSignalProcessGroup => "pidfd_signal_process_group",
        }
    }

    /// The Linux release that introduced the feature.
    pub const fn floor(self) -> &'static str {
        match self {
            Self::SoPeerPidfd => "6.5",
            Self::PidfdSignalProcessGroup => KERNEL_FLOOR,
        }
    }
}

/// Fixed-vocabulary refusal: the code is always `kernel_feature_missing`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelFeatureMissing {
    pub feature: KernelFeature,
    pub reason: String,
}

impl KernelFeatureMissing {
    pub const CODE: &'static str = "kernel_feature_missing";
}

impl fmt::Display for KernelFeatureMissing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: feature {} requires Linux {} or newer: {}",
            Self::CODE,
            self.feature.name(),
            self.feature.floor(),
            self.reason
        )
    }
}

impl std::error::Error for KernelFeatureMissing {}

/// Map the two kernel probe results to the refusal, peer identity first.
pub fn check_kernel_floor(
    peer_pidfd: Result<(), String>,
    group_signal: Result<(), String>,
) -> Result<(), KernelFeatureMissing> {
    peer_pidfd.map_err(|reason| KernelFeatureMissing {
        feature: KernelFeature::SoPeerPidfd,
        reason,
    })?;
    group_signal.map_err(|reason| KernelFeatureMissing {
        feature: KernelFeature::PidfdSignalProcessGroup,
        reason,
    })
}

/// The init system that supervises host services here. runit and systemd
/// each have a host-service adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitSystem {
    Runit,
    Systemd,
    None,
}

impl InitSystem {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Runit => "runit",
            Self::Systemd => "systemd",
            Self::None => "none",
        }
    }

    /// Whether a host class that needs a host service can have one here.
    pub const fn has_host_service_adapter(self) -> bool {
        matches!(self, Self::Runit | Self::Systemd)
    }
}

/// The init system that supervises host services here: the one host-service
/// manager probe, so admission, doctor, setup output and provisioning give the
/// same answer. A host the probe refuses has none.
pub fn init_system() -> InitSystem {
    init_system_from(crate::host_service::host_service_manager())
}

pub(crate) fn init_system_from(
    probed: Result<crate::HostServiceProbe, crate::HostServiceManagerRefusal>,
) -> InitSystem {
    match probed.map(|probe| probe.manager) {
        Ok(crate::HostServiceManager::Runit) => InitSystem::Runit,
        Ok(crate::HostServiceManager::Systemd) => InitSystem::Systemd,
        Err(_) => InitSystem::None,
    }
}

/// What was observed of this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFloorFacts {
    pub peer_pidfd: Result<(), String>,
    pub group_signal: Result<(), String>,
    /// `None` where the C library is not glibc or does not say.
    pub glibc: Option<GlibcVersion>,
}

/// Observe this host without changing anything: the group probe sends signal
/// zero and does not move the process.
pub fn observe() -> HostFloorFacts {
    HostFloorFacts {
        peer_pidfd: crate::local_ipc::validate_peer_process_control_support()
            .map_err(|error| format!("{error:#}")),
        group_signal: crate::process_control::probe_process_group_signal(),
        glibc: host_glibc(),
    }
}

fn host_glibc() -> Option<GlibcVersion> {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // SAFETY: gnu_get_libc_version returns a static NUL-terminated string.
        let text = unsafe { std::ffi::CStr::from_ptr(libc::gnu_get_libc_version()) };
        GlibcVersion::parse(text.to_str().ok()?)
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        None
    }
}

/// The running kernel's release as the kernel names it, or `None` where it
/// does not say. Reported beside the floor; the feature probes judge.
pub fn kernel_release() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
        Some(text.trim().to_owned()).filter(|release| !release.is_empty())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Why a host is below the floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostFloorRefused {
    Kernel(KernelFeatureMissing),
    Glibc { found: GlibcVersion },
    NoGlibc,
}

impl From<KernelFeatureMissing> for HostFloorRefused {
    fn from(missing: KernelFeatureMissing) -> Self {
        Self::Kernel(missing)
    }
}

impl fmt::Display for HostFloorRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kernel(missing) => missing.fmt(f),
            Self::Glibc { found } => write!(
                f,
                "glibc_below_floor: this node requires glibc {GLIBC_FLOOR} or newer; this host \
                 has {found}"
            ),
            Self::NoGlibc => write!(
                f,
                "glibc_missing: this node requires glibc {GLIBC_FLOOR} or newer; this host has \
                 no glibc"
            ),
        }
    }
}

impl std::error::Error for HostFloorRefused {}

impl HostFloorRefused {
    /// The step that clears the refusal, as one line.
    pub fn fix(&self) -> String {
        match self {
            Self::Kernel(_) => format!(
                "boot Linux {KERNEL_FLOOR} or newer; on Ubuntu 24.04 run `sudo apt install \
                 --install-recommends linux-generic-hwe-24.04` and reboot"
            ),
            Self::Glibc { .. } => format!("use a host with glibc {GLIBC_FLOOR} or newer"),
            Self::NoGlibc => format!("use a glibc-based host with glibc {GLIBC_FLOOR} or newer"),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Kernel(_) => KernelFeatureMissing::CODE,
            Self::Glibc { .. } => "glibc_below_floor",
            Self::NoGlibc => "glibc_missing",
        }
    }
}

/// Judge observed facts, kernel first.
pub fn judge(facts: &HostFloorFacts) -> Result<(), HostFloorRefused> {
    check_kernel_floor(facts.peer_pidfd.clone(), facts.group_signal.clone())?;
    match facts.glibc {
        Some(found) if found >= GLIBC_FLOOR => Ok(()),
        Some(found) => Err(HostFloorRefused::Glibc { found }),
        None => Err(HostFloorRefused::NoGlibc),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn the_running_kernels_release_is_read() {
        let release = kernel_release().expect("a Linux kernel names its release");
        assert!(
            release.starts_with(|c: char| c.is_ascii_digit()),
            "{release}"
        );
        assert!(!release.contains('\n'));
    }

    #[test]
    fn every_refusal_names_its_fix_on_one_line() {
        let kernel = HostFloorRefused::Kernel(KernelFeatureMissing {
            feature: KernelFeature::SoPeerPidfd,
            reason: "ENOPROTOOPT".to_owned(),
        });
        assert!(kernel.fix().contains("boot Linux 6.9 or newer"));
        assert!(
            kernel
                .fix()
                .contains("sudo apt install --install-recommends linux-generic-hwe-24.04")
        );
        let old = HostFloorRefused::Glibc {
            found: GlibcVersion {
                major: 2,
                minor: 31,
            },
        };
        assert_eq!(old.fix(), "use a host with glibc 2.34 or newer");
        assert_eq!(
            HostFloorRefused::NoGlibc.fix(),
            "use a glibc-based host with glibc 2.34 or newer"
        );
        for refused in [kernel, old, HostFloorRefused::NoGlibc] {
            assert!(!refused.fix().contains('\n'), "{}", refused.fix());
        }
    }

    fn facts(glibc: Option<&str>) -> HostFloorFacts {
        HostFloorFacts {
            peer_pidfd: Ok(()),
            group_signal: Ok(()),
            glibc: glibc.and_then(GlibcVersion::parse),
        }
    }

    #[test]
    fn a_host_at_or_above_the_floor_passes() {
        for glibc in ["2.34", "2.36", "2.39", "2.41", "2.43"] {
            assert_eq!(judge(&facts(Some(glibc))), Ok(()), "{glibc}");
        }
    }

    #[test]
    fn each_missing_floor_refuses_with_its_own_code() {
        let mut old_kernel = facts(Some("2.36"));
        old_kernel.group_signal = Err("EINVAL".into());
        let refused = judge(&old_kernel).unwrap_err();
        assert_eq!(refused.code(), "kernel_feature_missing");
        assert!(refused.to_string().contains("6.9"), "{refused}");
        for old in ["2.33", "2.31"] {
            let refused = judge(&facts(Some(old))).unwrap_err();
            assert_eq!(refused.code(), "glibc_below_floor", "{old}");
            assert!(refused.to_string().contains("2.34"), "{refused}");
        }
        assert_eq!(judge(&facts(None)).unwrap_err().code(), "glibc_missing");
    }

    #[test]
    fn this_host_can_be_observed() {
        let observed = observe();
        assert!(observed.glibc.is_some() || cfg!(not(target_env = "gnu")));
    }
}
