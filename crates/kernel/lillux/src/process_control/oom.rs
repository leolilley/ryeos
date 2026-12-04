//! Whether the daemon is protected from the kernel's OOM killer, judged once
//! at daemon start, before any job or worker thread exists.
//!
//! The host service starts the daemon at a negative `oom_score_adj` while
//! its start is still privileged, which also pins the floor every job
//! inherits: an unprivileged process cannot lower its score below the floor
//! it was given. The kernel does not expose that floor, so the daemon proves
//! it by trying to go one below its own score: refused with `EACCES` means
//! the floor is pinned. A daemon that still holds `CAP_SYS_RESOURCE` could
//! lower itself and any job it starts, so it is not protected either.
//!
//! The protection is never "the daemon is never killed": a job may tie the
//! daemon's score, and at a tie the kernel picks by memory. A job's own
//! memory ceiling stays the main guarantee.

use std::fmt;
use std::io;

/// `CAP_SYS_RESOURCE`'s bit in the effective capability set.
const CAP_SYS_RESOURCE_BIT: u32 = 24;

/// Why the daemon is not protected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OomUnprotected {
    /// No host service record names a score (the node runs outside one).
    NoHostService,
    /// The score the daemon runs at is not the one its record names.
    Mismatch { expected: i16, found: i16 },
    /// The daemon's score is not negative.
    NotNegative { found: i16 },
    /// The daemon holds `CAP_SYS_RESOURCE`, so it could lower any score.
    Privileged,
    /// Going below the score succeeded: no floor is pinned. The score was
    /// written back.
    FloorNotPinned { score: i16 },
    /// The score or the capability set could not be read or written.
    Unreadable(String),
}

impl OomUnprotected {
    /// The stable reason code.
    pub fn code(&self) -> &'static str {
        match self {
            OomUnprotected::NoHostService => "no_host_service",
            OomUnprotected::Mismatch { .. } => "oom_score_mismatch",
            OomUnprotected::NotNegative { .. } => "oom_score_not_negative",
            OomUnprotected::Privileged => "daemon_privileged",
            OomUnprotected::FloorNotPinned { .. } => "floor_not_pinned",
            OomUnprotected::Unreadable(_) => "oom_score_unreadable",
        }
    }
}

impl fmt::Display for OomUnprotected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OomUnprotected::NoHostService => {
                write!(f, "{}: the node runs outside a host service", self.code())
            }
            OomUnprotected::Mismatch { expected, found } => write!(
                f,
                "{}: the daemon runs at oom_score_adj {found}, its record names {expected}",
                self.code()
            ),
            OomUnprotected::NotNegative { found } => write!(
                f,
                "{}: the daemon runs at oom_score_adj {found}",
                self.code()
            ),
            OomUnprotected::Privileged => write!(
                f,
                "{}: the daemon holds CAP_SYS_RESOURCE and could lower any score",
                self.code()
            ),
            OomUnprotected::FloorNotPinned { score } => write!(
                f,
                "{}: the daemon could go below its oom_score_adj {score}, so jobs could too",
                self.code()
            ),
            OomUnprotected::Unreadable(reason) => write!(f, "{}: {reason}", self.code()),
        }
    }
}

/// The daemon's OOM protection as judged at start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OomProtection {
    /// The daemon runs at its record's negative score and cannot go below it.
    Protected {
        score: i16,
    },
    Missing(OomUnprotected),
}

/// Judge the protection from what was read and one attempt to go below.
/// `lower` writes a score and `restore` writes the original back; both are
/// called only when the read values allow a probe.
pub fn judge_oom_protection(
    expected: Option<i16>,
    found: i16,
    cap_sys_resource: bool,
    lower: impl FnOnce(i16) -> io::Result<()>,
    restore: impl FnOnce(i16) -> io::Result<()>,
) -> OomProtection {
    use OomProtection::Missing;
    let Some(expected) = expected else {
        return Missing(OomUnprotected::NoHostService);
    };
    if found != expected {
        return Missing(OomUnprotected::Mismatch { expected, found });
    }
    if found >= 0 {
        return Missing(OomUnprotected::NotNegative { found });
    }
    if cap_sys_resource {
        return Missing(OomUnprotected::Privileged);
    }
    match lower(found - 1) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            OomProtection::Protected { score: found }
        }
        Err(error) => Missing(OomUnprotected::Unreadable(format!(
            "write oom_score_adj {}: {error}",
            found - 1
        ))),
        Ok(()) => match restore(found) {
            Ok(()) => Missing(OomUnprotected::FloorNotPinned { score: found }),
            Err(error) => Missing(OomUnprotected::Unreadable(format!(
                "write oom_score_adj {found} back after the probe: {error}"
            ))),
        },
    }
}

/// Whether a `/proc/<pid>/status` text grants `CAP_SYS_RESOURCE` effectively.
pub fn status_grants_cap_sys_resource(status: &str) -> Result<bool, String> {
    let hex = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .map(str::trim)
        .ok_or("no CapEff line in the process status")?;
    let bits = u64::from_str_radix(hex, 16).map_err(|error| format!("CapEff {hex:?}: {error}"))?;
    Ok(bits & (1 << CAP_SYS_RESOURCE_BIT) != 0)
}

/// Probe this process. Call once at daemon start, before any job or worker
/// thread: the probe briefly writes this process's own score.
pub fn probe_daemon_oom_protection(expected: Option<i16>) -> OomProtection {
    let read = || -> Result<(i16, bool), String> {
        let score = std::fs::read_to_string("/proc/self/oom_score_adj")
            .map_err(|error| format!("read /proc/self/oom_score_adj: {error}"))?;
        let score: i16 = score
            .trim()
            .parse()
            .map_err(|error| format!("oom_score_adj {:?}: {error}", score.trim()))?;
        let status = std::fs::read_to_string("/proc/self/status")
            .map_err(|error| format!("read /proc/self/status: {error}"))?;
        Ok((score, status_grants_cap_sys_resource(&status)?))
    };
    let (found, privileged) = match read() {
        Ok(read) => read,
        Err(reason) => return OomProtection::Missing(OomUnprotected::Unreadable(reason)),
    };
    let write = |score: i16| std::fs::write("/proc/self/oom_score_adj", format!("{score}\n"));
    judge_oom_protection(expected, found, privileged, write, write)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn denied(_: i16) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }

    fn allowed(_: i16) -> io::Result<()> {
        Ok(())
    }

    #[test]
    fn a_pinned_floor_at_the_records_score_is_protected() {
        assert_eq!(
            judge_oom_protection(Some(-500), -500, false, denied, allowed),
            OomProtection::Protected { score: -500 }
        );
    }

    #[test]
    fn each_unprotected_case_has_its_code() {
        let code = |protection: OomProtection| match protection {
            OomProtection::Missing(reason) => reason.code(),
            OomProtection::Protected { .. } => "protected",
        };
        assert_eq!(
            code(judge_oom_protection(None, -500, false, denied, allowed)),
            "no_host_service"
        );
        assert_eq!(
            code(judge_oom_protection(
                Some(-500),
                -400,
                false,
                denied,
                allowed
            )),
            "oom_score_mismatch"
        );
        assert_eq!(
            code(judge_oom_protection(Some(0), 0, false, denied, allowed)),
            "oom_score_not_negative"
        );
        assert_eq!(
            code(judge_oom_protection(
                Some(-500),
                -500,
                true,
                denied,
                allowed
            )),
            "daemon_privileged"
        );
        assert_eq!(
            code(judge_oom_protection(
                Some(-500),
                -500,
                false,
                allowed,
                allowed
            )),
            "floor_not_pinned"
        );
        let other = |_: i16| Err(io::Error::other("no such file"));
        assert_eq!(
            code(judge_oom_protection(
                Some(-500),
                -500,
                false,
                other,
                allowed
            )),
            "oom_score_unreadable"
        );
    }

    #[test]
    fn a_floor_not_pinned_is_written_back_to_the_original_score() {
        let mut restored = None;
        let protection = judge_oom_protection(Some(-500), -500, false, allowed, |score| {
            restored = Some(score);
            Ok(())
        });
        assert_eq!(
            protection,
            OomProtection::Missing(OomUnprotected::FloorNotPinned { score: -500 })
        );
        assert_eq!(restored, Some(-500));
    }

    #[test]
    fn the_privileged_case_never_writes() {
        let protection = judge_oom_protection(
            Some(-500),
            -500,
            true,
            |_| panic!("a privileged daemon is not probed"),
            |_| panic!("nothing to restore"),
        );
        assert_eq!(
            protection,
            OomProtection::Missing(OomUnprotected::Privileged)
        );
    }

    #[test]
    fn cap_eff_bit_24_is_cap_sys_resource() {
        let status =
            |hex: &str| format!("Name:\tryeosd\nCapInh:\t0000000000000000\nCapEff:\t{hex}\n");
        assert_eq!(
            status_grants_cap_sys_resource(&status("0000000001000000")),
            Ok(true)
        );
        assert_eq!(
            status_grants_cap_sys_resource(&status("000001ffffffffff")),
            Ok(true)
        );
        assert_eq!(
            status_grants_cap_sys_resource(&status("0000000000000000")),
            Ok(false)
        );
        assert_eq!(
            status_grants_cap_sys_resource(&status("0000000000fff000")),
            Ok(false)
        );
        assert!(status_grants_cap_sys_resource("Name:\tx\n").is_err());
    }

    /// The real kernel: an unprivileged process below its own floor is
    /// refused. Skipped where the test itself holds CAP_SYS_RESOURCE.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_kernel_refuses_an_unprivileged_write_below_the_floor() {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        if status_grants_cap_sys_resource(&status).unwrap() {
            return;
        }
        let score: i16 = std::fs::read_to_string("/proc/self/oom_score_adj")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        if score <= -1000 {
            return;
        }
        let refused = std::fs::write("/proc/self/oom_score_adj", format!("{}\n", score - 1));
        if refused.is_ok() {
            // This process's floor was below its score; put it back.
            std::fs::write("/proc/self/oom_score_adj", format!("{score}\n")).unwrap();
            return;
        }
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
}
