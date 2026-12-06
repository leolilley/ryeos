//! Whether this process can do what the isolation adapter needs first: create
//! a user namespace and map itself in it. The check forks a child that does the
//! same calls the adapter does, so a host that refuses them (an AppArmor
//! restriction on unprivileged user namespaces, a sysctl, a missing kernel
//! feature) is found without keys, bundles or any write. The result names the
//! stage that failed and the host fact behind it; what to do about it is the
//! caller's to say.

/// Why an unprivileged user namespace could not be set up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernsRefusal {
    /// The step that failed: `unshare`, `setgroups` or `uid_map`.
    pub stage: &'static str,
    /// The errno the step failed with.
    pub errno: i32,
    /// The kernel's AppArmor restriction on unprivileged user namespaces is
    /// switched on (`kernel.apparmor_restrict_unprivileged_userns` is 1).
    pub apparmor_restricted: bool,
}

impl std::fmt::Display for UsernsRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the {} step of creating an unprivileged user namespace failed with errno {}",
            self.stage, self.errno
        )
    }
}

impl std::error::Error for UsernsRefusal {}

const STAGES: [&str; 3] = ["unshare", "setgroups", "uid_map"];

/// Decode the child's report: one stage byte (0 for success, else 1 to 3) and
/// the errno as two little-endian bytes. Anything else is not a report.
fn decode_report(bytes: &[u8], apparmor_restricted: bool) -> Result<(), UsernsRefusal> {
    match bytes {
        [0, ..] => Ok(()),
        [stage @ 1..=3, low, high, ..] => Err(UsernsRefusal {
            stage: STAGES[usize::from(*stage) - 1],
            errno: i32::from(u16::from_le_bytes([*low, *high])),
            apparmor_restricted,
        }),
        _ => Err(UsernsRefusal {
            stage: "probe",
            errno: 0,
            apparmor_restricted,
        }),
    }
}

/// Probe the host as this process: can it create a user namespace and map its
/// own uid, the first thing the isolation adapter does?
#[cfg(target_os = "linux")]
pub fn probe_unprivileged_user_namespace() -> Result<(), UsernsRefusal> {
    use std::ffi::CString;

    let apparmor_restricted =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .map(|value| value.trim() == "1")
            .unwrap_or(false);
    let uid = unsafe { libc::getuid() };
    let setgroups = CString::new("/proc/self/setgroups").expect("static path");
    let uid_map_path = CString::new("/proc/self/uid_map").expect("static path");
    let uid_map = CString::new(format!("0 {uid} 1")).expect("digits");
    let mut pipe = [0_i32; 2];
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(UsernsRefusal {
            stage: "probe",
            errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            apparmor_restricted,
        });
    }
    let [read_end, write_end] = pipe;
    let child = unsafe { libc::fork() };
    if child < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        unsafe {
            libc::close(read_end);
            libc::close(write_end);
        }
        return Err(UsernsRefusal {
            stage: "probe",
            errno,
            apparmor_restricted,
        });
    }
    if child == 0 {
        // Only async-signal-safe calls from here: the process may have had
        // other threads at the fork.
        let report = |stage: u8, errno: i32| -> ! {
            let errno = errno as u16;
            let bytes = [stage, (errno & 0xff) as u8, (errno >> 8) as u8];
            unsafe {
                libc::write(write_end, bytes.as_ptr().cast(), bytes.len());
                libc::_exit(0);
            }
        };
        let write_file = |path: &CString, data: &[u8]| -> Result<(), i32> {
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
            }
            let written = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            unsafe { libc::close(fd) };
            if written < 0 || written as usize != data.len() {
                return Err(errno);
            }
            Ok(())
        };
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
            report(
                1,
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            );
        }
        if let Err(errno) = write_file(&setgroups, b"deny") {
            report(2, errno);
        }
        if let Err(errno) = write_file(&uid_map_path, uid_map.as_bytes()) {
            report(3, errno);
        }
        report(0, 0);
    }
    unsafe { libc::close(write_end) };
    let mut bytes = [0_u8; 3];
    let read = unsafe { libc::read(read_end, bytes.as_mut_ptr().cast(), bytes.len()) };
    unsafe { libc::close(read_end) };
    let mut status = 0;
    unsafe { libc::waitpid(child, &mut status, 0) };
    let length = usize::try_from(read).unwrap_or(0);
    decode_report(&bytes[..length], apparmor_restricted)
}

/// This host has no user namespaces to probe.
#[cfg(not(target_os = "linux"))]
pub fn probe_unprivileged_user_namespace() -> Result<(), UsernsRefusal> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zero_report_is_success() {
        assert_eq!(decode_report(&[0, 0, 0], false), Ok(()));
    }

    #[test]
    fn a_stage_report_names_the_step_and_the_errno() {
        let refusal = decode_report(&[2, 13, 0], true).unwrap_err();
        assert_eq!(refusal.stage, "setgroups");
        assert_eq!(refusal.errno, 13);
        assert!(refusal.apparmor_restricted);
        assert_eq!(
            decode_report(&[1, 1, 0], false).unwrap_err().stage,
            "unshare"
        );
        assert_eq!(decode_report(&[3, 1, 1], false).unwrap_err().errno, 257);
    }

    #[test]
    fn a_missing_or_short_report_is_a_probe_failure_never_success() {
        assert_eq!(decode_report(&[], false).unwrap_err().stage, "probe");
        assert_eq!(decode_report(&[9, 0, 0], false).unwrap_err().stage, "probe");
        assert_eq!(decode_report(&[2], false).unwrap_err().stage, "probe");
    }
}
