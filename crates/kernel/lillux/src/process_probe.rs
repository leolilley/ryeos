//! Named process and process-group calls the daemon's process module needs:
//! inspecting a process group, probing liveness, pinning a process by
//! descriptor and signalling it through that descriptor.
//!
//! Each helper keeps the errors of the call it wraps. Outcomes a caller
//! branches on (a process that is gone, a pinning call the kernel does not
//! offer) are variants, so no caller names an errno.

use std::io;

/// The process group of `pid`, or `None` when no such process exists.
pub fn process_group_of(pid: i32) -> io::Result<Option<i32>> {
    // SAFETY: `getpgid` reads kernel state and takes no pointers.
    let group = unsafe { libc::getpgid(pid) };
    if group >= 0 {
        return Ok(Some(group));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(None)
    } else {
        Err(error)
    }
}

/// The calling process's effective user id.
#[cfg(unix)]
pub fn effective_user_id() -> u32 {
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// The calling process's real user id.
#[cfg(unix)]
pub fn real_user_id() -> u32 {
    // SAFETY: `getuid` takes no arguments and cannot fail.
    unsafe { libc::getuid() }
}

/// The calling process's own process group.
pub fn own_process_group() -> i64 {
    // SAFETY: `getpgid(0)` reads kernel state and takes no pointers.
    i64::from(unsafe { libc::getpgid(0) })
}

/// Whether `pid` names a live process the caller may signal or see: a signal
/// of zero is delivered to nothing. A process that exists but belongs to
/// another user counts as live. `pid` may be negative, naming a group: the
/// probe delivers nothing, so it cannot reach every process the way a real
/// signal to such a target would.
pub fn process_is_live(pid: i32) -> io::Result<bool> {
    // SAFETY: signal zero performs only the existence and permission check.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ESRCH) => Ok(false),
        Some(libc::EPERM) => Ok(true),
        _ => Err(error),
    }
}

fn refuse_broad_target(what: &str, value: i32) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("refused to signal {what} {value}: it would reach more than one process"),
    )
}

/// Send `signal` to the process `pid`. A `pid` of zero or less names a group
/// or every process to `kill`, so it is refused (use [`process_is_live`] to
/// probe a group, [`signal_process_group`] to signal one).
pub fn signal_process(pid: i32, signal: i32) -> io::Result<()> {
    if pid <= 0 {
        return Err(refuse_broad_target("process", pid));
    }
    // SAFETY: `kill` takes no pointers.
    if unsafe { libc::kill(pid, signal) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Send `signal` to every process of the group `pgid`. A `pgid` of one or
/// less is refused: group 1 with `kill` reaches every process the caller may
/// signal, and group 0 is the caller's own.
pub fn signal_process_group(pgid: i32, signal: i32) -> io::Result<()> {
    if pgid <= 1 {
        return Err(refuse_broad_target("process group", pgid));
    }
    // SAFETY: `kill` takes no pointers.
    if unsafe { libc::kill(-pgid, signal) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Make the calling process the leader of a new process group. Safe to call
/// between fork and exec: it is one system call.
pub fn become_process_group_leader() -> io::Result<()> {
    // SAFETY: `setpgid(0, 0)` takes no pointers.
    if unsafe { libc::setpgid(0, 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// How pinning a process by descriptor ended.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub enum PidfdOpen {
    Opened(std::os::fd::OwnedFd),
    /// The process is already gone.
    AlreadyDead,
    /// The kernel does not offer a descriptor for it.
    Unavailable,
}

/// Open a descriptor that pins the process `pid`.
#[cfg(target_os = "linux")]
pub fn pidfd_open(pid: i32) -> PidfdOpen {
    use std::os::fd::FromRawFd;
    // SAFETY: `pidfd_open` takes a pid and flags and no pointers.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) } as i32;
    if fd < 0 {
        return match io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => PidfdOpen::AlreadyDead,
            _ => PidfdOpen::Unavailable,
        };
    }
    // SAFETY: `pidfd_open` returned a new descriptor that nothing else owns.
    PidfdOpen::Opened(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// How signalling through a pinning descriptor ended.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PidfdSignal {
    Delivered,
    AlreadyDead,
    Failed,
}

/// Which target a descriptor signal addresses.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PidfdTarget {
    /// The pinned process.
    Process,
    /// The pinned process's whole group, addressed through the descriptor's
    /// own reference so a reused number cannot be hit.
    ProcessGroup,
}

/// Send `signal` through the pinning descriptor `pidfd`.
#[cfg(target_os = "linux")]
pub fn pidfd_signal(
    pidfd: std::os::fd::BorrowedFd<'_>,
    signal: i32,
    target: PidfdTarget,
) -> PidfdSignal {
    use std::os::fd::AsRawFd;
    let flags = match target {
        PidfdTarget::Process => 0,
        PidfdTarget::ProcessGroup => libc::PIDFD_SIGNAL_PROCESS_GROUP,
    };
    // SAFETY: the descriptor is borrowed and open; the siginfo pointer is null.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            flags,
        )
    };
    if result == 0 {
        return PidfdSignal::Delivered;
    }
    if io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        PidfdSignal::AlreadyDead
    } else {
        PidfdSignal::Failed
    }
}

/// Whether the process pinned by `pidfd` has exited.
#[cfg(target_os = "linux")]
pub fn pidfd_has_exited(pidfd: std::os::fd::BorrowedFd<'_>) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    let mut pollfd = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: `pollfd` is one valid, initialised entry.
        let result = unsafe { libc::poll(&mut pollfd, 1, 0) };
        if result >= 0 {
            return Ok(result > 0 && pollfd.revents & (libc::POLLIN | libc::POLLHUP) != 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    #[test]
    fn the_calling_process_is_live_and_in_its_own_group() {
        let pid = std::process::id() as i32;
        assert!(process_is_live(pid).unwrap());
        let group = process_group_of(pid).unwrap().expect("own group");
        assert_eq!(i64::from(group), own_process_group());
    }

    #[test]
    fn a_signal_that_would_reach_more_than_one_process_is_refused() {
        for pid in [0, -1, -4242, i32::MIN] {
            let error = signal_process(pid, libc::SIGKILL).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "pid {pid}");
        }
        for pgid in [1, 0, -1, i32::MIN] {
            let error = signal_process_group(pgid, libc::SIGKILL).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "pgid {pgid}");
        }
    }

    #[test]
    fn a_reaped_process_is_gone() {
        let mut child = Command::new("true").spawn().unwrap();
        let pid = child.id() as i32;
        child.wait().unwrap();
        assert!(!process_is_live(pid).unwrap());
        assert_eq!(process_group_of(pid).unwrap(), None);
    }

    #[test]
    fn a_group_leader_is_signalled_as_a_group_and_pinned_by_descriptor() {
        let mut child = unsafe {
            Command::new("sleep")
                .arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .pre_exec(become_process_group_leader)
                .spawn()
                .unwrap()
        };
        let pid = child.id() as i32;
        assert_eq!(process_group_of(pid).unwrap(), Some(pid));
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsFd;
            let PidfdOpen::Opened(pidfd) = pidfd_open(pid) else {
                // Kernels without pidfd_open cannot run this half.
                signal_process_group(pid, libc::SIGKILL).unwrap();
                child.wait().unwrap();
                return;
            };
            assert!(!pidfd_has_exited(pidfd.as_fd()).unwrap());
            assert_eq!(
                pidfd_signal(pidfd.as_fd(), libc::SIGKILL, PidfdTarget::ProcessGroup),
                PidfdSignal::Delivered
            );
            child.wait().unwrap();
            assert!(pidfd_has_exited(pidfd.as_fd()).unwrap());
            assert_eq!(
                pidfd_signal(pidfd.as_fd(), 0, PidfdTarget::Process),
                PidfdSignal::AlreadyDead
            );
        }
        #[cfg(not(target_os = "linux"))]
        {
            signal_process_group(pid, libc::SIGKILL).unwrap();
            child.wait().unwrap();
        }
    }

    #[test]
    fn user_ids_match_the_proc_status_of_this_process() {
        let (real, effective) = (super::real_user_id(), super::effective_user_id());
        #[cfg(target_os = "linux")]
        {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let ids: Vec<u32> = status
                .lines()
                .find(|line| line.starts_with("Uid:"))
                .unwrap()
                .split_whitespace()
                .skip(1)
                .map(|value| value.parse().unwrap())
                .collect();
            assert_eq!((real, effective), (ids[0], ids[1]));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (real, effective);
    }
}
