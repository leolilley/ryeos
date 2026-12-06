//! Dumpability of the current process.
//!
//! A process that holds unlocked key material clears its dumpable flag so
//! that no other process of the same account can read its memory through
//! `/proc/<pid>/mem` or attach to it with ptrace. The flag is cleared by the
//! exec of a new image, and a forked child keeps the cleared flag until it
//! execs, so a non-dumpable process cannot write its own `/proc/self`
//! identity files.

/// Clear the dumpable flag of the current process and read it back.
///
/// Fails when the kernel refuses the change or the readback is not 0.
pub fn make_current_process_non_dumpable() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(format!(
                "clear the process dumpable flag: {}",
                std::io::Error::last_os_error()
            ));
        }
        match current_process_dumpable()? {
            false => Ok(()),
            true => Err("the process is still dumpable after clearing the flag".to_owned()),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("clearing the process dumpable flag is unavailable on this OS".to_owned())
    }
}

/// Whether the current process is dumpable, as the kernel reports it.
pub fn current_process_dumpable() -> Result<bool, String> {
    #[cfg(target_os = "linux")]
    {
        let value = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        if value < 0 {
            return Err(format!(
                "read the process dumpable flag: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(value != 0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("reading the process dumpable flag is unavailable on this OS".to_owned())
    }
}

/// What this process has done to protect the key material it holds, as the
/// kernel reports it now.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProcessHardening {
    /// The dumpable flag is clear: no same-account process can read this
    /// process's memory or attach to it.
    pub non_dumpable: Option<bool>,
    /// No exec can gain privilege.
    pub no_new_privs: Option<bool>,
    /// Kilobytes of this process's memory locked in RAM (`VmLck`).
    pub memory_locked_kib: Option<u64>,
    /// The soft limit on locked memory, in bytes, or `unlimited`.
    pub memlock_limit: Option<String>,
}

/// Read the current process's hardening. A value the host cannot report is
/// `None`, never guessed.
pub fn current_process_hardening() -> ProcessHardening {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let field = |name: &str| {
            status.lines().find_map(|line| {
                line.strip_prefix(name)
                    .and_then(|rest| rest.strip_prefix(':'))
                    .map(|rest| rest.trim().to_owned())
            })
        };
        let memlock_limit = std::fs::read_to_string("/proc/self/limits")
            .ok()
            .and_then(|limits| {
                limits
                    .lines()
                    .find(|line| line.starts_with("Max locked memory"))
                    .and_then(|line| line["Max locked memory".len()..].split_whitespace().next())
                    .map(str::to_owned)
            });
        ProcessHardening {
            non_dumpable: current_process_dumpable().ok().map(|dumpable| !dumpable),
            no_new_privs: field("NoNewPrivs").map(|value| value == "1"),
            memory_locked_kib: field("VmLck")
                .and_then(|value| value.split_whitespace().next().map(str::to_owned))
                .and_then(|kib| kib.parse().ok()),
            memlock_limit,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        ProcessHardening {
            non_dumpable: None,
            no_new_privs: None,
            memory_locked_kib: None,
            memlock_limit: None,
        }
    }
}
