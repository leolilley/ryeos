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
