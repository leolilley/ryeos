//! Reading one process's procfs files as one process.
//!
//! Reading `/proc/<pid>/status` and then `/proc/<pid>/cmdline` by path can
//! pair one process's status with a later process that reused the pid. This
//! opens the process's directory once and reads each file relative to that
//! descriptor, so every read describes the same process; once it has exited,
//! the reads fail.

use std::path::Path;

/// One open `/proc/<pid>` directory.
pub(crate) struct ProcessDirectory {
    #[cfg(unix)]
    directory: std::os::fd::OwnedFd,
}

impl ProcessDirectory {
    /// Open a process directory, or `None` when it is gone or unreadable.
    pub(crate) fn open(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::fd::FromRawFd as _;
            use std::os::unix::ffi::OsStrExt as _;
            let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
            // SAFETY: a NUL-terminated path; the descriptor is owned below.
            let fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return None;
            }
            // SAFETY: `fd` was just opened and is owned by nothing else.
            Some(Self {
                directory: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
            })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            None
        }
    }

    /// Read at most `maximum` bytes of one file of this process as UTF-8, or
    /// `None` when the process has gone or the file is unreadable.
    pub(crate) fn read_bounded(&self, name: &str, maximum: u64) -> Option<String> {
        #[cfg(unix)]
        {
            use std::io::Read as _;
            use std::os::fd::{AsRawFd as _, FromRawFd as _};
            if name.contains('/') {
                return None;
            }
            let name = std::ffi::CString::new(name).ok()?;
            // SAFETY: a NUL-terminated single component relative to an owned
            // directory descriptor; the result is owned below.
            let fd = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                )
            };
            if fd < 0 {
                return None;
            }
            // SAFETY: `fd` was just opened and is owned by nothing else.
            let file = unsafe { std::fs::File::from_raw_fd(fd) };
            let mut bytes = Vec::new();
            file.take(maximum).read_to_end(&mut bytes).ok()?;
            String::from_utf8(bytes).ok()
        }
        #[cfg(not(unix))]
        {
            let _ = (name, maximum);
            None
        }
    }
}

/// A process file that holds more than the caller allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProcFileTooLarge;

impl ProcessDirectory {
    /// Like `read_bounded`, but a file longer than `maximum` is reported as
    /// too large instead of being cut short: `Ok(None)` is a gone process or
    /// an unreadable file, `Err` is a file over the bound.
    pub(crate) fn read_within(
        &self,
        name: &str,
        maximum: u64,
    ) -> Result<Option<String>, ProcFileTooLarge> {
        // One byte past the bound shows whether the file ends inside it.
        match self.read_bounded(name, maximum.saturating_add(1)) {
            Some(text) if text.len() as u64 > maximum => Err(ProcFileTooLarge),
            other => Ok(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_this_process_and_refuses_a_gone_one_or_a_path() {
        let current = ProcessDirectory::open(Path::new("/proc/self")).unwrap();
        let status = current.read_bounded("status", 16 * 1024).unwrap();
        assert!(status.contains("Uid:"));
        assert!(current.read_bounded("../self/status", 16 * 1024).is_none());
        assert!(current.read_bounded("no-such-file", 16).is_none());
        assert_eq!(current.read_within("status", 4), Err(ProcFileTooLarge));
        assert!(current.read_within("status", 16 * 1024).unwrap().is_some());
        assert_eq!(current.read_within("no-such-file", 16), Ok(None));
        assert!(ProcessDirectory::open(Path::new("/proc/no-such-process")).is_none());
    }
}
