//! Observation of one entry of a directory tree without following links.
//!
//! Callers that must hold a tree to an exact shape (kind, owner, permission
//! bits) read it through these two functions, so the OS-specific metadata
//! interpretation stays in Lillux.

use std::fs::File;
use std::path::Path;

use anyhow::Result;

/// What an entry is, from `lstat`. A symlink, device, fifo or socket is
/// `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeEntryKind {
    Directory,
    RegularFile,
    Other,
}

/// The kind, owner and permission bits of one entry, as `lstat` reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeEntryObservation {
    pub kind: TreeEntryKind,
    /// Numeric owner of the entry.
    pub owner: u32,
    /// Permission bits including setuid, setgid and sticky (mask `0o7777`).
    pub mode: u32,
    /// Size in bytes; meaningful for regular files.
    pub size: u64,
}

impl TreeEntryObservation {
    /// Whether group or other may write the entry.
    pub fn group_or_other_writable(&self) -> bool {
        self.mode & 0o022 != 0
    }
}

/// Observe `path` with `lstat`; a final symlink is reported as `Other`, never
/// followed.
pub fn observe_tree_entry_no_follow(path: &Path) -> Result<TreeEntryObservation> {
    #[cfg(not(unix))]
    {
        let _ = path;
        anyhow::bail!("tree entry observation is unavailable on this platform")
    }
    #[cfg(unix)]
    {
        use anyhow::Context as _;
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let metadata = std::fs::symlink_metadata(path)
            .with_context(|| format!("observe tree entry {}", path.display()))?;
        let file_type = metadata.file_type();
        let kind = if file_type.is_dir() {
            TreeEntryKind::Directory
        } else if file_type.is_file() {
            TreeEntryKind::RegularFile
        } else {
            TreeEntryKind::Other
        };
        Ok(TreeEntryObservation {
            kind,
            owner: metadata.uid(),
            mode: metadata.permissions().mode() & 0o7777,
            size: metadata.len(),
        })
    }
}

/// Open a regular file for reading without following a final symlink, and
/// return what was opened. The descriptor is checked to be a regular file, so
/// a path swapped for a link or special file between observation and open is
/// refused.
pub fn open_tree_regular_file_no_follow(path: &Path) -> Result<(File, TreeEntryObservation)> {
    #[cfg(not(unix))]
    {
        let _ = path;
        anyhow::bail!("tree file open is unavailable on this platform")
    }
    #[cfg(unix)]
    {
        use anyhow::Context as _;
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
            .with_context(|| format!("open tree file {}", path.display()))?;
        let metadata = file
            .metadata()
            .with_context(|| format!("observe open tree file {}", path.display()))?;
        anyhow::ensure!(
            metadata.file_type().is_file(),
            "tree entry {} is not a regular file",
            path.display()
        );
        let observation = TreeEntryObservation {
            kind: TreeEntryKind::RegularFile,
            owner: metadata.uid(),
            mode: metadata.permissions().mode() & 0o7777,
            size: metadata.len(),
        };
        Ok((file, observation))
    }
}

/// Create the directory `path` (its parent must exist) with exactly `mode`,
/// whatever the process umask: it is created with `mode` and then set to
/// `mode`. An existing directory is an error.
pub fn create_directory_exact_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        anyhow::bail!("exact directory modes are unavailable on this platform")
    }
    #[cfg(unix)]
    {
        use anyhow::Context as _;
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        std::fs::DirBuilder::new()
            .mode(mode)
            .create(path)
            .with_context(|| format!("create directory {}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("set mode of {}", path.display()))
    }
}

/// Set `root` and every directory below it to mode `0o755`, whatever umask
/// they were created under. Links are never followed and non-directories are
/// left alone.
pub fn set_tree_directory_modes(root: &Path) -> Result<()> {
    #[cfg(not(unix))]
    {
        let _ = root;
        anyhow::bail!("tree directory modes are unavailable on this platform")
    }
    #[cfg(unix)]
    {
        use anyhow::Context as _;
        use std::os::unix::fs::PermissionsExt as _;
        let metadata = std::fs::symlink_metadata(root)
            .with_context(|| format!("observe {}", root.display()))?;
        if !metadata.file_type().is_dir() {
            return Ok(());
        }
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("set mode of {}", root.display()))?;
        for entry in std::fs::read_dir(root).with_context(|| format!("read {}", root.display()))? {
            set_tree_directory_modes(&entry?.path())?;
        }
        Ok(())
    }
}

/// Create a symbolic link at `link` pointing to `target`, as a tree copy
/// recreates one. The target is written as given and never resolved. An
/// existing `link` is an error.
pub fn create_tree_symlink(target: &Path, link: &Path) -> Result<()> {
    #[cfg(not(unix))]
    {
        let _ = (target, link);
        anyhow::bail!("symbolic links are unavailable on this platform")
    }
    #[cfg(unix)]
    {
        use anyhow::Context as _;
        std::os::unix::fs::symlink(target, link)
            .with_context(|| format!("create symbolic link {}", link.display()))
    }
}

/// Helpers that build odd tree shapes for tests in other crates.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use std::path::Path;

    /// Set the permission bits of `path`.
    pub fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }

    /// Create a symbolic link at `link` pointing to `target`.
    pub fn make_symlink(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::unix::fs::symlink(target, link)
    }

    /// Set the process umask and return the previous one. The umask is
    /// process-wide: call it only in a process that owns it, such as a test
    /// re-executed as its own child.
    pub fn set_process_umask(mask: u32) -> u32 {
        // SAFETY: umask takes and returns a plain mode and cannot fail.
        unsafe { libc::umask(mask as libc::mode_t) as u32 }
    }

    /// True when the close-on-exec flag is set on `descriptor`.
    pub fn is_close_on_exec(descriptor: &impl std::os::fd::AsRawFd) -> std::io::Result<bool> {
        // SAFETY: F_GETFD only observes the descriptor `descriptor` keeps open for the call.
        let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
        if flags < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(flags & libc::FD_CLOEXEC != 0)
        }
    }

    /// Duplicate `descriptor` onto the lowest free descriptor at or above `minimum`, close-on-exec.
    /// The caller owns the returned descriptor.
    pub fn duplicate_close_on_exec_at_or_above(
        descriptor: std::os::fd::RawFd,
        minimum: i32,
    ) -> std::io::Result<std::os::fd::RawFd> {
        // SAFETY: F_DUPFD_CLOEXEC takes only integers.
        let duplicate = unsafe { libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, minimum) };
        if duplicate < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(duplicate)
        }
    }

    /// A pipe whose two ends are close-on-exec and non-blocking: `(read end, write end)`.
    pub fn nonblocking_pipe() -> std::io::Result<(std::fs::File, std::fs::File)> {
        use std::os::fd::FromRawFd as _;
        let mut descriptors = [-1; 2];
        // SAFETY: `pipe2` fills the two-element array it is given.
        if unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: both descriptors are fresh and owned by nothing else.
        Ok(unsafe {
            (
                std::fs::File::from_raw_fd(descriptors[0]),
                std::fs::File::from_raw_fd(descriptors[1]),
            )
        })
    }

    /// Set only the modification time of `path` to `seconds` and `nanoseconds`, leaving the access time as it is.
    pub fn set_modification_time(
        path: &Path,
        seconds: i64,
        nanoseconds: i64,
    ) -> std::io::Result<()> {
        use std::os::unix::ffi::OsStrExt as _;
        let name = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let times = [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            libc::timespec {
                tv_sec: seconds as libc::time_t,
                tv_nsec: nanoseconds as _,
            },
        ];
        // SAFETY: a valid NUL-terminated path and a two-element timespec array.
        if unsafe { libc::utimensat(libc::AT_FDCWD, name.as_ptr(), times.as_ptr(), 0) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    /// Create a named pipe at `path`.
    pub fn make_fifo(path: &Path) -> std::io::Result<()> {
        use std::os::unix::ffi::OsStrExt as _;
        let name = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        // SAFETY: a valid NUL-terminated path and a plain mode.
        if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tree_symlink_points_at_its_target_unresolved_and_never_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        create_tree_symlink(Path::new("missing/target.txt"), &link).unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_link(&link).unwrap(),
            Path::new("missing/target.txt")
        );
        assert!(create_tree_symlink(Path::new("other"), &link).is_err());
        assert_eq!(
            std::fs::read_link(&link).unwrap(),
            Path::new("missing/target.txt")
        );
    }
}
