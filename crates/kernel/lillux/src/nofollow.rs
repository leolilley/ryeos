//! Descriptor-relative operations that never follow a symbolic link.
//!
//! A caller that walks a path one component at a time, from a pinned starting
//! directory, cannot be redirected by a link planted in the middle of the path
//! or swapped in between two calls. These helpers are the one place the
//! operating-system spelling of that walk lives: each takes the already-open
//! parent directory and a single name, returns the `std::io::Error` the system
//! gave, and leaves the error's meaning (not found, already exists, not a
//! directory) to the caller.

use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};

/// How every directory in the walk is opened: read-only, as a directory,
/// refusing a link in its last component, closed on exec and never blocking.
const DIRECTORY_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;

fn file_from(descriptor: libc::c_int) -> io::Result<File> {
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor was just returned open by the system call and
    // nothing else owns it.
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Open the directory a walk starts from: `/` for an absolute path, `.` for a
/// relative one.
pub fn open_start_directory(absolute: bool) -> io::Result<File> {
    let start: &CStr = if absolute { c"/" } else { c"." };
    // SAFETY: `start` is a NUL-terminated static string.
    file_from(unsafe { libc::open(start.as_ptr(), DIRECTORY_FLAGS) })
}

/// Open the directory `name` inside `parent`, refusing a symbolic link.
pub fn open_child_directory(parent: &File, name: &CStr) -> io::Result<File> {
    // SAFETY: `parent` is an open descriptor and `name` is NUL-terminated.
    file_from(unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), DIRECTORY_FLAGS) })
}

/// Create the directory `name` inside `parent` with `mode` (before the umask).
pub fn create_child_directory(parent: &File, name: &CStr, mode: u32) -> io::Result<()> {
    // SAFETY: `parent` is an open descriptor and `name` is NUL-terminated.
    check(unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), mode as libc::mode_t) })
}

/// Open the file `name` inside `parent`, refusing a symbolic link, closed on
/// exec and never blocking. `create` makes it, with that mode, when absent.
pub fn open_child_file(
    parent: &File,
    name: &CStr,
    writable: bool,
    create: Option<u32>,
) -> io::Result<File> {
    let access = if writable {
        libc::O_RDWR
    } else {
        libc::O_RDONLY
    };
    let flags = access
        | libc::O_NOFOLLOW
        | libc::O_CLOEXEC
        | libc::O_NONBLOCK
        | if create.is_some() { libc::O_CREAT } else { 0 };
    let descriptor = match create {
        // SAFETY: `parent` is an open descriptor and `name` is NUL-terminated.
        Some(mode) => unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                flags,
                mode as libc::c_uint,
            )
        },
        // SAFETY: as above; no mode is read without `O_CREAT`.
        None => unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) },
    };
    file_from(descriptor)
}

/// Create the file `name` inside `parent`, write-only, failing when it
/// exists, refusing a symbolic link and closed on exec.
pub fn create_new_child_file(parent: &File, name: &CStr, mode: u32) -> io::Result<File> {
    // SAFETY: `parent` is an open descriptor and `name` is NUL-terminated.
    file_from(unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    })
}

/// Rename `from` to `to`, both inside `parent`, replacing `to` atomically.
pub fn rename_child(parent: &File, from: &CStr, to: &CStr) -> io::Result<()> {
    // SAFETY: `parent` is an open descriptor and both names are NUL-terminated.
    check(unsafe {
        libc::renameat(
            parent.as_raw_fd(),
            from.as_ptr(),
            parent.as_raw_fd(),
            to.as_ptr(),
        )
    })
}

/// Remove the non-directory entry `name` inside `parent`.
pub fn remove_child_file(parent: &File, name: &CStr) -> io::Result<()> {
    // SAFETY: `parent` is an open descriptor and `name` is NUL-terminated.
    check(unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::io::{Read as _, Write as _};

    fn name(text: &str) -> CString {
        CString::new(text).unwrap()
    }

    fn open_dir(path: &std::path::Path) -> File {
        let mut directory = open_start_directory(true).unwrap();
        for component in path.components().skip(1) {
            let component = name(component.as_os_str().to_str().unwrap());
            directory = open_child_directory(&directory, &component).unwrap();
        }
        directory
    }

    #[test]
    fn a_directory_walk_refuses_a_link_and_reports_what_is_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let parent = open_dir(&root);
        create_child_directory(&parent, &name("real"), 0o777).unwrap();
        assert_eq!(
            create_child_directory(&parent, &name("real"), 0o777)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
        assert!(open_child_directory(&parent, &name("real")).is_ok());
        assert!(open_child_directory(&parent, &name("link")).is_err());
        assert_eq!(
            open_child_directory(&parent, &name("absent"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        std::fs::write(root.join("plain"), b"x").unwrap();
        assert!(open_child_directory(&parent, &name("plain")).is_err());
    }

    #[test]
    fn a_file_open_refuses_a_link_creates_on_request_and_replaces_by_rename() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let parent = open_dir(&root);
        assert_eq!(
            open_child_file(&parent, &name("ref"), false, None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let mut made = open_child_file(&parent, &name("ref"), true, Some(0o666)).unwrap();
        made.write_all(b"one").unwrap();
        std::os::unix::fs::symlink(root.join("ref"), root.join("ref-link")).unwrap();
        assert!(open_child_file(&parent, &name("ref-link"), false, None).is_err());

        let mut temp = create_new_child_file(&parent, &name("temp"), 0o666).unwrap();
        temp.write_all(b"two").unwrap();
        assert_eq!(
            create_new_child_file(&parent, &name("temp"), 0o666)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        rename_child(&parent, &name("temp"), &name("ref")).unwrap();
        let mut text = String::new();
        open_child_file(&parent, &name("ref"), false, None)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "two");
        remove_child_file(&parent, &name("ref")).unwrap();
        assert!(!root.join("ref").exists());
        assert_eq!(
            remove_child_file(&parent, &name("ref")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
