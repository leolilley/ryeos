//! A directory tree held open by one descriptor, listed and pruned without
//! ever following a link or creating anything.
//!
//! Every step below the root is an `openat`/`unlinkat`/`fstatat` against a
//! descriptor already held, so a directory swapped for a link between two
//! steps cannot redirect a later one: the root is opened by its path once, and
//! nothing under it is looked up by path again.

#[cfg(unix)]
use std::ffi::{CString, OsStr, OsString};
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::ffi::{OsStrExt, OsStringExt};
#[cfg(unix)]
use std::path::{Component, Path, PathBuf};

/// A pinned directory whose contents can be listed and removed relative to it.
#[cfg(unix)]
pub struct PinnedTree {
    root: OwnedFd,
}

#[cfg(unix)]
fn cstring(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

#[cfg(unix)]
fn open_dir_at(parent: libc::c_int, name: &CString) -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::openat(
            parent,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(unix)]
fn is_directory_at(parent: libc::c_int, name: &CString) -> io::Result<bool> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let status =
        unsafe { libc::fstatat(parent, name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stat.st_mode & libc::S_IFMT == libc::S_IFDIR)
}

/// The names in a directory held by `fd`, without `.` and `..`.
#[cfg(unix)]
fn names_in(fd: libc::c_int) -> io::Result<Vec<OsString>> {
    // `fdopendir` takes ownership of the descriptor it is given; a duplicate
    // keeps the caller's descriptor open.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    let dir = unsafe { libc::fdopendir(dup) };
    if dir.is_null() {
        let error = io::Error::last_os_error();
        unsafe { libc::close(dup) };
        return Err(error);
    }
    // A duplicate shares the open file's read position; start from the top.
    unsafe { libc::rewinddir(dir) };
    let mut names = Vec::new();
    loop {
        unsafe { *libc::__errno_location() = 0 };
        let entry = unsafe { libc::readdir(dir) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            unsafe { libc::closedir(dir) };
            if error.raw_os_error().unwrap_or(0) != 0 {
                return Err(error);
            }
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes != b"." && bytes != b".." {
            names.push(OsString::from_vec(bytes.to_vec()));
        }
    }
    Ok(names)
}

#[cfg(unix)]
impl PinnedTree {
    /// Open `root` (its last component without following a link). A missing
    /// root is `None`.
    pub fn open(root: &Path) -> io::Result<Option<Self>> {
        let path = cstring(root.as_os_str())?;
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(error)
            };
        }
        Ok(Some(Self {
            root: unsafe { OwnedFd::from_raw_fd(fd) },
        }))
    }

    /// Every path below the root, relative to it, directories before what they
    /// hold. Links are listed, never entered.
    pub fn list(&self) -> io::Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        Self::walk(self.root.as_raw_fd(), Path::new(""), &mut out)?;
        Ok(out)
    }

    fn walk(fd: libc::c_int, prefix: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
        for name in names_in(fd)? {
            let c_name = cstring(&name)?;
            let relative = prefix.join(&name);
            let directory = match is_directory_at(fd, &c_name) {
                Ok(directory) => directory,
                // Gone since it was listed.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            out.push(relative.clone());
            if directory {
                let child = open_dir_at(fd, &c_name)?;
                Self::walk(child.as_raw_fd(), &relative, out)?;
            }
        }
        Ok(())
    }

    /// Remove one entry below the root: a file or link is unlinked, a
    /// directory only if it is empty. Each component is opened relative to the
    /// one before it without following links; nothing is created. A missing
    /// entry is already removed.
    pub fn remove(&self, relative: &Path) -> io::Result<()> {
        let mut parts: Vec<&OsStr> = Vec::new();
        for component in relative.components() {
            match component {
                Component::Normal(name) => parts.push(name),
                _ => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
            }
        }
        let Some((last, parents)) = parts.split_last() else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        let mut held: Vec<OwnedFd> = Vec::new();
        for name in parents {
            let parent = held
                .last()
                .map_or(self.root.as_raw_fd(), |fd| fd.as_raw_fd());
            match open_dir_at(parent, &cstring(name)?) {
                Ok(fd) => held.push(fd),
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        let parent = held
            .last()
            .map_or(self.root.as_raw_fd(), |fd| fd.as_raw_fd());
        let last = cstring(last)?;
        let flags = match is_directory_at(parent, &last) {
            Ok(true) => libc::AT_REMOVEDIR,
            Ok(false) => 0,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if unsafe { libc::unlinkat(parent, last.as_ptr(), flags) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                return Ok(());
            }
            return Err(error);
        }
        if unsafe { libc::fsync(parent) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn lists_and_removes_below_the_root_and_never_follows_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), b"x").unwrap();
        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        std::fs::write(dir.path().join("a/b/f"), b"1").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("a/link")).unwrap();
        let tree = PinnedTree::open(dir.path()).unwrap().unwrap();
        let mut listed = tree.list().unwrap();
        listed.sort();
        assert_eq!(
            listed,
            ["a", "a/b", "a/b/f", "a/link"].map(PathBuf::from).to_vec()
        );
        // The link is unlinked, the tree it names is untouched.
        tree.remove(Path::new("a/link")).unwrap();
        assert!(outside.path().join("keep").exists());
        // A non-empty directory is refused; an empty one goes.
        // Listing twice from one pinned root gives the same answer.
        let mut again = tree.list().unwrap();
        again.sort();
        assert_eq!(again.len(), 3);
        assert!(tree.remove(Path::new("a/b")).is_err());
        tree.remove(Path::new("a/b/f")).unwrap();
        tree.remove(Path::new("a/b")).unwrap();
        tree.remove(Path::new("a/b")).unwrap();
        assert!(!dir.path().join("a/b").exists());
    }

    #[test]
    fn an_intermediate_directory_swapped_for_a_link_redirects_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("victim"), b"x").unwrap();
        std::fs::create_dir_all(dir.path().join("a")).unwrap();
        std::fs::write(dir.path().join("a/victim"), b"y").unwrap();
        let tree = PinnedTree::open(dir.path()).unwrap().unwrap();
        // `a` is replaced by a link to the outside tree after the root is held.
        std::fs::remove_dir_all(dir.path().join("a")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("a")).unwrap();
        assert!(tree.remove(Path::new("a/victim")).is_err());
        assert!(outside.path().join("victim").exists());
    }
}
