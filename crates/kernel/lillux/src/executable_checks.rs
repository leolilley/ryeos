//! Checks on a file a caller is about to run as an executable: how it is opened, whether its mode
//! carries setuid or setgid, and whether Linux file capabilities sit on it.
//!
//! Each helper keeps the error of the call it wraps; outcomes a caller branches on are values.

use std::fs::File;
use std::io;
use std::path::Path;

/// Open `path` for reading, refusing a symbolic link as the LAST component only; a link in a directory
/// on the way is still followed. The descriptor is close-on-exec. Not a general-purpose open: use it
/// only where the caller checks the bytes it then reads from this same handle against a digest it
/// already holds (a guard names the callers).
#[cfg(unix)]
pub fn open_read_no_follow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
}

/// True when `mode` carries the setuid or setgid bit.
#[cfg(unix)]
pub fn has_set_id_bits(mode: u32) -> bool {
    // `mode_t` is narrower than u32 on some targets, so the casts are needed there.
    #[allow(clippy::unnecessary_cast)]
    let set_id = libc::S_ISUID as u32 | libc::S_ISGID as u32;
    mode & set_id != 0
}

/// True when `file` carries the Linux `security.capability` extended attribute. `false` when the
/// kernel answers `ENODATA`: the file has no such attribute, or its filesystem keeps no attributes of
/// that name; any other failure is an error.
#[cfg(target_os = "linux")]
pub fn has_file_capabilities(file: &File) -> io::Result<bool> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: `fgetxattr` reads the attribute's size into nothing (null buffer, length 0) for a
    // descriptor `file` keeps open for the call.
    let result = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"security.capability".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if result >= 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENODATA) {
        Ok(false)
    } else {
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_id_bits_are_read_from_the_mode() {
        assert!(has_set_id_bits(0o4755));
        assert!(has_set_id_bits(0o2755));
        assert!(!has_set_id_bits(0o755));
    }

    #[test]
    fn a_final_symlink_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"x").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_read_no_follow(&target).is_ok());
        assert!(open_read_no_follow(&link).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_plain_file_has_no_file_capabilities() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain");
        std::fs::write(&path, b"x").unwrap();
        assert!(!has_file_capabilities(&File::open(&path).unwrap()).unwrap());
    }
}
