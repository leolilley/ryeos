//! The seals on an anonymous memory file, read from its descriptor.

use std::io;

/// The `F_SEAL_*` bits set on the memory file `fd`. A descriptor that cannot
/// carry seals (an ordinary file, a closed descriptor) answers the kernel's
/// own error, and so does every OS but Linux, with `Unsupported`.
pub fn memfd_seals(fd: i32) -> io::Result<u32> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: F_GET_SEALS reads descriptor state and takes no pointer.
        let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
        if seals < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(seals as u32)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = fd;
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

/// True when `seals` holds all four: seal, shrink, grow and write.
#[cfg(target_os = "linux")]
pub fn is_fully_sealed(seals: u32) -> bool {
    let all =
        (libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE) as u32;
    seals & all == all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn a_sealed_memory_file_reports_its_seals_and_an_ordinary_file_is_refused() {
        use std::os::fd::AsRawFd as _;
        let sealed = crate::sealed_memfd(c"seals-probe", b"bytes").unwrap();
        let seals = memfd_seals(sealed.inherited_descriptor().unwrap() as i32).unwrap();
        let all = (libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE)
            as u32;
        assert_eq!(seals & all, all);

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("plain");
        std::fs::write(&path, b"x").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        assert!(memfd_seals(file.as_raw_fd()).is_err());
    }
}
