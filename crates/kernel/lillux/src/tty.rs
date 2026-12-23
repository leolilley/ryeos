//! The terminal on the process's own standard streams.

/// The width in columns of the terminal on the standard error stream, or `None` when it is not a
/// terminal, reports no width, or reports one under 2.
#[cfg(unix)]
pub fn stderr_columns() -> Option<usize> {
    use std::os::fd::AsRawFd as _;
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ writes one winsize through the pointer; the descriptor is open for the call.
    let status = unsafe { libc::ioctl(std::io::stderr().as_raw_fd(), libc::TIOCGWINSZ, &mut size) };
    (status == 0 && size.ws_col >= 2).then_some(size.ws_col as usize)
}
