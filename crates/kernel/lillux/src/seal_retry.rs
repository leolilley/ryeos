//! `F_ADD_SEALS` that tolerates a transient busy answer.
//!
//! Adding `F_SEAL_WRITE` makes the kernel check every page of the file for
//! references beyond its mappings (`memfd_wait_for_pins` in the kernel's
//! `mm/memfd.c`) and, when one is still held after its own short bounded scan,
//! answer `EBUSY`. A page can hold such a reference without any writable
//! mapping: a concurrent read of the same file, a page in a CPU's pending
//! batch, a writeback or a copy in flight on a loaded machine. Those pass
//! within milliseconds; a writable shared mapping, the documented permanent
//! cause, never passes and is still refused once the bound is spent.

use std::time::Duration;

/// The pauses between further tries after a busy answer: five, doubling from
/// one millisecond, thirty-one milliseconds in all. The kernel's own scan has
/// already waited before it answers busy, so a reference still held after
/// these is a mapping or a long pin, not a passing one, and refusing then is
/// the right answer.
pub(crate) const BUSY_PAUSES_MS: [u64; 5] = [1, 2, 4, 8, 16];

/// Run `add` until it succeeds, answers anything but `EBUSY`, or has been
/// busy on every try the bound allows; `pause` waits between tries. The last
/// error is returned unchanged, so the refusal reads as it always did.
pub(crate) fn add_seals_retrying_busy(
    mut add: impl FnMut() -> std::io::Result<()>,
    mut pause: impl FnMut(Duration),
) -> std::io::Result<()> {
    let mut pauses = BUSY_PAUSES_MS.iter();
    loop {
        match add() {
            Err(error) if error.raw_os_error() == Some(libc::EBUSY) => match pauses.next() {
                Some(milliseconds) => pause(Duration::from_millis(*milliseconds)),
                None => return Err(error),
            },
            other => return other,
        }
    }
}

/// `F_ADD_SEALS` on `fd`, retrying a busy answer.
pub(crate) fn add_seals(fd: std::os::fd::RawFd, seals: libc::c_int) -> std::io::Result<()> {
    add_seals_retrying_busy(
        || {
            // SAFETY: `fd` is a descriptor the caller owns for this call.
            if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        },
        std::thread::sleep,
    )
}

#[cfg(test)]
mod tests;
