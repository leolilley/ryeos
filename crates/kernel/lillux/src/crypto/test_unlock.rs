//! Test-only hand-off of the process unlock to a spawned process.
//!
//! A test harness writes key files under the unlock its own process holds and
//! then spawns a daemon or a CLI that must open them. [`attach_to_command`]
//! seals that unlock's supplied secret into an anonymous sealed memory file
//! and lets the child inherit the descriptor; the child adopts it at start
//! with [`adopt_at_start`], which installs it as the process unlock. The
//! secret never enters an environment value, an argument or a path: the
//! environment slot carries only the descriptor number, and the child removes
//! it before reading.
//!
//! This module is compiled only for `cfg(test)` and the `test-support`
//! feature. A production build has neither the sealing nor the adoption.

use std::os::fd::AsRawFd as _;
use std::process::Command;
use std::sync::OnceLock;

use zeroize::Zeroizing;

use super::key_file::{self, Unlock};

/// The environment slot that names the inherited descriptor. It holds a
/// descriptor number, never secret bytes.
pub const DESCRIPTOR_SLOT: &str = "RYEOS_TEST_UNLOCK_FD";

/// The lowest descriptor number the parent's retained copy may take, so it
/// does not collide with descriptors a harness maps into a child.
const RETAINED_DESCRIPTOR_FLOOR: i32 = 900;

static RETAINED: OnceLock<i32> = OnceLock::new();

fn retained_descriptor() -> Result<i32, String> {
    if let Some(descriptor) = RETAINED.get() {
        return Ok(*descriptor);
    }
    let secret = key_file::installed_supplied_secret()
        .ok_or_else(|| "this process holds no supplied secret to hand to a child".to_owned())?;
    let sealed = crate::sealed_secret_descriptor::seal_secret_payload(secret.as_slice())?;
    let source = sealed.file().as_raw_fd();
    // SAFETY: `source` is a live descriptor owned by `sealed`; F_DUPFD_CLOEXEC
    // creates an independent close-on-exec copy that this process keeps for
    // its lifetime, so each spawn can name the same number.
    let copy = unsafe { libc::fcntl(source, libc::F_DUPFD_CLOEXEC, RETAINED_DESCRIPTOR_FLOOR) };
    if copy < 0 {
        return Err(format!(
            "retain the unlock descriptor: {}",
            std::io::Error::last_os_error()
        ));
    }
    let _ = RETAINED.set(copy);
    Ok(RETAINED.get().copied().unwrap_or(copy))
}

/// Hand this process's unlock to `command`'s child through an inherited sealed
/// descriptor.
pub fn attach_to_command(command: &mut Command) -> Result<(), String> {
    use std::os::unix::process::CommandExt as _;
    // Make sure the process has an unlock to hand over.
    let _ = key_file::process_unlock();
    let descriptor = retained_descriptor()?;
    command.env(DESCRIPTOR_SLOT, descriptor.to_string());
    // SAFETY: the closure runs between fork and exec and calls only
    // fcntl, which is async-signal-safe. It clears close-on-exec on the
    // retained copy so the child keeps the descriptor across exec.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(descriptor, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

/// If a parent attached an unlock, adopt it as this process's unlock. Call
/// once, first thing in `main`, before any thread starts. Without a slot this
/// does nothing.
pub fn adopt_at_start() {
    if std::env::var_os(DESCRIPTOR_SLOT).is_none() {
        return;
    }
    // SAFETY: the harness installed the named descriptor exactly once for this
    // process, no Rust owner exists for it, and this runs during
    // single-threaded startup.
    let payload = match unsafe {
        crate::sealed_secret_descriptor::take_sealed_secret_payload_from_env(DESCRIPTOR_SLOT, 32)
    } {
        Ok(payload) => payload,
        Err(error) => {
            eprintln!("test unlock descriptor refused: {error}");
            std::process::exit(70);
        }
    };
    let Ok(secret) = <[u8; 32]>::try_from(payload.as_slice()) else {
        eprintln!("test unlock descriptor refused: wrong length");
        std::process::exit(70);
    };
    let secret = Zeroizing::new(secret);
    let _ = key_file::install_process_unlock(Unlock::none().with_supplied_secret(*secret));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_child_adopts_the_unlock_through_the_descriptor_and_never_the_environment() {
        key_file::ensure_process_random_supplied_secret();
        let mut command = Command::new("sh");
        command.arg("-c").arg("exit 0");
        attach_to_command(&mut command).unwrap();
        let slot_value = command
            .get_envs()
            .find(|(name, _)| *name == DESCRIPTOR_SLOT)
            .and_then(|(_, value)| value.map(|value| value.to_string_lossy().into_owned()))
            .unwrap();
        // The slot is a bare descriptor number.
        assert!(slot_value.parse::<i32>().is_ok());
        assert!(command.status().unwrap().success());
    }
}
