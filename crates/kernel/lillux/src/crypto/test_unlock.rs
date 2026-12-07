//! Test-only hand-off of the process unlock to a spawned process.
//!
//! A test harness writes key files under the unlock its own process holds and
//! then spawns a daemon or a CLI that must open them. [`attach_to_command`]
//! seals that unlock's supplied secret into an anonymous sealed memory file and
//! maps it, in the child, onto one fixed reserved descriptor number
//! ([`RESERVED_DESCRIPTOR`]). The child adopts it at start with
//! [`adopt_at_start`]: it accepts the descriptor only when it is a memfd with
//! the full seal set, the exact expected length and the format marker in its
//! content, installs the secret as the process unlock, and closes the
//! descriptor. Anything else at that number is closed and ignored, so the
//! process stays locked. No environment value carries the descriptor or the
//! secret, and a child gets an unlock only through the attach helpers.
//!
//! This module is compiled only for `cfg(test)` and the `test-support`
//! feature. A production build has neither the sealing nor the adoption.

use std::os::fd::AsRawFd as _;
use std::os::unix::fs::FileExt as _;
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

use super::key_file::{self, Unlock};

/// The descriptor number a spawned process finds the unlock at.
pub const RESERVED_DESCRIPTOR: i32 = 977;

/// The marker that starts the descriptor's content.
const MARKER: &[u8] = b"ryeos/test-unlock/v1\0";
const SECRET_LEN: usize = 32;
const PAYLOAD_LEN: usize = MARKER.len() + SECRET_LEN;

static RETAINED: OnceLock<i32> = OnceLock::new();
static ADOPTED: AtomicBool = AtomicBool::new(false);

fn retained_descriptor() -> Result<i32, String> {
    if let Some(descriptor) = RETAINED.get() {
        return Ok(*descriptor);
    }
    let secret = key_file::installed_supplied_secret()
        .ok_or_else(|| "this process holds no supplied secret to hand to a child".to_owned())?;
    let mut payload = Zeroizing::new(Vec::with_capacity(PAYLOAD_LEN));
    payload.extend_from_slice(MARKER);
    payload.extend_from_slice(secret.as_slice());
    let sealed = crate::sealed_secret_descriptor::seal_secret_payload(&payload)?;
    let source = sealed.file().as_raw_fd();
    // An independent close-on-exec copy this process keeps for its lifetime,
    // so every spawn can map the same sealed file.
    let copy =
        crate::sealed_secret_descriptor::retain_close_on_exec_copy(source, RESERVED_DESCRIPTOR)
            .map_err(|error| format!("retain the unlock descriptor: {error}"))?;
    let _ = RETAINED.set(copy);
    Ok(RETAINED.get().copied().unwrap_or(copy))
}

/// Hand this process's unlock to `command`'s child: in the child the sealed
/// descriptor is mapped onto [`RESERVED_DESCRIPTOR`].
pub fn attach_to_command(command: &mut Command) -> Result<(), String> {
    use std::os::unix::process::CommandExt as _;
    // Make sure the process has an unlock to hand over.
    let _ = key_file::process_unlock();
    let retained = retained_descriptor()?;
    // SAFETY: the closure runs between fork and exec and calls only dup2,
    // which is async-signal-safe. dup2 leaves close-on-exec clear on the new
    // number, so the child keeps it across exec.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(retained, RESERVED_DESCRIPTOR) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

/// Write this process's unlock as a platform unlock file at `path`: a new
/// file, mode 0600, never replacing one, holding the content whose
/// derivation is this process's supplied secret. A child started with
/// `--platform-unlock-file <path>` then opens the key files this process
/// wrote. Only the random unlock a test process gives itself has such
/// content; a process holding any other unlock is refused. The caller makes
/// the file belong to the account the child runs as.
pub fn write_platform_source_file(path: &std::path::Path) -> Result<(), String> {
    // Make sure the process has an unlock to hand over.
    let _ = key_file::process_unlock();
    let content = key_file::test_platform_source_content().ok_or_else(|| {
        "this process's unlock was not derived from platform-source content".to_owned()
    })?;
    key_file::write_new_bytes(path, &content).map_err(|error| format!("{error:#}"))
}

/// The password a fixture seals a person-held key file under. It is derived
/// from this process's test unlock, so it is random per process and known
/// only to a process holding that unlock.
fn fixture_password() -> Result<Zeroizing<Vec<u8>>, String> {
    // Make sure the process has an unlock to derive from.
    let _ = key_file::process_unlock();
    let secret = key_file::installed_supplied_secret().ok_or_else(|| {
        "this process holds no supplied secret to derive a password from".to_owned()
    })?;
    let derived = key_file::hkdf_sha256_32(secret.as_slice(), MARKER, b"fixture-password");
    Ok(Zeroizing::new(
        derived
            .iter()
            .flat_map(|byte| format!("{byte:02x}").into_bytes())
            .collect(),
    ))
}

/// Write `key` at `path` as a new key file a person unlocks: one password
/// slot, under a password derived from this process's test unlock, and no
/// supplied-secret slot. Its class is `operator_unlocked`; the unlock a
/// spawned node is handed does not open it. An existing file is not
/// replaced.
pub fn create_password_signing_key_file(
    path: &std::path::Path,
    role: &str,
    key: &super::SigningKey,
) -> Result<(), String> {
    let password = fixture_password()?;
    let seed = Zeroizing::new(key.to_bytes());
    key_file::create_path(
        path,
        key_file::KeyFileAlgorithm::Ed25519,
        &seed,
        role,
        &[key_file::SlotSpec::password(&password)],
    )
    .map_err(|error| format!("{error:#}"))
}

/// Load a signing key file this process wrote under its test unlock,
/// whichever slot it carries: the supplied secret, or the password
/// [`create_password_signing_key_file`] sealed it under.
pub fn load_fixture_signing_key(path: &std::path::Path) -> anyhow::Result<super::SigningKey> {
    let password = fixture_password().map_err(anyhow::Error::msg)?;
    super::load_signing_key_with(path, &key_file::process_unlock().with_password(&password))
}

/// Hand an unlock this process adopted on to a child it spawns itself (a CLI
/// that starts the daemon). It does nothing in a process that adopted none.
pub fn forward_adopted_to_command(command: &mut Command) {
    if ADOPTED.load(Ordering::SeqCst) {
        let _ = attach_to_command(command);
    }
}

/// Read the secret from `descriptor` if, and only if, it is a sealed memfd of
/// the expected length that starts with the format marker. The descriptor is
/// closed either way; anything else is ignored.
fn adopt_from_descriptor(descriptor: i32) -> Option<Zeroizing<[u8; SECRET_LEN]>> {
    // SAFETY: probing a descriptor number for validity changes nothing.
    if unsafe { libc::fcntl(descriptor, libc::F_GETFD) } < 0 {
        return None;
    }
    let valid = u32::try_from(descriptor)
        .ok()
        .map(crate::sealed_secret_descriptor::validate_inherited_sealed_secret_descriptor)
        .is_some_and(|checked| checked.is_ok());
    // SAFETY: the descriptor is open and this process owns it from here; the
    // File closes it when dropped, on every path below.
    let file = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(descriptor) };
    if !valid {
        return None;
    }
    let length = file.metadata().ok()?.len();
    if length != PAYLOAD_LEN as u64 {
        return None;
    }
    let mut payload = Zeroizing::new(vec![0_u8; PAYLOAD_LEN]);
    file.read_exact_at(&mut payload, 0).ok()?;
    if &payload[..MARKER.len()] != MARKER {
        return None;
    }
    let mut secret = Zeroizing::new([0_u8; SECRET_LEN]);
    secret.copy_from_slice(&payload[MARKER.len()..]);
    Some(secret)
}

/// Adopt the unlock a parent mapped onto the reserved descriptor. Call once,
/// first thing in `main`. With nothing valid there, the process stays locked.
pub fn adopt_at_start() {
    let Some(secret) = adopt_from_descriptor(RESERVED_DESCRIPTOR) else {
        return;
    };
    if key_file::install_process_unlock(Unlock::none().with_supplied_secret(*secret)).is_ok() {
        ADOPTED.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealed_secret_descriptor::seal_secret_payload;

    fn payload(secret: u8) -> Vec<u8> {
        let mut bytes = MARKER.to_vec();
        bytes.extend_from_slice(&[secret; SECRET_LEN]);
        bytes
    }

    fn duplicate(sealed: &crate::InheritedDescriptorAuthority) -> i32 {
        // SAFETY: duplicating a live descriptor.
        unsafe { libc::dup(sealed.file().as_raw_fd()) }
    }

    #[test]
    fn a_password_fixture_key_is_operator_unlocked_and_opens_only_with_the_fixture_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private_key.pem");
        let key = super::super::SigningKey::from_bytes(&[44u8; 32]);
        create_password_signing_key_file(&path, "operator", &key).unwrap();
        let header = key_file::read_header(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(header.slot_kinds, ["password"]);
        // The process unlock alone (the supplied secret) does not open it.
        assert!(super::super::load_signing_key(&path).is_err());
        let loaded = load_fixture_signing_key(&path).unwrap();
        assert_eq!(loaded.to_bytes(), key.to_bytes());
        // A supplied-secret fixture key still opens through the same loader.
        let supplied = dir.path().join("supplied.pem");
        super::super::create_signing_key_file_from(&supplied, "node", &key).unwrap();
        assert_eq!(
            load_fixture_signing_key(&supplied).unwrap().to_bytes(),
            key.to_bytes()
        );
    }

    #[test]
    fn a_sealed_marked_descriptor_of_the_right_length_is_adopted_and_closed() {
        let sealed = seal_secret_payload(&payload(7)).unwrap();
        let copy = duplicate(&sealed);
        let secret = adopt_from_descriptor(copy).expect("adopted");
        assert_eq!(secret.as_slice(), &[7u8; SECRET_LEN]);
        // SAFETY: probing.
        assert!(unsafe { libc::fcntl(copy, libc::F_GETFD) } < 0, "closed");
    }

    #[test]
    fn an_unsealed_descriptor_is_ignored_and_closed() {
        // SAFETY: creating an anonymous file without sealing support.
        let raw = unsafe { libc::memfd_create(c"unsealed".as_ptr(), 0) };
        assert!(raw >= 0);
        let file = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(raw) };
        file.write_all_at(&payload(7), 0).unwrap();
        let copy = unsafe { libc::dup(raw) };
        assert!(adopt_from_descriptor(copy).is_none());
        assert!(unsafe { libc::fcntl(copy, libc::F_GETFD) } < 0, "closed");
    }

    #[test]
    fn a_sealed_descriptor_of_the_wrong_length_or_without_the_marker_is_ignored() {
        let short = seal_secret_payload(&payload(7)[..PAYLOAD_LEN - 1]).unwrap();
        assert!(adopt_from_descriptor(duplicate(&short)).is_none());
        let long = seal_secret_payload(&[payload(7), vec![0]].concat()).unwrap();
        assert!(adopt_from_descriptor(duplicate(&long)).is_none());
        let unmarked = seal_secret_payload(&[9u8; PAYLOAD_LEN]).unwrap();
        assert!(adopt_from_descriptor(duplicate(&unmarked)).is_none());
    }

    #[test]
    fn an_unrelated_open_descriptor_is_ignored() {
        let file = tempfile::tempfile().unwrap();
        let copy = unsafe { libc::dup(file.as_raw_fd()) };
        assert!(adopt_from_descriptor(copy).is_none());
        assert!(adopt_from_descriptor(2000).is_none());
    }

    // The probe stages run in child processes of the test below, never in an
    // ordinary run.
    fn probe(stage: &str) {
        adopt_at_start();
        let path = std::path::PathBuf::from(std::env::var_os("RYEOS_UNLOCK_PROBE_FILE").unwrap());
        let key = super::super::load_signing_key(&path).expect("the key file opens");
        assert_eq!(key.to_bytes(), [33u8; 32], "{stage}");
        if stage == "child" {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--ignored",
                    "--exact",
                    "crypto::test_unlock::tests::unlock_probe_grandchild",
                ])
                .env("RYEOS_UNLOCK_PROBE_FILE", &path);
            forward_adopted_to_command(&mut command);
            assert!(command.status().unwrap().success(), "grandchild");
        }
    }

    #[test]
    #[ignore = "runs only as a child of the grandchild test"]
    fn unlock_probe_child() {
        probe("child");
    }

    #[test]
    #[ignore = "runs only as a child of the grandchild test"]
    fn unlock_probe_grandchild() {
        probe("grandchild");
    }

    #[test]
    fn a_child_and_its_grandchild_open_the_key_files_under_the_handed_unlock() {
        key_file::ensure_process_random_supplied_secret();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private_key.pem");
        let key = super::super::SigningKey::from_bytes(&[33u8; 32]);
        super::super::create_signing_key_file_from(&path, "node", &key).unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--ignored",
                "--exact",
                "crypto::test_unlock::tests::unlock_probe_child",
            ])
            .env("RYEOS_UNLOCK_PROBE_FILE", &path);
        attach_to_command(&mut command).unwrap();
        assert!(command.status().unwrap().success(), "child and grandchild");
    }
}
