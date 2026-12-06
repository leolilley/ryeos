//! The platform unlock source at the node layer: naming it (flags, with the
//! environment allowed to name a path or a descriptor number but never to
//! carry the secret), checking it before a non-interactive `init` writes any
//! key, installing it at daemon start, and reporting which protection class
//! each key file has.
//!
//! The reading, the source checks and the installer live in
//! `lillux::crypto::platform_unlock`; this module is the only production
//! caller of its platform installer.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use lillux::crypto::platform_unlock::{
    self as source_reader, PlatformUnlockRefusal, PlatformUnlockSource, REASON_TOO_SHORT,
};
use serde::Serialize;

/// Command-line flag naming a file source.
pub const FILE_FLAG: &str = "--platform-unlock-file";
/// Command-line flag naming a descriptor source.
pub const FD_FLAG: &str = "--platform-unlock-fd";
/// Environment variable that may name a file source (a path, never a secret).
pub const FILE_ENV: &str = "RYEOS_PLATFORM_UNLOCK_FILE";
/// Environment variable that may name a descriptor source (a number, never a
/// secret).
pub const FD_ENV: &str = "RYEOS_PLATFORM_UNLOCK_FD";
/// The node profile of the official publisher's release authority, whose keys
/// are never platform held.
pub const RELEASE_AUTHORITY_PROFILE: &str = "release-authority";
/// The protection class of a key sealed under a platform unlock source.
pub const CLASS_PLATFORM_HELD: &str = "platform_held";

/// The cure every missing-source refusal names.
const CURE: &str = "pass --platform-unlock-file <path> or --platform-unlock-fd <n>, \
                    or run init interactively to seal under a password";

/// Resolve the source a command was given: a flag wins; without a flag the
/// environment may name a path or a descriptor number. Naming both is refused.
pub fn resolve_source(
    file: Option<PathBuf>,
    fd: Option<i32>,
) -> Result<Option<PlatformUnlockSource>> {
    match (file, fd) {
        (Some(_), Some(_)) => bail!(
            "platform_unlock_source_refused: reason=both_named: name one of {FILE_FLAG} and {FD_FLAG}"
        ),
        (Some(path), None) => return Ok(Some(PlatformUnlockSource::File(path))),
        (None, Some(fd)) => return Ok(Some(PlatformUnlockSource::Fd(fd))),
        (None, None) => {}
    }
    let env_file = std::env::var_os(FILE_ENV).filter(|value| !value.is_empty());
    let env_fd = std::env::var_os(FD_ENV).filter(|value| !value.is_empty());
    match (env_file, env_fd) {
        (Some(_), Some(_)) => bail!(
            "platform_unlock_source_refused: reason=both_named: name one of {FILE_ENV} and {FD_ENV}"
        ),
        (Some(path), None) => Ok(Some(PlatformUnlockSource::File(PathBuf::from(path)))),
        (None, Some(value)) => {
            let fd = value
                .to_str()
                .and_then(|text| text.trim().parse::<i32>().ok())
                .ok_or_else(|| {
                    anyhow!(
                        "platform_unlock_source_refused: reason=fd_env_malformed: {FD_ENV} must hold a descriptor number"
                    )
                })?;
            Ok(Some(PlatformUnlockSource::Fd(fd)))
        }
        (None, None) => Ok(None),
    }
}

fn read_secret(
    source: &PlatformUnlockSource,
    app_root: &Path,
) -> Result<source_reader::PlatformSecret, PlatformUnlockRefusal> {
    source_reader::read_source(source, &[app_root])
}

/// Check the source of a non-interactive `init` and install it as the
/// process unlock, before any key file or node state exists. Every key the
/// init generates (operator, node, authoring, vault) is then sealed in the
/// `supplied_secret` slot under it. Returns the protection class.
///
/// Refused: no source (`init_unlock_source_required`), a source that fails
/// its checks (`init_unlock_source_refused`), a secret under 32 bytes
/// (`init_unlock_source_weak`), and the official publisher's release
/// authority (`init_platform_held_refused_for_official_publisher`).
pub fn seal_non_interactive_init(
    node_profile: Option<&str>,
    app_root: &Path,
    source: Option<&PlatformUnlockSource>,
) -> Result<&'static str> {
    let Some(source) = source else {
        bail!(
            "init_unlock_source_required: a non-interactive init seals every key it generates under a platform unlock source; {CURE}"
        );
    };
    if node_profile == Some(RELEASE_AUTHORITY_PROFILE) {
        bail!(
            "init_platform_held_refused_for_official_publisher: the official publisher's keys are never platform held; \
             initialize the {RELEASE_AUTHORITY_PROFILE} profile interactively to seal under a password"
        );
    }
    let secret = read_secret(source, app_root).map_err(|refusal| {
        if refusal.reason() == REASON_TOO_SHORT {
            anyhow!("init_unlock_source_weak: {}", refusal.detail())
        } else {
            anyhow!("init_unlock_source_refused: reason={refusal}")
        }
    })?;
    source_reader::install_platform_held_unlock(&secret).map_err(anyhow::Error::new)?;
    Ok(CLASS_PLATFORM_HELD)
}

/// Read the source and install it as the daemon's process unlock. The same
/// source failures refuse `platform_unlock_source_refused` (or
/// `platform_unlock_source_weak`) before any key is opened.
pub fn install_for_start(source: &PlatformUnlockSource, app_root: &Path) -> Result<()> {
    let secret = read_secret(source, app_root).map_err(|refusal| {
        if refusal.reason() == REASON_TOO_SHORT {
            anyhow!("platform_unlock_source_weak: {}", refusal.detail())
        } else {
            anyhow!("platform_unlock_source_refused: reason={refusal}")
        }
    })?;
    source_reader::install_platform_held_unlock(&secret)
        .map_err(anyhow::Error::new)
        .context("install the platform unlock")
}

/// Read and check a source without installing it, then arrange for a daemon
/// spawned from `command` to receive it: a file source is named by path, a
/// descriptor source (already consumed and closed here) travels as a fresh
/// sealed descriptor. Nothing goes through the environment.
pub fn forward_to_daemon(
    source: &PlatformUnlockSource,
    app_root: &Path,
    command: &mut std::process::Command,
) -> Result<()> {
    let secret = read_secret(source, app_root).map_err(|refusal| {
        if refusal.reason() == REASON_TOO_SHORT {
            anyhow!("platform_unlock_source_weak: {}", refusal.detail())
        } else {
            anyhow!("platform_unlock_source_refused: reason={refusal}")
        }
    })?;
    match source {
        PlatformUnlockSource::File(path) => {
            command.arg(FILE_FLAG).arg(path);
        }
        PlatformUnlockSource::Fd(_) => {
            source_reader::forward_to_command(command, &secret).map_err(|error| anyhow!(error))?;
            command
                .arg(FD_FLAG)
                .arg(source_reader::FORWARDED_DESCRIPTOR.to_string());
        }
    }
    Ok(())
}

/// Check a file source the way the daemon will at every start, before host
/// setup records its path. Nothing is installed.
pub fn check_source_before_setup(path: &Path, app_root: &Path) -> Result<()> {
    read_secret(&PlatformUnlockSource::File(path.to_path_buf()), app_root)
        .map(|_| ())
        .map_err(|refusal| {
            if refusal.reason() == REASON_TOO_SHORT {
                anyhow!("platform_unlock_source_weak: {}", refusal.detail())
            } else {
                anyhow!("platform_unlock_source_refused: reason={refusal}")
            }
        })
}

/// The protection class of each key file a node holds, read from the key
/// files' own slot lists (no unlock needed). A key that does not exist is
/// `absent`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KeyProtection {
    pub operator: String,
    pub node: String,
    pub authoring: String,
    pub vault: String,
}

fn class_of_key_file(path: &Path) -> String {
    let bytes = match lillux::read_optional_regular_file_bounded_no_follow(
        path,
        lillux::crypto::key_file::MAX_KEY_FILE_BYTES,
    ) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return "absent".to_owned(),
        Err(error) => return format!("unreadable: {error:#}"),
    };
    match lillux::crypto::key_file::read_header(&bytes) {
        Ok(header) => source_reader::protection_class(&header.slot_kinds).to_owned(),
        Err(error) => error.code().to_owned(),
    }
}

/// Report the protection class of the operator, node, authoring and vault
/// key files under `app_root`.
pub fn key_protection(app_root: &Path) -> KeyProtection {
    let root = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf());
    KeyProtection {
        operator: class_of_key_file(&root.operator_signing_key_path()),
        node: class_of_key_file(&root.node_signing_key_path()),
        authoring: class_of_key_file(&root.authoring_signing_key_path()),
        vault: class_of_key_file(
            &app_root
                .join(ryeos_engine::AI_DIR)
                .join("node")
                .join("vault")
                .join("private_key.pem"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    fn source_file(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = dir.join(name);
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn refusal(result: Result<&'static str>) -> String {
        match result {
            Ok(class) => panic!("expected a refusal, got {class}"),
            Err(error) => format!("{error:#}"),
        }
    }

    fn nothing_written(app_root: &Path) -> bool {
        !app_root.exists() || std::fs::read_dir(app_root).unwrap().next().is_none()
    }

    #[test]
    fn no_source_is_refused_naming_the_cure_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let app_root = dir.path().join("node");
        let message = refusal(seal_non_interactive_init(Some("local"), &app_root, None));
        assert!(
            message.starts_with("init_unlock_source_required"),
            "{message}"
        );
        assert!(message.contains("--platform-unlock-file"), "{message}");
        assert!(message.contains("run init interactively"), "{message}");
        assert!(nothing_written(&app_root));
    }

    #[test]
    fn the_official_publisher_profile_is_refused_even_with_a_source() {
        let dir = tempfile::tempdir().unwrap();
        let app_root = dir.path().join("node");
        let path = source_file(dir.path(), "secret", &[b'k'; 48], 0o600);
        let message = refusal(seal_non_interactive_init(
            Some(RELEASE_AUTHORITY_PROFILE),
            &app_root,
            Some(&PlatformUnlockSource::File(path)),
        ));
        assert!(
            message.starts_with("init_platform_held_refused_for_official_publisher"),
            "{message}"
        );
        assert!(nothing_written(&app_root));
    }

    #[test]
    fn a_weak_a_loose_a_linked_and_an_in_root_source_are_refused_with_nothing_written() {
        let dir = tempfile::tempdir().unwrap();
        let app_root = dir.path().join("node");
        let short = source_file(dir.path(), "short", &[b'k'; 31], 0o600);
        let loose = source_file(dir.path(), "loose", &[b'k'; 48], 0o640);
        let real = source_file(dir.path(), "real", &[b'k'; 48], 0o600);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        std::fs::create_dir_all(&app_root).unwrap();
        let inside = source_file(&app_root, "secret", &[b'k'; 48], 0o600);
        let before = std::fs::read_dir(&app_root).unwrap().count();
        for (path, prefix) in [
            (short, "init_unlock_source_weak"),
            (loose, "init_unlock_source_refused: reason=mode_not_0600"),
            (link, "init_unlock_source_refused: reason=symlink"),
            (
                inside,
                "init_unlock_source_refused: reason=inside_excluded_root",
            ),
        ] {
            let message = refusal(seal_non_interactive_init(
                Some("local"),
                &app_root,
                Some(&PlatformUnlockSource::File(path)),
            ));
            assert!(message.starts_with(prefix), "{message}");
        }
        assert_eq!(std::fs::read_dir(&app_root).unwrap().count(), before);
        assert!(!app_root.join(".ryeos").exists());
    }

    #[test]
    fn both_a_file_and_a_descriptor_named_is_refused() {
        let message = resolve_source(Some(PathBuf::from("/x")), Some(5))
            .unwrap_err()
            .to_string();
        assert!(message.contains("both_named"), "{message}");
    }

    #[test]
    fn flags_name_the_source_without_the_environment() {
        assert_eq!(
            resolve_source(Some(PathBuf::from("/x")), None).unwrap(),
            Some(PlatformUnlockSource::File(PathBuf::from("/x")))
        );
        assert_eq!(
            resolve_source(None, Some(7)).unwrap(),
            Some(PlatformUnlockSource::Fd(7))
        );
    }
}
