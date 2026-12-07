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
use serde::{Deserialize, Serialize};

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
/// Flag naming the kind of an explicit `--platform-unlock-file`.
pub const KIND_FLAG: &str = "--platform-unlock-kind";
/// Flag naming the file a node key password is read from.
pub const NODE_KEY_PASSWORD_FILE_FLAG: &str = "--node-key-password-file";

/// Where a platform_held source comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// A file the person or a harness made, such as the one init offers to
    /// create under the config directory.
    LocalFile,
    /// A descriptor, or a file the platform's secret store provides.
    Platform,
}

impl SourceKind {
    /// The stable word reported and recorded.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalFile => "local_file",
            Self::Platform => "platform",
        }
    }

    /// Parse the value of `--platform-unlock-kind`: `platform` or
    /// `local-file`.
    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "platform" => Ok(Self::Platform),
            "local-file" => Ok(Self::LocalFile),
            other => bail!(
                "platform_unlock_kind_unknown: `{other}` is not a source kind; use `platform` or `local-file`"
            ),
        }
    }

    /// The kind of a source the caller named: a descriptor is the platform's;
    /// an explicit file is a local file unless the caller declares it
    /// platform-provided with `--platform-unlock-kind platform`.
    pub fn of_named_source(source: &PlatformUnlockSource, declared: Option<Self>) -> Self {
        match source {
            PlatformUnlockSource::Fd(_) => Self::Platform,
            PlatformUnlockSource::File(_) => declared.unwrap_or(Self::LocalFile),
        }
    }
}

/// Where a node's platform unlock file is recorded for `ryeos start`: the
/// path and the source kind only, never the secret.
const SOURCE_RECORD_NAME: &str = "platform-unlock-source.json";

/// The node-local record of a file source: its path and kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRecord {
    pub path: PathBuf,
    pub kind: SourceKind,
}

fn source_record_path(app_root: &Path) -> PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
        .node_signing_key_path()
        .with_file_name(SOURCE_RECORD_NAME)
}

/// Record a file source's path and kind beside the node identity so that
/// `ryeos start` finds it without a flag or an environment variable. A
/// descriptor source has no path and records nothing.
pub fn record_source(
    app_root: &Path,
    source: &PlatformUnlockSource,
    kind: SourceKind,
) -> Result<()> {
    let PlatformUnlockSource::File(path) = source else {
        return Ok(());
    };
    let record = SourceRecord {
        path: path.clone(),
        kind,
    };
    let target = source_record_path(app_root);
    let bytes = serde_json::to_vec_pretty(&record)?;
    lillux::atomic_write(&target, &bytes).map_err(|error| {
        anyhow!(
            "record the platform unlock source {}: {error}",
            target.display()
        )
    })
}

/// The recorded file source of a node, if init recorded one.
pub fn recorded_source(app_root: &Path) -> Result<Option<SourceRecord>> {
    let path = source_record_path(app_root);
    let Some(bytes) = lillux::read_optional_regular_file_bounded_no_follow(&path, 16 * 1024)
        .with_context(|| format!("read {}", path.display()))?
    else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .with_context(|| format!("parse {}", path.display()))
}

/// What init says about the source, in its output: where it is, that losing
/// it loses the node, and that it is kept apart from the app root's backups.
pub fn source_loss_notice(source: &PlatformUnlockSource, kind: SourceKind) -> String {
    let named = match source {
        PlatformUnlockSource::File(path) => format!("file {}", path.display()),
        PlatformUnlockSource::Fd(descriptor) => format!("descriptor {descriptor}"),
    };
    format!(
        "platform unlock source ({}): {named}. If this source is lost, the node's identity cannot be \
         recovered. Keep it apart from the app root's backups (a credential backup does not carry it).",
        kind.as_str()
    )
}

/// The cure every missing-source refusal names.
const CURE: &str = "pass --platform-unlock-file <path> or --platform-unlock-fd <n>, \
                    or run init interactively, which offers to create one";

/// Resolve the source a command was given: a flag wins; without a flag the
/// environment may name a path or a descriptor number. Naming both is refused.
pub fn resolve_source(
    file: Option<PathBuf>,
    fd: Option<i32>,
) -> Result<Option<PlatformUnlockSource>> {
    resolve_source_from(
        file,
        fd,
        std::env::var_os(FILE_ENV),
        std::env::var_os(FD_ENV),
    )
}

/// [`resolve_source`] over explicit environment values (an empty value counts
/// as unset), so the precedence can be decided without reading the process
/// environment.
pub fn resolve_source_from(
    file: Option<PathBuf>,
    fd: Option<i32>,
    env_file: Option<std::ffi::OsString>,
    env_fd: Option<std::ffi::OsString>,
) -> Result<Option<PlatformUnlockSource>> {
    match (file, fd) {
        (Some(_), Some(_)) => bail!(
            "platform_unlock_source_refused: reason=both_named: name one of {FILE_FLAG} and {FD_FLAG}"
        ),
        (Some(path), None) => return Ok(Some(PlatformUnlockSource::File(path))),
        (None, Some(fd)) => return Ok(Some(PlatformUnlockSource::Fd(fd))),
        (None, None) => {}
    }
    let env_file = env_file.filter(|value| !value.is_empty());
    let env_fd = env_fd.filter(|value| !value.is_empty());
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
            "init_platform_held_refused_for_official_publisher: the {RELEASE_AUTHORITY_PROFILE} profile's operator key \
             must be sealed under a password, which only an interactive init can ask for; \
             initialize this profile interactively (its node, authoring and vault keys still take a platform unlock source)"
        );
    }
    install_init_source(app_root, source)?;
    Ok(CLASS_PLATFORM_HELD)
}

/// Check an init's source (non-interactive or interactive) and install it as
/// the process unlock, so the node, authoring and vault keys are sealed under
/// it. Refusals are the `init_unlock_source_*` codes; nothing is written.
pub fn install_init_source(app_root: &Path, source: &PlatformUnlockSource) -> Result<()> {
    let secret = read_secret(source, app_root).map_err(|refusal| {
        if refusal.reason() == REASON_TOO_SHORT {
            anyhow!("init_unlock_source_weak: {}", refusal.detail())
        } else {
            anyhow!("init_unlock_source_refused: reason={refusal}")
        }
    })?;
    source_reader::install_platform_held_unlock(&secret).map_err(anyhow::Error::new)
}

/// Read the node key password `ryeos init --node-key-password-file` names,
/// under exactly the checks a platform unlock source file passes: an absolute
/// path, not a link, a regular file owned by the caller with mode 0600 and
/// one link, outside the app root (which holds everything a credential backup
/// copies), read once. The password is held in memory only: it is never put
/// in the environment and never kept or copied under the app root. A file
/// that fails a check is refused `node_key_password_file_refused` with the
/// same reason word a source refusal carries. Its strength is judged by init.
pub fn read_node_key_password_file(
    path: &Path,
    app_root: &Path,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    source_reader::read_password_file(path, &[app_root])
        .map_err(|refusal| anyhow!("node_key_password_file_refused: reason={refusal}"))
}

/// Create the platform unlock file an interactive init offered, at the path
/// the person confirmed: 32 random bytes as hex, mode 0600, exclusive. The
/// path is checked against the app root (canonically, links resolved) before
/// anything is written. Returns the source to install.
pub fn create_offered_source(path: &Path, app_root: &Path) -> Result<PlatformUnlockSource> {
    source_reader::create_source_file(path, &[app_root])
        .map_err(|refusal| anyhow!("init_unlock_source_refused: reason={refusal}"))?;
    Ok(PlatformUnlockSource::File(path.to_path_buf()))
}

/// The refusal for an interactive init whose person declined the offer to
/// create a platform unlock file, with no source given: nothing was written.
pub fn declined_offer_refusal() -> anyhow::Error {
    anyhow!(
        "init_unlock_source_required: an init seals the node's keys under a platform unlock source and none was given or created; {CURE}"
    )
}

/// Install the platform unlock a command-line process opens the local node's
/// keys with, when the node has one: the source the environment names, else
/// the file path recorded beside the node identity. With neither, nothing is
/// installed and `false` is returned; nothing prompts. The same source checks
/// as at start run, and a source that fails them is refused typed.
pub fn install_local_unlock_if_available(app_root: &Path) -> Result<bool> {
    let source = match resolve_source(None, None)? {
        Some(source) => source,
        None => match recorded_source(app_root)? {
            Some(record) => PlatformUnlockSource::File(record.path),
            None => return Ok(false),
        },
    };
    install_for_start(&source, app_root)?;
    Ok(true)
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

/// The provider a command-line process registers so that the local node's
/// platform unlock is installed at the first key-file open and never for a
/// command that opens no key. `on_attempt` runs when the provider does. A
/// source that cannot be installed is a warning on standard error: the open
/// that wanted it then refuses `key_file_locked`.
pub fn lazy_local_unlock_provider(
    app_root: PathBuf,
    on_attempt: impl Fn() + Send + Sync + 'static,
) -> Box<dyn Fn() + Send + Sync> {
    Box::new(move || {
        on_attempt();
        if let Err(error) = install_local_unlock_if_available(&app_root) {
            eprintln!("{error:#}");
        }
    })
}

/// The platform unlock a `ryeos start` was given, resolved once. A file
/// source stays a path (the daemon is handed the path); a descriptor source
/// is read exactly once into memory and travels as that secret, so the one
/// descriptor is never read twice nor named after it has been closed.
#[derive(Debug, Clone)]
pub enum StartUnlock {
    /// A file path.
    File(PathBuf),
    /// The secret an inherited descriptor held.
    Secret(source_reader::PlatformSecret),
}

fn refusal_error(refusal: PlatformUnlockRefusal) -> anyhow::Error {
    if refusal.reason() == REASON_TOO_SHORT {
        anyhow!("platform_unlock_source_weak: {}", refusal.detail())
    } else {
        anyhow!("platform_unlock_source_refused: reason={refusal}")
    }
}

/// Turn a named source into a [`StartUnlock`]: a file stays a path, a
/// descriptor is read once through `read_descriptor`.
pub fn start_unlock_from_source(
    source: Option<PlatformUnlockSource>,
    read_descriptor: impl FnOnce(i32) -> Result<source_reader::PlatformSecret, PlatformUnlockRefusal>,
) -> Result<Option<StartUnlock>> {
    match source {
        None => Ok(None),
        Some(PlatformUnlockSource::File(path)) => Ok(Some(StartUnlock::File(path))),
        Some(PlatformUnlockSource::Fd(descriptor)) => read_descriptor(descriptor)
            .map(|secret| Some(StartUnlock::Secret(secret)))
            .map_err(refusal_error),
    }
}

/// Resolve the source a `ryeos start` names (flags, else the environment)
/// exactly once; a descriptor is consumed here.
pub fn resolve_start_unlock(
    app_root: &Path,
    file: Option<PathBuf>,
    fd: Option<i32>,
) -> Result<Option<StartUnlock>> {
    start_unlock_from_source(resolve_source(file, fd)?, |descriptor| {
        read_secret(&PlatformUnlockSource::Fd(descriptor), app_root)
    })
}

/// The unlock a start uses: the one it was given, else the file path the
/// node recorded.
pub fn effective_start_unlock(
    given: Option<&StartUnlock>,
    app_root: &Path,
) -> Result<Option<StartUnlock>> {
    if let Some(unlock) = given {
        return Ok(Some(unlock.clone()));
    }
    Ok(recorded_source(app_root)?.map(|record| StartUnlock::File(record.path)))
}

/// Install a resolved start unlock as this process's unlock.
pub fn install_start_unlock(unlock: &StartUnlock, app_root: &Path) -> Result<()> {
    match unlock {
        StartUnlock::File(path) => {
            install_for_start(&PlatformUnlockSource::File(path.clone()), app_root)
        }
        StartUnlock::Secret(secret) => source_reader::install_platform_held_unlock(secret)
            .map_err(anyhow::Error::new)
            .context("install the platform unlock"),
    }
}

/// The provider `ryeos start` registers so its own pre-launch reads of node
/// config (the upgrade check opens the node key) run under the node's
/// platform unlock: the source the command was given (already resolved, a
/// descriptor already read), else the source the node recorded. A source
/// that cannot be installed is a warning on standard error, as for
/// [`lazy_local_unlock_provider`].
pub fn lazy_start_unlock_provider(
    app_root: PathBuf,
    given: Option<StartUnlock>,
) -> Box<dyn Fn() + Send + Sync> {
    Box::new(move || {
        let installed =
            effective_start_unlock(given.as_ref(), &app_root).and_then(|unlock| match unlock {
                Some(unlock) => install_start_unlock(&unlock, &app_root),
                None => Ok(()),
            });
        if let Err(error) = installed {
            eprintln!("{error:#}");
        }
    })
}

/// The result of the daemon's start-time source check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartSource {
    /// The source was read and installed as the process unlock.
    Installed,
    /// The named file does not exist. Nothing is installed and nothing is
    /// guessed: the node starts locked.
    Missing,
}

/// Install a source at daemon start, except that a named file that does not
/// exist leaves the node locked instead of refusing the start: a platform
/// whose secret store has not delivered the file yet is the same as no
/// secret. Every other failure of the source is refused typed, as
/// [`install_for_start`] does.
pub fn install_for_start_or_stay_locked(
    source: &PlatformUnlockSource,
    app_root: &Path,
) -> Result<StartSource> {
    if let PlatformUnlockSource::File(path) = source
        && matches!(
            std::fs::symlink_metadata(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    {
        return Ok(StartSource::Missing);
    }
    install_for_start(source, app_root).map(|()| StartSource::Installed)
}

/// Remove the variables that may name the platform unlock source from this
/// process's environment, so no process this one spawns inherits even the
/// name of the secret. The secret itself is never in the environment: a
/// variable may only name a path or a descriptor number.
///
/// # Safety
///
/// The caller must be the only running thread of the process: removing an
/// environment variable races with any concurrent read of the environment.
pub unsafe fn remove_source_environment() {
    // SAFETY: the caller guarantees no other thread reads the environment.
    unsafe {
        std::env::remove_var(FILE_ENV);
        std::env::remove_var(FD_ENV);
    }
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

/// Arrange for a daemon spawned from `command` to receive a resolved start
/// unlock: a file by path (read and checked here first), a secret as a fresh
/// sealed descriptor. Nothing goes through the environment.
pub fn forward_start_unlock(
    unlock: &StartUnlock,
    app_root: &Path,
    command: &mut std::process::Command,
) -> Result<()> {
    match unlock {
        StartUnlock::File(path) => {
            forward_to_daemon(&PlatformUnlockSource::File(path.clone()), app_root, command)
        }
        StartUnlock::Secret(secret) => {
            source_reader::forward_to_command(command, secret).map_err(|error| anyhow!(error))?;
            command
                .arg(FD_FLAG)
                .arg(source_reader::FORWARDED_DESCRIPTOR.to_string());
            Ok(())
        }
    }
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
    /// The kind of platform unlock source the node's platform_held keys were
    /// sealed under (`local_file` or `platform`), or `unrecorded`.
    pub source_kind: String,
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
    let source_kind = match recorded_source(app_root) {
        Ok(Some(record)) => record.kind.as_str().to_owned(),
        _ => "unrecorded".to_owned(),
    };
    KeyProtection {
        source_kind,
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

    fn long_secret() -> source_reader::PlatformSecret {
        source_reader::PlatformSecret::from_content(zeroize::Zeroizing::new(vec![b'k'; 48]))
            .unwrap()
    }

    fn forwarded_args(command: &std::process::Command) -> Vec<String> {
        command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn a_flag_or_env_named_descriptor_is_read_once_and_kept_as_a_secret() {
        let flag_reads = std::cell::Cell::new(0);
        let from_flag = start_unlock_from_source(
            resolve_source_from(None, Some(7), None, None).unwrap(),
            |descriptor| {
                assert_eq!(descriptor, 7);
                flag_reads.set(flag_reads.get() + 1);
                Ok(long_secret())
            },
        )
        .unwrap();
        assert_eq!(flag_reads.get(), 1);
        assert!(matches!(from_flag, Some(StartUnlock::Secret(_))));

        let env_reads = std::cell::Cell::new(0);
        let from_env = start_unlock_from_source(
            resolve_source_from(None, None, None, Some("9".into())).unwrap(),
            |descriptor| {
                assert_eq!(descriptor, 9);
                env_reads.set(env_reads.get() + 1);
                Ok(long_secret())
            },
        )
        .unwrap();
        assert_eq!(env_reads.get(), 1);
        assert!(matches!(from_env, Some(StartUnlock::Secret(_))));
    }

    #[test]
    fn a_secret_start_unlock_forwards_as_the_sealed_descriptor_and_never_rereads() {
        let dir = tempfile::tempdir().unwrap();
        let unlock = StartUnlock::Secret(long_secret());
        // Effective resolution and forwarding take the in-memory secret; no
        // descriptor is consulted again.
        let effective = effective_start_unlock(Some(&unlock), dir.path()).unwrap();
        let mut command = std::process::Command::new("ryeosd");
        forward_start_unlock(&effective.unwrap(), dir.path(), &mut command).unwrap();
        assert_eq!(
            forwarded_args(&command),
            vec![
                FD_FLAG.to_owned(),
                source_reader::FORWARDED_DESCRIPTOR.to_string()
            ]
        );
    }

    #[test]
    fn a_file_start_unlock_still_forwards_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let path = source_file(outside.path(), "secret", &[b'k'; 48], 0o600);
        let unlock = start_unlock_from_source(
            resolve_source_from(Some(path.clone()), None, None, None).unwrap(),
            |_| panic!("a file source reads no descriptor"),
        )
        .unwrap()
        .unwrap();
        let mut command = std::process::Command::new("ryeosd");
        forward_start_unlock(&unlock, dir.path(), &mut command).unwrap();
        assert_eq!(
            forwarded_args(&command),
            vec![FILE_FLAG.to_owned(), path.display().to_string()]
        );
    }

    #[test]
    fn a_direct_start_with_no_given_source_forwards_the_recorded_source() {
        let dir = tempfile::tempdir().unwrap();
        let app_root = dir.path().join("node");
        let outside = tempfile::tempdir().unwrap();
        let path = source_file(outside.path(), "secret", &[b'k'; 48], 0o600);
        let identity_dir = source_record_path(&app_root);
        std::fs::create_dir_all(identity_dir.parent().unwrap()).unwrap();
        record_source(
            &app_root,
            &PlatformUnlockSource::File(path.clone()),
            SourceKind::LocalFile,
        )
        .unwrap();
        let given =
            start_unlock_from_source(resolve_source_from(None, None, None, None).unwrap(), |_| {
                panic!("no descriptor")
            })
            .unwrap();
        assert!(given.is_none());
        let effective = effective_start_unlock(given.as_ref(), &app_root)
            .unwrap()
            .expect("the recorded source is chosen");
        let mut command = std::process::Command::new("ryeosd");
        forward_start_unlock(&effective, &app_root, &mut command).unwrap();
        assert_eq!(
            forwarded_args(&command),
            vec![FILE_FLAG.to_owned(), path.display().to_string()]
        );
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
    fn a_declined_offer_is_refused_naming_the_cure() {
        let message = format!("{:#}", declined_offer_refusal());
        assert!(
            message.starts_with("init_unlock_source_required"),
            "{message}"
        );
        assert!(message.contains("--platform-unlock-file"), "{message}");
    }

    #[test]
    fn an_offered_file_is_created_under_a_confirmed_path_and_never_inside_the_app_root() {
        let dir = tempfile::tempdir().unwrap();
        let app_root = dir.path().join("config/ryeos");
        std::fs::create_dir_all(&app_root).unwrap();
        let inside = app_root.join("platform-unlock");
        let message = format!(
            "{:#}",
            create_offered_source(&inside, &app_root).unwrap_err()
        );
        assert!(
            message.contains("init_unlock_source_refused: reason=inside_excluded_root"),
            "{message}"
        );
        assert!(!inside.exists());
        let outside = dir.path().join("config/platform-unlock");
        let source = create_offered_source(&outside, &app_root).unwrap();
        assert_eq!(source, PlatformUnlockSource::File(outside));
    }

    #[test]
    fn the_source_kind_is_a_descriptor_platform_a_file_local_unless_declared() {
        let file = PlatformUnlockSource::File(PathBuf::from("/x"));
        let fd = PlatformUnlockSource::Fd(5);
        assert_eq!(SourceKind::of_named_source(&fd, None), SourceKind::Platform);
        assert_eq!(
            SourceKind::of_named_source(&file, None),
            SourceKind::LocalFile
        );
        assert_eq!(
            SourceKind::of_named_source(&file, Some(SourceKind::Platform)),
            SourceKind::Platform
        );
        assert_eq!(
            SourceKind::parse("local-file").unwrap(),
            SourceKind::LocalFile
        );
        assert!(SourceKind::parse("other").is_err());
    }

    #[test]
    fn a_recorded_file_source_round_trips_and_a_descriptor_records_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let app_root = dir.path().join("node");
        let identity =
            ryeos_engine::roots::RuntimeRoot::new(app_root.clone()).node_signing_key_path();
        std::fs::create_dir_all(identity.parent().unwrap()).unwrap();
        assert_eq!(recorded_source(&app_root).unwrap(), None);
        record_source(
            &app_root,
            &PlatformUnlockSource::Fd(9),
            SourceKind::Platform,
        )
        .unwrap();
        assert_eq!(recorded_source(&app_root).unwrap(), None);
        let path = PathBuf::from("/run/secrets/unlock");
        record_source(
            &app_root,
            &PlatformUnlockSource::File(path.clone()),
            SourceKind::Platform,
        )
        .unwrap();
        let record = recorded_source(&app_root).unwrap().unwrap();
        assert_eq!(record.path, path);
        assert_eq!(record.kind, SourceKind::Platform);
        assert_eq!(key_protection(&app_root).source_kind, "platform");
        let notice = source_loss_notice(&PlatformUnlockSource::File(path), SourceKind::Platform);
        assert!(notice.contains("cannot be recovered") && notice.contains("/run/secrets/unlock"));
    }

    #[test]
    fn a_missing_source_file_leaves_the_node_locked_and_installs_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let app_root = dir.path().join("node");
        let missing = dir.path().join("not-delivered");
        assert_eq!(
            install_for_start_or_stay_locked(&PlatformUnlockSource::File(missing), &app_root)
                .unwrap(),
            StartSource::Missing
        );
        // A file that exists but fails its checks is still a refusal, never a
        // silent lock.
        let loose = source_file(dir.path(), "loose", &[b'k'; 48], 0o640);
        let message = format!(
            "{:#}",
            install_for_start_or_stay_locked(&PlatformUnlockSource::File(loose), &app_root)
                .unwrap_err()
        );
        assert!(
            message.starts_with("platform_unlock_source_refused: reason=mode_not_0600"),
            "{message}"
        );
    }

    #[test]
    fn the_source_names_are_gone_from_the_environment_of_a_spawned_process() {
        // SAFETY: no other test of this crate reads or writes these two
        // variables; the child below is the only reader that matters.
        unsafe {
            std::env::set_var(FILE_ENV, "/run/secrets/ryeos-unlock");
            std::env::set_var(FD_ENV, "9");
            remove_source_environment();
        }
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("printf '%s|%s' \"${RYEOS_PLATFORM_UNLOCK_FILE-unset}\" \"${RYEOS_PLATFORM_UNLOCK_FD-unset}\"")
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout), "unset|unset");
    }

    #[test]
    fn the_lazy_provider_does_nothing_until_it_is_run() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let identity =
            ryeos_engine::roots::RuntimeRoot::new(dir.path().to_path_buf()).node_signing_key_path();
        std::fs::create_dir_all(identity.parent().unwrap()).unwrap();
        // A recorded source that cannot be read: running the provider is the
        // only thing that would try it.
        record_source(
            dir.path(),
            &PlatformUnlockSource::File(dir.path().join("absent")),
            SourceKind::LocalFile,
        )
        .unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&attempts);
        let provider = lazy_local_unlock_provider(dir.path().to_path_buf(), move || {
            seen.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(attempts.load(Ordering::SeqCst), 0);
        provider();
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_node_key_password_file_that_breaks_the_source_rules_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let app_root = dir.path().join("node");
        std::fs::create_dir_all(&app_root).unwrap();
        let good = source_file(dir.path(), "password", b"a long node password\n", 0o600);
        assert_eq!(
            read_node_key_password_file(&good, &app_root)
                .unwrap()
                .as_slice(),
            b"a long node password"
        );
        let loose = source_file(dir.path(), "loose", b"a long node password", 0o640);
        let real = source_file(dir.path(), "real", b"a long node password", 0o600);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let inside = source_file(&app_root, "password", b"a long node password", 0o600);
        for (path, reason) in [
            (loose, "mode_not_0600"),
            (link, "symlink"),
            (inside, "inside_excluded_root"),
            (PathBuf::from("relative/password"), "not_absolute"),
        ] {
            let message = format!(
                "{:#}",
                read_node_key_password_file(&path, &app_root).unwrap_err()
            );
            assert!(
                message.starts_with(&format!("node_key_password_file_refused: reason={reason}")),
                "{message}"
            );
            assert!(!message.contains("a long node password"), "{message}");
        }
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
