//! Writing, loading, recording and removing the daemon's user namespace
//! profile.
//!
//! One profile serves every host service that runs the same daemon image: the
//! file under the policy directory carries one `# ryeos-host-service:` line per
//! service, and is deleted when the last line goes. A file in the profile name
//! family that is not exactly the template plus its service lines is not ours:
//! every operation refuses it by name. A family file for another daemon path
//! is left alone.

use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::{SERVICE_LINE_PREFIX, UsernsProfile};

/// Where AppArmor policy files live on a host.
pub const POLICY_DIRECTORY: &str = "/etc/apparmor.d";
const FAMILY_PREFIX: &str = "ryeos-userns-";
const MEDIATION_FEATURE: &str = "/sys/kernel/security/apparmor/features/namespaces/userns_create";
const APPARMOR_DIRECTORY: &str = "/sys/kernel/security/apparmor";
/// The lock target; the lock helper keeps it as the dot-named `.ryeos-userns.lock`
/// beside the policy files, which the boot loader skips.
const LOCK_FILE: &str = "ryeos-userns";
const APPARMOR_PARSER: &str = "/usr/sbin/apparmor_parser";
const MAXIMUM_SERVICE_NAME: usize = 128;

/// Loads and unloads profile files into the kernel.
pub trait ProfileLoader {
    /// Whether this host can load and unload profiles at all. When it cannot
    /// (AppArmor is gone or `apparmor_parser` is not installed), nothing is
    /// loaded, so removing a profile file skips the unload.
    fn available(&self) -> bool;
    /// Load or replace the profile in `file`.
    fn load(&self, file: &Path) -> Result<()>;
    /// Remove the profile in `file` from the kernel.
    fn unload(&self, file: &Path) -> Result<()>;
}

/// The host's `apparmor_parser`, run by its absolute path as a pinned
/// root-owned image, never through a shell.
pub fn root_profile_loader() -> impl ProfileLoader {
    struct Parser;
    impl ProfileLoader for Parser {
        fn available(&self) -> bool {
            Path::new(APPARMOR_DIRECTORY).exists() && Path::new(APPARMOR_PARSER).exists()
        }
        fn load(&self, file: &Path) -> Result<()> {
            let file = file.to_string_lossy();
            super::super::systemd::run_root_tool(
                APPARMOR_PARSER,
                "apparmor_parser",
                &["-r", "-W", &file],
                60.0,
            )
            .map(drop)
        }
        fn unload(&self, file: &Path) -> Result<()> {
            let file = file.to_string_lossy();
            super::super::systemd::run_root_tool(
                APPARMOR_PARSER,
                "apparmor_parser",
                &["-R", &file],
                60.0,
            )
            .map(drop)
        }
    }
    Parser
}

/// Whether this kernel's AppArmor mediates user namespace creation.
pub fn mediates_userns() -> bool {
    Path::new(MEDIATION_FEATURE).exists()
}

/// Why the profile could not be installed or removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfilePolicyRefusal {
    /// The service name cannot be written as a record line.
    ServiceName(String),
    /// The daemon path is not in the form the kernel matches.
    DaemonPath(String),
    /// A file in the profile name family is not ours.
    ForeignFile(PathBuf),
}

impl std::fmt::Display for ProfilePolicyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ServiceName(reason) => write!(f, "userns_profile_service_name: {reason}"),
            Self::DaemonPath(reason) => write!(f, "userns_profile_daemon_path: {reason}"),
            Self::ForeignFile(file) => write!(
                f,
                "userns_profile_foreign_file: {} is in the ryeos profile name family and is not a ryeos profile; remove or rename it",
                file.display()
            ),
        }
    }
}

impl std::error::Error for ProfilePolicyRefusal {}

fn validate_service(service: &str) -> Result<(), ProfilePolicyRefusal> {
    let plain = !service.is_empty()
        && service.len() <= MAXIMUM_SERVICE_NAME
        && service
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'));
    if plain {
        Ok(())
    } else {
        Err(ProfilePolicyRefusal::ServiceName(format!(
            "`{service}` is empty, too long or holds a character outside letters, digits and `._-@`"
        )))
    }
}

struct Held {
    file: PathBuf,
    profile: UsernsProfile,
    services: BTreeSet<String>,
}

/// Read one family file as ours, or say it is not.
fn read_held(file: &Path) -> Option<Held> {
    let text = std::fs::read_to_string(file).ok()?;
    let mut services = BTreeSet::new();
    let mut path = None;
    for line in text.lines() {
        if let Some(service) = line.strip_prefix(SERVICE_LINE_PREFIX) {
            services.insert(service.to_owned());
        } else if let Some(rest) = line.strip_prefix("profile ") {
            // The sandboxed profile has a name and no path; only the line
            // that attaches by path names the image.
            if let Some(attached) = rest
                .split(' ')
                .nth(1)
                .filter(|token| token.starts_with('/'))
                .filter(|_| rest.ends_with(&format!(" {} {{", super::PROFILE_FLAGS)))
            {
                path = Some(attached.to_owned());
            }
        }
    }
    let profile = UsernsProfile::for_daemon(Path::new(&path?)).ok()?;
    let named_right = file.file_name().and_then(|n| n.to_str()) == Some(profile.name());
    (named_right && !services.is_empty() && profile.render_for(&services) == text).then(|| Held {
        file: file.to_path_buf(),
        profile,
        services,
    })
}

fn scan(directory: &Path) -> Result<Vec<Held>> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).with_context(|| directory.display().to_string()),
    };
    let mut held = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(FAMILY_PREFIX) {
            continue;
        }
        let file = entry.path();
        match read_held(&file) {
            Some(found) => held.push(found),
            None => return Err(ProfilePolicyRefusal::ForeignFile(file).into()),
        }
    }
    held.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(held)
}

/// Write `text` as `file`: to a dot-named sibling the boot loader skips,
/// loaded from there first, then renamed into place. A failure leaves neither
/// file and the old one as it was.
fn publish(file: &Path, text: &str, loader: &dyn ProfileLoader) -> Result<()> {
    let name = file.file_name().context("profile has no file name")?;
    let temporary = file.with_file_name(format!(".{}.new", name.to_string_lossy()));
    let _ = std::fs::remove_file(&temporary);
    let written = (|| -> Result<()> {
        let mut handle = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&temporary)?;
        handle.write_all(text.as_bytes())?;
        handle.sync_all()?;
        loader.load(&temporary)
    })();
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temporary);
        return Err(error.context("the user namespace profile was not loaded"));
    }
    std::fs::rename(&temporary, file).inspect_err(|_| {
        let _ = std::fs::remove_file(&temporary);
    })?;
    Ok(())
}

fn drop_line(held: &Held, service: &str, loader: &dyn ProfileLoader) -> Result<()> {
    let mut left = held.services.clone();
    left.remove(service);
    if left.is_empty() {
        if loader.available() {
            loader.unload(&held.file)?;
        }
        std::fs::remove_file(&held.file)?;
        Ok(())
    } else {
        publish(&held.file, &held.profile.render_for(&left), loader)
    }
}

/// The profile for `daemon`, once the path is known to be one the kernel
/// matches as written.
fn profile_for(daemon: &Path) -> Result<UsernsProfile> {
    let canonical = std::fs::canonicalize(daemon)
        .with_context(|| format!("daemon image {} is not readable", daemon.display()))?;
    if canonical != daemon {
        return Err(ProfilePolicyRefusal::DaemonPath(format!(
            "{} resolves to {}; the profile attaches to the resolved path, so the pinned path must be it",
            daemon.display(),
            canonical.display()
        ))
        .into());
    }
    Ok(UsernsProfile::for_daemon(daemon)
        .map_err(|refusal| ProfilePolicyRefusal::DaemonPath(refusal.to_string()))?)
}

/// Add `service`'s line to the profile for `daemon`, loaded; nothing else
/// changes. Returns whether the line was new.
fn add_locked(
    directory: &Path,
    loader: &dyn ProfileLoader,
    service: &str,
    daemon: &Path,
) -> Result<bool> {
    let profile = profile_for(daemon)?;
    let held = scan(directory)?;
    let file = directory.join(profile.name());
    let mut services = held
        .iter()
        .find(|h| h.file == file)
        .map(|h| h.services.clone())
        .unwrap_or_default();
    let added = services.insert(service.to_owned());
    if added {
        publish(&file, &profile.render_for(&services), loader)?;
    }
    Ok(added)
}

/// Take `service`'s line out of every profile except the one for `daemon`: the
/// old path's, once an upgrade has moved the image.
fn settle_locked(
    directory: &Path,
    loader: &dyn ProfileLoader,
    service: &str,
    daemon: &Path,
) -> Result<()> {
    let keep = directory.join(profile_for(daemon)?.name());
    for other in scan(directory)?
        .iter()
        .filter(|h| h.file != keep && h.services.contains(service))
    {
        drop_line(other, service, loader)?;
    }
    Ok(())
}

/// Take `service`'s line out of the profile for `daemon` alone.
fn withdraw_locked(
    directory: &Path,
    loader: &dyn ProfileLoader,
    service: &str,
    daemon: &Path,
) -> Result<()> {
    let own = directory.join(profile_for(daemon)?.name());
    for held in scan(directory)?
        .iter()
        .filter(|h| h.file == own && h.services.contains(service))
    {
        drop_line(held, service, loader)?;
    }
    Ok(())
}

/// Take `service`'s line out of every profile that holds it, unloading and
/// deleting a profile only when its last line goes. Nothing held is `Ok`.
fn remove_locked(directory: &Path, loader: &dyn ProfileLoader, service: &str) -> Result<()> {
    validate_service(service)?;
    for held in scan(directory)?
        .iter()
        .filter(|h| h.services.contains(service))
    {
        drop_line(held, service, loader)?;
    }
    Ok(())
}

/// Take every service line out of the profiles that holds a service not in
/// `associated`, unloading and deleting a profile only when its last line
/// goes. A host that holds no profile, or has no policy directory, is `Ok`.
pub fn remove_unassociated_userns_profiles(
    directory: &Path,
    loader: &dyn ProfileLoader,
    associated: &BTreeSet<String>,
) -> Result<()> {
    if !directory.exists() {
        return Ok(());
    }
    locked(directory, || {
        for held in scan(directory)? {
            for service in held.services.difference(associated) {
                // The file may have changed under an earlier drop in this
                // sweep; each drop reads it again.
                remove_locked(directory, loader, service)?;
            }
        }
        Ok(())
    })
}

/// Hold the policy directory's lock across one scan-and-write, so two setups
/// of one image never lose each other's line. The lock file is dot-named, so
/// the boot loader skips it.
fn locked<T>(directory: &Path, operation: impl FnOnce() -> Result<T>) -> Result<T> {
    crate::locks::with_exclusive_file_lock(&directory.join(LOCK_FILE), operation)
}

/// Make the profile for `daemon` carry `service`'s line, loaded, and take the
/// service's line out of any profile for another daemon path (an upgrade that
/// moved the image). Does nothing when the text is already right.
pub fn install_userns_profile(
    directory: &Path,
    loader: &dyn ProfileLoader,
    service: &str,
    daemon: &Path,
) -> Result<()> {
    validate_service(service)?;
    locked(directory, || {
        add_locked(directory, loader, service, daemon)?;
        settle_locked(directory, loader, service, daemon)
    })
}

/// Take `service`'s line out of every profile that holds it, unloading and
/// deleting a profile only when its last line goes. Nothing held, or no policy
/// directory, is `Ok`.
pub fn remove_userns_profile(
    directory: &Path,
    loader: &dyn ProfileLoader,
    service: &str,
) -> Result<()> {
    validate_service(service)?;
    if !directory.exists() {
        return Ok(());
    }
    locked(directory, || remove_locked(directory, loader, service))
}

/// Add the service's line, then run `provision`. When it succeeds the line
/// under an older image path goes (an upgrade that moved the image); when it
/// fails the line this call added is taken out again and the first error is
/// returned. Either way the service ends holding what it held before, or the
/// new line only if provision worked: a node that is set up again, or whose
/// upgrade fails, keeps its grant on the image it still runs.
pub fn with_userns_profile(
    directory: &Path,
    loader: &dyn ProfileLoader,
    service: &str,
    daemon: &Path,
    provision: impl FnOnce() -> Result<()>,
) -> Result<()> {
    validate_service(service)?;
    let added = locked(directory, || add_locked(directory, loader, service, daemon))?;
    match provision() {
        Ok(()) => locked(directory, || {
            settle_locked(directory, loader, service, daemon)
        }),
        Err(error) => {
            if added {
                let _ = locked(directory, || {
                    withdraw_locked(directory, loader, service, daemon)
                });
            }
            Err(error)
        }
    }
}
