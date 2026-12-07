//! AppArmor grant of unprivileged user namespaces to the node's own programs.
//!
//! Some hosts (stock Ubuntu 24.04 and later) set
//! `kernel.apparmor_restrict_unprivileged_userns=1`, which refuses a user
//! namespace to every unconfined program unless an AppArmor profile attached
//! to that program's path grants `userns`. This module renders, installs,
//! verifies and retires one profile file per host association. The file holds
//! two profiles, one for the root-owned daemon image and one for the
//! root-owned isolation adapter copy, each attached by exact path with
//! `flags=(unconfined)`: the profile adds no confinement and grants only the
//! one permission the restriction withholds.
//!
//! Every operation needs the host administrator. When the host has no
//! AppArmor, install and verify report that as an outcome and write nothing.
//!
//! Profile attachment is by path, so a path is spelled into the profile
//! verbatim. A path that holds anything outside ASCII letters, digits and
//! `/ . _ + -` (whitespace and every AppArmor special character included) is
//! refused rather than quoted, and so is a relative or non-normalized path.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::{
    PinnedDirectory, PinnedRegularFile, SubprocessLimits, SubprocessRequest, require_administrator,
};

const APPARMOR_SECURITY_DIRECTORY: &str = "/sys/kernel/security/apparmor";
const LOADED_PROFILES: &str = "/sys/kernel/security/apparmor/profiles";
const PROFILE_DIRECTORY: &str = "/etc/apparmor.d";
const PROFILE_FILE_MODE: u32 = 0o644;
const PARSER_CANDIDATES: [&str; 2] = ["/usr/sbin/apparmor_parser", "/sbin/apparmor_parser"];
const PARSER_TIMEOUT_SECONDS: f64 = 60.0;
const MAXIMUM_PROFILE_BYTES: u64 = 64 * 1024;
const MAXIMUM_LOADED_LISTING_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_ASSOCIATION_BYTES: usize = 100;
const TEMP_PURPOSE: crate::TempPurpose = crate::TempPurpose::new("host-apparmor");

/// The one pinned profile template. `{association}`, `{daemon}` and
/// `{adapter}` are the only substitutions, and each is validated to hold
/// no brace first.
const PROFILE_TEMPLATE: &str = "\
abi <abi/4.0>,
include <tunables/global>,

profile {association}-ryeosd {daemon} flags=(unconfined) {
  userns,
}

profile {association}-isolation-adapter {adapter} flags=(unconfined) {
  userns,
}
";

/// What an install or verify found on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsernsProfileOutcome {
    /// This host has no AppArmor: nothing was written or checked.
    AppArmorNotPresent,
    /// The profile file holds the exact rendered bytes and both profiles are
    /// loaded.
    Present(UsernsProfileState),
}

/// The installed profile file and the two loaded profile names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernsProfileState {
    pub file: PathBuf,
    pub profile_names: [String; 2],
}

/// Why a profile that should be installed is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsernsProfileRefusal {
    /// The profile file does not exist.
    FileAbsent { file: PathBuf },
    /// The profile file exists with other bytes than this association's
    /// rendered profile.
    FileDiffers { file: PathBuf },
    /// The file is in place but this profile is not loaded in the kernel.
    NotLoaded { profile: String },
}

impl UsernsProfileRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::FileAbsent { .. } => "apparmor_userns_profile_file_absent",
            Self::FileDiffers { .. } => "apparmor_userns_profile_file_differs",
            Self::NotLoaded { .. } => "apparmor_userns_profile_not_loaded",
        }
    }
}

impl std::fmt::Display for UsernsProfileRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FileAbsent { file } => write!(
                f,
                "{}: the AppArmor profile file {} is absent",
                self.code(),
                file.display()
            ),
            Self::FileDiffers { file } => write!(
                f,
                "{}: the AppArmor profile file {} differs from this host association's profile",
                self.code(),
                file.display()
            ),
            Self::NotLoaded { profile } => write!(
                f,
                "{}: the AppArmor profile {profile} is not loaded",
                self.code()
            ),
        }
    }
}

impl std::error::Error for UsernsProfileRefusal {}

/// Whether this host runs AppArmor.
pub fn apparmor_present() -> bool {
    Path::new(APPARMOR_SECURITY_DIRECTORY).exists()
}

fn validate_association(association: &str) -> Result<()> {
    if association.is_empty()
        || association.len() > MAXIMUM_ASSOCIATION_BYTES
        || !association
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        bail!(
            "host association name for an AppArmor profile must be 1 to \
             {MAXIMUM_ASSOCIATION_BYTES} ASCII letters, digits, `-` or `_`"
        );
    }
    Ok(())
}

fn validate_profile_path(path: &Path, what: &str) -> Result<String> {
    let text = path
        .to_str()
        .with_context(|| format!("{what} is not UTF-8"))?;
    if !path.is_absolute() || text == "/" {
        bail!("{what} must be an absolute path below the root");
    }
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"/._+-".contains(&byte))
    {
        bail!(
            "{what} holds a character an AppArmor profile path cannot carry unquoted; \
             allowed are ASCII letters, digits and `/ . _ + -`"
        );
    }
    if text.ends_with('/')
        || text
            .split('/')
            .skip(1)
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        bail!("{what} is not a normalized path");
    }
    Ok(text.to_owned())
}

/// Render the profile file for one host association. Both paths are exact
/// absolute root-owned paths.
pub fn render_userns_profile(
    association: &str,
    daemon_path: &Path,
    adapter_copy_path: &Path,
) -> Result<String> {
    validate_association(association)?;
    let daemon = validate_profile_path(daemon_path, "daemon path")?;
    let adapter = validate_profile_path(adapter_copy_path, "isolation adapter copy path")?;
    if daemon == adapter {
        bail!("the daemon and the isolation adapter copy must be different paths");
    }
    Ok(PROFILE_TEMPLATE
        .replace("{association}", association)
        .replace("{daemon}", &daemon)
        .replace("{adapter}", &adapter))
}

/// The names of the two profiles one association's file holds.
pub fn userns_profile_names(association: &str) -> Result<[String; 2]> {
    validate_association(association)?;
    Ok([
        format!("{association}-ryeosd"),
        format!("{association}-isolation-adapter"),
    ])
}

fn profile_file_name(association: &str) -> String {
    association.to_owned()
}

/// Whether a `profiles` listing from the kernel names `profile`. Each line is
/// `<name> (<mode>)`.
fn listing_names_profile(listing: &str, profile: &str) -> bool {
    listing.lines().any(|line| {
        line.rsplit_once(" (")
            .map_or(line, |(name, _)| name)
            .trim_end()
            == profile
    })
}

fn loaded_listing() -> Result<String> {
    // The kernel reports a zero size for this file, so it is read to its end
    // under a ceiling rather than through a size observation.
    use std::io::Read as _;
    let mut text = String::new();
    std::fs::File::open(LOADED_PROFILES)
        .context("open the loaded AppArmor profile list")?
        .take(MAXIMUM_LOADED_LISTING_BYTES)
        .read_to_string(&mut text)
        .context("read the loaded AppArmor profile list")?;
    Ok(text)
}

/// Pin `apparmor_parser` at its fixed host locations: a root-owned regular
/// executable below root-owned directories. There is no PATH lookup. A
/// location that does not exist is skipped; one that exists but is unsafe is
/// refused.
fn pin_parser_from(candidates: &[&str]) -> Result<PinnedRegularFile> {
    for candidate in candidates {
        let path = Path::new(candidate);
        let Some(parent) = path.parent() else {
            continue;
        };
        let Some(directory) = PinnedDirectory::open_owned_hierarchy(parent, 0)
            .with_context(|| format!("admit the directory of {candidate}"))?
        else {
            continue;
        };
        let Some(file) = directory
            .open_pinned_regular(
                path.file_name()
                    .context("apparmor_parser location has no filename")?,
                false,
            )
            .with_context(|| format!("open {candidate}"))?
        else {
            continue;
        };
        file.require_owner(0)
            .with_context(|| format!("admit {candidate}"))?;
        file.require_executable()
            .with_context(|| format!("admit {candidate}"))?;
        return Ok(file);
    }
    bail!(
        "apparmor_parser is not installed at {}",
        candidates.join(" or ")
    )
}

fn run_parser(flag: &str, profile_file: &Path) -> Result<()> {
    let parser = pin_parser_from(&PARSER_CANDIDATES)?;
    let executable = parser.inherited_descriptor_authority()?;
    let result = crate::run(SubprocessRequest {
        cmd: executable.path().to_string_lossy().into_owned(),
        argv0: Some("apparmor_parser".to_owned()),
        args: vec![flag.to_owned(), profile_file.to_string_lossy().into_owned()],
        cwd: None,
        envs: vec![],
        stdin_data: None,
        timeout: PARSER_TIMEOUT_SECONDS,
        limits: Some(SubprocessLimits {
            max_stdout_bytes: Some(16 * 1024),
            max_stderr_bytes: Some(16 * 1024),
            ..Default::default()
        }),
        inherited_fds: vec![executable],
        inherited_fd_mappings: vec![],
        supervised_status: None,
    });
    if !result.success {
        bail!(
            "apparmor_parser {flag} {} failed: {} {}",
            profile_file.display(),
            result.stdout.trim(),
            result.stderr.trim()
        );
    }
    Ok(())
}

fn open_profile_directory() -> Result<PinnedDirectory> {
    PinnedDirectory::open_owned_hierarchy(Path::new(PROFILE_DIRECTORY), 0)?
        .with_context(|| format!("{PROFILE_DIRECTORY} is absent although AppArmor is present"))
}

fn read_profile_file(file: &PinnedRegularFile) -> Result<Vec<u8>> {
    file.require_owner(0)?;
    file.read_stable_bounded(&file.observation()?, MAXIMUM_PROFILE_BYTES)
}

/// Write the profile file when absent; accept an existing one only when it is
/// byte-identical. Returns whether this call created it.
fn ensure_profile_file(directory: &PinnedDirectory, name: &str, bytes: &[u8]) -> Result<bool> {
    let Some(existing) = directory.open_pinned_regular(OsStr::new(name), false)? else {
        directory.atomic_write_pinned_if_same(
            OsStr::new(name),
            None,
            bytes,
            PROFILE_FILE_MODE,
            TEMP_PURPOSE,
        )?;
        return Ok(true);
    };
    if read_profile_file(&existing)? != bytes {
        bail!(
            "existing AppArmor profile file {PROFILE_DIRECTORY}/{name} conflicts with this host \
             association; with the node stopped, run `ryeos node host retire --confirm`, then \
             set it up again"
        );
    }
    Ok(false)
}

fn remove_profile_file(directory: &PinnedDirectory, name: &str) -> Result<bool> {
    let Some(existing) = directory.open_pinned_regular(OsStr::new(name), false)? else {
        return Ok(false);
    };
    existing.require_owner(0)?;
    directory.remove_pinned_regular_if_same(&existing)?;
    Ok(true)
}

fn require_both_loaded(names: &[String; 2]) -> Result<()> {
    let listing = loaded_listing()?;
    for name in names {
        if !listing_names_profile(&listing, name) {
            return Err(UsernsProfileRefusal::NotLoaded {
                profile: name.clone(),
            }
            .into());
        }
    }
    Ok(())
}

/// Install the userns profile for one host association: write the profile
/// file, load it with the pinned `apparmor_parser -r`, and verify both
/// profile names are loaded. A failure removes what this call wrote (and
/// unloads what it loaded) before returning. It is installed whatever the
/// restriction's current value, so a later change of the restriction needs no
/// new setup.
pub fn install_userns_profile(
    association: &str,
    daemon_path: &Path,
    adapter_copy_path: &Path,
) -> Result<UsernsProfileOutcome> {
    require_administrator()?;
    let rendered = render_userns_profile(association, daemon_path, adapter_copy_path)?;
    let names = userns_profile_names(association)?;
    if !apparmor_present() {
        return Ok(UsernsProfileOutcome::AppArmorNotPresent);
    }
    let directory = open_profile_directory()?;
    let file_name = profile_file_name(association);
    let file = Path::new(PROFILE_DIRECTORY).join(&file_name);
    let created = ensure_profile_file(&directory, &file_name, rendered.as_bytes())?;
    let loaded = run_parser("-r", &file).and_then(|()| require_both_loaded(&names));
    if let Err(error) = loaded {
        if !created {
            return Err(error);
        }
        let unload = run_parser("-R", &file);
        let remove = remove_profile_file(&directory, &file_name);
        return match (unload, remove) {
            (Ok(()), Ok(_)) => Err(error),
            (unload, remove) => Err(error.context(format!(
                "and rolling it back failed (unload: {}; remove: {})",
                unload
                    .err()
                    .map_or_else(|| "ok".to_owned(), |e| format!("{e:#}")),
                remove
                    .err()
                    .map_or_else(|| "ok".to_owned(), |e| format!("{e:#}")),
            ))),
        };
    }
    Ok(UsernsProfileOutcome::Present(UsernsProfileState {
        file,
        profile_names: names,
    }))
}

/// Re-verify an installed profile: the file bytes equal this association's
/// rendered profile and both profile names are loaded. A failure is a
/// [`UsernsProfileRefusal`] in the error chain.
pub fn verify_userns_profile(
    association: &str,
    daemon_path: &Path,
    adapter_copy_path: &Path,
) -> Result<UsernsProfileOutcome> {
    require_administrator()?;
    let rendered = render_userns_profile(association, daemon_path, adapter_copy_path)?;
    let names = userns_profile_names(association)?;
    if !apparmor_present() {
        return Ok(UsernsProfileOutcome::AppArmorNotPresent);
    }
    let directory = open_profile_directory()?;
    let file_name = profile_file_name(association);
    let file = Path::new(PROFILE_DIRECTORY).join(&file_name);
    let Some(existing) = directory.open_pinned_regular(OsStr::new(&file_name), false)? else {
        return Err(UsernsProfileRefusal::FileAbsent { file }.into());
    };
    if read_profile_file(&existing)? != rendered.as_bytes() {
        return Err(UsernsProfileRefusal::FileDiffers { file }.into());
    }
    require_both_loaded(&names)?;
    Ok(UsernsProfileOutcome::Present(UsernsProfileState {
        file,
        profile_names: names,
    }))
}

/// How the association's profile file stands against its rendered profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsernsProfileFileState {
    Absent,
    /// The file exists with other bytes than the rendered profile.
    Differs,
    Matches,
}

/// Read-only, unprivileged look at the profile file of one host association:
/// absent, differing from the rendered profile, or matching it. It does not
/// look at what the kernel has loaded, which only the administrator can read.
pub fn userns_profile_file_state(
    association: &str,
    daemon_path: &Path,
    adapter_copy_path: &Path,
) -> Result<UsernsProfileFileState> {
    let rendered = render_userns_profile(association, daemon_path, adapter_copy_path)?;
    let Some(directory) = PinnedDirectory::open_owned_hierarchy(Path::new(PROFILE_DIRECTORY), 0)?
    else {
        return Ok(UsernsProfileFileState::Absent);
    };
    let Some(existing) =
        directory.open_pinned_regular(OsStr::new(&profile_file_name(association)), false)?
    else {
        return Ok(UsernsProfileFileState::Absent);
    };
    Ok(if read_profile_file(&existing)? == rendered.as_bytes() {
        UsernsProfileFileState::Matches
    } else {
        UsernsProfileFileState::Differs
    })
}

/// The sha256 of the association's profile file, read unprivileged; `None`
/// when there is no such file. It is the profile's identity for a record that
/// must change when the profile does.
pub fn userns_profile_file_sha256(association: &str) -> Result<Option<String>> {
    validate_association(association)?;
    let Some(directory) = PinnedDirectory::open_owned_hierarchy(Path::new(PROFILE_DIRECTORY), 0)?
    else {
        return Ok(None);
    };
    let Some(existing) =
        directory.open_pinned_regular(OsStr::new(&profile_file_name(association)), false)?
    else {
        return Ok(None);
    };
    Ok(Some(crate::sha256_hex(&read_profile_file(&existing)?)))
}

/// Retire the userns profile of one host association: unload it with
/// `apparmor_parser -R` when either profile is loaded, then remove the file.
/// `Ok(false)` means there was no file.
pub fn retire_userns_profile(association: &str) -> Result<bool> {
    require_administrator()?;
    let names = userns_profile_names(association)?;
    let file_name = profile_file_name(association);
    let file = Path::new(PROFILE_DIRECTORY).join(&file_name);
    let Some(directory) = PinnedDirectory::open_owned_hierarchy(Path::new(PROFILE_DIRECTORY), 0)?
    else {
        return Ok(false);
    };
    if directory
        .open_pinned_regular(OsStr::new(&file_name), false)?
        .is_none()
    {
        return Ok(false);
    }
    if apparmor_present() {
        let listing = loaded_listing()?;
        if names
            .iter()
            .any(|name| listing_names_profile(&listing, name))
        {
            run_parser("-R", &file)?;
        }
    }
    remove_profile_file(&directory, &file_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED: &str = "\
abi <abi/4.0>,
include <tunables/global>,

profile ryeos-ab12-ryeosd /usr/bin/ryeosd flags=(unconfined) {
  userns,
}

profile ryeos-ab12-isolation-adapter /usr/bin/ryeos-lillux-isolation-adapter flags=(unconfined) {
  userns,
}
";

    fn render(daemon: &str, adapter: &str) -> Result<String> {
        render_userns_profile("ryeos-ab12", Path::new(daemon), Path::new(adapter))
    }

    #[test]
    fn the_rendered_profile_is_pinned_exactly() {
        assert_eq!(
            render("/usr/bin/ryeosd", "/usr/bin/ryeos-lillux-isolation-adapter").unwrap(),
            EXPECTED
        );
    }

    #[test]
    fn profile_names_follow_the_association() {
        assert_eq!(
            userns_profile_names("ryeos-ab12").unwrap(),
            [
                "ryeos-ab12-ryeosd".to_owned(),
                "ryeos-ab12-isolation-adapter".to_owned()
            ]
        );
    }

    #[test]
    fn paths_with_whitespace_or_apparmor_specials_are_refused() {
        for bad in [
            "/opt/my dir/ryeosd",
            "/opt/ryeosd\n",
            "/opt/ryeo\tsd",
            "/opt/{ryeosd}",
            "/opt/ryeosd*",
            "/opt/ryeo?sd",
            "/opt/[a]/ryeosd",
            "/opt/\"ryeosd\"",
            "/opt/ryeosd,",
            "/opt/a@b/ryeosd",
            "/opt/a#b/ryeosd",
            "/opt/a$b/ryeosd",
            "/opt/a\\b/ryeosd",
            "/opt/a^b/ryeosd",
            "/opt/a(b)/ryeosd",
            "/opt/a=b/ryeosd",
            "/opt/a:b/ryeosd",
            "/opt/ryeosd\u{e9}",
        ] {
            assert!(
                render(bad, "/usr/bin/adapter").is_err(),
                "{bad:?} was accepted as a daemon path"
            );
            assert!(
                render("/usr/bin/ryeosd", bad).is_err(),
                "{bad:?} was accepted as an adapter path"
            );
        }
    }

    #[test]
    fn relative_and_unnormalized_paths_are_refused() {
        for bad in [
            "ryeosd",
            "./ryeosd",
            "/",
            "/opt/../ryeosd",
            "/opt/./ryeosd",
            "/opt//ryeosd",
            "/opt/ryeosd/",
            "",
        ] {
            assert!(render(bad, "/usr/bin/adapter").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn one_path_cannot_serve_both_profiles() {
        assert!(render("/usr/bin/ryeosd", "/usr/bin/ryeosd").is_err());
    }

    #[test]
    fn association_names_are_one_plain_token() {
        for bad in ["", "a b", "a/b", "a}b", "a{association}", "a\nb", "é"] {
            assert!(
                render_userns_profile(
                    bad,
                    Path::new("/usr/bin/ryeosd"),
                    Path::new("/usr/bin/adapter")
                )
                .is_err(),
                "{bad:?}"
            );
        }
        assert!(
            render_userns_profile(
                &"a".repeat(MAXIMUM_ASSOCIATION_BYTES + 1),
                Path::new("/usr/bin/ryeosd"),
                Path::new("/usr/bin/adapter")
            )
            .is_err()
        );
    }

    #[test]
    fn the_loaded_listing_is_read_by_exact_profile_name() {
        let listing = "ryeos-ab12-ryeosd (unconfined)\n\
                       ryeos-ab12-isolation-adapter-extra (unconfined)\n\
                       /usr/bin/man (enforce)\n";
        assert!(listing_names_profile(listing, "ryeos-ab12-ryeosd"));
        assert!(!listing_names_profile(
            listing,
            "ryeos-ab12-isolation-adapter"
        ));
        assert!(listing_names_profile(listing, "/usr/bin/man"));
        assert!(!listing_names_profile(listing, "ryeos-ab12"));
    }

    #[test]
    fn no_text_suggests_lifting_the_restriction() {
        assert!(!EXPECTED.contains("sysctl"));
        assert!(!EXPECTED.contains("restrict_unprivileged_userns"));
        for refusal in [
            UsernsProfileRefusal::FileAbsent {
                file: PathBuf::from("/etc/apparmor.d/x"),
            },
            UsernsProfileRefusal::FileDiffers {
                file: PathBuf::from("/etc/apparmor.d/x"),
            },
            UsernsProfileRefusal::NotLoaded {
                profile: "p".to_owned(),
            },
        ] {
            let text = refusal.to_string();
            assert!(!text.contains("sysctl"), "{text}");
            assert!(!text.contains("restrict_unprivileged_userns"), "{text}");
        }
    }

    #[test]
    fn the_parser_is_never_found_by_path_lookup_or_in_a_writable_tree() {
        let missing = tempfile::tempdir().unwrap();
        let candidate = missing.path().join("apparmor_parser");
        std::fs::write(&candidate, b"#!/bin/sh\n").unwrap();
        // A temporary directory is owned by the test user, never by root: a
        // parser below it is refused whenever the test does not run as root,
        // and an absent location is a plain absence.
        let text = candidate.to_string_lossy().into_owned();
        if require_administrator().is_err() {
            assert!(pin_parser_from(&[text.as_str()]).is_err());
        }
        assert!(
            pin_parser_from(&["/nonexistent-ryeos-dir/apparmor_parser"])
                .unwrap_err()
                .to_string()
                .contains("is not installed")
        );
    }

    #[test]
    fn every_operation_requires_the_administrator() {
        if require_administrator().is_ok() {
            return;
        }
        let daemon = Path::new("/usr/bin/ryeosd");
        let adapter = Path::new("/usr/bin/ryeos-lillux-isolation-adapter");
        assert!(install_userns_profile("ryeos-ab12", daemon, adapter).is_err());
        assert!(verify_userns_profile("ryeos-ab12", daemon, adapter).is_err());
        assert!(retire_userns_profile("ryeos-ab12").is_err());
    }
}
