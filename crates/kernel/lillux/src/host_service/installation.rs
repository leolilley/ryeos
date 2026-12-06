//! Administrator-owned package installation transactions.
//!
//! The caller selects a signed/package-specific script and its environment;
//! Lillux owns exact file pinning, namespace locking, descriptor inheritance,
//! and exec. No application may reconstruct this with ambient paths or a
//! process-local mutex.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::{
    PinnedDirectory, PinnedRegularFile, configure_inherited_descriptor_authorities,
    require_administrator,
};

fn pin_administrator_regular(path: &Path) -> Result<PinnedRegularFile> {
    let parent = path
        .parent()
        .context("host installer executable has no parent")?;
    let directory = PinnedDirectory::open_owned_hierarchy(parent, 0)?
        .context("host installer executable directory is absent")?;
    let file = directory
        .open_pinned_regular(
            path.file_name()
                .context("host installer executable has no filename")?,
            false,
        )?
        .context("host installer executable is absent")?;
    file.require_owner(0)?;
    file.require_executable()?;
    Ok(file)
}

/// Maximum symlink hops accepted while locating the elevation utility.
#[cfg(unix)]
const ELEVATION_MAX_LINK_HOPS: usize = 8;
/// Longest resolved elevation path accepted (Linux PATH_MAX).
#[cfg(unix)]
const ELEVATION_MAX_PATH_BYTES: usize = 4096;

/// Lexically normalize an absolute path. This is exact here because every hop's
/// directory is proven owner-controlled and opened without following links, so
/// no component of `parent` can itself be a link that `..` would cross.
#[cfg(unix)]
fn normalize_absolute(path: &Path) -> Result<std::path::PathBuf> {
    let mut out = std::path::PathBuf::from("/");
    if !path.is_absolute() {
        bail!("elevation path is not absolute");
    }
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => out.push(name),
            Component::ParentDir => {
                if !out.pop() {
                    bail!("elevation link target escapes the filesystem root");
                }
            }
            Component::Prefix(_) => bail!("elevation path has a platform prefix"),
        }
    }
    Ok(out)
}

/// Resolve `path` one link hop at a time. Each hop's directory must satisfy
/// `check_directory`, and each link must be owned by `owner`. Absolute and
/// relative targets are followed; loops, chains longer than
/// `ELEVATION_MAX_LINK_HOPS`, over-long paths, and dangling links are refused.
/// Returns the final non-link path, which the caller still pins exactly.
///
/// Symlink permission bits carry no authority on Linux (always 0777), so link
/// writability is enforced through the owner-controlled directory that holds
/// the link, which is what decides who may replace it.
#[cfg(unix)]
fn resolve_elevation_links(
    path: &Path,
    owner: u32,
    check_directory: &dyn Fn(&Path) -> Result<()>,
) -> Result<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;

    let mut current = normalize_absolute(path)?;
    let mut seen = std::collections::HashSet::new();
    let mut hops = 0usize;
    loop {
        if current.as_os_str().as_bytes().len() > ELEVATION_MAX_PATH_BYTES {
            bail!("elevation path exceeds the length limit");
        }
        if !seen.insert(current.clone()) {
            bail!("elevation link chain loops at {}", current.display());
        }
        let parent = current
            .parent()
            .context("elevation path has no parent directory")?;
        check_directory(parent)?;
        let metadata = std::fs::symlink_metadata(&current)
            .with_context(|| format!("inspect elevation path {}", current.display()))?;
        if !metadata.file_type().is_symlink() {
            return Ok(current);
        }
        hops += 1;
        if hops > ELEVATION_MAX_LINK_HOPS {
            bail!("elevation link chain exceeds {ELEVATION_MAX_LINK_HOPS} hops");
        }
        if metadata.uid() != owner {
            bail!(
                "elevation link {} is not owned by the administrator",
                current.display()
            );
        }
        let target = std::fs::read_link(&current)
            .with_context(|| format!("read elevation link {}", current.display()))?;
        current = normalize_absolute(&parent.join(target))?;
    }
}

#[cfg(unix)]
fn pin_administrator_elevator(path: &Path) -> Result<PinnedRegularFile> {
    let resolved = resolve_elevation_links(path, 0, &|directory| {
        PinnedDirectory::open_owned_hierarchy(directory, 0)?
            .map(|_| ())
            .context("elevation directory is absent")
    })?;
    pin_administrator_regular(&resolved)
}

fn admit_operator_script(path: &Path, expected_digest: &str) -> Result<PinnedRegularFile> {
    if !crate::valid_hash(expected_digest) {
        bail!("installer script requires an exact SHA-256 digest");
    }
    let parent = PinnedDirectory::open(path.parent().context("installer script has no parent")?)?
        .context("installer script directory is absent")?;
    let script = parent
        .open_pinned_regular(
            path.file_name()
                .context("installer script has no filename")?,
            false,
        )?
        .context("installer script is absent")?;
    let observation = script.observation()?;
    let digest = script.digest_stable_exact(&observation)?;
    if digest != expected_digest {
        bail!("installer script changed after its explicit admission");
    }
    // This is the explicit developer-root boundary. A checkout script is not
    // a packaged workload and may be owned by the operator; its exact digest
    // records and verifies the bytes observed at root admission. Replacing this boundary with a
    // signed development Tool requires migrating the complete invoked script
    // closure, not sealing this one file while it still sources companions.
    Ok(script)
}

fn package_namespace(path: &Path) -> Result<PinnedDirectory> {
    if !path.is_absolute()
        || path.parent().is_none()
        || path
            .components()
            .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
    {
        bail!("host package namespace must be a normalized non-root absolute path");
    }
    let parent = PinnedDirectory::open_owned_hierarchy(path.parent().expect("checked parent"), 0)?
        .context("host package namespace parent is absent")?;
    let namespace =
        parent.open_or_create_child(path.file_name().expect("checked parent"), 0o755)?;
    namespace.require_owner(0)?;
    Ok(namespace)
}

/// Retain the exact package-namespace lock across exec into one explicitly
/// admitted operator script. The descriptor is the authority;
/// `transaction_fd_env` only carries its inherited coordinate to the
/// re-exec'd script.
pub fn exec_install_transaction(
    package_root: &Path,
    interpreter: &Path,
    script: &Path,
    script_digest: &str,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    transaction_fd_env: &str,
) -> Result<std::convert::Infallible> {
    require_administrator()?;
    let namespace = package_namespace(package_root)?;
    let interpreter = pin_administrator_regular(interpreter)?.inherited_descriptor_authority()?;
    let script = admit_operator_script(script, script_digest)?;
    let mut command = Command::new(interpreter.path());
    command
        .arg(script.path())
        .args(arguments)
        .envs(environment.iter().cloned());
    configure_inherited_descriptor_authorities(&mut command, &[interpreter])
        .map_err(anyhow::Error::msg)?;
    namespace
        .lock_exclusive()?
        .exec_command_with_lock(&mut command, transaction_fd_env)
}

/// Validate the inherited installation lock after script exec before any
/// package mutation. This deliberately does not manufacture a new lock.
pub fn validate_install_transaction(package_root: &Path, descriptor: u32) -> Result<()> {
    require_administrator()?;
    let namespace = PinnedDirectory::open_owned_hierarchy(package_root, 0)?
        .context("host package namespace is absent")?;
    namespace.require_inherited_exclusive_lock(descriptor)?;
    Ok(())
}

/// The host's elevation utility.
#[cfg(unix)]
const ELEVATOR: &str = "/usr/bin/sudo";

/// A program or elevation utility the administrator boundary does not accept.
/// Nothing was elevated.
#[derive(Debug)]
pub struct AdministratorRequestRefused {
    /// The program or the elevation utility that was refused.
    pub path: PathBuf,
    /// The property it lacks.
    pub reason: String,
}

impl AdministratorRequestRefused {
    /// The stable refusal code.
    pub const fn code(&self) -> &'static str {
        "administrator_request_refused"
    }
}

impl std::fmt::Display for AdministratorRequestRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {}: {}",
            self.code(),
            self.path.display(),
            self.reason
        )
    }
}

impl std::error::Error for AdministratorRequestRefused {}

/// The pinned files one administrator request runs.
#[cfg(unix)]
struct AdministratorRequest {
    program: PinnedRegularFile,
    elevator: PinnedRegularFile,
}

/// The one acceptance rule for an administrator request: the program, the
/// elevation utility and every directory above them are owned by the
/// administrator and writable by nobody else.
#[cfg(unix)]
fn accept_administrator_request(
    program: &Path,
) -> std::result::Result<AdministratorRequest, AdministratorRequestRefused> {
    let refused = |path: &Path, error: anyhow::Error| AdministratorRequestRefused {
        path: path.to_path_buf(),
        reason: format!("{error:#}"),
    };
    let elevator_path = Path::new(ELEVATOR);
    Ok(AdministratorRequest {
        program: pin_administrator_regular(program).map_err(|error| refused(program, error))?,
        elevator: pin_administrator_elevator(elevator_path)
            .map_err(|error| refused(elevator_path, error))?,
    })
}

/// Whether [`run_as_administrator`] would accept this program on this host.
/// It elevates and prompts for nothing; the run checks again.
#[cfg(unix)]
pub fn check_administrator_request(
    program: &Path,
) -> std::result::Result<(), AdministratorRequestRefused> {
    accept_administrator_request(program).map(drop)
}

/// Request the host's administrator boundary for one exact root-owned program.
/// Applications never name an elevation utility or a platform-specific prompt.
/// This is a one-shot maintenance boundary, not a worker capability or daemon
/// broker; the selected program is pinned before the elevation process starts.
pub fn run_as_administrator(program: &Path, arguments: &[OsString]) -> Result<()> {
    // Elevation utilities commonly close inherited descriptors before exec.
    // Validate the target as an exact root-owned image here, then pass its
    // administrator-owned absolute pathname across that boundary. Retaining an
    // FD and spelling `/proc/self/fd/N` would be a false authority claim.
    #[cfg(unix)]
    {
        let AdministratorRequest { program, elevator } = accept_administrator_request(program)?;
        let elevating = elevator.inherited_descriptor_authority()?;
        let interactive = std::io::IsTerminal::is_terminal(&std::io::stdin());
        let mut request =
            administrator_command(elevating.path(), program.path(), arguments, interactive)?;
        request.inherited_fds.push(elevating);
        run_administrator_command(request)
    }
    #[cfg(not(unix))]
    {
        let _ = (program, arguments);
        bail!("host administrator elevation is unavailable on this OS")
    }
}

/// The elevation command for one program. `-k` always makes the elevation
/// utility ignore any credential an earlier interactive use left cached, so a
/// command runs only on a rule that allows it without a password or on a
/// password typed for this command. With a terminal on stdin the operator may
/// be asked for that password once. Without one, `-n` makes the utility
/// refuse instead of asking and stdin is `/dev/null`, so a command the host's
/// rules do not allow fails at once and never waits. The environment is empty.
#[cfg(unix)]
fn administrator_command(
    elevator: &Path,
    program: &Path,
    arguments: &[OsString],
    interactive: bool,
) -> Result<crate::SubprocessRequest> {
    let text = |value: &std::ffi::OsStr, what: &str| {
        value
            .to_str()
            .map(str::to_owned)
            .with_context(|| format!("the {what} is not UTF-8: {}", value.to_string_lossy()))
    };
    let mut args = vec!["-k".to_owned()];
    if !interactive {
        args.push("-n".to_owned());
    }
    args.push(text(program.as_os_str(), "administrator program path")?);
    for argument in arguments {
        args.push(text(argument, "administrator program argument")?);
    }
    Ok(crate::SubprocessRequest {
        cmd: text(elevator.as_os_str(), "elevation utility path")?,
        argv0: None,
        args,
        cwd: None,
        envs: Vec::new(),
        stdin_data: (!interactive).then(String::new),
        timeout: 0.0,
        limits: None,
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    })
}

/// Run the elevation in this process's own session, through the fork barrier:
/// the utility's password prompt needs the controlling terminal.
#[cfg(unix)]
fn run_administrator_command(request: crate::SubprocessRequest) -> Result<()> {
    let status =
        crate::run_in_caller_session(request).context("request host administrator authority")?;
    if !status.success() {
        bail!("host administrator command failed: {status}");
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    fn uid() -> u32 {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(".").unwrap().uid()
    }

    /// Mirrors the production directory proof with the owner as a parameter.
    fn dir_ok(owner: u32) -> impl Fn(&Path) -> Result<()> {
        move |path| {
            PinnedDirectory::open(path)?
                .context("absent")?
                .require_owner(owner)
        }
    }

    fn tree() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    fn real(root: &Path) -> std::path::PathBuf {
        let target = root.join("real");
        std::fs::write(&target, b"x").unwrap();
        target
    }

    #[test]
    fn the_check_refuses_what_the_run_refuses_and_names_the_path() {
        let dir = tree();
        let program = real(dir.path());
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o777)).unwrap();
        let refused = check_administrator_request(&program).unwrap_err();
        assert_eq!(refused.path, program);
        assert_eq!(refused.code(), "administrator_request_refused");
        let run = run_as_administrator(&program, &[]).unwrap_err();
        assert_eq!(run.to_string(), refused.to_string());
    }

    #[test]
    fn plain_regular_file_resolves_to_itself() {
        let dir = tree();
        let target = real(dir.path());
        let resolved = resolve_elevation_links(&target, uid(), &dir_ok(uid())).unwrap();
        assert_eq!(resolved, target);
    }

    #[test]
    fn absolute_and_relative_links_resolve() {
        let dir = tree();
        let target = real(dir.path());
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::set_permissions(
            dir.path().join("sub"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        symlink(&target, dir.path().join("abs")).unwrap();
        symlink("../real", dir.path().join("sub/rel")).unwrap();
        symlink("abs", dir.path().join("chain")).unwrap();
        for link in ["abs", "sub/rel", "chain"] {
            let resolved =
                resolve_elevation_links(&dir.path().join(link), uid(), &dir_ok(uid())).unwrap();
            assert_eq!(resolved, target, "{link}");
        }
    }

    #[test]
    fn link_with_wrong_owner_is_refused() {
        let dir = tree();
        let target = real(dir.path());
        symlink(&target, dir.path().join("l")).unwrap();
        let error =
            resolve_elevation_links(&dir.path().join("l"), uid().wrapping_add(1), &|_| Ok(()))
                .unwrap_err();
        assert!(error.to_string().contains("not owned"), "{error}");
    }

    #[test]
    fn writable_link_directory_is_refused() {
        let dir = tree();
        let target = real(dir.path());
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o775)).unwrap();
        symlink(&target, open.join("l")).unwrap();
        assert!(resolve_elevation_links(&open.join("l"), uid(), &dir_ok(uid())).is_err());
    }

    #[test]
    fn loop_is_refused() {
        let dir = tree();
        symlink("b", dir.path().join("a")).unwrap();
        symlink("a", dir.path().join("b")).unwrap();
        let error =
            resolve_elevation_links(&dir.path().join("a"), uid(), &dir_ok(uid())).unwrap_err();
        assert!(error.to_string().contains("loops"), "{error}");
    }

    #[test]
    fn chain_too_long_is_refused() {
        let dir = tree();
        let target = real(dir.path());
        let mut previous = target;
        for index in 0..=ELEVATION_MAX_LINK_HOPS {
            let link = dir.path().join(format!("l{index}"));
            symlink(&previous, &link).unwrap();
            previous = link;
        }
        let error = resolve_elevation_links(&previous, uid(), &dir_ok(uid())).unwrap_err();
        assert!(error.to_string().contains("hops"), "{error}");
    }

    #[test]
    fn dangling_link_is_refused() {
        let dir = tree();
        symlink("missing", dir.path().join("l")).unwrap();
        assert!(resolve_elevation_links(&dir.path().join("l"), uid(), &dir_ok(uid())).is_err());
    }

    #[test]
    fn link_escaping_root_is_refused() {
        let dir = tree();
        symlink("../../../../../../../../../../..", dir.path().join("l")).unwrap();
        // Normalizes to "/" at worst; the directory check or parent lookup refuses.
        assert!(resolve_elevation_links(&dir.path().join("l"), uid(), &dir_ok(uid())).is_err());
    }

    /// The host's own elevation utility must pin through whatever links it
    /// sits behind. On a host whose `/usr/bin/sudo` is a link (sudo-rs) this is
    /// the real chain; elsewhere it is the plain regular file. A host without
    /// sudo has nothing to prove.
    #[test]
    fn the_hosts_own_sudo_pins_through_its_links() {
        let sudo = Path::new("/usr/bin/sudo");
        if std::fs::symlink_metadata(sudo).is_err() {
            return;
        }
        pin_administrator_elevator(sudo).expect("the host's own sudo pins");
    }

    #[test]
    fn elevation_ignores_cached_credentials_never_prompts_and_names_the_program() {
        let request = administrator_command(
            Path::new("/usr/bin/sudo"),
            Path::new("/opt/x/bin/ryeosd"),
            &[
                OsString::from("host-provision"),
                OsString::from("--app-root"),
            ],
            false,
        )
        .unwrap();
        assert_eq!(
            request.stdin_data.as_deref(),
            Some(""),
            "no terminal: stdin is /dev/null"
        );
        assert!(request.envs.is_empty());
        let arguments = request.args;
        assert_eq!(
            arguments,
            [
                "-k",
                "-n",
                "/opt/x/bin/ryeosd",
                "host-provision",
                "--app-root"
            ]
        );
    }

    /// An elevation utility that behaves as `sudo -k -n` does for a command no
    /// rule allows: it refuses without a prompt. It also records what it was
    /// given and fails differently if it was not told to ignore cached
    /// credentials and not to prompt, or could read a byte from stdin.
    #[test]
    fn a_command_outside_the_rules_fails_without_waiting_for_a_password() {
        let dir = tree();
        let seen = dir.path().join("seen");
        let elevator = dir.path().join("elevator");
        std::fs::write(
            &elevator,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$@\" > '{seen}'\n\
                 [ \"$1\" = -k ] && [ \"$2\" = -n ] || exit 3\n\
                 if IFS= read -r _line; then exit 4; fi\n\
                 echo 'sudo: a password is required' >&2\n\
                 exit 1\n",
                seen = seen.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&elevator, std::fs::Permissions::from_mode(0o755)).unwrap();
        let started = std::time::Instant::now();
        let error = run_administrator_command(
            administrator_command(
                &elevator,
                Path::new("/opt/x/bin/ryeosd"),
                &[OsString::from("host-retire"), OsString::from("--orphaned")],
                false,
            )
            .unwrap(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("exit status: 1"),
            "refused as sudo -n refuses, not for a missing -k -n (3) or an open stdin (4): {error}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(30));
        assert_eq!(
            std::fs::read_to_string(&seen).unwrap(),
            "-k\n-n\n/opt/x/bin/ryeosd\nhost-retire\n--orphaned\n"
        );
    }

    #[test]
    fn at_a_terminal_elevation_still_ignores_cached_credentials_and_may_prompt_once() {
        let request = administrator_command(
            Path::new("/usr/bin/sudo"),
            Path::new("/opt/x/bin/ryeosd"),
            &[OsString::from("host-retire"), OsString::from("--app-root")],
            true,
        )
        .unwrap();
        assert_eq!(
            request.stdin_data, None,
            "at a terminal: stdin is the terminal"
        );
        let arguments = request.args;
        assert_eq!(
            arguments,
            ["-k", "/opt/x/bin/ryeosd", "host-retire", "--app-root"]
        );
    }
}
