//! systemd host-service adapter. Unit files, polkit rules, `systemctl` and
//! cgroup paths are native packaging details and do not escape this module.
//!
//! The service is an administrator-owned system unit that is never enabled,
//! so nothing starts it at boot. The selected controller account drives only
//! `start`, `stop` and `kill` of its own unit, through one exact polkit rule.
//! As under runit, the launch starts as the administrator and the launched
//! program enters the selected account itself. The unit's cgroup is a
//! delegated, administrator-owned subtree: systemd starts the launch in its
//! `supervisor` child, and the program places itself and its workloads below
//! the subtree, which then plays the part Lillux's own cgroup namespace plays
//! under runit.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::{HostServiceController, HostServiceInstallation, HostServiceLaunch, HostServicePolicy};
use crate::{PinnedDirectory, PinnedEntryType, SubprocessLimits, SubprocessRequest};

/// The first systemd release with `DelegateSubgroup=`, which starts the
/// main process in a child of the delegated cgroup so the delegation root
/// holds no process and its controllers can be enabled for its children.
pub(super) const MINIMUM_SYSTEMD_VERSION: u32 = 254;

/// Child of the unit's delegated cgroup that systemd starts the daemon in.
pub(super) const SUPERVISOR_SUBGROUP: &str = "supervisor";

/// Controllers the node's delegation needs below the unit's cgroup.
const DELEGATED_CONTROLLERS: &str = "memory pids cpu io";

/// The `systemctl` verbs the controller account may run on its own unit,
/// and nothing else: `start` (up), `stop` (down and wait), `kill` (the
/// definitive signal to the main process).
pub(super) const CONTROLLER_VERBS: [&str; 3] = ["start", "stop", "kill"];

/// The native service manager of this host, found by probing, never by
/// configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostServiceManager {
    Runit,
    Systemd,
}

impl HostServiceManager {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Runit => "runit",
            Self::Systemd => "systemd",
        }
    }
}

/// The service manager a host provisions through, and why it was chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostServiceProbe {
    pub manager: HostServiceManager,
    /// The observation the choice rests on, for host setup and doctor.
    pub reason: String,
}

/// Why a host has no usable native service manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostServiceManagerRefusal {
    Unsupported,
    /// The host runs more processes than the scan will read, so a runsvdir
    /// beyond the bound could not be seen; the scan refuses, never guesses.
    ProcessScanLimit {
        limit: usize,
    },
    /// A process file is longer than the scan will read.
    ProcessFileLimit {
        limit: u64,
    },
}

impl std::fmt::Display for HostServiceManagerRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => formatter.write_str(
                "host_service_manager_unsupported: no root runsvdir supervises /etc/runit/runsvdir/default and systemd is not PID 1",
            ),
            Self::ProcessScanLimit { limit } => write!(
                formatter,
                "host_service_manager_process_scan_limit: more than {limit} processes; cannot tell whether runit supervises this host"
            ),
            Self::ProcessFileLimit { limit } => write!(
                formatter,
                "host_service_manager_process_file_limit: a process file is longer than {limit} bytes; cannot tell whether runit supervises this host"
            ),
        }
    }
}

impl std::error::Error for HostServiceManagerRefusal {}

const RUNIT_SERVICES: &str = "etc/runit/sv";
const RUNIT_ACTIVATION: &str = "etc/runit/runsvdir/default";
/// Bounds for the process scan: a host with more processes than this, or a
/// process file longer than this, is refused with a typed reason.
const MAX_SCANNED_PROCESSES: usize = 65_536;
const MAX_PROC_FILE_BYTES: u64 = 16 * 1024;

/// Probe the host below `root` (`/` in production; a planted tree in
/// tests). runit counts only when its service and activation directories
/// exist and a runsvdir owned by uid 0 supervises exactly that activation
/// directory (its directory argument resolves to it); it is chosen even under
/// systemd, because running runsvdir there is an administrator's act. Else
/// systemd counts when it is the running init (`run/systemd/system` is a
/// real directory, the `sd_booted` test). Else the host is refused.
pub fn probe_host_service_manager(
    root: &Path,
) -> std::result::Result<HostServiceProbe, HostServiceManagerRefusal> {
    let systemd = is_real_directory(&root.join("run/systemd/system"));
    let runit_directories = is_real_directory(&root.join(RUNIT_SERVICES))
        && root.join(RUNIT_ACTIVATION).symlink_metadata().is_ok();
    let scan = if runit_directories {
        supervising_runsvdir(root)?
    } else {
        RunsvdirScan::NotFound
    };
    if let RunsvdirScan::Supervising(pid) = scan {
        let under = if systemd { ", under systemd PID 1" } else { "" };
        return Ok(HostServiceProbe {
            manager: HostServiceManager::Runit,
            reason: format!("runsvdir pid {pid} supervises /{RUNIT_ACTIVATION}{under}"),
        });
    }
    if systemd {
        let runit = match scan {
            RunsvdirScan::ActivationUnresolved => {
                "runit's activation directory /etc/runit/runsvdir/default does not resolve"
            }
            _ => "no root runsvdir supervises /etc/runit/runsvdir/default",
        };
        return Ok(HostServiceProbe {
            manager: HostServiceManager::Systemd,
            reason: format!("systemd is PID 1 and {runit}"),
        });
    }
    Err(HostServiceManagerRefusal::Unsupported)
}

/// What the process scan found for runit.
enum RunsvdirScan {
    Supervising(u32),
    /// runit's activation directory does not resolve, so no runsvdir can be
    /// shown to supervise it.
    ActivationUnresolved,
    NotFound,
}

/// Find a uid-0 runsvdir whose directory argument resolves to runit's
/// activation directory below `root`. An argument that does not resolve
/// never counts; there is no literal-string fallback.
fn supervising_runsvdir(
    root: &Path,
) -> std::result::Result<RunsvdirScan, HostServiceManagerRefusal> {
    supervising_runsvdir_within(root, MAX_SCANNED_PROCESSES)
}

fn supervising_runsvdir_within(
    root: &Path,
    max_processes: usize,
) -> std::result::Result<RunsvdirScan, HostServiceManagerRefusal> {
    let Ok(activation) = std::fs::canonicalize(root.join(RUNIT_ACTIVATION)) else {
        return Ok(RunsvdirScan::ActivationUnresolved);
    };
    let Ok(entries) = std::fs::read_dir(root.join("proc")) else {
        return Ok(RunsvdirScan::NotFound);
    };
    let mut scanned = 0usize;
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        scanned += 1;
        if scanned > max_processes {
            return Err(HostServiceManagerRefusal::ProcessScanLimit {
                limit: max_processes,
            });
        }
        // Both files are read through one descriptor of this process's
        // directory, so they describe one process even if the pid is reused.
        let Some(process) = crate::procfs::ProcessDirectory::open(&entry.path()) else {
            continue;
        };
        let too_large = HostServiceManagerRefusal::ProcessFileLimit {
            limit: MAX_PROC_FILE_BYTES,
        };
        let (Some(status), Some(cmdline)) = (
            process
                .read_within("status", MAX_PROC_FILE_BYTES)
                .map_err(|_| too_large)?,
            process
                .read_within("cmdline", MAX_PROC_FILE_BYTES)
                .map_err(|_| too_large)?,
        ) else {
            continue;
        };
        if real_uid(&status) != Some(0) {
            continue;
        }
        let Some(directory) = runsvdir_directory(&cmdline) else {
            continue;
        };
        let Some(relative) = directory.strip_prefix('/') else {
            continue;
        };
        if std::fs::canonicalize(root.join(relative)).ok().as_deref() == Some(activation.as_path())
        {
            return Ok(RunsvdirScan::Supervising(pid));
        }
    }
    Ok(RunsvdirScan::NotFound)
}

/// The real uid on a `/proc/<pid>/status` `Uid:` line.
fn real_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().next())
        .and_then(|uid| uid.parse().ok())
}

/// The directory a `runsvdir [-P] dir [log]` command line supervises, or
/// `None` when the program is not runsvdir.
fn runsvdir_directory(cmdline: &str) -> Option<&str> {
    let mut arguments = cmdline.split('\0').filter(|argument| !argument.is_empty());
    let program = arguments.next()?;
    if Path::new(program).file_name()? != "runsvdir" {
        return None;
    }
    arguments.find(|argument| !argument.starts_with('-'))
}

fn is_real_directory(path: &Path) -> bool {
    path.symlink_metadata()
        .map(|metadata| metadata.file_type().is_dir())
        .unwrap_or(false)
}

/// Parse the version `systemctl --version` prints on its first line
/// (`systemd 255 (255.4-1ubuntu8)`), and refuse a release older than
/// [`MINIMUM_SYSTEMD_VERSION`].
pub(super) fn require_supported_systemd_version(version_output: &str) -> Result<u32> {
    let first = version_output.lines().next().unwrap_or_default();
    let mut words = first.split_whitespace();
    let version = match (words.next(), words.next()) {
        (Some("systemd"), Some(number)) => number
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|digits| digits.parse::<u32>().ok()),
        _ => None,
    };
    let Some(version) = version else {
        bail!("systemd_version_unreadable: `systemctl --version` did not name a systemd release");
    };
    if version < MINIMUM_SYSTEMD_VERSION {
        bail!(
            "systemd_delegate_subgroup_unsupported: systemd {version} is older than {MINIMUM_SYSTEMD_VERSION}, the first release that can start a delegated service in a child cgroup"
        );
    }
    Ok(version)
}

/// A unit name Lillux accepts: one plain component of lowercase ASCII
/// letters, digits and `-`, so it needs no systemd unit-name escaping and
/// is safe inside the polkit rule's string literal.
pub(super) fn require_unit_stem(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 200
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        bail!("host service name is not a plain systemd unit name");
    }
    Ok(())
}

/// A POSIX portable user name, the only form written into the polkit rule.
pub(super) fn require_account_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 32
        || bytes[0] == b'-'
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        bail!("host service account name is not a portable user name");
    }
    Ok(())
}

/// Quote one word for a unit file's `ExecStart=` or `Environment=`:
/// double-quoted, with `\` and `"` escaped, `%` doubled (no specifier
/// expansion) and, for command lines, `$` doubled (no variable expansion).
/// Control characters are refused, as the runit adapter refuses them.
fn unit_quote(value: &str, command_line: bool) -> Result<String> {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            c if c.is_control() => bail!("host launch value contains a control character"),
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '%' => quoted.push_str("%%"),
            '$' if command_line => quoted.push_str("$$"),
            c => quoted.push(c),
        }
    }
    quoted.push('"');
    Ok(quoted)
}

fn require_environment_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
        || name.as_bytes()[0].is_ascii_digit()
    {
        bail!("host launch environment has an invalid variable name");
    }
    Ok(())
}

/// Render the administrator-owned unit for one association. Every value is
/// fixed here, so the rendered bytes are part of the association contract
/// and are compared exactly on rediscovery.
pub(super) fn render_unit(
    name: &str,
    launch: &HostServiceLaunch,
    policy: &HostServicePolicy,
) -> Result<Vec<u8>> {
    require_unit_stem(name)?;
    policy.validate()?;
    launch.account.validate().map_err(anyhow::Error::msg)?;
    let executable = launch
        .executable
        .to_str()
        .filter(|path| path.starts_with('/'))
        .ok_or_else(|| anyhow::anyhow!("host executable is not an absolute UTF-8 path"))?;

    let mut exec_start = unit_quote(executable, true)?;
    for argument in &launch.arguments {
        exec_start.push(' ');
        exec_start.push_str(&unit_quote(argument, true)?);
    }

    let mut unit = String::new();
    unit.push_str("# Administrator-owned. Rendered by Lillux; do not edit.\n");
    unit.push_str("[Unit]\n");
    unit.push_str(&format!("Description=Lillux host service {name}\n"));
    unit.push('\n');
    unit.push_str("[Service]\n");
    unit.push_str("Type=exec\n");
    unit.push_str(&format!("ExecStart={exec_start}\n"));
    // The unit lists the variables the daemon is to have. systemd adds a few
    // of its own to every service (PATH, LANG, INVOCATION_ID, JOURNAL_STREAM
    // and the like) and nothing from any caller; the installed smoke checks
    // the daemon's environment as started against the listed set plus those.
    for (variable, value) in &launch.environment {
        require_environment_name(variable)?;
        unit.push_str(&format!(
            "Environment={}\n",
            unit_quote(&format!("{variable}={value}"), false)?
        ));
    }
    unit.push_str("WorkingDirectory=/\n");
    // The node's recorded cgroup enclosure is this unit's cgroup in this slice.
    unit.push_str("Slice=system.slice\n");
    unit.push_str(&format!("Delegate={DELEGATED_CONTROLLERS}\n"));
    unit.push_str(&format!("DelegateSubgroup={SUPERVISOR_SUBGROUP}\n"));
    unit.push_str(&format!(
        "MemoryMax={}\n",
        policy.resources.maximum_memory_bytes
    ));
    // The node's native memory regions are proven resident by a zero swap
    // limit on an enclosing cgroup, which the node can neither write nor
    // leave; a unit with an unset limit would leave that proof to whatever
    // swap the host has active.
    unit.push_str("MemorySwapMax=0\n");
    unit.push_str(&format!(
        "TasksMax={}\n",
        policy.resources.maximum_processes
    ));
    // Stopping signals the daemon only. A graceful stop is the daemon's own:
    // it proves its attached jobs dead before it exits. A daemon that is
    // killed instead leaves its jobs in the unit's delegated cgroup, as under
    // runit, for the next start to settle, so the manager must not sweep the
    // cgroup.
    unit.push_str("KillMode=process\n");
    // A job's scope sits inside this unit's cgroup, and the kernel counts a
    // job's out-of-memory kill in the unit's own events. With systemd's
    // default for a service (`stop`) one job that runs out of memory would
    // stop the whole node; the kill belongs to the job's scope alone.
    unit.push_str("OOMPolicy=continue\n");
    unit.push_str("Restart=on-failure\n");
    if !policy.restart_prevent_exit_statuses.is_empty() {
        let statuses = policy
            .restart_prevent_exit_statuses
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        unit.push_str(&format!("RestartPreventExitStatus={statuses}\n"));
    }
    unit.push_str("StandardOutput=journal\n");
    unit.push_str("StandardError=journal\n");
    unit.push_str(&format!("SyslogIdentifier={name}\n"));
    Ok(unit.into_bytes())
}

/// Render the polkit rule that lets exactly one account run exactly the
/// controller verbs on exactly one unit. Everything else falls through to
/// polkit's other rules and defaults.
pub(super) fn render_polkit_rule(name: &str, account_name: &str) -> Result<Vec<u8>> {
    require_unit_stem(name)?;
    require_account_name(account_name)?;
    let verbs = CONTROLLER_VERBS
        .iter()
        .map(|verb| format!("\"{verb}\""))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(
        "// Administrator-owned. Rendered by Lillux; do not edit.\n\
         polkit.addRule(function(action, subject) {{\n\
         \x20   if (action.id == \"org.freedesktop.systemd1.manage-units\" &&\n\
         \x20       action.lookup(\"unit\") == \"{name}.service\" &&\n\
         \x20       [{verbs}].indexOf(action.lookup(\"verb\")) >= 0 &&\n\
         \x20       subject.user == \"{account_name}\") {{\n\
         \x20       return polkit.Result.YES;\n\
         \x20   }}\n\
         }});\n"
    )
    .into_bytes())
}

// ---------------------------------------------------------------------------
// Associations: records, unit, polkit rule, and the account's controller.

const RECORDS_ROOT: &str = "/var/lib/lillux-host-service";
const UNIT_DIRECTORY: &str = "/etc/systemd/system";
const POLKIT_RULES_DIRECTORY: &str = "/etc/polkit-1/rules.d";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const PKACTION: &str = "/usr/bin/pkaction";
/// The first polkit release that evaluates `rules.d` JavaScript; older
/// releases read only `.pkla` files and would ignore the rule.
const MINIMUM_POLKIT_VERSION: (u32, u32) = (0, 106);
const LAUNCH_RECORD: &str = "launch.json";
const POLICY_RECORD: &str = "policy.json";
const MANAGER_RECORD: &str = "manager.json";
const STATE_DIRECTORY: &str = "state";
const SYSTEMD_INTEGRATION_VERSION: u32 = 1;
const HOST_SERVICE_TEMP_PURPOSE: crate::TempPurpose = crate::TempPurpose::new("host-service");
const UNIT_HEADER: &[u8] = b"# Administrator-owned. Rendered by Lillux; do not edit.\n";
const RULE_HEADER: &[u8] = b"// Administrator-owned. Rendered by Lillux; do not edit.\n";
const MAX_LISTED_SERVICES: usize = 4096;
const RETIRE_REMOVAL_BUDGET: crate::DirectoryTraversalBudget = crate::DirectoryTraversalBudget {
    max_entries: 1024,
    max_depth: 16,
};
const SERVICE_STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SystemdConfiguration {
    schema_version: u32,
    /// The account name the polkit rule names, resolved at provisioning.
    account_name: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SystemdUpgradeState {
    schema_version: u32,
    adapter: String,
}

fn unit_file_name(name: &str) -> String {
    format!("{name}.service")
}

fn polkit_rule_name(name: &str) -> String {
    format!("50-lillux-{name}.rules")
}

/// The administrator-owned directories one systemd host is administered
/// through. Unit tests substitute directories owned by the test account and
/// a recording `systemctl`, so no test reads or changes the real host.
pub(super) struct SystemdLayout {
    records: PathBuf,
    units: PathBuf,
    polkit_rules: PathBuf,
    owner: u32,
    owned_hierarchy: bool,
    systemctl: Box<dyn Fn(&[&str]) -> Result<String> + Send + Sync>,
}

impl SystemdLayout {
    fn host() -> Self {
        Self {
            records: PathBuf::from(RECORDS_ROOT),
            units: PathBuf::from(UNIT_DIRECTORY),
            polkit_rules: PathBuf::from(POLKIT_RULES_DIRECTORY),
            owner: 0,
            owned_hierarchy: true,
            systemctl: Box::new(|arguments| run_systemctl(arguments, 30.0)),
        }
    }

    fn open_base(&self, path: &Path) -> Result<Option<PinnedDirectory>> {
        if self.owned_hierarchy {
            return PinnedDirectory::open_owned_hierarchy(path, self.owner);
        }
        let Some(directory) = PinnedDirectory::open(path)? else {
            return Ok(None);
        };
        directory.require_owner(self.owner)?;
        Ok(Some(directory))
    }
}

/// Run the root-owned `systemctl` with an empty environment, bounded, and
/// return its standard output. Its failure is propagated, never a reason to
/// fall back to a direct process.
fn run_systemctl(arguments: &[&str], timeout: f64) -> Result<String> {
    run_root_tool(SYSTEMCTL, "systemctl", arguments, timeout)
}

pub(super) fn run_root_tool(
    path: &str,
    argv0: &str,
    arguments: &[&str],
    timeout: f64,
) -> Result<String> {
    let tool = Path::new(path);
    let parent = PinnedDirectory::open_owned_hierarchy(
        tool.parent().context("host tool has no parent")?,
        0,
    )?
    .with_context(|| format!("{argv0} directory is absent"))?;
    let file = parent
        .open_pinned_regular(tool.file_name().context("host tool has no name")?, false)?
        .with_context(|| format!("{argv0} is absent"))?;
    file.require_owner(0)?;
    file.require_executable()?;
    let executable = file.inherited_descriptor_authority()?;
    let result = crate::run(SubprocessRequest {
        cmd: executable.path().to_string_lossy().into_owned(),
        argv0: Some(argv0.to_owned()),
        args: arguments
            .iter()
            .map(|argument| (*argument).to_owned())
            .collect(),
        cwd: None,
        envs: vec![],
        stdin_data: None,
        timeout,
        limits: Some(SubprocessLimits {
            max_stdout_bytes: Some(64 * 1024),
            max_stderr_bytes: Some(16 * 1024),
            ..Default::default()
        }),
        inherited_fds: vec![executable],
        inherited_fd_mappings: vec![],
        supervised_status: None,
    });
    if !result.success {
        bail!(
            "{argv0} {} failed: {} {}",
            arguments.join(" "),
            result.stdout.trim(),
            result.stderr.trim()
        );
    }
    Ok(result.stdout)
}

/// Parse `pkaction --version` (`pkaction version 124` or
/// `pkaction version 0.105`) and refuse a polkit that cannot evaluate a
/// `rules.d` rule.
pub(super) fn require_rules_polkit(version_output: &str) -> Result<()> {
    let version = version_output.split_whitespace().last().unwrap_or_default();
    let mut parts = version.split('.').map(|part| part.parse::<u32>());
    let parsed = match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => Some((major, minor)),
        (Some(Ok(major)), None) => Some((major, 0)),
        _ => None,
    };
    let Some(parsed) = parsed else {
        bail!(
            "host_service_control_unavailable: polkit's version could not be read; an unprivileged node needs polkit to control its systemd unit"
        );
    };
    if parsed < MINIMUM_POLKIT_VERSION {
        bail!(
            "host_service_control_unavailable: polkit {version} reads no rules.d JavaScript, so the node's control rule would be ignored"
        );
    }
    Ok(())
}

fn canonical_launch(launch: &HostServiceLaunch) -> Result<Vec<u8>> {
    if launch.schema_version != 1 {
        bail!("host service launch contract is not current");
    }
    launch.account.validate().map_err(anyhow::Error::msg)?;
    Ok(crate::canonical_json(&serde_json::to_value(launch)?)?.into_bytes())
}

fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(crate::canonical_json(&serde_json::to_value(value)?)?.into_bytes())
}

fn read_root_record<T: for<'de> Deserialize<'de>>(
    directory: &PinnedDirectory,
    name: &str,
    owner: u32,
) -> Result<T> {
    let file = directory
        .open_pinned_regular(OsStr::new(name), false)?
        .with_context(|| format!("host service record `{name}` is absent"))?;
    file.require_owner(owner)?;
    serde_json::from_slice(&file.read_stable_bounded(&file.observation()?, 64 * 1024)?)
        .with_context(|| format!("host service record `{name}` is invalid"))
}

/// Write `bytes` as `name`, or require an existing file to hold exactly them.
fn ensure_exact(directory: &PinnedDirectory, name: &str, bytes: &[u8], owner: u32) -> Result<()> {
    let Some(existing) = directory.open_pinned_regular(OsStr::new(name), false)? else {
        return directory.atomic_write_pinned_if_same(
            OsStr::new(name),
            None,
            bytes,
            0o644,
            HOST_SERVICE_TEMP_PURPOSE,
        );
    };
    existing.require_owner(owner)?;
    if existing.read_stable_bounded(&existing.observation()?, 64 * 1024)? != bytes {
        bail!("existing native service file `{name}` conflicts with this host association");
    }
    Ok(())
}

fn require_exact(directory: &PinnedDirectory, name: &str, bytes: &[u8], owner: u32) -> Result<()> {
    let file = directory
        .open_pinned_regular(OsStr::new(name), false)?
        .with_context(|| format!("configured native service file `{name}` is absent"))?;
    file.require_owner(owner)?;
    if file.read_stable_bounded(&file.observation()?, 64 * 1024)? != bytes {
        bail!("configured native service file `{name}` differs from its launch contract");
    }
    Ok(())
}

/// The systemd host's readiness for an association: the manager version
/// floor and a polkit that evaluates rules.
fn require_host_ready(layout: &SystemdLayout) -> Result<()> {
    require_supported_systemd_version(&(layout.systemctl)(&["--version"])?)?;
    if layout.owned_hierarchy {
        let version = run_root_tool(PKACTION, "pkaction", &["--version"], 10.0).map_err(|error| {
            anyhow::anyhow!(
                "host_service_control_unavailable: polkit is required for an unprivileged node to control its systemd unit ({error:#})"
            )
        })?;
        require_rules_polkit(&version)?;
    }
    Ok(())
}

pub(super) fn provision(
    name: &str,
    launch: &HostServiceLaunch,
    policy: &HostServicePolicy,
) -> Result<()> {
    crate::require_administrator()?;
    super::runit::validate_launch_program(launch)?;
    let account_name = launch.account.unix_name().map_err(anyhow::Error::msg)?;
    provision_in(&SystemdLayout::host(), name, launch, policy, &account_name)
}

fn provision_in(
    layout: &SystemdLayout,
    name: &str,
    launch: &HostServiceLaunch,
    policy: &HostServicePolicy,
    account_name: &str,
) -> Result<()> {
    require_unit_stem(name)?;
    require_host_ready(layout)?;
    let unit = render_unit(name, launch, policy)?;
    let rule = render_polkit_rule(name, account_name)?;
    let configuration = SystemdConfiguration {
        schema_version: SYSTEMD_INTEGRATION_VERSION,
        account_name: account_name.to_owned(),
    };
    let records_root = match layout.open_base(&layout.records)? {
        Some(root) => root,
        None if layout.owned_hierarchy => {
            let parent = PinnedDirectory::open_owned_hierarchy(
                layout
                    .records
                    .parent()
                    .context("records root has no parent")?,
                layout.owner,
            )?
            .context("host records parent is absent")?;
            parent.open_or_create_child(
                layout
                    .records
                    .file_name()
                    .context("records root has no name")?,
                0o755,
            )?
        }
        None => bail!("host service records root is absent"),
    };
    records_root.require_owner(layout.owner)?;
    let records = records_root.open_or_create_child(OsStr::new(name), 0o755)?;
    records.require_owner(layout.owner)?;
    ensure_exact(
        &records,
        LAUNCH_RECORD,
        &canonical_launch(launch)?,
        layout.owner,
    )?;
    ensure_exact(&records, POLICY_RECORD, &canonical(policy)?, layout.owner)?;
    ensure_exact(
        &records,
        MANAGER_RECORD,
        &canonical(&configuration)?,
        layout.owner,
    )?;
    let state = records.open_or_create_child(OsStr::new(STATE_DIRECTORY), 0o700)?;
    state.require_owner(layout.owner)?;
    if layout.owned_hierarchy {
        launch.account.grant_readonly_host_directory(&state)?;
    }
    // The rule before the unit: a unit the account cannot control is never
    // loaded.
    let rules = layout
        .open_base(&layout.polkit_rules)?
        .context("host_service_control_unavailable: the polkit rules directory is absent")?;
    ensure_exact(&rules, &polkit_rule_name(name), &rule, layout.owner)?;
    let units = layout
        .open_base(&layout.units)?
        .context("the systemd unit directory is absent")?;
    ensure_exact(&units, &unit_file_name(name), &unit, layout.owner)?;
    (layout.systemctl)(&["daemon-reload"])?;
    let load_state = (layout.systemctl)(&[
        "show",
        "--property=LoadState",
        "--value",
        &unit_file_name(name),
    ])?;
    if load_state.trim() != "loaded" {
        bail!(
            "systemd did not load host service unit `{name}` ({})",
            load_state.trim()
        );
    }
    Ok(())
}

/// The account's controller of its own unit. Every operation is one of the
/// polkit-allowed verbs, or an unprivileged read.
struct SystemdService {
    unit: String,
    systemctl: Box<dyn Fn(&[&str]) -> Result<String> + Send + Sync>,
}

impl SystemdService {
    fn active_state(&self) -> Result<String> {
        Ok(
            (self.systemctl)(&["show", "--property=ActiveState", "--value", &self.unit])?
                .trim()
                .to_owned(),
        )
    }

    fn require_loaded(&self) -> Result<()> {
        let state = (self.systemctl)(&["show", "--property=LoadState", "--value", &self.unit])?;
        if state.trim() != "loaded" {
            bail!(
                "host service unit `{}` is not loaded ({})",
                self.unit,
                state.trim()
            );
        }
        Ok(())
    }
}

impl HostServiceController for SystemdService {
    fn check_available(&self) -> Result<()> {
        self.require_loaded()
    }
    fn request_up(&self) -> Result<()> {
        (self.systemctl)(&["--no-ask-password", "--no-block", "start", &self.unit]).map(drop)
    }
    fn request_down(&self) -> Result<()> {
        (self.systemctl)(&["--no-ask-password", "--no-block", "stop", &self.unit]).map(drop)
    }
    fn inhibit_restart(&self) -> Result<()> {
        // The unit never restarts after an exit status its client named as
        // final, so there is nothing to change on the host. The client exits
        // with such a status after calling this.
        self.require_loaded()
    }
    fn force_down(&self) -> Result<()> {
        (self.systemctl)(&[
            "--no-ask-password",
            "kill",
            "--kill-whom=main",
            "--signal=SIGKILL",
            &self.unit,
        ])?;
        self.request_down()
    }
    fn wait_down(&self, timeout: std::time::Duration) -> Result<()> {
        self.request_down()?;
        let deadline = crate::time::MonotonicDeadline::after(timeout);
        loop {
            match self.active_state()?.as_str() {
                "inactive" | "failed" => return Ok(()),
                _ if deadline.has_elapsed() => {
                    bail!(
                        "host service unit `{}` was still active after its stop timeout",
                        self.unit
                    )
                }
                _ => crate::time::sleep(crate::time::Duration::from_millis(100)),
            }
        }
    }
    fn capture_upgrade_state(&self) -> Result<serde_json::Value> {
        // The unit is never enabled, so its boot disposition is constant.
        Ok(serde_json::to_value(SystemdUpgradeState {
            schema_version: 1,
            adapter: "systemd".to_owned(),
        })?)
    }
    fn restore_upgrade_state(&self, value: &serde_json::Value) -> Result<()> {
        let state: SystemdUpgradeState = serde_json::from_value(value.clone())
            .context("upgrade state was not captured from a systemd host service")?;
        if state.schema_version != 1 || state.adapter != "systemd" {
            bail!("systemd upgrade state contract is not current");
        }
        Ok(())
    }
}

/// Whether an association named `name` has records on this host.
pub(super) fn has_records(name: &str) -> Result<bool> {
    let layout = SystemdLayout::host();
    let Some(root) = layout.open_base(&layout.records)? else {
        return Ok(false);
    };
    Ok(root.open_child_directory(OsStr::new(name))?.is_some())
}

pub(super) fn discover(name: &str) -> Result<Option<HostServiceInstallation>> {
    discover_in(&SystemdLayout::host(), name)
}

fn discover_in(layout: &SystemdLayout, name: &str) -> Result<Option<HostServiceInstallation>> {
    if require_unit_stem(name).is_err() {
        return Ok(None);
    }
    let Some(root) = layout.open_base(&layout.records)? else {
        return Ok(None);
    };
    let Some(records) = root.open_child_directory(OsStr::new(name))? else {
        return Ok(None);
    };
    records.require_owner(layout.owner)?;
    let configuration: SystemdConfiguration =
        read_root_record(&records, MANAGER_RECORD, layout.owner)?;
    if configuration.schema_version != SYSTEMD_INTEGRATION_VERSION {
        bail!("systemd host integration contract is not current");
    }
    let launch: HostServiceLaunch = read_root_record(&records, LAUNCH_RECORD, layout.owner)?;
    let _ = canonical_launch(&launch)?;
    let policy: HostServicePolicy = read_root_record(&records, POLICY_RECORD, layout.owner)?;
    let units = layout
        .open_base(&layout.units)?
        .context("the systemd unit directory is absent")?;
    require_exact(
        &units,
        &unit_file_name(name),
        &render_unit(name, &launch, &policy)?,
        layout.owner,
    )?;
    let state_directory = records
        .open_child_directory(OsStr::new(STATE_DIRECTORY))?
        .context("configured host service has no client state directory")?;
    state_directory.require_owner(layout.owner)?;
    let systemctl = if layout.owned_hierarchy {
        Box::new(|arguments: &[&str]| run_systemctl(arguments, 30.0))
            as Box<dyn Fn(&[&str]) -> Result<String> + Send + Sync>
    } else {
        Box::new(|_: &[&str]| Ok(String::new()))
    };
    Ok(Some(HostServiceInstallation {
        state_directory,
        launch,
        controller: Box::new(SystemdService {
            unit: unit_file_name(name),
            systemctl,
        }),
    }))
}

pub(super) fn list(prefix: &str) -> Result<Option<Vec<super::HostServiceAssociation>>> {
    list_in(&SystemdLayout::host(), prefix)
}

fn list_in(
    layout: &SystemdLayout,
    prefix: &str,
) -> Result<Option<Vec<super::HostServiceAssociation>>> {
    list_within(layout, prefix, MAX_LISTED_SERVICES)
}

fn list_within(
    layout: &SystemdLayout,
    prefix: &str,
    max_services: usize,
) -> Result<Option<Vec<super::HostServiceAssociation>>> {
    let root = match layout.open_base(&layout.records) {
        Ok(Some(root)) => root,
        Ok(None) => return Ok(None),
        Err(error) if super::runit::permission_denied(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    let entries = match root.entries_no_follow_bounded(max_services) {
        Ok(entries) => entries,
        Err(error) if super::runit::permission_denied(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    let units = layout.open_base(&layout.units).ok().flatten();
    let mut associations = Vec::new();
    for entry in entries {
        if entry.entry_type != PinnedEntryType::Directory {
            continue;
        }
        let Some(name) = entry.name.to_str() else {
            continue;
        };
        if !name.starts_with(prefix) || require_unit_stem(name).is_err() {
            continue;
        }
        let launch = root
            .open_child_directory(&entry.name)
            .and_then(|directory| {
                let directory = directory.context("host-service directory disappeared")?;
                directory.require_owner(layout.owner)?;
                let launch: HostServiceLaunch =
                    read_root_record(&directory, LAUNCH_RECORD, layout.owner)?;
                if launch.schema_version != 1 {
                    bail!("host-service launch record contract is not current");
                }
                Ok(launch)
            })
            .map_err(|error| format!("{error:#}"));
        // The manager supervises the association while its unit file exists.
        let activated = units.as_ref().is_some_and(|units| {
            units
                .open_pinned_regular(OsStr::new(&unit_file_name(name)), false)
                .ok()
                .flatten()
                .is_some()
        });
        associations.push(super::HostServiceAssociation {
            name: name.to_owned(),
            launch,
            activated,
            // Output goes to the journal; there is no log directory to check.
            log_directory: Ok(()),
        });
    }
    Ok(Some(associations))
}

pub(super) fn retire(name: &str, expected: &HostServiceLaunch) -> Result<bool> {
    crate::require_administrator()?;
    retire_in(&SystemdLayout::host(), name, expected)
}

/// Remove `file_name` from `directory` only when it is one Lillux rendered.
fn remove_rendered(
    directory: &PinnedDirectory,
    file_name: &str,
    header: &[u8],
    owner: u32,
) -> Result<bool> {
    let Some(file) = directory.open_pinned_regular(OsStr::new(file_name), false)? else {
        return Ok(false);
    };
    file.require_owner(owner)?;
    let bytes = file.read_stable_bounded(&file.observation()?, 64 * 1024)?;
    if !bytes.starts_with(header) {
        bail!(
            "native service file `{file_name}` was not rendered by Lillux; refusing to remove it"
        );
    }
    directory.remove_pinned_regular_if_same(&file)?;
    Ok(true)
}

fn retire_in(layout: &SystemdLayout, name: &str, expected: &HostServiceLaunch) -> Result<bool> {
    require_unit_stem(name)?;
    let unit = unit_file_name(name);
    let units = layout
        .open_base(&layout.units)?
        .context("the systemd unit directory is absent")?;
    let rules = layout.open_base(&layout.polkit_rules)?;
    let records_root = layout.open_base(&layout.records)?;
    let records = match &records_root {
        Some(root) => root.open_child_directory(OsStr::new(name))?,
        None => None,
    };
    let Some(records) = records else {
        // An interrupted retirement can leave the unit or the rule. Both are
        // named exactly by this association and carry Lillux's header.
        let removed_unit = remove_rendered(&units, &unit, UNIT_HEADER, layout.owner)?;
        if let Some(rules) = &rules {
            remove_rendered(rules, &polkit_rule_name(name), RULE_HEADER, layout.owner)?;
        }
        if removed_unit {
            (layout.systemctl)(&["daemon-reload"])?;
        }
        return Ok(false);
    };
    records.require_owner(layout.owner)?;
    let recorded: HostServiceLaunch = read_root_record(&records, LAUNCH_RECORD, layout.owner)
        .with_context(|| format!("refusing to retire `{name}`"))?;
    if recorded != *expected {
        bail!(
            "host service `{name}` records a different launch than the one inspected; \
             refusing to retire it"
        );
    }
    let active = (layout.systemctl)(&["show", "--property=ActiveState", "--value", &unit])?;
    if !matches!(active.trim(), "inactive" | "failed" | "") {
        let stop_timeout = format!("{}", SERVICE_STOP_TIMEOUT.as_secs());
        if (layout.systemctl)(&["stop", &unit]).is_err() {
            (layout.systemctl)(&["kill", "--kill-whom=main", "--signal=SIGKILL", &unit])?;
            (layout.systemctl)(&["stop", &unit]).with_context(|| {
                format!("host service `{name}` did not stop within {stop_timeout}s")
            })?;
        }
    }
    remove_rendered(&units, &unit, UNIT_HEADER, layout.owner)?;
    if let Some(rules) = &rules {
        remove_rendered(rules, &polkit_rule_name(name), RULE_HEADER, layout.owner)?;
    }
    (layout.systemctl)(&["daemon-reload"])?;
    records.remove_contents_recursive_bounded(RETIRE_REMOVAL_BUDGET)?;
    let root = records_root.context("host service records root disappeared")?;
    if root
        .remove_empty_child_if_same(OsStr::new(name), &records)?
        .is_none()
    {
        bail!("host service records `{name}` were not empty after removal");
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProcessScopeResourceLimits;

    fn launch(environment: serde_json::Value) -> HostServiceLaunch {
        serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "executable": "/usr/bin/ryeosd",
            "arguments": ["host-service", "--app-root", "/home/example/.local/share/ryeos"],
            "environment": environment,
            "account": {
                "implementation": "unix",
                "uid": 1000,
                "gid": 1000
            }
        }))
        .unwrap()
    }

    fn policy() -> HostServicePolicy {
        HostServicePolicy {
            resources: ProcessScopeResourceLimits {
                maximum_memory_bytes: 1 << 30,
                maximum_processes: 512,
            },
            restart_prevent_exit_statuses: vec![70, 76],
        }
    }

    #[test]
    fn the_unit_is_rendered_exactly() {
        let rendered = String::from_utf8(
            render_unit(
                "ryeos-node-0a1b",
                &launch(serde_json::json!({"HOME": "/home/example"})),
                &policy(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            rendered,
            "# Administrator-owned. Rendered by Lillux; do not edit.\n\
             [Unit]\n\
             Description=Lillux host service ryeos-node-0a1b\n\
             \n\
             [Service]\n\
             Type=exec\n\
             ExecStart=\"/usr/bin/ryeosd\" \"host-service\" \"--app-root\" \"/home/example/.local/share/ryeos\"\n\
             Environment=\"HOME=/home/example\"\n\
             WorkingDirectory=/\n\
             Slice=system.slice\n\
             Delegate=memory pids cpu io\n\
             DelegateSubgroup=supervisor\n\
             MemoryMax=1073741824\n\
             MemorySwapMax=0\n\
             TasksMax=512\n\
             KillMode=process\n\
             OOMPolicy=continue\n\
             Restart=on-failure\n\
             RestartPreventExitStatus=70 76\n\
             StandardOutput=journal\n\
             StandardError=journal\n\
             SyslogIdentifier=ryeos-node-0a1b\n"
        );
    }

    #[test]
    fn hostile_launch_values_are_quoted_not_interpreted() {
        let mut hostile = launch(serde_json::json!({
            "HOME": "/home/it's \"quoted\" %h $HOME \\ end"
        }));
        hostile.arguments = vec!["--app-root".into(), "/srv/a b/%n/${PATH}/\\x41\"".into()];
        let rendered =
            String::from_utf8(render_unit("ryeos-x", &hostile, &policy()).unwrap()).unwrap();
        assert!(rendered.contains(
            "ExecStart=\"/usr/bin/ryeosd\" \"--app-root\" \"/srv/a b/%%n/$${PATH}/\\\\x41\\\"\"\n"
        ));
        assert!(
            rendered
                .contains("Environment=\"HOME=/home/it's \\\"quoted\\\" %%h $HOME \\\\ end\"\n")
        );
    }

    #[test]
    fn control_characters_invalid_names_and_root_are_refused() {
        assert!(
            render_unit(
                "ryeos-x",
                &launch(serde_json::json!({"HOME": "line\nbreak"})),
                &policy()
            )
            .is_err()
        );
        assert!(
            render_unit(
                "ryeos-x",
                &launch(serde_json::json!({"BAD-NAME": "v"})),
                &policy()
            )
            .is_err()
        );
        let mut argument = launch(serde_json::json!({}));
        argument.arguments.push("tab\there".into());
        assert!(render_unit("ryeos-x", &argument, &policy()).is_err());
        for name in ["", "Ryeos", "a/b", "a.service", "-x", "a b", "a\"b"] {
            assert!(
                render_unit(name, &launch(serde_json::json!({})), &policy()).is_err(),
                "{name:?}"
            );
        }
        let mut root = launch(serde_json::json!({}));
        root.account = crate::ControllerAccount::unix(0, 0);
        assert!(render_unit("ryeos-x", &root, &policy()).is_err());
        // The unit names no account: the launched program enters it itself.
        let rendered = String::from_utf8(
            render_unit("ryeos-x", &launch(serde_json::json!({})), &policy()).unwrap(),
        )
        .unwrap();
        assert!(!rendered.contains("User=") && !rendered.contains("Group="));
        let mut relative = launch(serde_json::json!({}));
        relative.executable = "ryeosd".into();
        assert!(render_unit("ryeos-x", &relative, &policy()).is_err());
    }

    #[test]
    fn an_empty_prevent_set_renders_no_prevent_line() {
        let mut policy = policy();
        policy.restart_prevent_exit_statuses.clear();
        let rendered = String::from_utf8(
            render_unit("ryeos-x", &launch(serde_json::json!({})), &policy).unwrap(),
        )
        .unwrap();
        assert!(!rendered.contains("RestartPreventExitStatus"));
    }

    #[test]
    fn the_polkit_rule_is_rendered_exactly() {
        let rendered =
            String::from_utf8(render_polkit_rule("ryeos-node-0a1b", "leo").unwrap()).unwrap();
        assert_eq!(
            rendered,
            "// Administrator-owned. Rendered by Lillux; do not edit.\n\
             polkit.addRule(function(action, subject) {\n\
             \x20   if (action.id == \"org.freedesktop.systemd1.manage-units\" &&\n\
             \x20       action.lookup(\"unit\") == \"ryeos-node-0a1b.service\" &&\n\
             \x20       [\"start\", \"stop\", \"kill\"].indexOf(action.lookup(\"verb\")) >= 0 &&\n\
             \x20       subject.user == \"leo\") {\n\
             \x20       return polkit.Result.YES;\n\
             \x20   }\n\
             });\n"
        );
    }

    #[test]
    fn the_polkit_rule_refuses_names_that_could_escape_its_literals() {
        for account in ["", "-leo", "le\"o", "le o", "le\\o", "a\nb", "le'o"] {
            assert!(
                render_polkit_rule("ryeos-x", account).is_err(),
                "{account:?}"
            );
        }
        assert!(render_polkit_rule("ryeos\"x", "leo").is_err());
    }

    #[test]
    fn the_systemd_version_floor_is_enforced() {
        assert_eq!(
            require_supported_systemd_version("systemd 255 (255.4-1ubuntu8)\n+PAM +AUDIT").unwrap(),
            255
        );
        assert_eq!(
            require_supported_systemd_version("systemd 254 (254.5-1)").unwrap(),
            254
        );
        let refused = require_supported_systemd_version("systemd 252 (252.30-1~deb12u2)")
            .unwrap_err()
            .to_string();
        assert!(
            refused.starts_with("systemd_delegate_subgroup_unsupported"),
            "{refused}"
        );
        assert!(refused.contains("252"));
        assert!(require_supported_systemd_version("").is_err());
        assert!(require_supported_systemd_version("not systemd").is_err());
    }

    fn planted(directories: &[&str]) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        for directory in directories {
            std::fs::create_dir_all(root.path().join(directory)).unwrap();
        }
        root
    }

    fn plant_process(root: &Path, pid: u32, uid: u32, argv: &[&str]) {
        let process = root.join("proc").join(pid.to_string());
        std::fs::create_dir_all(&process).unwrap();
        std::fs::write(
            process.join("status"),
            format!("Name:\trunsvdir\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        std::fs::write(process.join("cmdline"), format!("{}\0", argv.join("\0"))).unwrap();
    }

    const RUNIT_TREE: [&str; 2] = ["etc/runit/sv", "etc/runit/runsvdir/default"];

    #[test]
    fn a_root_runsvdir_on_the_activation_directory_is_runit_even_under_systemd() {
        let runit = planted(&RUNIT_TREE);
        plant_process(
            runit.path(),
            812,
            0,
            &["runsvdir", "-P", "/etc/runit/runsvdir/default"],
        );
        let probe = probe_host_service_manager(runit.path()).unwrap();
        assert_eq!(probe.manager, HostServiceManager::Runit);
        assert_eq!(
            probe.reason,
            "runsvdir pid 812 supervises /etc/runit/runsvdir/default"
        );

        let both = planted(&["run/systemd/system", RUNIT_TREE[0], RUNIT_TREE[1]]);
        plant_process(
            both.path(),
            77,
            0,
            &["/usr/bin/runsvdir", "-P", "/etc/runit/runsvdir/default"],
        );
        let probe = probe_host_service_manager(both.path()).unwrap();
        assert_eq!(probe.manager, HostServiceManager::Runit);
        assert!(
            probe.reason.ends_with(", under systemd PID 1"),
            "{}",
            probe.reason
        );
    }

    #[test]
    fn a_runsvdir_given_a_link_to_the_activation_directory_counts() {
        let root = planted(&[RUNIT_TREE[0], RUNIT_TREE[1], "run/runit"]);
        std::os::unix::fs::symlink(
            root.path().join("etc/runit/runsvdir/default"),
            root.path().join("run/runit/service"),
        )
        .unwrap();
        plant_process(
            root.path(),
            9,
            0,
            &["runsvdir", "-P", "/run/runit/service", "log: ..."],
        );
        assert_eq!(
            probe_host_service_manager(root.path()).unwrap().manager,
            HostServiceManager::Runit
        );
    }

    #[test]
    fn runsvdirs_that_do_not_supervise_runits_directory_as_root_do_not_count() {
        for (uid, argv) in [
            (1000, ["runsvdir", "-P", "/etc/runit/runsvdir/default"]),
            (0, ["runsvdir", "-P", "/etc/service"]),
            (0, ["notrunsvdir", "-P", "/etc/runit/runsvdir/default"]),
        ] {
            let root = planted(&[
                "run/systemd/system",
                RUNIT_TREE[0],
                RUNIT_TREE[1],
                "etc/service",
            ]);
            plant_process(root.path(), 40, uid, &argv);
            assert_eq!(
                probe_host_service_manager(root.path()).unwrap().manager,
                HostServiceManager::Systemd,
                "{uid} {argv:?}"
            );
        }
        // runit installed on a systemd host with no runsvdir at all.
        let installed_only = planted(&["run/systemd/system", RUNIT_TREE[0], RUNIT_TREE[1]]);
        assert_eq!(
            probe_host_service_manager(installed_only.path())
                .unwrap()
                .manager,
            HostServiceManager::Systemd
        );
        // A root runsvdir on the activation directory without runit's
        // service directory is not runit either.
        let partial = planted(&[RUNIT_TREE[1]]);
        plant_process(
            partial.path(),
            3,
            0,
            &["runsvdir", "/etc/runit/runsvdir/default"],
        );
        assert_eq!(
            probe_host_service_manager(partial.path()),
            Err(HostServiceManagerRefusal::Unsupported)
        );
    }

    #[test]
    fn a_vanished_process_does_not_count() {
        let root = planted(&["run/systemd/system", RUNIT_TREE[0], RUNIT_TREE[1]]);
        plant_process(
            root.path(),
            51,
            0,
            &["runsvdir", "-P", "/etc/runit/runsvdir/default"],
        );
        // The process exits between the scan and the reads: its files are gone.
        std::fs::remove_file(root.path().join("proc/51/status")).unwrap();
        assert_eq!(
            probe_host_service_manager(root.path()).unwrap().manager,
            HostServiceManager::Systemd
        );
    }

    #[test]
    fn an_unresolvable_activation_directory_is_not_runit_and_says_so() {
        let root = planted(&["run/systemd/system", RUNIT_TREE[0], "etc/runit/runsvdir"]);
        std::os::unix::fs::symlink(
            root.path().join("nowhere"),
            root.path().join("etc/runit/runsvdir/default"),
        )
        .unwrap();
        plant_process(
            root.path(),
            6,
            0,
            &["runsvdir", "-P", "/etc/runit/runsvdir/default"],
        );
        let probe = probe_host_service_manager(root.path()).unwrap();
        assert_eq!(probe.manager, HostServiceManager::Systemd);
        assert!(
            probe.reason.contains("does not resolve"),
            "{}",
            probe.reason
        );
    }

    #[test]
    fn a_host_with_more_processes_than_the_scan_reads_is_refused_typed() {
        let runit = planted(&RUNIT_TREE);
        for pid in 1..=3 {
            plant_process(runit.path(), pid, 1000, &["sleep", "1"]);
        }
        let refusal = supervising_runsvdir_within(runit.path(), 2).err().unwrap();
        assert_eq!(
            refusal,
            HostServiceManagerRefusal::ProcessScanLimit { limit: 2 }
        );
        assert!(
            refusal
                .to_string()
                .starts_with("host_service_manager_process_scan_limit")
        );
        // At the bound the scan still completes.
        assert!(matches!(
            supervising_runsvdir_within(runit.path(), 3),
            Ok(RunsvdirScan::NotFound)
        ));
    }

    #[test]
    fn a_process_file_longer_than_the_scan_reads_is_refused_typed() {
        let runit = planted(&RUNIT_TREE);
        plant_process(runit.path(), 7, 1000, &["sleep", "1"]);
        let long = "x".repeat(MAX_PROC_FILE_BYTES as usize + 1);
        std::fs::write(runit.path().join("proc/7/cmdline"), long).unwrap();
        let refusal = probe_host_service_manager(runit.path()).unwrap_err();
        assert_eq!(
            refusal,
            HostServiceManagerRefusal::ProcessFileLimit {
                limit: MAX_PROC_FILE_BYTES
            }
        );
        assert!(
            refusal
                .to_string()
                .starts_with("host_service_manager_process_file_limit")
        );
    }

    #[test]
    fn admission_and_the_probe_agree_where_the_old_directory_rule_split() {
        use crate::host_floor::{InitSystem, init_system_from};
        // A systemd host that keeps runit's directories but runs no runsvdir:
        // the old directory rule said runit; the probe says systemd.
        let systemd_with_runit_dirs = planted(&[
            "run/systemd/system",
            "etc/runit/sv",
            "etc/runit/runsvdir/default",
        ]);
        assert_eq!(
            init_system_from(probe_host_service_manager(systemd_with_runit_dirs.path())),
            InitSystem::Systemd
        );
        // A host with runit's directories and nothing supervising them: the
        // old rule admitted runit; the probe refuses, so there is no adapter.
        let idle_runit = planted(&RUNIT_TREE);
        assert_eq!(
            init_system_from(probe_host_service_manager(idle_runit.path())),
            InitSystem::None
        );
        assert!(!InitSystem::None.has_host_service_adapter());
        // A live root runsvdir is runit, as the probe's own test shows.
        let live = planted(&RUNIT_TREE);
        plant_process(
            live.path(),
            9,
            0,
            &["runsvdir", "-P", "/etc/runit/runsvdir/default"],
        );
        assert_eq!(
            init_system_from(probe_host_service_manager(live.path())),
            InitSystem::Runit
        );
    }

    #[test]
    fn a_unit_lists_exactly_the_launch_variables_and_inherits_none() {
        // What systemd itself adds to every service it starts: the one list
        // the installed smoke reads too.
        let systemd_fixed_variables: Vec<&str> = include_str!("systemd-fixed-variables.txt")
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        assert!(systemd_fixed_variables.contains(&"PATH"));
        assert!(systemd_fixed_variables.contains(&"MEMORY_PRESSURE_WRITE"));
        let launch = launch(serde_json::json!({"A": "1", "B": "2"}));
        let rendered =
            String::from_utf8(render_unit("ryeos-x", &launch, &policy()).unwrap()).unwrap();
        let listed: Vec<String> = rendered
            .lines()
            .filter_map(|line| line.strip_prefix("Environment=\""))
            .map(|rest| rest.split('=').next().unwrap().to_owned())
            .collect();
        assert_eq!(listed, vec!["A".to_owned(), "B".to_owned()]);
        for forbidden in [
            "EnvironmentFile=",
            "PassEnvironment=",
            "ImportCredential=",
            "UnsetEnvironment=",
        ] {
            assert!(!rendered.contains(forbidden), "{forbidden}");
        }
        // The check a started daemon's environment goes through.
        let outside = |started: &[&str]| -> Vec<String> {
            started
                .iter()
                .filter(|name| {
                    !listed.iter().any(|own| own == *name)
                        && !systemd_fixed_variables.contains(name)
                })
                .map(|name| (*name).to_owned())
                .collect()
        };
        assert!(outside(&["A", "B", "PATH", "INVOCATION_ID"]).is_empty());
        assert_eq!(
            outside(&["A", "HOME", "SSH_AUTH_SOCK"]),
            vec!["HOME", "SSH_AUTH_SOCK"]
        );
    }

    #[test]
    fn a_service_path_is_one_explicit_unit_variable_and_an_empty_one_lists_none() {
        let with_path = launch(serde_json::json!({"PATH": "/opt/node/bin:/usr/bin"}));
        let rendered =
            String::from_utf8(render_unit("ryeos-x", &with_path, &policy()).unwrap()).unwrap();
        let listed: Vec<&str> = rendered
            .lines()
            .filter(|line| line.starts_with("Environment="))
            .collect();
        assert_eq!(listed, ["Environment=\"PATH=/opt/node/bin:/usr/bin\""]);
        let without = launch(serde_json::json!({}));
        let rendered =
            String::from_utf8(render_unit("ryeos-x", &without, &policy()).unwrap()).unwrap();
        assert!(!rendered.contains("Environment="), "{rendered}");
        assert!(!rendered.contains("PassEnvironment="), "{rendered}");
    }

    #[test]
    fn a_records_directory_over_the_listing_bound_is_refused_not_cut_short() {
        let fixture = fixture("systemd 255 (255.4)", "inactive");
        for name in ["ryeos-a", "ryeos-b", "ryeos-c"] {
            std::fs::create_dir(fixture.layout.records.join(name)).unwrap();
        }
        let refusal = list_within(&fixture.layout, "ryeos-", 2)
            .unwrap_err()
            .to_string();
        assert!(
            refusal.contains("exceeds maximum entry count 2"),
            "{refusal}"
        );
    }

    #[test]
    fn a_host_with_neither_is_refused() {
        let neither = planted(&["etc"]);
        let refusal = probe_host_service_manager(neither.path()).unwrap_err();
        assert_eq!(refusal, HostServiceManagerRefusal::Unsupported);
        assert!(
            refusal
                .to_string()
                .starts_with("host_service_manager_unsupported")
        );
    }

    #[test]
    fn a_symlinked_systemd_marker_does_not_count() {
        let root = planted(&["elsewhere"]);
        std::fs::create_dir_all(root.path().join("run/systemd")).unwrap();
        std::os::unix::fs::symlink(
            root.path().join("elsewhere"),
            root.path().join("run/systemd/system"),
        )
        .unwrap();
        assert_eq!(
            probe_host_service_manager(root.path()),
            Err(HostServiceManagerRefusal::Unsupported)
        );
    }

    struct Fixture {
        _root: tempfile::TempDir,
        layout: SystemdLayout,
        calls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    fn fixture(version: &'static str, active: &'static str) -> Fixture {
        let root = tempfile::tempdir().unwrap();
        for directory in ["records", "units", "rules"] {
            std::fs::create_dir(root.path().join(directory)).unwrap();
        }
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = calls.clone();
        let layout = SystemdLayout {
            records: root.path().join("records"),
            units: root.path().join("units"),
            polkit_rules: root.path().join("rules"),
            owner: crate::effective_uid().unwrap(),
            owned_hierarchy: false,
            systemctl: Box::new(move |arguments: &[&str]| {
                recorded.lock().unwrap().push(arguments.join(" "));
                Ok(match arguments {
                    ["--version"] => version.to_owned(),
                    ["show", "--property=LoadState", ..] => "loaded\n".to_owned(),
                    ["show", "--property=ActiveState", ..] => format!("{active}\n"),
                    _ => String::new(),
                })
            }),
        };
        Fixture {
            _root: root,
            layout,
            calls,
        }
    }

    #[test]
    fn provision_publishes_records_rule_and_unit_and_discovery_checks_them_exactly() {
        let fixture = fixture("systemd 255 (255.4)", "inactive");
        let launch = launch(serde_json::json!({}));
        provision_in(&fixture.layout, "ryeos-x", &launch, &policy(), "leo").unwrap();
        // Idempotent.
        provision_in(&fixture.layout, "ryeos-x", &launch, &policy(), "leo").unwrap();
        let unit = std::fs::read(fixture.layout.units.join("ryeos-x.service")).unwrap();
        assert_eq!(unit, render_unit("ryeos-x", &launch, &policy()).unwrap());
        let rule =
            std::fs::read(fixture.layout.polkit_rules.join("50-lillux-ryeos-x.rules")).unwrap();
        assert_eq!(rule, render_polkit_rule("ryeos-x", "leo").unwrap());
        assert!(
            fixture
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|call| call == "daemon-reload")
        );

        let installation = discover_in(&fixture.layout, "ryeos-x").unwrap().unwrap();
        assert_eq!(installation.launch, launch);
        assert!(discover_in(&fixture.layout, "ryeos-y").unwrap().is_none());

        // A different launch for the same name conflicts.
        let mut other = launch.clone();
        other.arguments.push("--other".into());
        assert!(provision_in(&fixture.layout, "ryeos-x", &other, &policy(), "leo").is_err());

        // A hand-edited unit is refused on discovery.
        std::fs::write(fixture.layout.units.join("ryeos-x.service"), b"[Service]\n").unwrap();
        assert!(discover_in(&fixture.layout, "ryeos-x").is_err());
    }

    #[test]
    fn provision_refuses_an_old_systemd_before_writing_anything() {
        let fixture = fixture("systemd 252 (252.30-1~deb12u2)", "inactive");
        let error = provision_in(
            &fixture.layout,
            "ryeos-x",
            &launch(serde_json::json!({})),
            &policy(),
            "leo",
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.starts_with("systemd_delegate_subgroup_unsupported"),
            "{error}"
        );
        assert!(
            std::fs::read_dir(&fixture.layout.units)
                .unwrap()
                .next()
                .is_none()
        );
        assert!(
            std::fs::read_dir(&fixture.layout.records)
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[test]
    fn the_polkit_floor_is_rules_capable() {
        assert!(require_rules_polkit("pkaction version 124").is_ok());
        assert!(require_rules_polkit("pkaction version 0.106").is_ok());
        let old = require_rules_polkit("pkaction version 0.105")
            .unwrap_err()
            .to_string();
        assert!(old.starts_with("host_service_control_unavailable"), "{old}");
        assert!(require_rules_polkit("").is_err());
    }

    #[test]
    fn retire_stops_removes_everything_and_reports_leftovers_only_once() {
        let fixture = fixture("systemd 255", "active");
        let launch = launch(serde_json::json!({}));
        provision_in(&fixture.layout, "ryeos-x", &launch, &policy(), "leo").unwrap();
        let listed = list_in(&fixture.layout, "ryeos-").unwrap().unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].activated);
        assert_eq!(listed[0].launch.as_ref().unwrap(), &launch);

        let mut other = launch.clone();
        other.arguments.push("--other".into());
        assert!(retire_in(&fixture.layout, "ryeos-x", &other).is_err());

        assert!(retire_in(&fixture.layout, "ryeos-x", &launch).unwrap());
        assert!(
            fixture
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|call| call == "stop ryeos-x.service")
        );
        assert!(!fixture.layout.units.join("ryeos-x.service").exists());
        assert!(
            !fixture
                .layout
                .polkit_rules
                .join("50-lillux-ryeos-x.rules")
                .exists()
        );
        assert!(!fixture.layout.records.join("ryeos-x").exists());
        assert!(!retire_in(&fixture.layout, "ryeos-x", &launch).unwrap());
    }

    #[test]
    fn retire_removes_an_interrupted_retirement_but_never_a_foreign_unit() {
        let fixture = fixture("systemd 255", "inactive");
        let launch = launch(serde_json::json!({}));
        std::fs::write(
            fixture.layout.units.join("ryeos-x.service"),
            render_unit("ryeos-x", &launch, &policy()).unwrap(),
        )
        .unwrap();
        assert!(!retire_in(&fixture.layout, "ryeos-x", &launch).unwrap());
        assert!(!fixture.layout.units.join("ryeos-x.service").exists());

        std::fs::write(fixture.layout.units.join("ryeos-x.service"), b"[Unit]\n").unwrap();
        assert!(retire_in(&fixture.layout, "ryeos-x", &launch).is_err());
        assert!(fixture.layout.units.join("ryeos-x.service").exists());
    }

    #[test]
    fn upgrade_state_from_the_other_adapter_is_refused() {
        let service = SystemdService {
            unit: "ryeos-x.service".to_owned(),
            systemctl: Box::new(|_: &[&str]| Ok("loaded".to_owned())),
        };
        let captured = service.capture_upgrade_state().unwrap();
        service.restore_upgrade_state(&captured).unwrap();
        assert!(
            service
                .restore_upgrade_state(
                    &serde_json::json!({"schema_version": 1, "initially_down": true})
                )
                .is_err()
        );
    }

    #[test]
    fn the_controller_runs_only_the_allowed_verbs_on_its_own_unit() {
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let recorded = calls.clone();
        let service = SystemdService {
            unit: "ryeos-x.service".to_owned(),
            systemctl: Box::new(move |arguments: &[&str]| {
                recorded.lock().unwrap().push(arguments.join(" "));
                Ok(match arguments {
                    ["show", "--property=ActiveState", ..] => "inactive".to_owned(),
                    _ => "loaded".to_owned(),
                })
            }),
        };
        service.request_up().unwrap();
        service.request_down().unwrap();
        service.inhibit_restart().unwrap();
        service.force_down().unwrap();
        service
            .wait_down(std::time::Duration::from_secs(1))
            .unwrap();
        for call in calls.lock().unwrap().iter() {
            let words: Vec<&str> = call.split_whitespace().collect();
            assert_eq!(words.last(), Some(&"ryeos-x.service"), "{call}");
            let verb = words
                .iter()
                .find(|word| !word.starts_with("--"))
                .copied()
                .unwrap();
            assert!(CONTROLLER_VERBS.contains(&verb) || verb == "show", "{call}");
        }
    }
}
