//! Runit host-service adapter. `/etc/runit`, `sv`, `down`, and `supervise`
//! are native packaging details and intentionally do not escape this module.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::{HostServiceController, HostServiceInstallation, HostServiceLaunch, LogRootAdmission};
use crate::{
    PinnedDirectory, PinnedDirectoryIdentity, PinnedEntryType, PinnedRegularFile, SubprocessLimits,
    SubprocessRequest,
};

const RECORDS: &str = "lillux-host-service";
const HOST_SERVICE_TEMP_PURPOSE: crate::TempPurpose = crate::TempPurpose::new("host-service");
const LAUNCH_RECORD: &str = "launch.json";
const MANAGER_RECORD: &str = "manager.json";
/// The identity of Lillux's log root, recorded once for the host beside the
/// service directories (a dot name, so it is never listed as a service). See
/// [`require_host_log_root`].
const HOST_LOG_ROOT_RECORD: &str = ".lillux-log-root.json";
const STATE_DIRECTORY: &str = "state";
const RUN_PROGRAM: &str = "run";
const DOWN_MARKER: &str = "down";
const CONTROL: &str = "control";
const NATIVE_SCRIPT_INTERPRETER: &str = "/bin/sh";
// `sv` probes `ok` before submitting its request through `control`. Both are
// native runit IPC endpoints, deliberately contained in this adapter.
const OPERATOR_SUPERVISOR_FIFOS: [&str; 2] = ["ok", CONTROL];
const SUPERVISE_DIRECTORY: &str = "supervise";
// runsv supervises `<service>/log` as the service's logger and feeds it the
// service's stdout. `sv status` also probes the logger's `ok`, so the account
// gets that probe only; logger control stays with the administrator.
const LOG_SERVICE: &str = "log";
const LOGGER_STATUS_FIFOS: [&str; 1] = ["ok"];
// Logger output lives outside the service definition, under a base named for
// this adapter rather than for any client: one directory per service name,
// owned by the service's account, beneath an administrator-owned base.
const LOG_ROOT: &str = "/var/log/lillux-host-service";
/// The distribution's log parent and the name of Lillux's log root in it.
/// `LOG_ROOT` is exactly `LOG_PARENT/LOG_ROOT_NAME`.
const LOG_PARENT: &str = "/var/log";
const LOG_ROOT_NAME: &str = "lillux-host-service";
const LOG_ROOT_MODE: u32 = 0o755;
const SERVICE_LOG_MODE: u32 = 0o750;
const LOG_CREDENTIAL_TOOL: &str = "/usr/bin/chpst";
const LOG_WRITER_TOOL: &str = "/usr/bin/svlogd";
// Every association now carries an adapter-rendered logger. Associations
// published under an earlier contract are refused and must be re-provisioned.
const RUNIT_INTEGRATION_VERSION: u32 = 3;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunitUpgradeState {
    schema_version: u32,
    initially_down: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RunitLogRoot {
    schema_version: u32,
    identity: PinnedDirectoryIdentity,
    /// Whether Lillux created the log root or admitted one it found.
    admitted: LogRootAdmission,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RunitConfiguration {
    schema_version: u32,
    control_executable: PathBuf,
}

fn service_directory() -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        Some(PathBuf::from("/etc/runit/sv"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn activation_directory() -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        Some(PathBuf::from("/etc/runit/runsvdir/default"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

struct RunitService {
    directory: PinnedDirectory,
    executable: PinnedRegularFile,
}

impl RunitService {
    fn down_file(&self) -> Result<Option<PinnedRegularFile>> {
        self.directory.ensure_path_binding()?;
        let file = self
            .directory
            .open_pinned_regular(OsStr::new(DOWN_MARKER), false)?;
        if let Some(file) = &file {
            file.require_owner(0)?;
        }
        Ok(file)
    }

    fn open(directory: PinnedDirectory, executable: &Path) -> Result<Self> {
        directory.require_owner(0)?;
        directory.ensure_path_binding()?;
        let parent = PinnedDirectory::open_owned_hierarchy(
            executable
                .parent()
                .context("service-control executable has no parent")?,
            0,
        )?
        .context("service-control executable directory is absent")?;
        let file = parent
            .open_pinned_regular(
                executable
                    .file_name()
                    .context("service-control executable has no filename")?,
                false,
            )?
            .context("service-control executable is absent")?;
        file.require_owner(0)?;
        file.require_executable()?;
        Ok(Self {
            directory,
            executable: file,
        })
    }

    fn control(&self, operation: &str) -> Result<()> {
        self.control_with(&[operation], 5.0).map(drop)
    }

    /// The service line `sv status` prints.
    fn status_line(&self) -> Result<String> {
        self.control_with(&["status"], 5.0)
    }

    /// Queue one command byte on runsv's control fifo, as `sv` would, but
    /// unconditionally. `sv up` does not write when the status it reads
    /// already says "want up". After a service exits, runsv pauses about a
    /// second without reading its fifo while that status is still the old
    /// one, so an `sv up` in that window writes nothing and a `down` queued
    /// just before is then applied alone (observed in a trace of `sv` and
    /// the sampled service state, not read from runsv's source; the other
    /// verbs were not shown to skip and still go through `sv`). Written
    /// directly, the byte queues behind that `down` and runsv applies both
    /// in order, as runsv(8)'s one-byte-per-command protocol has it.
    fn queue_control_byte(&self, byte: u8) -> Result<()> {
        self.directory.ensure_path_binding()?;
        if self.directory.write_fifo_nonblocking(
            OsStr::new(SUPERVISE_DIRECTORY),
            OsStr::new(CONTROL),
            &[byte],
        )? {
            Ok(())
        } else {
            Err(SupervisorNotRunning.into())
        }
    }

    /// Run `sv` with `options` ahead of the service directory, bounded by
    /// `timeout` seconds.
    fn control_with(&self, options: &[&str], timeout: f64) -> Result<String> {
        let operation = options.join(" ");
        self.directory.ensure_path_binding()?;
        // The selected account receives traversal, not read/list access, to
        // runit's root-owned `supervise` directory. Do not reopen it through
        // `PinnedDirectory`: its read-only descriptor contract correctly
        // requires directory read permission and would force us to widen the
        // native delegation. The fixed root-owned `sv` executable below is
        // the native live-supervisor operation; its failure is propagated and
        // never selects a direct-process fallback.
        let executable = self.executable.inherited_descriptor_authority()?;
        let directory = self.directory.inherited_descriptor_authority()?;
        let result = crate::run(SubprocessRequest {
            cmd: executable.path().to_string_lossy().into_owned(),
            argv0: Some("sv".to_owned()),
            args: options
                .iter()
                .map(|option| (*option).to_owned())
                .chain(std::iter::once(
                    directory.path().to_string_lossy().into_owned(),
                ))
                .collect(),
            cwd: None,
            envs: vec![],
            stdin_data: None,
            timeout,
            limits: Some(SubprocessLimits {
                max_stdout_bytes: Some(16 * 1024),
                max_stderr_bytes: Some(16 * 1024),
                ..Default::default()
            }),
            inherited_fds: vec![executable, directory],
            inherited_fd_mappings: vec![],
            supervised_status: None,
        });
        if !result.success {
            bail!(
                "configured runit supervisor {operation} failed: {} {}",
                result.stdout.trim(),
                result.stderr.trim()
            );
        }
        Ok(result.stdout)
    }
}

/// No process holds the service's control fifo open for reading: runsv is
/// not running for it.
#[derive(Debug)]
pub struct SupervisorNotRunning;

impl std::fmt::Display for SupervisorNotRunning {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the runit supervisor is not running for this service")
    }
}

impl std::error::Error for SupervisorNotRunning {}

/// How `sv status` describes the service, as far as an `up` request cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceState {
    /// Its process is running.
    Running,
    /// Down, with the up request pending in the supervisor, or in the finish
    /// stage between a run and the next.
    Pending,
    /// Down and nothing pending.
    Idle,
}

fn classify_status(line: &str) -> Result<ServiceState> {
    let line = line.trim();
    if line.starts_with("run:") {
        Ok(ServiceState::Running)
    } else if line.starts_with("finish:") {
        Ok(ServiceState::Pending)
    } else if line.starts_with("down:") {
        // The service's own half precedes the logger's `; run: log: ...`.
        let service = line.split_once("; ").map_or(line, |(service, _)| service);
        if service.ends_with(", want up") {
            Ok(ServiceState::Pending)
        } else {
            Ok(ServiceState::Idle)
        }
    } else {
        bail!("unrecognised runit service status: {line}")
    }
}

/// An `up` that the supervisor shows no sign of having taken within the
/// bounded window: the service stayed down with nothing pending.
#[derive(Debug)]
pub struct UpNotTaken {
    pub last_status: String,
}

impl std::fmt::Display for UpNotTaken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the runit supervisor shows no sign of taking the up request; last status: {}",
            self.last_status
        )
    }
}

impl std::error::Error for UpNotTaken {}

const UP_CONFIRMATION_DEADLINE: Duration = Duration::from_secs(5);
const UP_CONFIRMATION_POLL: Duration = Duration::from_millis(50);

/// After the up byte is queued, watch the status until it shows the service
/// running or the up pending, else report `UpNotTaken` at the deadline, so a
/// regression is loud and never a silent wait.
fn confirm_up(
    deadline: Duration,
    poll: Duration,
    mut status: impl FnMut() -> Result<String>,
) -> Result<()> {
    let begin = Instant::now();
    loop {
        let last = status()?;
        if classify_status(&last)? != ServiceState::Idle {
            return Ok(());
        }
        if begin.elapsed() >= deadline {
            return Err(UpNotTaken {
                last_status: last.trim().to_owned(),
            }
            .into());
        }
        std::thread::sleep(poll);
    }
}

impl HostServiceController for RunitService {
    fn check_available(&self) -> Result<()> {
        self.control("status")
    }
    fn request_up(&self) -> Result<()> {
        self.queue_control_byte(b'u')?;
        confirm_up(UP_CONFIRMATION_DEADLINE, UP_CONFIRMATION_POLL, || {
            self.status_line()
        })
    }
    fn request_down(&self) -> Result<()> {
        self.control("down")
    }
    fn inhibit_restart(&self) -> Result<()> {
        // runsv `o` marks the service wanted down without sending TERM/CONT
        // to the running process; `down` would signal it mid-exit.
        self.control("once")
    }
    fn force_down(&self) -> Result<()> {
        // `down` records the want; `kill` has runsv send its own child the
        // definitive signal, so the exact service process ends and nothing
        // relaunches it.
        self.control("down")?;
        self.control("kill")
    }
    fn wait_down(&self, timeout: std::time::Duration) -> Result<()> {
        // `sv -w N down` records the want and exits zero only once runsv
        // reports the service down; on timeout it exits non-zero.
        let seconds = timeout.as_secs().max(1);
        self.control_with(&["-w", &seconds.to_string(), "down"], seconds as f64 + 5.0)
            .map(drop)
    }
    fn capture_upgrade_state(&self) -> Result<serde_json::Value> {
        Ok(serde_json::to_value(RunitUpgradeState {
            schema_version: 1,
            initially_down: self.down_file()?.is_some(),
        })?)
    }
    fn restore_upgrade_state(&self, value: &serde_json::Value) -> Result<()> {
        let state: RunitUpgradeState = serde_json::from_value(value.clone())?;
        if state.schema_version != 1 {
            bail!("runit upgrade state contract is not current");
        }
        match (state.initially_down, self.down_file()?) {
            (true, None) => self.directory.atomic_write_pinned_if_same(
                OsStr::new(DOWN_MARKER),
                None,
                b"",
                0o644,
                HOST_SERVICE_TEMP_PURPOSE,
            ),
            (false, Some(file)) => self.directory.remove_pinned_regular_if_same(&file),
            _ => Ok(()),
        }
    }
}

fn canonical_launch(launch: &HostServiceLaunch) -> Result<Vec<u8>> {
    if launch.schema_version != super::HOST_SERVICE_LAUNCH_SCHEMA_VERSION {
        bail!("host service launch contract is not current");
    }
    launch.account.validate().map_err(anyhow::Error::msg)?;
    validate_launch_program(launch)?;
    validate_root_executable(Path::new(NATIVE_SCRIPT_INTERPRETER), "service interpreter")?;
    // Validate the native rendering at admission/discovery too. Otherwise a
    // malformed administrator record could be accepted as data and fail only
    // when runit later invokes its shell.
    let _ = run_program(launch)?;
    Ok(crate::canonical_json(&serde_json::to_value(launch)?)?.into_bytes())
}

fn validate_launch_program(launch: &HostServiceLaunch) -> Result<()> {
    if !launch.executable.is_absolute() {
        bail!("host executable must be an absolute path");
    }
    let parent = PinnedDirectory::open_owned_hierarchy(
        launch
            .executable
            .parent()
            .context("host executable has no parent")?,
        0,
    )?
    .context("host executable directory is absent")?;
    let executable = parent
        .open_pinned_regular(
            launch
                .executable
                .file_name()
                .context("host executable has no filename")?,
            false,
        )?
        .context("host executable is absent")?;
    executable.require_owner(0)?;
    executable.require_executable()?;
    Ok(())
}

fn validate_root_executable(path: &Path, label: &str) -> Result<()> {
    // Native interpreter names conventionally traverse administrator-owned
    // compatibility symlinks (`/bin/sh`, and often `/bin` itself). Resolve
    // that fixed host pathname inside Lillux, then pin and validate the exact
    // resulting regular file. Re-resolving after the descriptor checks
    // detects replacement during admission; an administrator racing its own
    // root namespace remains outside the unprivileged threat boundary.
    let resolved =
        crate::canonicalize_existing_path(path).with_context(|| format!("resolve {label}"))?;
    let parent = PinnedDirectory::open_owned_hierarchy(
        resolved
            .parent()
            .with_context(|| format!("{label} has no parent"))?,
        0,
    )?
    .with_context(|| format!("{label} directory is absent"))?;
    let executable = parent
        .open_pinned_regular(
            resolved
                .file_name()
                .with_context(|| format!("{label} has no filename"))?,
            false,
        )?
        .with_context(|| format!("{label} is absent"))?;
    executable.require_owner(0)?;
    executable.require_executable()?;
    if crate::canonicalize_existing_path(path)? != resolved {
        bail!("{label} changed during admission");
    }
    Ok(())
}

fn manager_bytes() -> Result<Vec<u8>> {
    Ok(
        crate::canonical_json(&serde_json::to_value(RunitConfiguration {
            schema_version: RUNIT_INTEGRATION_VERSION,
            control_executable: PathBuf::from("/usr/bin/sv"),
        })?)?
        .into_bytes(),
    )
}

fn shell_quote(value: &str) -> Result<String> {
    if value.contains(['\0', '\n', '\r']) {
        bail!("host launch value contains a control character");
    }
    // POSIX shell single-quote splice: close the literal, emit one quoted
    // apostrophe, then reopen it. Do not insert backslashes here: inside a
    // single-quoted literal they would become launch data rather than escape
    // syntax.
    Ok(format!("'{}'", value.replace('\'', "'\"'\"'")))
}

/// The run script's root line that sets the service's oom_score_adj.
fn oom_score_line(score: i16) -> String {
    format!(
        "if ! printf '%s\\n' {score} > /proc/self/oom_score_adj; then \
         echo 'host service: could not set oom_score_adj {score}; starting unprotected' >&2; fi\n"
    )
}

fn run_program(launch: &HostServiceLaunch) -> Result<Vec<u8>> {
    let executable = launch
        .executable
        .to_str()
        .context("host executable is not UTF-8")?;
    // runsv pipes only stdout to the service's log; join stderr to it so a
    // refusal written before the daemon's own logging starts is captured
    // rather than surviving only in the supervisor's process title.
    let mut body = format!("#!{NATIVE_SCRIPT_INTERPRETER}\nexec 2>&1\n");
    for (name, value) in &launch.environment {
        if name.is_empty()
            || !name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
            || name.as_bytes()[0].is_ascii_digit()
        {
            bail!("host launch environment has an invalid variable name");
        }
        body.push_str("export ");
        body.push_str(name);
        body.push('=');
        body.push_str(&shell_quote(value)?);
        body.push('\n');
    }
    // The OOM score is written as root, before the exec, from a typed and
    // range-checked integer: no record text reaches this line. A refused write
    // is reported and the service still starts; the daemon reports its own
    // protection from what it reads.
    let score = launch.controller_oom_score_adj;
    if !(super::MINIMUM_CONTROLLER_OOM_SCORE_ADJ..=super::MAXIMUM_CONTROLLER_OOM_SCORE_ADJ)
        .contains(&score)
    {
        bail!("host launch oom_score_adj {score} is outside -999..-1");
    }
    body.push_str(&oom_score_line(score));
    body.push_str("exec ");
    body.push_str(&shell_quote(executable)?);
    for argument in &launch.arguments {
        body.push(' ');
        body.push_str(&shell_quote(argument)?);
    }
    body.push('\n');
    Ok(body.into_bytes())
}

/// Logger program for the service's `log` sub-service. Lillux creates the
/// exact log directories at provisioning (see [`ensure_service_log_directories`]);
/// the program only drops to the service account for the log writer. Account
/// ids and paths are fixed at provisioning so the rendered bytes are part of
/// the association contract.
fn log_program(name: &str, launch: &HostServiceLaunch) -> Result<Vec<u8>> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        bail!("host service name must be one exact path component");
    }
    let (uid, gid) = launch.account.unix_ids().map_err(anyhow::Error::msg)?;
    let directory = shell_quote(&format!("{LOG_ROOT}/{name}"))?;
    Ok(format!(
        "#!{NATIVE_SCRIPT_INTERPRETER}\nexec 2>&1\n\
         exec {LOG_CREDENTIAL_TOOL} -u :{uid}:{gid} {LOG_WRITER_TOOL} -tt {directory}\n"
    )
    .into_bytes())
}

fn validate_logger_tools() -> Result<()> {
    validate_root_executable(Path::new(LOG_CREDENTIAL_TOOL), "logger credential tool")?;
    validate_root_executable(Path::new(LOG_WRITER_TOOL), "logger writer")
}

fn ensure_root_regular(
    directory: &PinnedDirectory,
    name: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<()> {
    let Some(existing) = directory.open_pinned_regular(OsStr::new(name), false)? else {
        return directory.atomic_write_pinned_if_same(
            OsStr::new(name),
            None,
            bytes,
            mode,
            HOST_SERVICE_TEMP_PURPOSE,
        );
    };
    existing.require_owner(0)?;
    let current = existing.read_stable_bounded(&existing.observation()?, 64 * 1024)?;
    if current != bytes {
        bail!("existing native service record `{name}` conflicts with this host association");
    }
    Ok(())
}

fn decode_matching_launch(bytes: &[u8], expected: &HostServiceLaunch) -> Result<HostServiceLaunch> {
    let actual: HostServiceLaunch = serde_json::from_slice(bytes)
        .context("existing native service launch record is invalid")?;
    if &actual != expected {
        bail!("existing native service record `launch.json` conflicts with this host association");
    }
    Ok(actual)
}

fn require_matching_launch_record(
    directory: &PinnedDirectory,
    expected: &HostServiceLaunch,
) -> Result<()> {
    let file = directory
        .open_pinned_regular(OsStr::new(LAUNCH_RECORD), false)?
        .context("configured native service launch record is absent")?;
    file.require_owner(0)?;
    let actual = decode_matching_launch(
        &file.read_stable_bounded(&file.observation()?, 64 * 1024)?,
        expected,
    )?;
    // The launch record is a typed, root-owned host configuration document,
    // not a CAS object or a signed byte identity. New records are canonical,
    // while idempotent provisioning compares the complete closed value. The
    // separately derived run program remains byte-exact, so formatting cannot
    // change what the native supervisor executes.
    let _ = canonical_launch(&actual)?;
    Ok(())
}

fn require_root_regular(directory: &PinnedDirectory, name: &str, expected: &[u8]) -> Result<()> {
    let file = directory
        .open_pinned_regular(OsStr::new(name), false)?
        .with_context(|| format!("configured native service record `{name}` is absent"))?;
    file.require_owner(0)?;
    let actual = file.read_stable_bounded(&file.observation()?, 64 * 1024)?;
    if actual != expected {
        bail!("configured native service record `{name}` differs from its launch contract");
    }
    Ok(())
}

fn require_logger(
    directory: &PinnedDirectory,
    name: &str,
    launch: &HostServiceLaunch,
) -> Result<()> {
    let logger = directory
        .open_child_directory(OsStr::new(LOG_SERVICE))?
        .context("configured host service has no adapter logger")?;
    logger.require_owner(0)?;
    require_root_regular(&logger, RUN_PROGRAM, &log_program(name, launch)?)
}

fn records(directory: &PinnedDirectory) -> Result<PinnedDirectory> {
    let records = directory
        .open_child_directory(OsStr::new(RECORDS))?
        .context(
            "configured host service has no Lillux records; refusing direct lifecycle fallback",
        )?;
    records.require_owner(0)?;
    Ok(records)
}

fn require_published_service(
    directory: &PinnedDirectory,
    name: &str,
    launch: &HostServiceLaunch,
) -> Result<()> {
    directory.require_owner(0)?;
    let records = records(directory)?;
    let _ = canonical_launch(launch)?;
    require_matching_launch_record(&records, launch)?;
    ensure_root_regular(&records, MANAGER_RECORD, &manager_bytes()?, 0o644).context(
        "the existing association records another runit integration version; with the node \
         stopped, run `ryeos node host retire --confirm`, then set it up again",
    )?;
    ensure_root_regular(directory, RUN_PROGRAM, &run_program(launch)?, 0o755)?;
    // runsv selects its logger only when it starts the service, so a logger
    // added to a live association would not run. It must already be exact.
    require_logger(directory, name, launch)?;
    // `down` is native desired state, not realization content. Recreating it
    // during an idempotent provision would silently stop an already-running
    // service, so only first publication creates this marker.
    if let Some(marker) = directory.open_pinned_regular(OsStr::new(DOWN_MARKER), false)? {
        marker.require_owner(0)?;
    }
    let state = records
        .open_child_directory(OsStr::new(STATE_DIRECTORY))?
        .context("configured host service has no client state directory")?;
    state.require_owner(0)?;
    launch.account.grant_readonly_host_directory(&state)?;
    Ok(())
}

fn build_staged_service(
    directory: &PinnedDirectory,
    name: &str,
    launch: &HostServiceLaunch,
) -> Result<()> {
    directory.require_owner(0)?;
    let records = directory.open_or_create_child(OsStr::new(RECORDS), 0o755)?;
    records.require_owner(0)?;
    ensure_root_regular(&records, LAUNCH_RECORD, &canonical_launch(launch)?, 0o644)?;
    ensure_root_regular(&records, MANAGER_RECORD, &manager_bytes()?, 0o644)?;
    ensure_root_regular(directory, RUN_PROGRAM, &run_program(launch)?, 0o755)?;
    // The logger must exist before activation: runsv decides whether the
    // service has one only when it starts supervising the directory.
    let logger = directory.open_or_create_child(OsStr::new(LOG_SERVICE), 0o755)?;
    logger.require_owner(0)?;
    ensure_root_regular(&logger, RUN_PROGRAM, &log_program(name, launch)?, 0o755)?;
    // This is the native *boot* disposition, not RyeOS's desired lifecycle
    // state. It leaves a newly associated service inert across a host reboot;
    // `sv up` may start the current supervisor instance without removing the
    // marker. The client-owned desired record remains the authority for
    // ordinary start/stop and upgrade restoration.
    ensure_root_regular(directory, DOWN_MARKER, b"", 0o644)?;
    let state = records.open_or_create_child(OsStr::new(STATE_DIRECTORY), 0o700)?;
    state.require_owner(0)?;
    launch.account.grant_readonly_host_directory(&state)?;
    Ok(())
}

fn publish_activation_link(name: &str, service_path: &Path) -> Result<()> {
    let activation = activation_directory().context("runit is unavailable on this platform")?;
    let activation = PinnedDirectory::open_owned_hierarchy(&activation, 0)?
        .context("runit activation directory is absent")?;
    let expected = service_path.as_os_str().as_encoded_bytes();
    match activation.read_symlink_target(OsStr::new(name), 4096)? {
        Some(actual) if actual == expected => Ok(()),
        Some(_) => bail!("runit activation link belongs to another service"),
        None => activation.create_symlink(OsStr::new(name), expected),
    }
}

fn require_activation_link(name: &str, service_path: &Path) -> Result<()> {
    let activation = activation_directory().context("runit is unavailable on this platform")?;
    let activation = PinnedDirectory::open_owned_hierarchy(&activation, 0)?
        .context("runit activation directory is absent")?;
    let actual = activation
        .read_symlink_target(OsStr::new(name), 4096)?
        .context("configured runit activation link is absent")?;
    if actual != service_path.as_os_str().as_encoded_bytes() {
        bail!("configured runit activation link belongs to another service");
    }
    Ok(())
}

/// Wait for runsv's IPC endpoints beneath `service/supervise` and grant the
/// account exactly `fifos`. The grant gives the `supervise` directory group
/// traversal only; endpoints not named here stay administrator-only.
fn await_and_grant_supervisor_fifos(
    service: &PinnedDirectory,
    fifos: &[&str],
    account: &crate::ControllerAccount,
) -> Result<()> {
    let deadline = crate::time::MonotonicDeadline::after(crate::time::Duration::from_secs(5));
    loop {
        if let Some(supervise) = service.open_child_directory(OsStr::new(SUPERVISE_DIRECTORY))? {
            supervise.require_owner(0)?;
            let mut ready = true;
            for &name in fifos {
                match supervise.entry_no_follow(OsStr::new(name))? {
                    Some(entry) if entry.entry_type == PinnedEntryType::Fifo => {}
                    Some(_) => bail!("runit supervisor {name} endpoint is not a FIFO"),
                    None => ready = false,
                }
            }
            if ready {
                for &name in fifos {
                    account.grant_private_control_fifo(&supervise, OsStr::new(name))?;
                }
                return Ok(());
            }
        }
        if deadline.has_elapsed() {
            bail!("runit did not create the configured service IPC endpoints");
        }
        crate::time::sleep(crate::time::Duration::from_millis(25));
    }
}

pub(super) fn provision(name: &str, launch: &HostServiceLaunch) -> Result<()> {
    crate::require_administrator()?;
    // A logger whose tools are absent would only fail later, in a runsv
    // restart loop. Refuse the association before publishing anything.
    validate_logger_tools()?;
    // The logger must find its exact directories when runsv first starts it.
    let (uid, gid) = launch.account.unix_ids().map_err(anyhow::Error::msg)?;
    let service_root = service_directory().context("runit is unavailable on this platform")?;
    let parent = PinnedDirectory::open_owned_hierarchy(&service_root, 0)?
        .context("runit service directory is absent")?;
    let (log_root, created) = ensure_log_root(&open_host_log_parent()?)?;
    admit_log_root(&parent, &log_root, created, 0)?;
    ensure_exact_directory(&log_root, OsStr::new(name), uid, gid, SERVICE_LOG_MODE)?;
    let service = match parent.open_child_directory(OsStr::new(name))? {
        Some(existing) => {
            require_published_service(&existing, name, launch)?;
            existing
        }
        None => {
            let (staging_name, staging) =
                parent.create_unique_child(".lillux-host-service-stage", 0o755)?;
            build_staged_service(&staging, name, launch)?;
            parent
                .rename_child_directory_noreplace(&staging_name, OsStr::new(name), &staging)
                .map_err(anyhow::Error::from)?;
            parent
                .open_child_directory(OsStr::new(name))?
                .context("published runit service disappeared")?
        }
    };
    publish_activation_link(name, service.path())?;
    await_and_grant_supervisor_fifos(&service, &OPERATOR_SUPERVISOR_FIFOS, &launch.account)?;
    let logger = service
        .open_child_directory(OsStr::new(LOG_SERVICE))?
        .context("published runit service has no adapter logger")?;
    logger.require_owner(0)?;
    await_and_grant_supervisor_fifos(&logger, &LOGGER_STATUS_FIFOS, &launch.account)
}

pub(super) fn discover(name: &str) -> Result<Option<HostServiceInstallation>> {
    let Some(parent) = service_directory() else {
        return Ok(None);
    };
    let Some(directory) = PinnedDirectory::open_owned_hierarchy(&parent.join(name), 0)? else {
        return Ok(None);
    };
    let records = records(&directory)?;
    let configuration = records
        .open_pinned_regular(OsStr::new(MANAGER_RECORD), false)?
        .context("configured runit integration is incomplete")?;
    configuration.require_owner(0)?;
    let configuration: RunitConfiguration = serde_json::from_slice(
        &configuration.read_stable_bounded(&configuration.observation()?, 16 * 1024)?,
    )?;
    if configuration.schema_version != RUNIT_INTEGRATION_VERSION {
        bail!(
            "runit host integration contract {} is not current ({RUNIT_INTEGRATION_VERSION}); \
             with the node stopped, run `ryeos node host retire --confirm`, then \
             `ryeos node host setup --confirm`",
            configuration.schema_version
        );
    }
    let launch_file = records
        .open_pinned_regular(OsStr::new(LAUNCH_RECORD), false)?
        .context("configured runit launch record is absent")?;
    launch_file.require_owner(0)?;
    let launch: HostServiceLaunch = serde_json::from_slice(
        &launch_file.read_stable_bounded(&launch_file.observation()?, 64 * 1024)?,
    )?;
    let _ = canonical_launch(&launch)?;
    require_root_regular(&directory, RUN_PROGRAM, &run_program(&launch)?)?;
    require_logger(&directory, name, &launch)?;
    require_activation_link(name, directory.path())?;
    if let Some(marker) = directory.open_pinned_regular(OsStr::new(DOWN_MARKER), false)? {
        marker.require_owner(0)?;
    }
    let state_directory = records
        .open_child_directory(OsStr::new(STATE_DIRECTORY))?
        .context("configured host service has no client state directory")?;
    state_directory.require_owner(0)?;
    Ok(Some(HostServiceInstallation {
        state_directory,
        launch,
        controller: Box::new(RunitService::open(
            directory,
            &configuration.control_executable,
        )?),
    }))
}

// Bounds for enumerating and removing administrator-owned service trees.
const MAX_LISTED_SERVICES: usize = 4096;
const RETIRE_REMOVAL_BUDGET: crate::DirectoryTraversalBudget = crate::DirectoryTraversalBudget {
    max_entries: 16 * 1024,
    max_depth: 16,
};
// runsvdir rescans its directory every five seconds; runsv then waits for the
// service and its logger to exit before it exits itself.
const SUPERVISOR_EXIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const SERVICE_STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The native directories one runit host is administered through. The host
/// layout is fixed and root-owned; unit tests substitute directories owned by
/// the test account so no test ever reads or changes the real host.
struct RunitLayout {
    services: PathBuf,
    activation: PathBuf,
    logs: PathBuf,
    owner: u32,
    /// The host layout is opened only through an administrator-owned
    /// hierarchy from `/`. A fixture layout checks only its own directories.
    owned_hierarchy: bool,
    supervisor_exit_timeout: std::time::Duration,
}

impl RunitLayout {
    fn host() -> Option<Self> {
        Some(Self {
            services: service_directory()?,
            activation: activation_directory()?,
            logs: PathBuf::from(LOG_ROOT),
            owner: 0,
            owned_hierarchy: true,
            supervisor_exit_timeout: SUPERVISOR_EXIT_TIMEOUT,
        })
    }

    /// Open Lillux's log root. On the host its parent is the distribution's
    /// `/var/log`, admitted by [`admit_log_parent`]; a fixture checks only
    /// its own directory.
    fn open_logs(&self) -> Result<Option<PinnedDirectory>> {
        if !self.owned_hierarchy {
            return self.open_base(&self.logs);
        }
        let Some(root) = open_host_log_parent()?.open_child_directory(OsStr::new(LOG_ROOT_NAME))?
        else {
            return Ok(None);
        };
        root.require_owner(self.owner)?;
        Ok(Some(root))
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

fn require_service_name(name: &str) -> Result<()> {
    if name.is_empty() || name.starts_with('.') || name.contains(['/', '\0', '\n', '\r']) {
        bail!("host service name must be one exact path component");
    }
    Ok(())
}

fn permission_denied(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

/// Read the recorded launch of one association without validating that its
/// executable still exists: an association whose node is gone is exactly what
/// enumeration and retirement must still be able to name.
fn read_recorded_launch(directory: &PinnedDirectory, owner: u32) -> Result<HostServiceLaunch> {
    directory.require_owner(owner)?;
    let records = directory
        .open_child_directory(OsStr::new(RECORDS))?
        .context("directory is not a Lillux host-service association")?;
    records.require_owner(owner)?;
    let file = records
        .open_pinned_regular(OsStr::new(LAUNCH_RECORD), false)?
        .context("host-service association has no launch record")?;
    file.require_owner(owner)?;
    let raw = file.read_stable_bounded(&file.observation()?, 64 * 1024)?;
    // The version is judged before the record is parsed, so an association
    // written by an older release is refused with its cure rather than a
    // missing-field error.
    let version = serde_json::from_slice::<serde_json::Value>(&raw)
        .ok()
        .and_then(|value| {
            value
                .get("schema_version")
                .and_then(serde_json::Value::as_u64)
        });
    if version != Some(u64::from(super::HOST_SERVICE_LAUNCH_SCHEMA_VERSION)) {
        bail!(
            "host-service launch record contract is not current (schema {}; this release \
             reads {}): retire the service and set it up again",
            version.map_or_else(|| "none".to_owned(), |v| v.to_string()),
            super::HOST_SERVICE_LAUNCH_SCHEMA_VERSION
        );
    }
    let launch: HostServiceLaunch =
        serde_json::from_slice(&raw).context("host-service launch record is invalid")?;
    Ok(launch)
}

fn activation_target(services: &PinnedDirectory, name: &str) -> PathBuf {
    services.path().join(name)
}

pub(super) fn list(prefix: &str) -> Result<Option<Vec<super::HostServiceAssociation>>> {
    let Some(layout) = RunitLayout::host() else {
        return Ok(None);
    };
    list_in(&layout, prefix)
}

fn list_in(
    layout: &RunitLayout,
    prefix: &str,
) -> Result<Option<Vec<super::HostServiceAssociation>>> {
    let services = match layout.open_base(&layout.services) {
        Ok(Some(services)) => services,
        Ok(None) => return Ok(None),
        Err(error) if permission_denied(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    let entries = match services.entries_no_follow_bounded(MAX_LISTED_SERVICES) {
        Ok(entries) => entries,
        Err(error) if permission_denied(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    let activation = match layout.open_base(&layout.activation) {
        Ok(activation) => activation,
        Err(error) if permission_denied(&error) => None,
        Err(error) => return Err(error),
    };
    let mut associations = Vec::new();
    for entry in entries {
        if entry.name == OsStr::new(HOST_LOG_ROOT_RECORD)
            || entry.entry_type != PinnedEntryType::Directory
        {
            continue;
        }
        let Some(name) = entry.name.to_str() else {
            continue;
        };
        if !name.starts_with(prefix) || require_service_name(name).is_err() {
            continue;
        }
        let launch = services
            .open_child_directory(&entry.name)
            .and_then(|directory| {
                read_recorded_launch(
                    &directory.context("host-service directory disappeared")?,
                    layout.owner,
                )
            })
            .map_err(|error| format!("{error:#}"));
        let target = activation_target(&services, name);
        let activated = match &activation {
            Some(activation) => activation
                .read_symlink_target(&entry.name, 4096)
                .ok()
                .flatten()
                .is_some_and(|actual| actual == target.as_os_str().as_encoded_bytes()),
            None => false,
        };
        let log_directory = match &launch {
            Ok(launch) => inspect_service_logs(layout, name, launch),
            Err(_) => Err(
                "the launch record is unreadable, so the log directory's owner is unknown".into(),
            ),
        };
        associations.push(super::HostServiceAssociation {
            name: name.to_owned(),
            launch,
            activated,
            log_directory,
        });
    }
    Ok(Some(associations))
}

/// Whether runsv still supervises the service or its logger. runsv holds each
/// `supervise/ok` FIFO open for reading for as long as it runs.
fn supervisor_running(directory: &PinnedDirectory) -> Result<bool> {
    let mut supervised = vec![directory.try_clone()?];
    if let Some(logger) = directory.open_child_directory(OsStr::new(LOG_SERVICE))? {
        supervised.push(logger);
    }
    for service in supervised {
        let Some(supervise) = service.open_child_directory(OsStr::new(SUPERVISE_DIRECTORY))? else {
            continue;
        };
        if supervise.fifo_has_reader(OsStr::new("ok"))? == Some(true) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn await_supervisor_exit(
    directory: &PinnedDirectory,
    name: &str,
    timeout: std::time::Duration,
) -> Result<()> {
    let deadline = crate::time::MonotonicDeadline::after(timeout);
    while supervisor_running(directory)? {
        if deadline.has_elapsed() {
            bail!(
                "runit still supervises host service `{name}` after its activation link was \
                 removed; retry the retirement once runsvdir has stopped it"
            );
        }
        crate::time::sleep(crate::time::Duration::from_millis(100));
    }
    Ok(())
}

/// Bring a supervised service down through its own recorded control
/// executable: a graceful down first, then the supervisor's definitive kill.
fn stop_supervised(directory: PinnedDirectory) -> Result<()> {
    let records = records(&directory)?;
    let configuration = records
        .open_pinned_regular(OsStr::new(MANAGER_RECORD), false)?
        .context("configured runit integration is incomplete")?;
    configuration.require_owner(0)?;
    let configuration: RunitConfiguration = serde_json::from_slice(
        &configuration.read_stable_bounded(&configuration.observation()?, 16 * 1024)?,
    )?;
    let service = RunitService::open(directory, &configuration.control_executable)?;
    if service.wait_down(SERVICE_STOP_TIMEOUT).is_ok() {
        return Ok(());
    }
    service.force_down()?;
    service.wait_down(SERVICE_STOP_TIMEOUT)
}

fn remove_service_logs(
    layout: &RunitLayout,
    name: &str,
    expected: &HostServiceLaunch,
) -> Result<bool> {
    let Some(root) = layout.open_logs()? else {
        return Ok(false);
    };
    // The per-service log directory belongs to the service account; only
    // the administrator-owned base is ownership-checked. Anything but a
    // directory under that name is refused rather than removed.
    match root.entry_no_follow(OsStr::new(name))? {
        None => return Ok(false),
        Some(entry) if entry.entry_type != PinnedEntryType::Directory => {
            return Err(log_refusal(
                root.path().join(name),
                format!("a {:?}, not a directory", entry.entry_type).to_lowercase(),
                "with the node stopped, remove it by hand",
            ));
        }
        Some(_) => {}
    }
    let Some(logs) = root.open_child_directory(OsStr::new(name))? else {
        return Ok(false);
    };
    // Only the directory setup gave the service's own account is removed;
    // another account's directory under that name is never removed by name.
    let (uid, _) = expected.account.unix_ids().map_err(anyhow::Error::msg)?;
    let (found_uid, found_gid, found_mode) = logs.owner_group_mode()?;
    if found_uid != uid {
        return Err(log_refusal(
            root.path().join(name),
            format!("owner {found_uid}:{found_gid} mode {found_mode:04o}, not uid {uid}"),
            "with the node stopped, check it is not another account's data and remove it by hand",
        ));
    }
    logs.remove_contents_recursive_bounded(RETIRE_REMOVAL_BUDGET)?;
    if root
        .remove_empty_child_if_same(OsStr::new(name), &logs)?
        .is_none()
    {
        bail!("host service log directory `{name}` was not empty after removal");
    }
    Ok(true)
}

/// A log directory Lillux will not use or adopt: absent where it must exist,
/// a symlink or non-directory, or with an owner or mode other than exactly
/// the one provisioning sets. Lillux never changes an existing directory's
/// owner or mode to make it fit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostServiceLogDirectoryRefused {
    pub path: PathBuf,
    pub found: String,
    pub remedy: String,
}

impl HostServiceLogDirectoryRefused {
    pub const CODE: &'static str = "host_service_log_directory_refused";
}

impl std::fmt::Display for HostServiceLogDirectoryRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {}: {}; {}",
            Self::CODE,
            self.path.display(),
            self.found,
            self.remedy
        )
    }
}

impl std::error::Error for HostServiceLogDirectoryRefused {}

fn log_refusal(path: PathBuf, found: String, remedy: &str) -> anyhow::Error {
    HostServiceLogDirectoryRefused {
        path,
        found,
        remedy: remedy.to_owned(),
    }
    .into()
}

/// Open the host's `/var/log` through `/var`, which must be an
/// administrator-owned hierarchy.
fn open_host_log_parent() -> Result<PinnedDirectory> {
    let parent = Path::new(LOG_PARENT);
    let var = PinnedDirectory::open_owned_hierarchy(
        parent.parent().context("log parent has no parent")?,
        0,
    )?
    .context("/var is absent")?;
    admit_log_parent(
        &var,
        parent.file_name().context("log parent has no name")?,
        0,
    )
}

/// Admit the distribution's log parent. Ubuntu and Debian ship `/var/log` as
/// root:syslog 0775, so a group-writable parent is admitted when it is owned
/// by `owner` and not world-writable: every step below it is descriptor
/// relative and does not follow links, so the group can neither redirect nor
/// replace what Lillux creates and then checks exactly. A symlinked,
/// non-directory, otherwise-owned or world-writable parent is refused.
fn admit_log_parent(above: &PinnedDirectory, name: &OsStr, owner: u32) -> Result<PinnedDirectory> {
    let path = above.path().join(name);
    let remedy = "the log parent must be a directory owned by root and not writable by others";
    match above.entry_no_follow(name)? {
        None => return Err(log_refusal(path, "absent".into(), remedy)),
        Some(entry) if entry.entry_type != PinnedEntryType::Directory => {
            return Err(log_refusal(
                path,
                format!("a {:?}, not a directory", entry.entry_type).to_lowercase(),
                remedy,
            ));
        }
        Some(_) => {}
    }
    let directory = above
        .open_child_directory(name)?
        .ok_or_else(|| log_refusal(path.clone(), "disappeared while opening".into(), remedy))?;
    let (uid, _, mode) = directory.owner_group_mode()?;
    if uid != owner {
        return Err(log_refusal(path, format!("owned by uid {uid}"), remedy));
    }
    if mode & 0o002 != 0 {
        return Err(log_refusal(
            path,
            format!("world-writable (mode {mode:04o})"),
            remedy,
        ));
    }
    Ok(directory)
}

/// Create `name` under `parent` with exactly `uid`, `gid` and `mode`, or
/// accept an existing directory only when it already has exactly those.
/// Creation is `mkdirat`, then `fchown` and `fchmod` on the new directory's
/// own descriptor; an existing directory is never changed.
fn ensure_exact_directory(
    parent: &PinnedDirectory,
    name: &OsStr,
    uid: u32,
    gid: u32,
    mode: u32,
) -> Result<PinnedDirectory> {
    let path = parent.path().join(name);
    let remedy = format!(
        "with the node stopped, remove it (it holds only host-service logs) so host setup \
         creates it again, or set it to owner {uid}:{gid} mode {mode:04o}; a different owner \
         can be a former id of an account that was deleted and created again"
    );
    let directory = match parent.entry_no_follow(name)? {
        None => {
            let created = parent.create_child(name, 0o700)?;
            created.set_owner_group(uid, gid)?;
            created.set_mode(mode)?;
            created
        }
        Some(entry) if entry.entry_type != PinnedEntryType::Directory => {
            return Err(log_refusal(
                path,
                format!("a {:?}, not a directory", entry.entry_type).to_lowercase(),
                &remedy,
            ));
        }
        Some(_) => parent.open_child_directory(name)?.ok_or_else(|| {
            log_refusal(path.clone(), "disappeared while opening".into(), &remedy)
        })?,
    };
    require_exact_directory(&directory, uid, gid, mode, &remedy)?;
    Ok(directory)
}

fn require_exact_directory(
    directory: &PinnedDirectory,
    uid: u32,
    gid: u32,
    mode: u32,
    remedy: &str,
) -> Result<()> {
    let (found_uid, found_gid, found_mode) = directory.owner_group_mode()?;
    if (found_uid, found_gid, found_mode) != (uid, gid, mode) {
        return Err(log_refusal(
            directory.path().to_path_buf(),
            format!("owner {found_uid}:{found_gid} mode {found_mode:04o}"),
            remedy,
        ));
    }
    Ok(())
}

/// Establish Lillux's log root (root, 0755) under the admitted log parent,
/// reporting whether this call created it.
fn ensure_log_root(log_parent: &PinnedDirectory) -> Result<(PinnedDirectory, bool)> {
    let created = log_parent
        .entry_no_follow(OsStr::new(LOG_ROOT_NAME))?
        .is_none();
    let root = ensure_exact_directory(log_parent, OsStr::new(LOG_ROOT_NAME), 0, 0, LOG_ROOT_MODE)?;
    Ok((root, created))
}

fn log_root_bytes(root: &PinnedDirectory, admitted: LogRootAdmission) -> Result<Vec<u8>> {
    Ok(crate::canonical_json(&serde_json::to_value(RunitLogRoot {
        schema_version: RUNIT_INTEGRATION_VERSION,
        identity: root.identity()?,
        admitted,
    })?)?
    .into_bytes())
}

fn log_root_remedy(record: &Path) -> String {
    format!(
        "with the node stopped, restore the original log root or remove this directory; if \
         every Lillux host service has been retired, remove {} as well",
        record.display()
    )
}

/// The host's recorded log-root identity, or `None` when none was recorded.
fn read_host_log_root(services: &PinnedDirectory, owner: u32) -> Result<Option<RunitLogRoot>> {
    let Some(file) = services.open_pinned_regular(OsStr::new(HOST_LOG_ROOT_RECORD), false)? else {
        return Ok(None);
    };
    file.require_owner(owner)?;
    let recorded: RunitLogRoot =
        serde_json::from_slice(&file.read_stable_bounded(&file.observation()?, 16 * 1024)?)
            .context("host log-root record is invalid")?;
    if recorded.schema_version != RUNIT_INTEGRATION_VERSION {
        bail!(
            "host log-root record has contract {}, not {RUNIT_INTEGRATION_VERSION}",
            recorded.schema_version
        );
    }
    Ok(Some(recorded))
}

/// Refuse a log root that is not the directory the host recorded. A member of
/// the distribution's log group can rename entries in `/var/log`, so it can
/// move some other administrator-owned directory with the exact owner and
/// mode into the log root's name; owner and mode checks alone would accept
/// it. The identity (device and inode) is recorded once for the host and
/// compared by every setup, teardown and doctor inspection. A root with no
/// record yet compares as nothing here; setup records it ([`admit_log_root`]).
///
/// Within one operation every step works on descriptors that are already
/// held, so a rename made while the operation runs changes nothing it acts
/// on: the log root is opened once from the held parent, checked here, and
/// every later step is relative to that descriptor.
fn require_host_log_root(
    services: &PinnedDirectory,
    root: &PinnedDirectory,
    owner: u32,
) -> Result<Option<LogRootAdmission>> {
    let Some(recorded) = read_host_log_root(services, owner)? else {
        return Ok(None);
    };
    if recorded.identity != root.identity()? {
        return Err(log_refusal(
            root.path().to_path_buf(),
            "a directory that is not the one the host recorded (its device or inode differs)"
                .into(),
            &log_root_remedy(&services.path().join(HOST_LOG_ROOT_RECORD)),
        ));
    }
    Ok(Some(recorded.admitted))
}

/// Setup's admission of the log root: compare it with the host record, or
/// record it when there is none. A root found without a record (a host set up
/// before the record existed) is admitted only after the exact owner and mode
/// check that opened it, and is recorded as found, never silently.
fn admit_log_root(
    services: &PinnedDirectory,
    root: &PinnedDirectory,
    created: bool,
    owner: u32,
) -> Result<()> {
    if require_host_log_root(services, root, owner)?.is_some() {
        return Ok(());
    }
    let admitted = if created {
        LogRootAdmission::Created
    } else {
        LogRootAdmission::Found
    };
    services.atomic_write_pinned_if_same(
        OsStr::new(HOST_LOG_ROOT_RECORD),
        None,
        &log_root_bytes(root, admitted)?,
        0o644,
        HOST_SERVICE_TEMP_PURPOSE,
    )
}

/// Whether any Lillux association is still published in `services`.
fn any_association(services: &PinnedDirectory) -> Result<bool> {
    for entry in services.entries_no_follow_bounded(MAX_LISTED_SERVICES)? {
        if entry.name == OsStr::new(HOST_LOG_ROOT_RECORD)
            || entry.entry_type != PinnedEntryType::Directory
        {
            continue;
        }
        let Some(name) = entry.name.to_str() else {
            continue;
        };
        if require_service_name(name).is_err() {
            continue;
        }
        if let Some(directory) = services.open_child_directory(&entry.name)?
            && directory
                .open_child_directory(OsStr::new(RECORDS))?
                .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The host record outlives its services' logs; it is removed with the last
/// association so a host set up again afterwards records afresh.
fn remove_host_log_root_unused(services: &PinnedDirectory, owner: u32) -> Result<()> {
    if any_association(services)? {
        return Ok(());
    }
    if let Some(file) = services.open_pinned_regular(OsStr::new(HOST_LOG_ROOT_RECORD), false)? {
        file.require_owner(owner)?;
        services.remove_pinned_regular_if_same(&file)?;
    }
    Ok(())
}

/// What doctor shows for one association's log directory: `Ok` when it
/// exists with exactly the owner and mode provisioning sets.
fn inspect_service_logs(
    layout: &RunitLayout,
    name: &str,
    launch: &HostServiceLaunch,
) -> std::result::Result<(), String> {
    let inspect = || -> Result<()> {
        let (uid, gid) = launch.account.unix_ids().map_err(anyhow::Error::msg)?;
        let remedy = "run `ryeos node host setup --confirm` again with the node stopped; it creates a missing log directory and refuses a wrong one";
        let root = layout
            .open_logs()?
            .ok_or_else(|| log_refusal(layout.logs.clone(), "absent".into(), remedy))?;
        let path = root.path().join(name);
        match root.entry_no_follow(OsStr::new(name))? {
            None => return Err(log_refusal(path, "absent".into(), remedy)),
            Some(entry) if entry.entry_type != PinnedEntryType::Directory => {
                return Err(log_refusal(
                    path,
                    format!("a {:?}, not a directory", entry.entry_type).to_lowercase(),
                    remedy,
                ));
            }
            Some(_) => {}
        }
        let directory = root
            .open_child_directory(OsStr::new(name))?
            .ok_or_else(|| log_refusal(path, "disappeared while opening".into(), remedy))?;
        require_exact_directory(&directory, uid, gid, SERVICE_LOG_MODE, remedy)?;
        let services = layout
            .open_base(&layout.services)?
            .context("runit service directory is absent")?;
        match require_host_log_root(&services, &root, layout.owner)? {
            // Found or created: setup's receipt stated which, once.
            Some(_) => Ok(()),
            None => bail!(
                "no log-root identity is recorded for this host; run `ryeos node host setup \
                 --confirm` again with the node stopped"
            ),
        }
    };
    inspect().map_err(|error| format!("{error:#}"))
}

pub(super) fn retire(name: &str, expected: &HostServiceLaunch) -> Result<bool> {
    crate::require_administrator()?;
    let layout = RunitLayout::host().context("runit is unavailable on this platform")?;
    retire_in(&layout, name, expected, &stop_supervised)
}

fn retire_in(
    layout: &RunitLayout,
    name: &str,
    expected: &HostServiceLaunch,
    stop: &dyn Fn(PinnedDirectory) -> Result<()>,
) -> Result<bool> {
    require_service_name(name)?;
    let services = layout
        .open_base(&layout.services)?
        .context("runit service directory is absent")?;
    let activation = layout
        .open_base(&layout.activation)?
        .context("runit activation directory is absent")?;
    // The log root is checked against the host record before anything is
    // stopped or removed, including the leftovers of an interrupted retirement.
    if let Some(root) = layout.open_logs()? {
        require_host_log_root(&services, &root, layout.owner)?;
    }
    let target = activation_target(&services, name);
    let target = target.as_os_str().as_encoded_bytes();
    let Some(directory) = services.open_child_directory(OsStr::new(name))? else {
        // An interrupted retirement can leave its activation link or logs.
        // Both are named exactly by this association and nothing else.
        activation.remove_symlink_if_target(OsStr::new(name), target)?;
        remove_service_logs(layout, name, expected)?;
        remove_host_log_root_unused(&services, layout.owner)?;
        return Ok(false);
    };
    let recorded = read_recorded_launch(&directory, layout.owner)
        .with_context(|| format!("refusing to retire `{name}`"))?;
    if recorded != *expected {
        bail!(
            "host service `{name}` records a different launch than the one inspected; \
             refusing to retire it"
        );
    }
    if let Some(actual) = activation.read_symlink_target(OsStr::new(name), 4096)?
        && actual != target
    {
        bail!("runit activation link `{name}` belongs to another service; refusing to retire it");
    }
    if supervisor_running(&directory)? {
        stop(directory.try_clone()?)?;
    }
    activation.remove_symlink_if_target(OsStr::new(name), target)?;
    await_supervisor_exit(&directory, name, layout.supervisor_exit_timeout)?;
    directory.remove_contents_recursive_bounded(RETIRE_REMOVAL_BUDGET)?;
    if services
        .remove_empty_child_if_same(OsStr::new(name), &directory)?
        .is_none()
    {
        bail!("host service directory `{name}` was not empty after removal");
    }
    remove_service_logs(layout, name, expected)?;
    remove_host_log_root_unused(&services, layout.owner)?;
    Ok(true)
}

/// What the host recorded about its log root, for setup's receipt.
pub(super) fn log_root_admission() -> Result<Option<LogRootAdmission>> {
    let Some(layout) = RunitLayout::host() else {
        return Ok(None);
    };
    let Some(services) = layout.open_base(&layout.services)? else {
        return Ok(None);
    };
    Ok(read_host_log_root(&services, layout.owner)?.map(|recorded| recorded.admitted))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch(environment: serde_json::Value) -> HostServiceLaunch {
        serde_json::from_value(serde_json::json!({
            "schema_version": 2,
            "executable": "/usr/bin/ryeosd",
            "arguments": ["host-service", "--app-root", "/home/example/.local/share/ryeos"],
            "environment": environment,
            "account": {
                "implementation": "unix",
                "uid": 1000,
                "gid": 1000
            },
            "controller_oom_score_adj": -500
        }))
        .unwrap()
    }

    const DOWN_PENDING: &str = "down: /etc/runit/sv/x: 0s, want up; run: log: (pid 9) 10s";
    const DOWN_IDLE: &str = "down: /etc/runit/sv/x: 9s; run: log: (pid 9) 12s";
    const RUNNING: &str = "run: /etc/runit/sv/x: (pid 7) 0s; run: log: (pid 9) 12s";

    fn confirm(deadline_ms: u64, script: &[&str]) -> Result<()> {
        let reads = std::cell::Cell::new(0usize);
        confirm_up(
            Duration::from_millis(deadline_ms),
            Duration::from_millis(1),
            || {
                let index = reads.get().min(script.len() - 1);
                reads.set(reads.get() + 1);
                Ok(script[index].to_owned())
            },
        )
    }

    #[test]
    fn an_up_is_confirmed_by_a_running_or_a_pending_service() {
        confirm(1000, &[RUNNING]).unwrap();
        confirm(1000, &[DOWN_PENDING]).unwrap();
        confirm(1000, &[DOWN_IDLE, DOWN_IDLE, DOWN_PENDING]).unwrap();
    }

    #[test]
    fn an_up_that_shows_no_sign_of_being_taken_is_the_typed_error() {
        let error = confirm(20, &[DOWN_IDLE]).unwrap_err();
        let not_taken = error.downcast_ref::<UpNotTaken>().expect("typed error");
        assert!(not_taken.last_status.starts_with("down:"));
    }

    #[test]
    fn the_status_line_is_read_for_the_service_not_its_logger() {
        assert_eq!(
            classify_status(DOWN_PENDING).unwrap(),
            ServiceState::Pending
        );
        assert_eq!(classify_status(DOWN_IDLE).unwrap(), ServiceState::Idle);
        assert_eq!(classify_status(RUNNING).unwrap(), ServiceState::Running);
        assert_eq!(
            classify_status("down: /etc/runit/sv/x: 2s; run: log: (pid 9) 12s, want up").unwrap(),
            ServiceState::Idle
        );
        assert!(
            classify_status("fail: /etc/runit/sv/x: unable to change to service directory")
                .is_err()
        );
    }

    #[test]
    fn the_up_byte_is_queued_behind_an_unread_down_whatever_the_status_says() {
        use std::io::Read as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let fixture = Fixture::new();
        fixture.associate("ryeos-up", &launch(serde_json::json!({})));
        let service = fixture.service("ryeos-up");
        let directory = PinnedDirectory::open(&service).unwrap().unwrap();
        // Stand in for runsv: the control fifo is held open for reading.
        let mut control = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(service.join(SUPERVISE_DIRECTORY).join(CONTROL))
            .unwrap();
        let write = |byte: &[u8]| {
            directory
                .write_fifo_nonblocking(OsStr::new(SUPERVISE_DIRECTORY), OsStr::new(CONTROL), byte)
                .unwrap()
        };
        assert!(write(b"d"));
        assert!(write(b"u"));
        let mut queued = Vec::new();
        let mut byte = [0u8; 1];
        while control.read(&mut byte).unwrap_or(0) == 1 {
            queued.push(byte[0]);
        }
        assert_eq!(queued, b"du");
    }

    #[test]
    fn a_symlinked_supervise_directory_is_refused_not_followed() {
        let fixture = Fixture::new();
        fixture.associate("ryeos-link", &launch(serde_json::json!({})));
        let service = fixture.service("ryeos-link");
        let real = service.join("elsewhere");
        std::fs::rename(service.join(SUPERVISE_DIRECTORY), &real).unwrap();
        std::os::unix::fs::symlink(&real, service.join(SUPERVISE_DIRECTORY)).unwrap();
        let directory = PinnedDirectory::open(&service).unwrap().unwrap();
        assert!(
            directory
                .write_fifo_nonblocking(OsStr::new(SUPERVISE_DIRECTORY), OsStr::new(CONTROL), b"u")
                .is_err()
        );
    }

    #[test]
    fn writing_to_a_control_fifo_nobody_reads_reports_no_supervisor() {
        let fixture = Fixture::new();
        fixture.associate("ryeos-noup", &launch(serde_json::json!({})));
        let directory = PinnedDirectory::open(&fixture.service("ryeos-noup"))
            .unwrap()
            .unwrap();
        assert!(
            !directory
                .write_fifo_nonblocking(OsStr::new(SUPERVISE_DIRECTORY), OsStr::new(CONTROL), b"u")
                .unwrap()
        );
    }

    #[test]
    fn run_program_quotes_exact_launch_values_without_shell_interpretation() {
        let rendered = String::from_utf8(
            run_program(&launch(serde_json::json!({
                "HOME": "/home/example/it's-safe",
                "PATH": "/usr/bin:/bin"
            })))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            rendered,
            "#!/bin/sh\nexec 2>&1\nexport HOME='/home/example/it'\"'\"'s-safe'\nexport PATH='/usr/bin:/bin'\nif ! printf '%s\\n' -500 > /proc/self/oom_score_adj; then echo 'host service: could not set oom_score_adj -500; starting unprotected' >&2; fi\nexec '/usr/bin/ryeosd' 'host-service' '--app-root' '/home/example/.local/share/ryeos'\n"
        );
    }

    #[test]
    fn run_program_sets_the_oom_score_as_root_before_the_exec_from_the_typed_value() {
        let rendered =
            String::from_utf8(run_program(&launch(serde_json::json!({}))).unwrap()).unwrap();
        let line = "if ! printf '%s\\n' -500 > /proc/self/oom_score_adj; then echo 'host service: could not set oom_score_adj -500; starting unprotected' >&2; fi\n";
        let at = rendered.find(line).expect("the oom line is rendered");
        assert!(
            at < rendered.find("\nexec '/usr/bin/ryeosd'").unwrap(),
            "before the exec"
        );
        for refused in [-1000_i16, 0, 1] {
            let mut out_of_range = launch(serde_json::json!({}));
            out_of_range.controller_oom_score_adj = refused;
            assert!(run_program(&out_of_range).is_err(), "{refused}");
        }
    }

    #[test]
    fn run_program_rejects_invalid_environment_syntax_and_control_values() {
        assert!(run_program(&launch(serde_json::json!({"BAD-NAME": "value"}))).is_err());
        assert!(run_program(&launch(serde_json::json!({"HOME": "line\nbreak"}))).is_err());
    }

    #[test]
    fn idempotent_provision_compares_the_complete_typed_launch_not_json_whitespace() {
        let expected = launch(serde_json::json!({}));
        let pretty = serde_json::to_vec_pretty(&expected).unwrap();
        assert_eq!(
            decode_matching_launch(&pretty, &expected).unwrap(),
            expected
        );

        let mut different = serde_json::to_value(&expected).unwrap();
        different["arguments"][2] = "/another/node".into();
        assert!(
            decode_matching_launch(&serde_json::to_vec(&different).unwrap(), &expected).is_err()
        );

        let mut unknown = serde_json::to_value(&expected).unwrap();
        unknown["ambient_path"] = "/usr/bin".into();
        assert!(decode_matching_launch(&serde_json::to_vec(&unknown).unwrap(), &expected).is_err());

        let mut wrong_schema = serde_json::to_value(&expected).unwrap();
        wrong_schema["schema_version"] = 0.into();
        assert!(
            decode_matching_launch(&serde_json::to_vec(&wrong_schema).unwrap(), &expected).is_err()
        );

        let mut wrong_account = serde_json::to_value(&expected).unwrap();
        wrong_account["account"]["uid"] = 1001.into();
        assert!(
            decode_matching_launch(&serde_json::to_vec(&wrong_account).unwrap(), &expected)
                .is_err()
        );

        let mut wrong_environment = serde_json::to_value(&expected).unwrap();
        wrong_environment["environment"]["PATH"] = "/ambient".into();
        assert!(
            decode_matching_launch(&serde_json::to_vec(&wrong_environment).unwrap(), &expected)
                .is_err()
        );
        assert!(decode_matching_launch(b"{", &expected).is_err());
    }

    #[test]
    fn operator_delegation_covers_runit_probe_before_control() {
        assert_eq!(OPERATOR_SUPERVISOR_FIFOS, ["ok", "control"]);
    }

    #[test]
    fn logger_delegation_is_status_probe_only() {
        assert_eq!(LOGGER_STATUS_FIFOS, ["ok"]);
        assert!(!LOGGER_STATUS_FIFOS.contains(&CONTROL));
    }

    #[test]
    fn log_program_embeds_exact_account_and_directory_without_parsing_records() {
        let rendered =
            String::from_utf8(log_program("ryeos-4b17", &launch(serde_json::json!({}))).unwrap())
                .unwrap();
        assert_eq!(
            rendered,
            "#!/bin/sh\nexec 2>&1\n\
             exec /usr/bin/chpst -u :1000:1000 /usr/bin/svlogd -tt '/var/log/lillux-host-service/ryeos-4b17'\n"
        );

        let mut other = serde_json::to_value(launch(serde_json::json!({}))).unwrap();
        other["account"]["uid"] = 1001.into();
        other["account"]["gid"] = 1002.into();
        let other: HostServiceLaunch = serde_json::from_value(other).unwrap();
        let other = String::from_utf8(log_program("ryeos-4b17", &other).unwrap()).unwrap();
        assert!(other.contains("chpst -u :1001:1002 "));
        assert_ne!(other, rendered);
    }

    #[test]
    fn log_program_quotes_the_service_name_and_rejects_non_components() {
        let rendered =
            String::from_utf8(log_program("it's", &launch(serde_json::json!({}))).unwrap())
                .unwrap();
        assert!(rendered.contains("'/var/log/lillux-host-service/it'\"'\"'s'"));
        for name in ["", ".", "..", "a/b", "nul\0name", "line\nbreak"] {
            assert!(
                log_program(name, &launch(serde_json::json!({}))).is_err(),
                "{name:?}"
            );
        }
        let mut root = serde_json::to_value(launch(serde_json::json!({}))).unwrap();
        root["account"]["uid"] = 0.into();
        let root: HostServiceLaunch = serde_json::from_value(root).unwrap();
        assert!(log_program("ryeos-4b17", &root).is_err());
    }

    /// A runit layout in temp directories owned by the test account. Nothing
    /// here reads or changes the host's real service directories.
    struct Fixture {
        _tmp: tempfile::TempDir,
        layout: RunitLayout,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().canonicalize().unwrap();
            let layout = RunitLayout {
                services: root.join("sv"),
                activation: root.join("runsvdir"),
                logs: root.join("log"),
                owner: crate::effective_uid().unwrap(),
                owned_hierarchy: false,
                supervisor_exit_timeout: std::time::Duration::from_millis(300),
            };
            for directory in [&layout.services, &layout.activation, &layout.logs] {
                std::fs::create_dir(directory).unwrap();
                set_mode(directory, 0o755);
            }
            let fixture = Self { _tmp: tmp, layout };
            fixture.record_log_root(LogRootAdmission::Created);
            fixture
        }

        /// Record the current log root as the host's, as setup does.
        fn record_log_root(&self, admitted: LogRootAdmission) {
            let log_root = PinnedDirectory::open(&self.layout.logs).unwrap().unwrap();
            let record = self.layout.services.join(HOST_LOG_ROOT_RECORD);
            let _ = std::fs::remove_file(&record);
            std::fs::write(&record, log_root_bytes(&log_root, admitted).unwrap()).unwrap();
            set_mode(&record, 0o644);
        }

        fn service(&self, name: &str) -> PathBuf {
            self.layout.services.join(name)
        }

        fn link(&self, name: &str) -> PathBuf {
            self.layout.activation.join(name)
        }

        fn logs(&self, name: &str) -> PathBuf {
            self.layout.logs.join(name)
        }

        /// Publish the shape `provision` leaves: records, run program, logger,
        /// supervise endpoints, activation link and a log directory.
        fn associate(&self, name: &str, launch: &HostServiceLaunch) {
            let service = self.service(name);
            let records = service.join(RECORDS);
            for directory in [
                service.clone(),
                records.clone(),
                records.join(STATE_DIRECTORY),
                service.join(LOG_SERVICE),
                service.join(SUPERVISE_DIRECTORY),
                service.join(LOG_SERVICE).join(SUPERVISE_DIRECTORY),
            ] {
                std::fs::create_dir(&directory).unwrap();
                set_mode(&directory, 0o755);
            }
            std::fs::write(
                records.join(LAUNCH_RECORD),
                serde_json::to_vec(launch).unwrap(),
            )
            .unwrap();
            set_mode(&records.join(LAUNCH_RECORD), 0o644);
            std::fs::write(records.join(MANAGER_RECORD), manager_bytes().unwrap()).unwrap();
            std::fs::write(service.join(RUN_PROGRAM), b"#!/bin/sh\n").unwrap();
            std::fs::write(service.join(DOWN_MARKER), b"").unwrap();
            for supervise in [
                service.join(SUPERVISE_DIRECTORY),
                service.join(LOG_SERVICE).join(SUPERVISE_DIRECTORY),
            ] {
                for fifo in OPERATOR_SUPERVISOR_FIFOS {
                    make_fifo(&supervise.join(fifo));
                }
            }
            std::os::unix::fs::symlink(&service, self.link(name)).unwrap();
            std::fs::create_dir(self.logs(name)).unwrap();
            std::fs::write(self.logs(name).join("current"), b"log line\n").unwrap();
        }
    }

    /// A launch whose account is the test account, so the log directories the
    /// fixture makes are owned by the account the launch names.
    fn launch_for(fixture: &Fixture) -> HostServiceLaunch {
        let (uid, gid) = current_ids(&fixture.layout.logs);
        let mut launch = serde_json::to_value(launch(serde_json::json!({}))).unwrap();
        launch["account"]["uid"] = uid.into();
        launch["account"]["gid"] = gid.into();
        serde_json::from_value(launch).unwrap()
    }

    fn current_ids(path: &Path) -> (u32, u32) {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::metadata(path).unwrap();
        (metadata.uid(), metadata.gid())
    }

    fn refusal(error: &anyhow::Error) -> &HostServiceLogDirectoryRefused {
        error
            .downcast_ref::<HostServiceLogDirectoryRefused>()
            .unwrap_or_else(|| panic!("not a typed log-directory refusal: {error:#}"))
    }

    #[test]
    fn the_log_root_is_the_log_parent_and_its_name() {
        assert_eq!(
            Path::new(LOG_PARENT).join(LOG_ROOT_NAME),
            Path::new(LOG_ROOT)
        );
    }

    #[test]
    fn the_log_program_runs_no_directory_tool() {
        let rendered =
            String::from_utf8(log_program("ryeos-4b17", &launch(serde_json::json!({}))).unwrap())
                .unwrap();
        assert_eq!(rendered.lines().count(), 3, "{rendered}");
        assert!(!rendered.contains("install"), "{rendered}");
    }

    /// Ubuntu and Debian ship `/var/log` as root:syslog 0775: an owned,
    /// group-writable parent is admitted; a world-writable, otherwise-owned,
    /// symlinked or non-directory one is refused, typed.
    #[test]
    fn the_log_parent_admits_an_owned_group_writable_directory_only() {
        let tmp = tempfile::tempdir().unwrap();
        let above = PinnedDirectory::open(&tmp.path().canonicalize().unwrap())
            .unwrap()
            .unwrap();
        let owner = crate::effective_uid().unwrap();
        let log = tmp.path().join("log");
        std::fs::create_dir(&log).unwrap();
        set_mode(&log, 0o775);
        admit_log_parent(&above, OsStr::new("log"), owner).unwrap();

        set_mode(&log, 0o777);
        let error = admit_log_parent(&above, OsStr::new("log"), owner).unwrap_err();
        assert!(
            refusal(&error).found.contains("world-writable"),
            "{error:#}"
        );
        set_mode(&log, 0o775);

        let error = admit_log_parent(&above, OsStr::new("log"), owner + 1).unwrap_err();
        assert!(
            refusal(&error).found.contains(&format!("uid {owner}")),
            "{error:#}"
        );

        std::os::unix::fs::symlink(&log, tmp.path().join("linked")).unwrap();
        let error = admit_log_parent(&above, OsStr::new("linked"), owner).unwrap_err();
        assert!(refusal(&error).found.contains("symlink"), "{error:#}");

        std::fs::write(tmp.path().join("file"), b"").unwrap();
        let error = admit_log_parent(&above, OsStr::new("file"), owner).unwrap_err();
        assert!(
            refusal(&error).found.contains("not a directory"),
            "{error:#}"
        );

        let error = admit_log_parent(&above, OsStr::new("absent"), owner).unwrap_err();
        assert_eq!(refusal(&error).found, "absent");
    }

    /// The group-write allowance is only for the log parent: the check every
    /// other ancestor goes through still refuses a group-writable directory.
    #[test]
    fn a_group_writable_ancestor_is_still_refused_by_the_owned_check() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let owner = crate::effective_uid().unwrap();
        let ancestor = root.join("var");
        std::fs::create_dir(&ancestor).unwrap();
        set_mode(&ancestor, 0o755);
        PinnedDirectory::open(&ancestor)
            .unwrap()
            .unwrap()
            .require_owner(owner)
            .unwrap();
        set_mode(&ancestor, 0o775);
        let error = PinnedDirectory::open(&ancestor)
            .unwrap()
            .unwrap()
            .require_owner(owner)
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("unsafe ownership or permissions"),
            "{error:#}"
        );
    }

    /// Another administrator-owned directory with the exact owner and mode,
    /// renamed into the log root's name, passes owner and mode checks but is
    /// refused: the host recorded the original's identity. Retire, including
    /// the finish of an interrupted one, removes nothing then.
    #[test]
    fn a_renamed_in_log_root_is_refused_by_identity_and_nothing_is_removed() {
        let fixture = Fixture::new();
        let expected = launch_for(&fixture);
        fixture.associate("ryeos-swapped", &expected);
        fixture.associate("ryeos-half", &expected);
        std::fs::remove_dir_all(fixture.service("ryeos-half")).unwrap();
        let layout = &fixture.layout;
        let services = PinnedDirectory::open(&layout.services).unwrap().unwrap();
        let original = PinnedDirectory::open(&layout.logs).unwrap().unwrap();
        assert!(
            require_host_log_root(&services, &original, layout.owner)
                .unwrap()
                .is_some()
        );

        let parent = layout.logs.parent().unwrap().to_path_buf();
        std::fs::rename(&layout.logs, parent.join("log-original")).unwrap();
        std::fs::create_dir(parent.join("other")).unwrap();
        set_mode(&parent.join("other"), 0o755);
        std::fs::create_dir(parent.join("other").join("ryeos-half")).unwrap();
        std::fs::rename(parent.join("other"), &layout.logs).unwrap();

        let swapped = PinnedDirectory::open(&layout.logs).unwrap().unwrap();
        let error = require_host_log_root(&services, &swapped, layout.owner).unwrap_err();
        assert_eq!(refusal(&error).path, layout.logs, "{error:#}");
        assert!(
            refusal(&error)
                .found
                .contains("not the one the host recorded"),
            "{error:#}"
        );
        assert!(refusal(&error).remedy.contains("remove this directory"));

        let error = retire_in(layout, "ryeos-swapped", &expected, &never_stop).unwrap_err();
        assert!(refusal(&error).found.contains("not the one"), "{error:#}");
        assert!(fixture.service("ryeos-swapped").exists());
        let error = retire_in(layout, "ryeos-half", &expected, &never_stop).unwrap_err();
        assert!(refusal(&error).found.contains("not the one"), "{error:#}");
        assert!(
            layout.logs.join("ryeos-half").exists(),
            "an interrupted retirement removes nothing from a mismatched log root"
        );
    }

    /// The first setup records the root it created or, with no record,
    /// the one it found (shown as found); a later setup of any service refuses
    /// a root swapped between the two. The record goes with the last service.
    #[test]
    fn the_host_records_the_log_root_once_and_every_later_setup_compares_it() {
        let fixture = Fixture::new();
        let layout = &fixture.layout;
        let services = PinnedDirectory::open(&layout.services).unwrap().unwrap();
        let record = layout.services.join(HOST_LOG_ROOT_RECORD);
        std::fs::remove_file(&record).unwrap();

        let root = PinnedDirectory::open(&layout.logs).unwrap().unwrap();
        admit_log_root(&services, &root, false, layout.owner).unwrap();
        assert_eq!(
            read_host_log_root(&services, layout.owner)
                .unwrap()
                .unwrap()
                .admitted,
            LogRootAdmission::Found
        );
        admit_log_root(&services, &root, false, layout.owner).unwrap();

        let parent = layout.logs.parent().unwrap().to_path_buf();
        std::fs::rename(&layout.logs, parent.join("log-original")).unwrap();
        std::fs::create_dir(&layout.logs).unwrap();
        set_mode(&layout.logs, 0o755);
        let swapped = PinnedDirectory::open(&layout.logs).unwrap().unwrap();
        let error = admit_log_root(&services, &swapped, true, layout.owner).unwrap_err();
        assert!(refusal(&error).found.contains("not the one"), "{error:#}");

        remove_host_log_root_unused(&services, layout.owner).unwrap();
        assert!(!record.exists(), "no association is left");
        let expected = launch(serde_json::json!({}));
        fixture.associate("ryeos-kept", &expected);
        fixture.record_log_root(LogRootAdmission::Created);
        remove_host_log_root_unused(&services, layout.owner).unwrap();
        assert!(record.exists(), "an association remains");
    }

    /// The host record sits among the service directories but is never a
    /// service: listing skips it by its exact name and finds only the real
    /// association.
    #[test]
    fn the_host_log_root_record_is_never_listed_as_a_service() {
        let fixture = Fixture::new();
        assert!(fixture.layout.services.join(HOST_LOG_ROOT_RECORD).exists());
        assert!(list_in(&fixture.layout, "").unwrap().unwrap().is_empty());
        let expected = launch_for(&fixture);
        fixture.associate("ryeos-listed", &expected);
        let listed = list_in(&fixture.layout, "").unwrap().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "ryeos-listed");
    }

    /// A directory under the service's name that the service's own account
    /// does not own is refused, and nothing in it is removed.
    #[test]
    fn retire_refuses_a_service_log_directory_owned_by_another_account() {
        let fixture = Fixture::new();
        let mut expected = serde_json::to_value(launch_for(&fixture)).unwrap();
        fixture.associate("ryeos-owned", &launch_for(&fixture));
        let uid = expected["account"]["uid"].as_u64().unwrap();
        expected["account"]["uid"] = (uid + 1).into();
        let expected: HostServiceLaunch = serde_json::from_value(expected).unwrap();
        // The record names the real account, so retire first refuses the
        // different launch; the owner refusal is checked on the log child
        // directly.
        let root = PinnedDirectory::open(&fixture.layout.logs)
            .unwrap()
            .unwrap();
        let error = remove_service_logs(&fixture.layout, "ryeos-owned", &expected).unwrap_err();
        assert!(refusal(&error).found.contains("not uid"), "{error:#}");
        assert!(root.path().join("ryeos-owned").join("current").exists());
    }

    /// Under an admitted group-writable parent, a look-alike log root planted
    /// by another account is refused: admission of the parent never extends to
    /// what is below it.
    #[test]
    fn a_look_alike_log_root_under_a_group_writable_parent_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let above = PinnedDirectory::open(&root).unwrap().unwrap();
        let owner = crate::effective_uid().unwrap();
        let parent = root.join("log");
        std::fs::create_dir(&parent).unwrap();
        set_mode(&parent, 0o775);
        let admitted = admit_log_parent(&above, OsStr::new("log"), owner).unwrap();

        std::fs::create_dir(parent.join(LOG_ROOT_NAME)).unwrap();
        let planted = admitted
            .open_child_directory(OsStr::new(LOG_ROOT_NAME))
            .unwrap()
            .unwrap();
        planted.require_owner(owner).unwrap();
        // The same directory seen as owned by someone else is not accepted.
        assert!(planted.require_owner(owner + 1).is_err());
        set_mode(&parent.join(LOG_ROOT_NAME), 0o775);
        assert!(planted.require_owner(owner).is_err());
    }

    /// A log directory is created with exactly the owner and mode asked for,
    /// accepted again when it has exactly them, and otherwise refused, typed,
    /// naming what was found. An existing directory is never changed.
    #[test]
    fn a_log_directory_is_created_exact_and_an_existing_one_is_never_adopted() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let parent = PinnedDirectory::open(&root).unwrap().unwrap();
        let (uid, gid) = current_ids(&root);

        let created = ensure_exact_directory(&parent, OsStr::new("svc"), uid, gid, 0o750).unwrap();
        assert_eq!(created.owner_group_mode().unwrap(), (uid, gid, 0o750));
        ensure_exact_directory(&parent, OsStr::new("svc"), uid, gid, 0o750).unwrap();

        set_mode(&root.join("svc"), 0o755);
        let error =
            ensure_exact_directory(&parent, OsStr::new("svc"), uid, gid, 0o750).unwrap_err();
        let refused = refusal(&error);
        assert_eq!(refused.path, root.join("svc"));
        assert!(refused.found.contains("mode 0755"), "{error:#}");
        assert!(refused.remedy.contains("former id"), "{error:#}");
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(root.join("svc"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755,
            "an existing directory is never changed"
        );

        let error =
            ensure_exact_directory(&parent, OsStr::new("svc"), uid + 1, gid, 0o755).unwrap_err();
        assert!(
            refusal(&error)
                .found
                .contains(&format!("owner {uid}:{gid}")),
            "{error:#}"
        );

        std::fs::create_dir(root.join("target")).unwrap();
        std::os::unix::fs::symlink(root.join("target"), root.join("linked")).unwrap();
        let error =
            ensure_exact_directory(&parent, OsStr::new("linked"), uid, gid, 0o750).unwrap_err();
        assert!(refusal(&error).found.contains("symlink"), "{error:#}");
    }

    /// Doctor's view: a service's log directory is reported when absent or
    /// not exactly as provisioning creates it, and is clean when exact.
    #[test]
    fn listing_reports_a_missing_or_wrong_log_directory() {
        let fixture = Fixture::new();
        let (uid, gid) = current_ids(&fixture.layout.logs);
        let mut launch = serde_json::to_value(launch(serde_json::json!({}))).unwrap();
        launch["account"]["uid"] = uid.into();
        launch["account"]["gid"] = gid.into();
        let launch: HostServiceLaunch = serde_json::from_value(launch).unwrap();
        fixture.associate("ryeos-logs", &launch);
        let listed = |fixture: &Fixture| {
            list_in(&fixture.layout, "ryeos-")
                .unwrap()
                .unwrap()
                .into_iter()
                .find(|association| association.name == "ryeos-logs")
                .unwrap()
                .log_directory
        };
        set_mode(&fixture.logs("ryeos-logs"), 0o750);
        assert_eq!(listed(&fixture), Ok(()));

        set_mode(&fixture.logs("ryeos-logs"), 0o700);
        let problem = listed(&fixture).unwrap_err();
        assert!(
            problem.contains(HostServiceLogDirectoryRefused::CODE),
            "{problem}"
        );
        assert!(problem.contains("mode 0700"), "{problem}");

        std::fs::remove_dir_all(fixture.logs("ryeos-logs")).unwrap();
        let problem = listed(&fixture).unwrap_err();
        assert!(problem.contains("absent"), "{problem}");
    }

    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn make_fifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt as _;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }

    /// Stand in for runsv: hold the service's `supervise/ok` open for reading.
    fn hold_supervisor(fixture: &Fixture, name: &str) -> std::fs::File {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(fixture.service(name).join(SUPERVISE_DIRECTORY).join("ok"))
            .unwrap()
    }

    fn never_stop(_: PinnedDirectory) -> Result<()> {
        panic!("an unsupervised association must not be stopped")
    }

    fn other_launch() -> HostServiceLaunch {
        let mut other = serde_json::to_value(launch(serde_json::json!({}))).unwrap();
        other["arguments"][2] = "/another/node".into();
        serde_json::from_value(other).unwrap()
    }

    #[test]
    fn retire_removes_link_service_and_logs() {
        let fixture = Fixture::new();
        let expected = launch_for(&fixture);
        fixture.associate("ryeos-dead", &expected);

        assert!(retire_in(&fixture.layout, "ryeos-dead", &expected, &never_stop).unwrap());
        assert!(!fixture.service("ryeos-dead").exists());
        assert!(fixture.link("ryeos-dead").symlink_metadata().is_err());
        assert!(!fixture.logs("ryeos-dead").exists());

        // A repeated retirement finds nothing and changes nothing.
        assert!(!retire_in(&fixture.layout, "ryeos-dead", &expected, &never_stop).unwrap());
    }

    #[test]
    fn retire_finishes_an_interrupted_retirement() {
        let fixture = Fixture::new();
        let expected = launch_for(&fixture);
        fixture.associate("ryeos-half", &expected);
        std::fs::remove_dir_all(fixture.service("ryeos-half")).unwrap();

        assert!(!retire_in(&fixture.layout, "ryeos-half", &expected, &never_stop).unwrap());
        assert!(fixture.link("ryeos-half").symlink_metadata().is_err());
        assert!(!fixture.logs("ryeos-half").exists());
    }

    #[test]
    fn retire_refuses_foreign_service() {
        let fixture = Fixture::new();
        let expected = launch_for(&fixture);

        // Recorded launch differs from the inspected one.
        fixture.associate("ryeos-other", &other_launch());
        let error = retire_in(&fixture.layout, "ryeos-other", &expected, &never_stop).unwrap_err();
        assert!(
            format!("{error:#}").contains("different launch"),
            "{error:#}"
        );

        // A service directory that is not a Lillux association.
        std::fs::create_dir(fixture.service("ryeos-foreign")).unwrap();
        set_mode(&fixture.service("ryeos-foreign"), 0o755);
        std::fs::write(fixture.service("ryeos-foreign").join(RUN_PROGRAM), b"").unwrap();
        let error =
            retire_in(&fixture.layout, "ryeos-foreign", &expected, &never_stop).unwrap_err();
        assert!(
            format!("{error:#}").contains("not a Lillux host-service association"),
            "{error:#}"
        );

        // An activation link that names another service directory.
        fixture.associate("ryeos-swapped", &expected);
        std::fs::remove_file(fixture.link("ryeos-swapped")).unwrap();
        std::os::unix::fs::symlink(
            fixture.service("ryeos-other"),
            fixture.link("ryeos-swapped"),
        )
        .unwrap();
        let error =
            retire_in(&fixture.layout, "ryeos-swapped", &expected, &never_stop).unwrap_err();
        assert!(
            format!("{error:#}").contains("another service"),
            "{error:#}"
        );

        for name in ["ryeos-other", "ryeos-foreign", "ryeos-swapped"] {
            assert!(fixture.service(name).is_dir(), "{name}");
        }
        assert!(fixture.link("ryeos-other").symlink_metadata().is_ok());
        assert!(fixture.link("ryeos-swapped").symlink_metadata().is_ok());
        assert!(fixture.logs("ryeos-other").is_dir());

        for name in [
            "",
            ".",
            "..",
            ".lillux-host-service-stage1",
            "a/b",
            "line\nbreak",
        ] {
            assert!(
                retire_in(&fixture.layout, name, &expected, &never_stop).is_err(),
                "{name:?}"
            );
        }
    }

    #[test]
    fn retire_stops_a_live_supervisor_and_waits_for_it_to_exit() {
        let fixture = Fixture::new();
        let expected = launch_for(&fixture);
        fixture.associate("ryeos-live", &expected);
        let supervisor = hold_supervisor(&fixture, "ryeos-live");
        let stopped = std::cell::Cell::new(0);
        let stop = |_: PinnedDirectory| -> Result<()> {
            stopped.set(stopped.get() + 1);
            Ok(())
        };

        let error = retire_in(&fixture.layout, "ryeos-live", &expected, &stop).unwrap_err();
        assert!(
            format!("{error:#}").contains("still supervises"),
            "{error:#}"
        );
        assert_eq!(stopped.get(), 1);
        // Deactivated, but nothing removed while the supervisor holds it.
        assert!(fixture.link("ryeos-live").symlink_metadata().is_err());
        assert!(fixture.service("ryeos-live").is_dir());
        assert!(fixture.logs("ryeos-live").is_dir());

        drop(supervisor);
        assert!(retire_in(&fixture.layout, "ryeos-live", &expected, &never_stop).unwrap());
        assert!(!fixture.service("ryeos-live").exists());
        assert!(!fixture.logs("ryeos-live").exists());
    }

    #[test]
    fn list_reads_recorded_app_root() {
        let fixture = Fixture::new();
        let expected = launch_for(&fixture);
        fixture.associate("ryeos-a", &expected);
        fixture.associate("other-b", &other_launch());
        fixture.associate("ryeos-c", &other_launch());
        std::fs::remove_file(fixture.link("ryeos-c")).unwrap();
        std::fs::create_dir(fixture.service("ryeos-d")).unwrap();
        set_mode(&fixture.service("ryeos-d"), 0o755);
        std::fs::create_dir(fixture.service(".lillux-host-service-stage1")).unwrap();

        let listed = list_in(&fixture.layout, "ryeos-").unwrap().unwrap();
        let names: Vec<_> = listed.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, ["ryeos-a", "ryeos-c", "ryeos-d"]);
        assert_eq!(listed[0].launch.as_ref().unwrap(), &expected);
        assert_eq!(
            listed[0].launch.as_ref().unwrap().arguments,
            [
                "host-service",
                "--app-root",
                "/home/example/.local/share/ryeos"
            ]
        );
        assert!(listed[0].activated);
        assert_eq!(listed[1].launch.as_ref().unwrap(), &other_launch());
        assert!(!listed[1].activated);
        assert!(listed[2].launch.is_err());
        assert!(!listed[2].activated);
    }

    #[test]
    fn list_without_a_service_directory_is_unavailable() {
        let fixture = Fixture::new();
        std::fs::remove_file(fixture.layout.services.join(HOST_LOG_ROOT_RECORD)).unwrap();
        std::fs::remove_dir(&fixture.layout.services).unwrap();
        assert!(list_in(&fixture.layout, "ryeos-").unwrap().is_none());
    }

    #[test]
    fn fifo_probe_distinguishes_a_held_reader() {
        let fixture = Fixture::new();
        fixture.associate("ryeos-probe", &launch(serde_json::json!({})));
        let directory = PinnedDirectory::open(&fixture.service("ryeos-probe"))
            .unwrap()
            .unwrap();
        assert!(!supervisor_running(&directory).unwrap());
        let supervisor = hold_supervisor(&fixture, "ryeos-probe");
        assert!(supervisor_running(&directory).unwrap());
        drop(supervisor);
        assert!(!supervisor_running(&directory).unwrap());
    }

    #[test]
    fn integration_contract_records_the_adapter_logger_generation() {
        let manager: serde_json::Value = serde_json::from_slice(&manager_bytes().unwrap()).unwrap();
        assert_eq!(manager["schema_version"], RUNIT_INTEGRATION_VERSION);
        assert_eq!(RUNIT_INTEGRATION_VERSION, 3);
    }
}
