use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::status::{LifecycleStatus, is_ready};
use crate::{LifecycleProgressObserver, LocalLifecycleEnv};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartReport {
    pub status: LifecycleStatus,
    pub already_running: bool,
}

/// Optional bootstrap endpoint selection attached to one start operation.
/// A differing value is durably published while the node is stopped before
/// either direct or supervised launch; it is never a transient child argument.
#[derive(Debug, Clone, Default)]
pub struct StartEndpointConfiguration {
    pub bind: Option<SocketAddr>,
    pub uds_path: Option<PathBuf>,
}

pub async fn start(env: &LocalLifecycleEnv, timeout: Duration) -> Result<StartReport> {
    start_with_endpoint_configuration(env, timeout, StartEndpointConfiguration::default(), None)
        .await
}

pub async fn start_with_progress(
    env: &LocalLifecycleEnv,
    timeout: Duration,
    observer: Option<&mut dyn LifecycleProgressObserver>,
) -> Result<StartReport> {
    start_with_endpoint_configuration(
        env,
        timeout,
        StartEndpointConfiguration::default(),
        observer,
    )
    .await
}

pub async fn start_with_endpoint_configuration(
    env: &LocalLifecycleEnv,
    timeout: Duration,
    endpoints: StartEndpointConfiguration,
    mut observer: Option<&mut dyn LifecycleProgressObserver>,
) -> Result<StartReport> {
    let app_root = env.config().app_root.clone();
    crate::init_check::require_initialized(&app_root)?;
    let deadline = Instant::now() + timeout;
    let mut start_lock = Some(loop {
        match env.try_acquire_start_lock()? {
            Some(lock) => break lock,
            None => {
                // Never return success merely because another operation's
                // daemon is live: supervised Up intent still needs this gate.
                let status = crate::status::status(env).await?;
                observe(&mut observer, &status);
                if Instant::now() >= deadline {
                    bail!("timed out waiting for the active node lifecycle operation");
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    });

    // Configuration may have changed while this caller waited for the
    // lifecycle lock. Reload it only after winning that lock; this snapshot is
    // the sole basis for endpoint comparison, status and launch.
    let locked_env =
        LocalLifecycleEnv::from_config(crate::NodeConfig::load_local(Some(app_root.clone()))?);
    // The caller's exact root selected both initialization and the lifecycle
    // lease. A bootstrap document must never redirect this operation to a
    // different root after that lease was acquired.
    if locked_env.config().app_root != app_root {
        bail!(
            "node bootstrap configuration redirected lifecycle start from {} to {}",
            app_root.display(),
            locked_env.config().app_root.display()
        );
    }
    start_lock
        .as_ref()
        .expect("lifecycle lock is retained until ownership is visible")
        .ensure_protects_app_root(&locked_env.config().app_root)?;
    let env = &locked_env;
    let original_config = env.config();
    // The daemon refuses an inhibited start itself, but only after the
    // supervisor launched it; a supervisor would then relaunch it in a tight
    // loop until this operation's deadline. Refuse before any Up intent.
    // Because this check precedes the daemon, signed offline operations that
    // clear an inhibition are applied by the caller before this function
    // runs (`ryeos start` does so in process); a start that spawns `ryeosd`
    // directly applies them at the top of the daemon's own startup.
    require_start_not_inhibited(&original_config.app_root)?;

    // Resolve launch ownership only after acquiring the same lifecycle lock
    // retained by host association publication. Otherwise a start that first
    // observed no association could wait behind setup and then incorrectly
    // launch directly after setup completed. Discovery/control errors remain
    // terminal and never become permission to fall back to direct spawning.
    let service = crate::supervision::InstalledService::discover(original_config)?;
    if let Some(service) = &service {
        service.check_start_allowed()?;
    }

    let mut initial = crate::status::status(env).await?;
    observe(&mut observer, &initial);
    // A start on a spent capacity epoch would launch only to have the
    // daemon's first debit refuse it. Refuse here instead, before any Up
    // intent or endpoint change, recording no restart inhibition: re-issuing
    // capacity stays an explicit operator act. A running node needs no new
    // incarnation, so it is never refused here.
    if matches!(
        initial,
        LifecycleStatus::Stopped { .. }
            | LifecycleStatus::Failed { .. }
            | LifecycleStatus::Stale { .. }
    ) {
        require_native_capacity_remaining(&original_config.app_root)?;
    }
    let changes_endpoint = endpoints
        .bind
        .is_some_and(|bind| bind != original_config.bind)
        || endpoints
            .uds_path
            .as_ref()
            .is_some_and(|path| path != &original_config.uds_path);
    let configured_env = if changes_endpoint {
        if !matches!(
            initial,
            LifecycleStatus::Stopped { .. } | LifecycleStatus::Failed { .. }
        ) {
            bail!("stop the node before changing its configured endpoints");
        }
        if let Some(service) = &service {
            // Failed supervised starts may still have Up intent or a process
            // in its bounded diagnostics grace. Establish Down before waiting
            // for the exact state authority used to publish the replacement.
            service.request_down()?;
        }
        let config = crate::supervision::configure_host_endpoints_while_locked(
            &app_root,
            endpoints.bind,
            endpoints.uds_path,
            start_lock
                .as_ref()
                .expect("endpoint configuration precedes lifecycle-lock release"),
        )?;
        let configured = LocalLifecycleEnv::from_config(config);
        initial = crate::status::status(&configured).await?;
        observe(&mut observer, &initial);
        Some(configured)
    } else {
        None
    };
    let env = configured_env.as_ref().unwrap_or(env);
    let config = env.config();
    // Retained failure is diagnostic history, not authority to prevent an
    // explicit retry. Only a different failure observed after Up belongs to
    // this start operation.
    let initial_failure = startup_failure_key(&initial);
    let initial_host_failure = match &service {
        Some(service) => read_host_launch_failure_or_inhibit(service)?,
        None => None,
    };
    if matches!(
        initial,
        LifecycleStatus::NotInitialized { .. } | LifecycleStatus::Unresponsive { .. }
    ) {
        bail!("node is uninitialized or its live control socket is unusable; refusing launch");
    }
    // Establish intent under the lifecycle gate even for an already-running
    // daemon. A readiness observation must not bypass a concurrent stop's Down.
    if let Some(service) = &service {
        service.request_up()?;
    }
    let already_running = matches!(
        initial,
        LifecycleStatus::Running { .. } | LifecycleStatus::Starting { .. }
    );
    if is_ready(&initial) {
        return Ok(StartReport {
            status: initial,
            already_running: true,
        });
    }
    release_launch_lock_after_ownership(&mut start_lock, &initial);

    // The same readiness loop serves native supervisors. Do not invent a
    // per-manager ready protocol or interpret successful `up` as node readiness.
    let mut direct = if service.is_some() || already_running {
        None
    } else {
        let ryeosd = resolve_ryeosd();
        let (stderr_log_path, stderr_log_start, stderr_log) = open_startup_stderr_log(env)?;
        let child = Command::new(&ryeosd)
            .arg("--app-root")
            .arg(&config.app_root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_log))
            .spawn()
            .with_context(|| format!("spawn {}", ryeosd.display()))?;
        Some((child, stderr_log_path, stderr_log_start))
    };

    // Projection recovery can take minutes, but the lifecycle socket remains
    // live throughout. Publish each structured phase/counter snapshot to the
    // caller-owned observer.
    loop {
        let status = crate::status::status(env).await?;
        release_launch_lock_after_ownership(&mut start_lock, &status);
        observe(&mut observer, &status);
        if is_ready(&status) {
            return Ok(StartReport {
                status,
                already_running,
            });
        }
        if let Some(message) = startup_failure_message(&status)
            && startup_failure_key(&status) != initial_failure
        {
            if let Some(service) = &service {
                service
                    .request_down()
                    .context("inhibit supervisor after terminal startup failure")?;
            }
            if let Some((_, stderr_log_path, _)) = &direct {
                bail!(
                    "{message}\nstartup stderr log: {}",
                    stderr_log_path.display()
                );
            }
            bail!("{message}");
        }
        if let Some(service) = &service
            && let Some(failure) = read_host_launch_failure_or_inhibit(service)?
            && Some(&failure) != initial_host_failure.as_ref()
        {
            service
                .request_down()
                .context("inhibit supervisor after host-service launch failure")?;
            bail!(
                "host-service launch failed (pid {}) before node lifecycle control: {}",
                failure.pid,
                failure.error
            );
        }

        if let Some((child, stderr_log_path, stderr_log_start)) = &mut direct
            && let Some(exit) = child.try_wait().context("poll spawned ryeosd")?
        {
            // One last re-probe: a concurrent starter may have won and
            // our child may have exited because the lock was held by a
            // sibling that became Running.
            let status = crate::status::status(env).await?;
            if is_ready(&status) {
                return Ok(StartReport {
                    status,
                    already_running: false,
                });
            }
            // Child is gone and no live daemon is visible. Surface the
            // failure immediately rather than wedging concurrent
            // starters behind the start lock until the deadline.
            let stderr = read_startup_stderr_since(stderr_log_path, *stderr_log_start);
            if stderr.trim().is_empty() {
                bail!(
                    "ryeosd exited before lifecycle readiness: {exit}\nstartup stderr log: {}",
                    stderr_log_path.display()
                );
            }
            bail!(
                "ryeosd exited before lifecycle readiness: {exit}\nstartup stderr log: {}\nstderr tail:\n{stderr}",
                stderr_log_path.display()
            );
        }

        if Instant::now() >= deadline {
            let status = crate::status::status(env).await?;
            if is_ready(&status) {
                return Ok(StartReport {
                    status,
                    already_running: false,
                });
            }
            bail!("timed out waiting for ryeos daemon lifecycle readiness");
        }

        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn read_host_launch_failure_or_inhibit(
    service: &crate::supervision::InstalledService,
) -> Result<Option<crate::supervision::HostLaunchFailure>> {
    match service.launch_failure() {
        Ok(failure) => Ok(failure),
        Err(error) => {
            if let Err(inhibit) = service.request_down() {
                bail!(
                    "host launch testimony is invalid: {error:#}; supervisor inhibition also failed: {inhibit:#}"
                );
            }
            Err(error).context("host launch testimony is invalid; supervisor was inhibited")
        }
    }
}

/// Keep concurrent starters excluded only until process ownership is visible.
/// Once Starting is authoritative, another starter joins it; retaining the lock
/// through slow recovery would prevent stop --force from cancelling that boot.
fn release_launch_lock_after_ownership(
    lock: &mut Option<LifecycleStartLock>,
    status: &LifecycleStatus,
) {
    if matches!(
        status,
        LifecycleStatus::Starting { .. }
            | LifecycleStatus::Running { .. }
            | LifecycleStatus::Unresponsive { .. }
    ) {
        drop(lock.take());
    }
}

fn observe(observer: &mut Option<&mut dyn LifecycleProgressObserver>, status: &LifecycleStatus) {
    if let Some(observer) = observer.as_deref_mut() {
        observer.observe(status);
    }
}

fn startup_failure_message(status: &LifecycleStatus) -> Option<String> {
    let LifecycleStatus::Failed { metadata, startup } = status else {
        return None;
    };
    Some(format!(
        "ryeosd startup failed{} during {}: {}",
        metadata
            .pid
            .map(|pid| format!(" (pid {pid})"))
            .unwrap_or_default(),
        startup.phase.as_str(),
        startup
            .error
            .as_deref()
            .unwrap_or("unknown startup failure"),
    ))
}

fn startup_failure_key(status: &LifecycleStatus) -> Option<(Option<u32>, String, String)> {
    let LifecycleStatus::Failed { metadata, startup } = status else {
        return None;
    };
    Some((
        metadata.pid,
        startup.started_at.clone(),
        startup.updated_at.clone(),
    ))
}

fn startup_stderr_log_path(env: &LocalLifecycleEnv) -> PathBuf {
    env.config()
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("state")
        .join("ryeosd-start.stderr.log")
}

fn open_startup_stderr_log(env: &LocalLifecycleEnv) -> Result<(PathBuf, u64, File)> {
    let path = startup_stderr_log_path(env);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let start_len = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("open startup stderr log {}", path.display()))?;
    Ok((path, start_len, file))
}

fn read_startup_stderr_since(path: &Path, offset: u64) -> String {
    const MAX_TAIL_BYTES: usize = 8192;

    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) => return format!("<failed to open startup stderr log: {err}>"),
    };
    if let Err(err) = file.seek(SeekFrom::Start(offset)) {
        return format!("<failed to seek startup stderr log: {err}>");
    }
    let mut bytes = Vec::new();
    if let Err(err) = file.read_to_end(&mut bytes) {
        return format!("<failed to read startup stderr log: {err}>");
    }
    if bytes.len() > MAX_TAIL_BYTES {
        bytes = bytes[bytes.len() - MAX_TAIL_BYTES..].to_vec();
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// RAII guard for the lifecycle operation lock. Lillux owns the pinned native
/// descriptor and platform locking mechanics; ryeos observes only acquisition
/// or ordinary contention. Abrupt process exit releases the lease, so a crash
/// cannot wedge a subsequent lifecycle operation through a sentinel file.
pub struct LifecycleStartLock {
    state_directory: lillux::PinnedDirectory,
    _guard: lillux::PinnedDirectoryLock,
}

impl std::fmt::Debug for LifecycleStartLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleStartLock").finish_non_exhaustive()
    }
}

impl LifecycleStartLock {
    pub fn try_acquire(app_root: &Path) -> Result<Option<Self>> {
        let daemon_state = lillux::PinnedDirectory::open(app_root)?
            .context("open lifecycle app root")?
            .open_or_create_child(OsStr::new(ryeos_engine::AI_DIR), 0o700)?
            .open_or_create_child(OsStr::new("state"), 0o700)?
            .open_or_create_child(OsStr::new(ryeos_engine::roots::DAEMON_STATE_DIR), 0o700)?;
        let root = daemon_state
            .open_or_create_child(OsStr::new(ryeos_engine::roots::DAEMON_LIFECYCLE_DIR), 0o700)?;
        let Some(guard) = root.try_lock_exclusive()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            state_directory: root,
            _guard: guard,
        }))
    }

    /// Acquire the lifecycle lock only where its directory already exists,
    /// creating nothing in the app root. `Ok(None)` means the node never had a
    /// lifecycle directory; contention is a refusal, never a wait.
    pub(crate) fn try_acquire_existing(app_root: &Path) -> Result<Option<Self>> {
        let path = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).daemon_lifecycle();
        let Some(root) = lillux::PinnedDirectory::open(&path)? else {
            return Ok(None);
        };
        let Some(guard) = root.try_lock_exclusive()? else {
            bail!(
                "another node lifecycle operation is active for {}",
                app_root.display()
            );
        };
        Ok(Some(Self {
            state_directory: root,
            _guard: guard,
        }))
    }

    pub(crate) fn ensure_protects_app_root(&self, app_root: &Path) -> Result<()> {
        self.state_directory.ensure_path_binding()?;
        let expected =
            ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).daemon_lifecycle();
        if self.state_directory.path() != expected {
            bail!("lifecycle lock belongs to another app root");
        }
        Ok(())
    }

    /// During administrator host association, transfer the already-pinned
    /// lifecycle-operation directory to the selected ordinary controller.
    /// The host association itself remains administrator-owned; this is only
    /// the per-node lock ordinary `start` and `stop` must later acquire.
    pub(crate) fn grant_controller(&self, account: &lillux::ControllerAccount) -> Result<()> {
        account.grant_private_directory(&self.state_directory)
    }
}

/// The daemon's own restart-inhibition refusal, extended with the record's
/// location so the operator can find what is holding the node down.
fn require_start_not_inhibited(app_root: &Path) -> Result<()> {
    let state_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).state();
    crate::lifecycle_marker::require_restart_allowed(&state_dir).map_err(|refusal| {
        anyhow::anyhow!(
            "{refusal:#}\nrestart inhibition record: {}",
            crate::lifecycle_marker::restart_inhibition_record(&state_dir).display()
        )
    })
}

/// `ryeos start` found the native-capacity account with no incarnation left
/// in its epoch: the daemon's first debit would refuse after launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeCapacityExhausted {
    pub epoch: u64,
    /// Whether the signed policy lets the operator re-issue capacity.
    pub operator_reissue: bool,
}

impl NativeCapacityExhausted {
    pub const CODE: &'static str = "native_capacity_exhausted";

    /// The cure, as `ryeos node doctor` names it for the same account.
    pub fn fix(&self) -> &'static str {
        if self.operator_reissue {
            "ryeos node capacity reissue --reason \"...\", then ryeos start"
        } else {
            "re-provision the node under a policy that pre-authorises renewal"
        }
    }

    /// The refusal for `summary`, when it funds no further incarnation.
    pub fn of(summary: &crate::native_capacity::CapacityAccountSummary) -> Option<Self> {
        (summary.incarnations_remaining == 0).then_some(Self {
            epoch: summary.epoch,
            operator_reissue: summary.renewal.operator_reissue,
        })
    }
}

impl std::fmt::Display for NativeCapacityExhausted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: start refused before launch: the native capacity account has no incarnation \
             left in epoch {}; no restart inhibition was recorded. Fix: {}",
            Self::CODE,
            self.epoch,
            self.fix()
        )
    }
}

impl std::error::Error for NativeCapacityExhausted {}

/// Refuse a start the capacity account cannot fund. An account that cannot
/// be read here is left to the daemon, whose own recovery owns it.
fn require_native_capacity_remaining(app_root: &Path) -> Result<()> {
    let Ok(Some(summary)) = crate::native_capacity::inspect_capacity_account(app_root) else {
        return Ok(());
    };
    match NativeCapacityExhausted::of(&summary) {
        Some(refusal) => Err(refusal.into()),
        None => Ok(()),
    }
}

fn resolve_ryeosd() -> PathBuf {
    if let Ok(current) = std::env::current_exe()
        && let Some(dir) = current.parent()
    {
        let sibling = dir.join("ryeosd");
        if sibling.exists() {
            return sibling;
        }
    }
    PathBuf::from("ryeosd")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_observation_releases_launch_gate_before_ready_so_stop_can_enter() {
        let root = tempfile::tempdir().unwrap();
        let mut lock = Some(
            LifecycleStartLock::try_acquire(root.path())
                .unwrap()
                .expect("initial lifecycle lock is available"),
        );
        release_launch_lock_after_ownership(
            &mut lock,
            &LifecycleStatus::Stopped {
                app_root: root.path().to_owned(),
                capacity: None,
                capacity_error: None,
            },
        );
        assert!(
            LifecycleStartLock::try_acquire(root.path())
                .unwrap()
                .is_none(),
            "pre-marker launch must remain serialized"
        );
        let retained_failure = LifecycleStatus::Failed {
            metadata: crate::DaemonMetadata {
                pid: Some(41),
                bind: None,
                uds_path: None,
                started_at: None,
                version: None,
                revision: None,
                build_date: None,
                app_root: root.path().to_owned(),
            },
            startup: crate::StartupSnapshot::failed_before_control(
                "2026-09-10T00:00:00Z",
                "2026-09-10T00:00:01Z",
                "old failure",
            ),
        };
        release_launch_lock_after_ownership(&mut lock, &retained_failure);
        assert!(
            LifecycleStartLock::try_acquire(root.path())
                .unwrap()
                .is_none(),
            "retained failure must not release a new start operation's gate"
        );
        let starting = LifecycleStatus::Starting {
            metadata: crate::DaemonMetadata {
                pid: Some(42),
                bind: None,
                uds_path: None,
                started_at: None,
                version: None,
                revision: None,
                build_date: None,
                app_root: root.path().to_owned(),
            },
            startup: crate::StartupSnapshot::bootstrapping("2026-09-10T00:00:00Z"),
            control_available: true,
        };
        assert!(!is_ready(&starting));
        release_launch_lock_after_ownership(&mut lock, &starting);
        let _stop_lock = LifecycleStartLock::try_acquire(root.path())
            .unwrap()
            .expect("stop must not wait for startup readiness");
        assert!(lock.is_none());
    }

    #[tokio::test]
    async fn start_refuses_an_inhibited_node_before_any_launch() {
        let tmp = tempfile::tempdir().unwrap();
        let app_root = tmp.path().to_path_buf();
        let bundles = app_root.join(".ryeos/node/bundles");
        std::fs::create_dir_all(&bundles).unwrap();
        std::fs::write(
            bundles.join("core.yaml"),
            "# ryeos:signed:test\nkind: node\n",
        )
        .unwrap();
        let state_dir = ryeos_engine::roots::RuntimeRoot::new(app_root.clone()).state();
        std::fs::create_dir_all(&state_dir).unwrap();
        require_start_not_inhibited(&app_root).unwrap();
        crate::lifecycle_marker::inhibit_restart(
            &state_dir,
            "service_refusal_stop",
            Some("fixture refusal"),
        )
        .unwrap();

        let env = LocalLifecycleEnv::from_config(
            crate::NodeConfig::load_local(Some(app_root.clone())).unwrap(),
        );
        let refusal = format!(
            "{:#}",
            start(&env, Duration::from_secs(5)).await.unwrap_err()
        );
        assert!(refusal.contains("start refused"), "{refusal}");
        assert!(refusal.contains("service_refusal_stop"), "{refusal}");
        assert!(refusal.contains("ryeos node allow-restart"), "{refusal}");
        let record = crate::lifecycle_marker::restart_inhibition_record(&state_dir);
        assert!(refusal.contains(&record.display().to_string()), "{refusal}");
        // The refusal left no lifecycle gate held.
        let _gate = LifecycleStartLock::try_acquire(&app_root)
            .unwrap()
            .expect("a refused start releases its lifecycle gate");
    }

    /// A fake `ryeosd` beside the test binary, where `resolve_ryeosd` finds
    /// it first, removed when the test ends.
    #[cfg(unix)]
    struct FakeDaemon(PathBuf);

    #[cfg(unix)]
    impl FakeDaemon {
        fn install(script: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let path = std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .join("ryeosd");
            assert!(
                !path.exists(),
                "a ryeosd already stands beside the test binary"
            );
            std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            Self(path)
        }
    }

    #[cfg(unix)]
    impl Drop for FakeDaemon {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn initialized_root() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        let bundles = tmp.path().join(".ryeos/node/bundles");
        std::fs::create_dir_all(&bundles).unwrap();
        std::fs::write(
            bundles.join("core.yaml"),
            "# ryeos:signed:test\nkind: node\n",
        )
        .unwrap();
        std::fs::create_dir_all(
            ryeos_engine::roots::RuntimeRoot::new(tmp.path().to_path_buf()).state(),
        )
        .unwrap();
        tmp
    }

    /// A daemon that is alive but slow to become ready is waited for until the
    /// bound, and a daemon that is gone is reported at once rather than at the
    /// bound: only a start that is refused leaves early.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_slow_daemon_gets_the_full_wait_and_one_that_has_gone_does_not() {
        let slow_root = initialized_root();
        let env = LocalLifecycleEnv::from_config(
            crate::NodeConfig::load_local(Some(slow_root.path().to_path_buf())).unwrap(),
        );
        let began = Instant::now();
        let error = {
            let _daemon = FakeDaemon::install("exec sleep 30");
            start(&env, Duration::from_secs(3)).await.unwrap_err()
        };
        let text = format!("{error:#}");
        assert!(
            text.contains("timed out waiting for ryeos daemon lifecycle readiness"),
            "{text}"
        );
        assert!(
            began.elapsed() >= Duration::from_secs(3),
            "a live daemon that is not ready yet is waited for the whole bound: {text}"
        );

        let gone_root = initialized_root();
        let env = LocalLifecycleEnv::from_config(
            crate::NodeConfig::load_local(Some(gone_root.path().to_path_buf())).unwrap(),
        );
        let began = Instant::now();
        let error = {
            let _daemon = FakeDaemon::install("echo 'fixture: refusing to start' >&2; exit 3");
            start(&env, Duration::from_secs(20)).await.unwrap_err()
        };
        let text = format!("{error:#}");
        assert!(text.contains("exited before lifecycle readiness"), "{text}");
        assert!(text.contains("fixture: refusing to start"), "{text}");
        assert!(
            began.elapsed() < Duration::from_secs(15),
            "a daemon that has gone is reported before the bound: {text}"
        );
    }

    fn capacity_summary(
        incarnations_remaining: u64,
        operator_reissue: bool,
    ) -> crate::native_capacity::CapacityAccountSummary {
        crate::native_capacity::CapacityAccountSummary {
            epoch: 2,
            maximum_epochs: None,
            sequence: 17,
            outstanding_incarnation: false,
            recovery_attempts_used: 0,
            recovery_attempts_maximum: 32,
            remaining:
                ryeos_node_runtime::node_policy::sections::native_capacity::NativeCapacityUnits {
                    storage_bytes: 0,
                    host_control_storage_bytes: 0,
                    allocator_steps: 0,
                    connection_tickets: 0,
                    cleanup_steps: 0,
                },
            incarnations_remaining,
            last_operation: "debit".to_owned(),
            renewal:
                ryeos_node_runtime::node_policy::sections::native_capacity::NativeRenewalEnvelope {
                    at_orderly_rollover: true,
                    operator_reissue,
                    maximum_epochs: None,
                },
        }
    }

    #[test]
    fn start_refuses_a_spent_capacity_epoch_before_launch_without_inhibiting() {
        assert_eq!(
            NativeCapacityExhausted::of(&capacity_summary(1, true)),
            None
        );
        let refusal =
            NativeCapacityExhausted::of(&capacity_summary(0, true)).expect("a spent epoch refuses");
        assert_eq!(
            refusal,
            NativeCapacityExhausted {
                epoch: 2,
                operator_reissue: true,
            }
        );
        let message = refusal.to_string();
        assert!(
            message.starts_with(NativeCapacityExhausted::CODE),
            "{message}"
        );
        assert!(message.contains("ryeos node capacity reissue"), "{message}");
        assert!(message.contains("no restart inhibition"), "{message}");
        let error = anyhow::Error::from(refusal);
        assert!(error.downcast_ref::<NativeCapacityExhausted>().is_some());
        let forbidden = NativeCapacityExhausted::of(&capacity_summary(0, false))
            .expect("a spent epoch refuses");
        assert!(
            forbidden.to_string().contains("re-provision"),
            "{forbidden}"
        );

        // An uninitialized root has no account, so nothing refuses the start
        // here; its own checks decide.
        let tmp = tempfile::tempdir().unwrap();
        require_native_capacity_remaining(tmp.path()).unwrap();
    }

    #[test]
    fn start_lock_is_exclusive_and_self_releasing() {
        let tmp = tempfile::tempdir().unwrap();
        let first = LifecycleStartLock::try_acquire(tmp.path())
            .unwrap()
            .expect("first lifecycle lock is available");
        assert!(
            LifecycleStartLock::try_acquire(tmp.path())
                .unwrap()
                .is_none()
        );
        drop(first);
        // Re-acquisition succeeds once dropped.
        let _again = LifecycleStartLock::try_acquire(tmp.path())
            .unwrap()
            .expect("released lifecycle lock is available");
    }

    #[test]
    fn live_runtime_state_lock_does_not_block_lifecycle_operations() {
        let root = tempfile::tempdir().unwrap();
        let state = lillux::PinnedDirectory::open_or_create(
            &ryeos_engine::roots::RuntimeRoot::new(root.path().to_path_buf()).state(),
        )
        .unwrap();
        let _runtime_lock = state.lock_exclusive().unwrap();
        let _lifecycle = LifecycleStartLock::try_acquire(root.path())
            .unwrap()
            .expect("live runtime authority must not own the lifecycle-operation lock");
    }
}
